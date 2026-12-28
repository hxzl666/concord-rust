use std::sync::atomic::Ordering;
use std::time::Duration;

use concord_common::NodeDialer;

use super::*;
use crate::GroupError;

fn connects(rig: &Rig, name: &str) -> usize {
    rig.book.get(name).connects.load(Ordering::SeqCst)
}

async fn dial(rig: &Rig, name: &str) -> io::Result<BoxStream> {
    let env = rig.out.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let Resolved::Route { leaf, .. } = rig.resolve(name) else {
        panic!("{name} does not resolve to a route");
    };
    leaf.connect(&cx, &Address::new("example.com", 80)).await
}

#[tokio::test(start_paused = true)]
async fn a_dialer_proxy_reaches_its_target_through_the_named_node() {
    let rig = Rig::new(
        "proxies:
  - {name: x, type: direct, dialer-proxy: y}
  - {name: y, type: direct}
",
    );
    assert!(dial(&rig, "x").await.is_ok());
    assert_eq!((connects(&rig, "x"), connects(&rig, "y")), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_dialer_proxy_may_name_a_group_and_follows_its_pick() {
    let rig = Rig::new(
        "proxies:
  - {name: y, type: direct}
  - {name: z, type: direct}
proxy-providers:
  p:
    type: inline
    payload:
      - {name: x, type: direct, dialer-proxy: g}
proxy-groups:
  - {name: g, type: select, proxies: [y, z]}
",
    );
    rig.out.select("g", "z").await.unwrap();
    assert!(dial(&rig, "x").await.is_ok());
    assert_eq!((connects(&rig, "y"), connects(&rig, "z")), (0, 1));
}

#[tokio::test]
async fn pass_outbounds_return_a_typed_dial_error() {
    let rig = Rig::new("proxies: []\n");
    let env = rig.out.env();
    let cx = DialCx::new(&env, Initiator::Other, None);
    let dst = Address::new("example.com", 80);
    for name in ["PASS", "PASS-RULE"] {
        let dial = rig.out.dial_via(name, &cx, &dst).await.err().unwrap();
        let associate = rig.out.associate_via(name, &cx, &dst).await.err().unwrap();
        for err in [dial, associate] {
            assert_eq!(err.kind(), io::ErrorKind::Other);
            assert_eq!(err.to_string(), format!("{name} cannot be dialed"));
            let typed = err
                .get_ref()
                .and_then(|err| err.downcast_ref::<GroupError>());
            assert!(matches!(typed, Some(GroupError::CannotDial(node)) if node == name));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_loop_through_a_group_is_refused_and_reported_at_most_every_three_seconds() {
    let rig = Rig::new(
        "proxies:
  - {name: y, type: direct}
proxy-providers:
  p:
    type: inline
    payload:
      - {name: x, type: direct, dialer-proxy: g}
proxy-groups:
  - {name: g, type: select, proxies: [y], use: [p]}
",
    );
    rig.out.select("g", "x").await.unwrap();
    let err = dial(&rig, "x").await.err().expect("a loop");
    assert!(err.to_string().contains("loop"), "{err}");
    assert_eq!(rig.events.loops(), ["x"]);
    assert!(dial(&rig, "x").await.is_err());
    assert_eq!(rig.events.loops().len(), 1);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(dial(&rig, "x").await.is_err());
    assert_eq!(rig.events.loops().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn repeated_dial_failures_make_the_group_test_its_members() {
    let rig = Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
  - {{name: b, type: direct}}
proxy-groups:
  - {{name: f, type: fallback, proxies: [a, b], url: '{TEST_URL}', max-failed-times: 2}}
"
    ));
    let chain: Vec<Arc<str>> = vec![Arc::from("a"), Arc::from("f")];
    let err = io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &err);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &err);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!((connects(&rig, "a"), connects(&rig, "b")), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_refused_connection_and_a_success_are_counted_differently() {
    let rig = Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
proxy-groups:
  - {{name: f, type: fallback, proxies: [a], url: '{TEST_URL}', max-failed-times: 3}}
"
    ));
    let chain: Vec<Arc<str>> = vec![Arc::from("a"), Arc::from("f")];
    let timeout = io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &timeout);
    rig.out.note_dial_succeeded(&chain);
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &timeout);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
    let refused = refused_by_the_system();
    assert_eq!(
        refused.kind(),
        io::ErrorKind::ConnectionRefused,
        "{refused}"
    );
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &refused);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 1);
    rig.out
        .note_dial_failed(&chain, OutboundKind::Direct, Network::Tcp, &refused);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_dial_kept_off_a_node_says_nothing_about_the_members() {
    let rig = Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
proxy-groups:
  - {{name: f, type: fallback, proxies: [a], url: '{TEST_URL}', max-failed-times: 2}}
  - {{name: u, type: url-test, proxies: [a], url: '{TEST_URL}', max-failed-times: 2}}
"
    ));
    let barred = || io::Error::from(concord_common::CoreError::BarredNode("a".into()));
    let wrapped = || concord_common::error::context(barred(), "ws handshake");
    for group in ["f", "u"] {
        let chain: Vec<Arc<str>> = vec![Arc::from("a"), Arc::from(group)];
        for err in [barred(), wrapped()] {
            for _ in 0..3 {
                rig.out
                    .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &err);
            }
        }
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
}

#[tokio::test(start_paused = true)]
async fn running_out_of_descriptors_says_nothing_about_the_members() {
    let rig = Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
  - {{name: b, type: direct}}
proxy-groups:
  - {{name: f, type: fallback, proxies: [a, b], url: '{TEST_URL}', max-failed-times: 2}}
"
    ));
    let chain: Vec<Arc<str>> = vec![Arc::from("a"), Arc::from("f")];
    let pressure = || io::Error::from(concord_common::CoreError::FdPressure);
    for err in [
        pressure(),
        io::Error::other(pressure()),
        io::Error::from(io::ErrorKind::OutOfMemory),
    ] {
        rig.out
            .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &err);
        rig.out
            .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &err);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
    let timeout = io::Error::other(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &timeout);
    rig.out
        .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Tcp, &timeout);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!((connects(&rig, "a"), connects(&rig, "b")), (1, 1));
}

struct Pending(tokio::io::DuplexStream);

impl tokio::io::AsyncRead for Pending {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Pending {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl concord_common::Stream for Pending {
    fn needs_handshake(&self) -> bool {
        true
    }
}

fn counting_rig(kind: &str) -> Rig {
    Rig::new(&format!(
        "proxies:
  - {{name: a, type: direct}}
  - {{name: b, type: direct}}
proxy-groups:
  - {{name: inner, type: select, proxies: [a]}}
  - {{name: f, type: {kind}, proxies: [a, b], url: '{TEST_URL}', max-failed-times: 2}}
  - {{name: outer, type: fallback, proxies: [inner], url: '{TEST_URL}', max-failed-times: 1}}
"
    ))
}

fn chain(names: &[&str]) -> Vec<Arc<str>> {
    names.iter().map(|name| Arc::from(*name)).collect()
}

#[tokio::test(start_paused = true)]
async fn udp_failures_count_for_url_test_but_not_for_fallback_or_load_balance() {
    let err = io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
    for (kind, tests) in [("url-test", 1), ("fallback", 0), ("load-balance", 0)] {
        let rig = counting_rig(kind);
        let chain = chain(&["a", "f"]);
        for _ in 0..2 {
            rig.out
                .note_dial_failed(&chain, OutboundKind::Shadowsocks, Network::Udp, &err);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(connects(&rig, "a"), tests, "{kind}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_the_direct_child_decides_the_exemption() {
    let rig = counting_rig("fallback");
    let err = io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
    for _ in 0..3 {
        rig.out.note_dial_failed(
            &chain(&["a", "f"]),
            OutboundKind::Direct,
            Network::Tcp,
            &err,
        );
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
    for _ in 0..2 {
        rig.out.note_dial_failed(
            &chain(&["a", "inner", "outer"]),
            OutboundKind::Direct,
            Network::Tcp,
            &err,
        );
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 1);
}

#[tokio::test(start_paused = true)]
async fn a_plain_connect_does_not_reset_the_count_but_a_first_write_does() {
    let rig = counting_rig("fallback");
    let chain = chain(&["a", "f"]);
    let err = io::Error::new(io::ErrorKind::TimedOut, "i/o timeout");
    let kind = OutboundKind::Shadowsocks;

    rig.out.note_dial_failed(&chain, kind, Network::Tcp, &err);
    let (plain, _far) = tokio::io::duplex(64);
    let mut plain = rig.out.watch_first_write(&chain, kind, Box::new(plain));
    plain.write_all(b"x").await.unwrap();
    rig.out.note_dial_failed(&chain, kind, Network::Tcp, &err);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 1);

    let rig = counting_rig("fallback");
    rig.out.note_dial_failed(&chain, kind, Network::Tcp, &err);
    let (near, _far) = tokio::io::duplex(64);
    let mut lazy = rig
        .out
        .watch_first_write(&chain, kind, Box::new(Pending(near)));
    tokio::time::sleep(Duration::from_secs(1)).await;
    lazy.write_all(b"x").await.unwrap();
    rig.out.note_dial_failed(&chain, kind, Network::Tcp, &err);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_failed_first_write_counts_as_a_failed_dial() {
    let rig = counting_rig("fallback");
    let chain = chain(&["a", "f"]);
    let kind = OutboundKind::Shadowsocks;
    for _ in 0..2 {
        let (near, far) = tokio::io::duplex(64);
        drop(far);
        let mut lazy = rig
            .out
            .watch_first_write(&chain, kind, Box::new(Pending(near)));
        assert!(lazy.write_all(b"x").await.is_err());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(connects(&rig, "a"), 1);
}

#[tokio::test(start_paused = true)]
async fn the_providers_of_a_group_are_tested_together() {
    let rig = Rig::new(&format!(
        "proxy-providers:
  p:
    type: inline
    payload:
      - {{name: n1, type: direct}}
proxies:
  - {{name: a, type: direct}}
proxy-groups:
  - {{name: f, type: fallback, proxies: [a], use: [p], url: '{TEST_URL}', max-failed-times: 1}}
"
    ));
    rig.book.get("a").set_delay(5000);
    rig.book.get("n1").set_delay(5000);
    let refused = refused_by_the_system();
    rig.out.note_dial_failed(
        &chain(&["a", "f"]),
        OutboundKind::Shadowsocks,
        Network::Tcp,
        &refused,
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!((connects(&rig, "a"), connects(&rig, "n1")), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn a_reject_variant_is_built_in_and_keeps_its_name() {
    let rig = Rig::new(
        "proxy-groups:
  - {name: ads, type: select, proxies: [REJECT-TINYGIF, DIRECT]}
",
    );
    for name in concord_config::builtin::REJECT_REPLIES {
        let Resolved::Route { leaf, chain, .. } = rig.resolve(name) else {
            panic!("{name} does not resolve to a route");
        };
        assert_eq!(leaf.info().kind, OutboundKind::Reject);
        assert_eq!(&*leaf.info().name, name);
        assert_eq!(chain.first().map(|exit| &**exit), Some(name));
    }
    let Resolved::Route { chain, .. } = rig.resolve("ads") else {
        panic!("ads does not resolve to a route");
    };
    assert_eq!(&*chain[0], "REJECT-TINYGIF");
}

#[tokio::test(start_paused = true)]
async fn a_link_change_reaches_every_node_and_a_session_reset_none() {
    let rig = Rig::new(
        "proxies:
  - {name: a, type: direct}
  - {name: b, type: direct}
proxy-groups:
  - {name: g, type: select, proxies: [a, b]}
",
    );
    let links = |name: &str| rig.book.get(name).links.load(Ordering::SeqCst);
    rig.out.reset_sessions();
    assert_eq!((links("a"), links("b")), (0, 0));
    rig.out.link_changed();
    assert_eq!((links("a"), links("b")), (1, 1));
}

#[tokio::test(start_paused = true)]
async fn an_all_dead_group_refuses_and_never_dials_direct() {
    // Every health-checked group type, plus select: once every member is known
    // dead the group refuses instead of picking a dead member or the direct
    // COMPATIBLE stand-in, and no direct outbound is ever dialed.
    for kind in ["fallback", "url-test", "select", "load-balance", "smart"] {
        let rig = Rig::new(&format!(
            "proxies:\n  - {{name: a, type: direct}}\n  - {{name: b, type: direct}}\nproxy-groups:\n  - {{name: g, type: {kind}, proxies: [a, b], url: '{TEST_URL}'}}\n"
        ));
        // Cold: untested members count as alive, so the group still routes.
        assert_ne!(rig.leaf("g"), "<rejected>", "{kind} cold");
        for name in ["a", "b"] {
            rig.book.get(name).fail.store(true, Ordering::SeqCst);
            rig.test(name).await;
        }
        assert_eq!(rig.leaf("g"), "<rejected>", "{kind} all dead");
        let env = rig.out.env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("example.com", 80);
        assert!(
            rig.out.dial_via("g", &cx, &dst).await.is_err(),
            "{kind} dial"
        );
        assert!(
            rig.out.associate_via("g", &cx, &dst).await.is_err(),
            "{kind} udp"
        );
        assert_eq!(connects(&rig, "DIRECT"), 0, "{kind} direct hits");
        assert_eq!(connects(&rig, "COMPATIBLE"), 0, "{kind} compatible hits");
        // A member coming back revives the group.
        rig.book.get("b").fail.store(false, Ordering::SeqCst);
        rig.test("b").await;
        assert_ne!(rig.leaf("g"), "<rejected>", "{kind} revived");
    }
}

#[tokio::test(start_paused = true)]
async fn an_all_dead_proxy_group_dials_a_dead_proxy_not_direct() {
    // A dead proxy may have recovered, and failing through it is not a leak:
    // health-checked groups still dial one. Only a direct exit is refused.
    for kind in ["fallback", "url-test", "load-balance", "smart"] {
        let rig = Rig::new(&format!(
            "proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: 1}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: 2}}\nproxy-groups:\n  - {{name: g, type: {kind}, proxies: [a, b], url: '{TEST_URL}'}}\n"
        ));
        for name in ["a", "b"] {
            rig.book.get(name).fail.store(true, Ordering::SeqCst);
            rig.test(name).await;
        }
        let leaf = rig.leaf("g");
        assert!(leaf == "a" || leaf == "b", "{kind} picked {leaf}");
        let env = rig.out.env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let dst = Address::new("example.com", 80);
        assert!(
            rig.out.dial_via("g", &cx, &dst).await.is_err(),
            "{kind} dial"
        );
        assert_eq!(connects(&rig, "DIRECT"), 0, "{kind} direct hits");
        assert_eq!(connects(&rig, "COMPATIBLE"), 0, "{kind} compatible hits");
    }
}

#[tokio::test(start_paused = true)]
async fn an_all_dead_group_refuses_a_nested_plain_select_that_exits_direct() {
    // The inner select has no `url:`, so it is not health-gated and would
    // pick its dead named direct member; the all-dead outer group refuses.
    for kind in ["fallback", "url-test", "load-balance", "smart"] {
        let rig = Rig::new(&format!(
            "proxies:\n  - {{name: a, type: direct}}\nproxy-groups:\n  - {{name: inner, type: select, proxies: [a]}}\n  - {{name: outer, type: {kind}, proxies: [inner], url: '{TEST_URL}'}}\n"
        ));
        rig.book.get("a").fail.store(true, Ordering::SeqCst);
        rig.test("a").await;
        assert_eq!(rig.leaf("outer"), "<rejected>", "{kind}");
        assert_eq!(connects(&rig, "DIRECT"), 0, "{kind} direct hits");
    }
}

#[tokio::test(start_paused = true)]
async fn a_nested_select_is_live_only_through_its_selected_member() {
    // The inner select's selected member is a dead named direct; its
    // unselected proxy is untested, so counts as alive, but must not make
    // the inner group live for the outer fallback.
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: a, type: direct}}\n  - {{name: b, type: socks5, server: 127.0.0.1, port: 1}}\n  - {{name: c, type: direct}}\nproxy-groups:\n  - {{name: inner, type: select, proxies: [a, b]}}\n  - {{name: outer, type: fallback, proxies: [inner, c], url: '{TEST_URL}'}}\n"
    ));
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("outer"), "c");
    assert_eq!(connects(&rig, "DIRECT"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_url_test_pick_does_not_stay_cached_dead_when_a_nested_select_turns_live() {
    // The url-test group first caches its dead direct member while the
    // nested select's selected proxy is dead; switching the select to a
    // live proxy moves no epoch of the url-test group, and the next pick
    // must not serve the cached direct leaf.
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: d, type: direct}}\n  - {{name: p1, type: socks5, server: 127.0.0.1, port: 1}}\n  - {{name: p2, type: socks5, server: 127.0.0.1, port: 2}}\nproxy-groups:\n  - {{name: s, type: select, proxies: [p1, p2]}}\n  - {{name: u, type: url-test, proxies: [d, s], url: '{TEST_URL}', interval: 0}}\n"
    ));
    for name in ["d", "p1"] {
        rig.book.get(name).fail.store(true, Ordering::SeqCst);
        rig.test(name).await;
    }
    assert_eq!(rig.leaf("u"), "<rejected>");
    rig.out.select("s", "p2").await.unwrap();
    assert_eq!(rig.leaf("u"), "p2");
    assert_eq!(connects(&rig, "DIRECT"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_deeply_nested_plain_select_chain_still_refuses_a_direct_exit() {
    let mut yaml = String::from("proxies:\n  - {name: a, type: direct}\nproxy-groups:\n");
    yaml.push_str("  - {name: g0, type: select, proxies: [a]}\n");
    for i in 1..70 {
        yaml.push_str(&format!(
            "  - {{name: g{i}, type: select, proxies: [g{}]}}\n",
            i - 1
        ));
    }
    yaml.push_str(&format!(
        "  - {{name: outer, type: fallback, proxies: [g69], url: '{TEST_URL}'}}\n"
    ));
    let rig = Rig::new(&yaml);
    // Untested counts as alive, however deep the nesting.
    assert_eq!(rig.leaf("outer"), "a");
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("outer"), "<rejected>");
    assert_eq!(connects(&rig, "DIRECT"), 0);
}

#[tokio::test(start_paused = true)]
async fn an_empty_fallback_naming_a_dead_member_does_not_carry_it() {
    // The fallback leaf and the member leaf are one Arc; the exemption is
    // for a group that is empty, not for a member that is dead.
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: a, type: direct}}\nproxy-groups:\n  - {{name: g, type: fallback, proxies: [a], url: '{TEST_URL}', empty-fallback: a}}\n  - {{name: inner, type: select, proxies: [a], empty-fallback: a}}\n  - {{name: outer, type: fallback, proxies: [inner], url: '{TEST_URL}'}}\n"
    ));
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("g"), "<rejected>");
    assert_eq!(rig.leaf("outer"), "<rejected>");
    assert_eq!(connects(&rig, "DIRECT"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_smart_redial_never_falls_back_to_a_dead_direct_member() {
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: a, type: socks5, server: 127.0.0.1, port: 1080}}\n  - {{name: b, type: direct}}\nproxy-groups:\n  - {{name: s, type: smart, proxies: [a, b], url: '{TEST_URL}'}}\n  - {{name: outer, type: fallback, proxies: [s], url: '{TEST_URL}'}}\n"
    ));
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.book.get("b").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    rig.test("b").await;
    for group in ["s", "outer"] {
        let Resolved::Route { chain, .. } = rig.resolve(group) else {
            panic!("dead proxy still dials through {group}");
        };
        let member = rig.out.smart_member(&chain).unwrap();
        assert_eq!(member.as_ref(), "a", "{group}");
        assert!(
            rig.out
                .smart_retry(
                    &chain,
                    &Rig::flow("example.com"),
                    None,
                    std::slice::from_ref(&member)
                )
                .is_none(),
            "{group}: redial must not exit through dead direct b"
        );
        assert_eq!(
            rig.out
                .smart_attempt_budget(&chain, &Rig::flow("example.com"), None, &[member]),
            None,
            "{group}: no budget when the only redial candidate is refused"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_smart_budget_checks_the_outer_groups_url_too() {
    // The outer fallback judges by its own URL: live at the smart group's
    // URL does not make a refused redial candidate routable.
    let outer_url = "http://example.org/generate_204";
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: x, type: socks5, server: 127.0.0.1, port: 1080}}\n  - {{name: a, type: socks5, server: 127.0.0.1, port: 1081}}\n  - {{name: b, type: direct}}\nproxy-groups:\n  - {{name: g, type: select, proxies: [b, a]}}\n  - {{name: s, type: smart, proxies: [x, g], url: '{TEST_URL}'}}\n  - {{name: outer, type: fallback, proxies: [s], url: '{outer_url}'}}\n"
    ));
    for (name, url, alive) in [
        ("a", TEST_URL, true),
        ("a", outer_url, false),
        ("b", outer_url, false),
        ("x", TEST_URL, false),
        ("x", outer_url, false),
    ] {
        rig.out.node(name).unwrap().health().record(
            crate::health::History::Configured,
            &key(url),
            if alive {
                completed(50)
            } else {
                crate::health::ProbeResult::Failed
            },
        );
    }
    let Resolved::Route { chain, .. } = rig.resolve("outer") else {
        panic!("dead proxy still dials");
    };
    let member = rig.out.smart_member(&chain).unwrap();
    assert_eq!(member.as_ref(), "x");
    assert!(
        rig.out
            .smart_retry(
                &chain,
                &Rig::flow("example.com"),
                None,
                std::slice::from_ref(&member)
            )
            .is_none()
    );
    assert_eq!(
        rig.out
            .smart_attempt_budget(&chain, &Rig::flow("example.com"), None, &[member]),
        None
    );
}

#[tokio::test(start_paused = true)]
async fn reaches_follows_a_dialer_proxy_into_a_group() {
    let rig = Rig::new(
        "proxies:\n  - {name: TAILSCALE, type: socks5, server: 127.0.0.1, port: 1}\n  - {name: x, type: socks5, server: 127.0.0.1, port: 2, dialer-proxy: g}\n  - {name: y, type: socks5, server: 127.0.0.1, port: 3, dialer-proxy: x}\nproxy-groups:\n  - {name: g, type: select, proxies: [TAILSCALE]}\n  - {name: empty, type: fallback, include-all-proxies: true, filter: zzz, empty-fallback: x}\n",
    );
    assert!(rig.out.reaches("x", "TAILSCALE"));
    assert!(rig.out.reaches("y", "TAILSCALE"));
    assert!(rig.out.reaches("empty", "TAILSCALE"));
    assert!(!rig.out.reaches("g", "x"));
}

#[tokio::test(start_paused = true)]
async fn an_explicit_direct_member_still_carries_an_otherwise_dead_group() {
    for kind in ["fallback", "url-test"] {
        let rig = Rig::new(&format!(
            "proxies:\n  - {{name: a, type: direct}}\nproxy-groups:\n  - {{name: g, type: {kind}, proxies: [a, DIRECT], url: '{TEST_URL}'}}\n"
        ));
        rig.book.get("a").fail.store(true, Ordering::SeqCst);
        rig.test("a").await;
        assert_eq!(rig.leaf("g"), "DIRECT", "{kind}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_nested_all_dead_group_is_rejected_not_direct() {
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: a, type: direct}}\nproxy-groups:\n  - {{name: inner, type: fallback, proxies: [a], url: '{TEST_URL}'}}\n  - {{name: outer, type: select, proxies: [inner]}}\n"
    ));
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("outer"), "<rejected>");
    assert_eq!(connects(&rig, "DIRECT"), 0);
    assert_eq!(connects(&rig, "COMPATIBLE"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_fallback_skips_a_nested_all_dead_group_for_a_live_member() {
    // The nested group is not "alive" by its own untested health record:
    // once its only member is known dead, the outer fallback takes the live
    // member instead of picking the nested group and refusing.
    for kind in ["fallback", "url-test"] {
        let rig = Rig::new(&format!(
            "proxies:\n  - {{name: a, type: direct}}\n  - {{name: b, type: direct}}\nproxy-groups:\n  - {{name: inner, type: fallback, proxies: [a], url: '{TEST_URL}'}}\n  - {{name: outer, type: {kind}, proxies: [inner, b], url: '{TEST_URL}'}}\n"
        ));
        rig.book.get("a").fail.store(true, Ordering::SeqCst);
        rig.test("a").await;
        assert_eq!(rig.leaf("outer"), "b", "{kind}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_include_all_group_matching_nothing_refuses_rather_than_leaking_direct() {
    let rig = Rig::new(
        "proxies:\n  - {name: a, type: direct}\nproxy-groups:\n  - {name: none, type: select, include-all-proxies: true, filter: zzz}\n  - {name: kept, type: select, include-all-proxies: true, filter: zzz, empty-fallback: DIRECT}\n",
    );
    assert_eq!(rig.leaf("none"), "<rejected>");
    assert_eq!(rig.leaf("kept"), "DIRECT");
    assert_eq!(connects(&rig, "DIRECT"), 0);
    assert_eq!(connects(&rig, "COMPATIBLE"), 0);
}

#[tokio::test(start_paused = true)]
async fn a_load_balancer_rechecks_health_after_a_warm_pick() {
    // Load-balance does not watch health, so no epoch moves when a member
    // dies: the dead-member guard must not cache its verdict.
    let rig = Rig::new(&format!(
        "proxies:\n  - {{name: a, type: direct}}\n  - {{name: b, type: direct}}\nproxy-groups:\n  - {{name: g, type: load-balance, strategy: sticky-sessions, proxies: [a, b], url: '{TEST_URL}'}}\n"
    ));
    rig.book.get("a").fail.store(true, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("g"), "b");
    rig.book.get("b").fail.store(true, Ordering::SeqCst);
    rig.test("b").await;
    rig.book.get("a").fail.store(false, Ordering::SeqCst);
    rig.test("a").await;
    assert_eq!(rig.leaf("g"), "a");
}
