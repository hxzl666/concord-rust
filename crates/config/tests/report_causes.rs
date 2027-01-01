//! Every cause is raised by some profile, and is a warning only on the platforms it reaches.
//! The expectations are written out here, not read from the code.

use std::net::SocketAddr;

use concord_config::listener::{ClientAuth, ListenerKind, TcpSecurity};
use concord_config::{Cause, Level, LoadOptions, Platform, Profile, Warning, load_str};

use Platform::{Android, Linux, Macos, Windows};

const EVERYWHERE: &[Platform] = &[Linux, Android, Macos, Windows];
const DESKTOP: &[Platform] = &[Linux, Macos, Windows];
const LINUX: &[Platform] = &[Linux];
const NOWHERE: &[Platform] = &[];

fn loaded(text: &str, platform: Platform) -> Profile {
    let options = LoadOptions {
        platform,
        ..LoadOptions::default()
    };
    load_str(text, &options).unwrap()
}

fn notice(text: &str, code: &str, path: &str, platform: Platform) -> Warning {
    let reported = loaded(text, platform).warnings();
    let found = reported
        .iter()
        .find(|warning| warning.code() == code && warning.path() == path);
    found
        .unwrap_or_else(|| panic!("no {code} at {path} in {reported:?}\n{text}"))
        .clone()
}

fn assert_warns_on(text: &str, code: &str, path: &str, platforms: &[Platform]) {
    for platform in Platform::ALL {
        let expected = if platforms.contains(&platform) {
            Level::Warning
        } else {
            Level::Info
        };
        let found = notice(text, code, path, platform);
        assert_eq!(found.level(), expected, "{path} on {platform:?}\n{text}");
    }
}

fn trigger(cause: Cause) -> (&'static str, &'static str, &'static [Platform]) {
    match cause {
        Cause::ProxyQuarantined => (
            "proxies:\n  - {name: ts, type: easytier}\n",
            "proxies.ts",
            EVERYWHERE,
        ),
        Cause::GroupMembersDropped => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [DIRECT, ts]}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::GroupRefused => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [ts]}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::GroupDefaultIgnored => (
            "proxies:\n  - {name: ts, type: easytier}\n\
             proxy-groups:\n  - {name: g, type: select, proxies: [DIRECT, ts], default-selected: ts}\n",
            "proxy-groups.g",
            EVERYWHERE,
        ),
        Cause::ProviderEmptied => (
            "proxy-providers:\n  sub:\n    type: inline\n    override:\n      override-expr: ['.udp = true']\n",
            "proxy-providers.sub",
            EVERYWHERE,
        ),
        Cause::RuleUnknownScript => (
            "rules:\n  - SCRIPT,gone,DIRECT\n  - MATCH,DIRECT\n",
            "rules[0]",
            EVERYWHERE,
        ),
        Cause::HostUnknownScript => (
            "hosts:\n  a.test: script:nope\n",
            "hosts.a.test",
            EVERYWHERE,
        ),
        Cause::DnsUpstreamSkipped => (
            "dns:\n  nameserver: ['et://node', 8.8.8.8]\n",
            "dns.nameserver[0]",
            EVERYWHERE,
        ),
        Cause::DnsFallbackDropped => (
            "dns:\n  nameserver: ['et://node']\n  fallback: [8.8.8.8]\n",
            "dns.fallback",
            EVERYWHERE,
        ),
        Cause::DhcpAsSystem => (
            "dns:\n  enable: true\n  nameserver: ['dhcp://en0']\n",
            "dns.nameserver",
            EVERYWHERE,
        ),
        Cause::ListenerSkipped => ("ss-config: \"not a url\"\n", "ss-config", EVERYWHERE),
        Cause::ListenerWithoutTls => (ANYTLS_CLIENT_AUTH, "listeners[0]", EVERYWHERE),
        Cause::PortOutOfRange => ("mixed-port: 70000\n", "mixed-port", EVERYWHERE),
        Cause::MitmSection => ("mitm: {enable: true, hostname: 5}\n", "mitm", EVERYWHERE),
        Cause::MitmLine => (
            "mitm:\n  enable: true\n  hostname:\n    - a.test, bad host\n",
            "mitm.hostname[0]",
            EVERYWHERE,
        ),
        Cause::TunAddress => (
            "tun:\n  loopback-address: ['10.7.0.1']\n",
            "tun.loopback-address",
            DESKTOP,
        ),
        Cause::TunInvalid => ("tun: {auto-redirect: bad}", "tun.auto-redirect", EVERYWHERE),
        Cause::TunCapture => (
            "tun: {include-uid-range: ['1:2']}\n",
            "tun.include-uid-range",
            LINUX,
        ),
        Cause::TunDnsMode => ("tun:\n  dns-mode: disabled\n", "tun.dns-mode", DESKTOP),
        Cause::TunUnsupported => (
            "tun:\n  auto-redirect: true\n",
            "tun.auto-redirect",
            EVERYWHERE,
        ),
    }
}

#[test]
fn every_cause_warns_only_where_mihomo_does_what_was_asked() {
    for &cause in Cause::ALL {
        let (text, path, platforms) = trigger(cause);
        assert_warns_on(text, cause.code(), path, platforms);
    }
}

#[test]
fn each_tun_key_warns_where_mihomo_reads_it() {
    let table: [(&[Platform], &[&str]); 4] = [
        (DESKTOP, &["loopback-address"]),
        (EVERYWHERE, &["auto-redirect", "endpoint-independent-nat"]),
        // `auto-route` defaults on, so a custom table index is read past on Linux;
        // the redirect mark is only read with `auto-redirect`, which this profile lacks.
        (LINUX, &["iproute2-table-index"]),
        (
            NOWHERE,
            &[
                "include-package",
                "exclude-package",
                "include-android-user",
                "auto-redirect-input-mark",
            ],
        ),
    ];
    for (platforms, keys) in table {
        for key in keys {
            assert_warns_on(
                &format!("tun:\n  {key}: true\n"),
                "unsupported_key",
                &format!("tun.{key}"),
                platforms,
            );
        }
    }
}

#[test]
fn a_partial_tls_pair_without_client_auth_is_info() {
    for option in ["certificate: cert.pem", "private-key: key.pem"] {
        let text = format!("listeners: [{{name: in, type: http, port: 7000, {option}}}]\n");
        assert_warns_on(&text, "listener_option", "listeners[0]", NOWHERE);
    }
}

const ANYTLS_CLIENT_AUTH: &str = "
listeners:
  - name: in
    type: anytls
    port: 7000
    users: {alice: example}
    allow-insecure: true
    certificate: cert.pem
    client-auth-type: none
";

#[test]
fn a_partial_tls_pair_with_a_client_auth_type_still_warns() {
    assert_warns_on(
        ANYTLS_CLIENT_AUTH,
        "listener_option",
        "listeners[0]",
        EVERYWHERE,
    );
    let empty = ANYTLS_CLIENT_AUTH.replace("none", "''\n    client-auth-cert: ''");
    assert_warns_on(&empty, "listener_option", "listeners[0]", NOWHERE);
}

fn anytls_with_client_ca(kind: &str) -> String {
    format!(
        "{}    client-auth-cert: ca.pem\n",
        ANYTLS_CLIENT_AUTH.replace("none", kind)
    )
}

#[test]
fn a_client_ca_requires_verified_clients_for_none_and_unknown_types() {
    for (kind, expected) in [
        ("none", ClientAuth::RequireAndVerify),
        ("typo", ClientAuth::RequireAndVerify),
        ("request", ClientAuth::Request),
    ] {
        let text = format!("{}    private-key: key.pem\n", anytls_with_client_ca(kind));
        let profile = loaded(&text, Linux);
        let ListenerKind::AnyTls(server) = &profile.inbounds.listeners[0].kind else {
            panic!("expected AnyTLS");
        };
        let TcpSecurity::Tls(tls) = &server.security else {
            panic!("expected TLS");
        };
        assert_eq!(tls.tls.client_auth, expected, "{kind}");
        assert_eq!(tls.tls.client_auth_cert, "ca.pem");
    }
}

#[test]
fn a_client_ca_skips_a_partial_tls_pair_even_if_insecure_is_allowed() {
    for kind in ["none", "typo"] {
        let text = anytls_with_client_ca(kind);
        for platform in Platform::ALL {
            let profile = loaded(&text, platform);
            assert!(
                profile.inbounds.listeners.is_empty(),
                "{kind} on {platform:?}"
            );
            assert!(profile.warnings().iter().any(|w| {
                w.code() == "listener_skipped"
                    && w.level() == Level::Warning
                    && w.path() == "listeners[0]"
                    && w.message().contains("client-auth requires certificate")
            }));
        }
    }
}

#[test]
fn tun_inet_addresses_are_read_not_reported() {
    let text = "ipv6: false\ntun: {inet4-address: ['198.18.0.1/30'], inet6-address: ['fdfe::1/126'], loopback-address: [10.0.0.1]}\n";
    for platform in Platform::ALL {
        let profile = loaded(text, platform);
        assert_eq!(profile.tun.inet4_address.len(), 1);
        assert_eq!(profile.tun.inet6_address.len(), 1);
        assert!(
            profile
                .warnings()
                .iter()
                .all(|w| !w.path().contains("inet")),
            "{:?}",
            profile.warnings()
        );
    }
    assert_warns_on(text, "unsupported_key", "tun.loopback-address", DESKTOP);
}

#[test]
fn invalid_capture_filters_warn_even_when_inactive() {
    for (key, values) in [
        ("include-mac-address", "[false]"),
        ("exclude-mac-address", "[1]"),
        ("include-uid-range", "[true]"),
        ("exclude-uid-range", "[null]"),
        ("exclude-src-port-range", "[1]"),
        ("exclude-dst-port-range", "true"),
        ("auto-redirect", "'true'"),
        ("route-address-set", "[false]"),
        ("route-exclude-address-set", "routes"),
    ] {
        for flags in [
            "auto-route: false",
            "auto-redirect: true, route-address-set: [x]",
        ] {
            if flags.contains(key) {
                continue;
            }
            let text = format!("tun: {{{flags}, {key}: {values}}}");
            assert_warns_on(&text, "unsupported_key", &format!("tun.{key}"), EVERYWHERE);
        }
    }
}

#[test]
fn linux_warns_for_capture_lists_even_when_the_filter_is_inactive() {
    for (key, item) in [
        ("include-mac-address", "02:00:00:00:00:01"),
        ("exclude-mac-address", "malformed"),
        ("include-uid-range", "1:2"),
        ("exclude-uid-range", "malformed"),
        ("exclude-src-port-range", "1:2"),
        ("exclude-dst-port-range", "malformed"),
    ] {
        for flags in [
            "auto-route: false",
            "auto-redirect: true",
            "auto-redirect: true, route-address-set: [x]",
        ] {
            let text = format!("tun: {{{flags}, {key}: ['{item}']}}");
            assert_warns_on(&text, "unsupported_key", &format!("tun.{key}"), LINUX);
        }
    }
}

fn check_route_set(key: &str) {
    for (redirect, platforms) in [
        ("", NOWHERE),
        ("auto-redirect: false,", NOWHERE),
        ("auto-redirect: true,", LINUX),
        ("auto-route: false, auto-redirect: true,", NOWHERE),
    ] {
        let text = format!("tun: {{{redirect} {key}: [routes]}}\n");
        assert_warns_on(&text, "unsupported_key", &format!("tun.{key}"), platforms);
    }
}

#[test]
fn a_route_set_without_redirect_is_info() {
    check_route_set("route-address-set");
}

#[test]
fn an_excluded_route_set_without_redirect_is_info() {
    check_route_set("route-exclude-address-set");
}

#[test]
fn tun_invalid_inet_addresses_fail_the_load() {
    for text in [
        "tun: {inet6-address: ['not-a-prefix']}\n",
        "tun: {inet6-address: ['fdfe::1/126', 'fdfe::2/129']}\n",
        "tun: {inet6-address: ['10.0.0.1/30']}\n",
        "tun: {inet4-address: ['fdfe::1/126']}\n",
    ] {
        assert!(load_str(text, &LoadOptions::default()).is_err(), "{text}");
    }
}

fn check_invalid_route_set(key: &str) {
    for value in ["routes", "[routes, {name: other}]"] {
        let text = format!("tun: {{auto-redirect: false, {key}: {value}}}\n");
        assert_warns_on(&text, "unsupported_key", &format!("tun.{key}"), EVERYWHERE);
    }
}

#[test]
fn tun_invalid_route_set_warns_even_without_redirect() {
    check_invalid_route_set("route-address-set");
}

#[test]
fn tun_invalid_excluded_route_set_warns_even_without_redirect() {
    check_invalid_route_set("route-exclude-address-set");
}

#[test]
fn tun_redirect_off_is_info() {
    assert_warns_on(
        "tun: {auto-redirect: false}\n",
        "unsupported_key",
        "tun.auto-redirect",
        NOWHERE,
    );
}

#[test]
fn tun_non_boolean_redirect_warns_on_every_platform() {
    let text = "tun: {auto-redirect: bad, route-address-set: [a], route-exclude-address-set: [b]}";
    assert_warns_on(text, "unsupported_key", "tun.auto-redirect", EVERYWHERE);
    for key in ["route-address-set", "route-exclude-address-set"] {
        assert_warns_on(text, "unsupported_key", &format!("tun.{key}"), NOWHERE);
    }
}

#[test]
fn dns_mode_warns_only_when_it_asks_for_the_resolver_to_be_left_alone() {
    for (tun, platforms) in [
        ("dns-mode: disabled, auto-route: true", DESKTOP),
        ("dns-mode: disabled, auto-route: false", NOWHERE),
        ("dns-mode: hijack", NOWHERE),
        ("dns-mode: native", NOWHERE),
    ] {
        let text = format!("tun: {{{tun}}}\n");
        assert_warns_on(&text, "unsupported_key", "tun.dns-mode", platforms);
    }
    let reported = load_str("tun: {dns-mode: disabled}\n", &LoadOptions::default())
        .unwrap()
        .warnings();
    let about_it = reported.iter().filter(|w| w.path() == "tun.dns-mode");
    assert_eq!(about_it.count(), 1, "{reported:?}");
}

#[test]
fn a_notice_claims_a_difference_only_where_there_is_one() {
    let tun = |platform| {
        let text = "tun:\n  exclude-uid-range: ['1:2']\n";
        notice(text, "unsupported_key", "tun.exclude-uid-range", platform)
    };
    let ignored = "key is not supported by this core and is ignored";
    assert_eq!(
        tun(Linux).message(),
        format!("{ignored}, so the TUN captures other traffic than the profile says")
    );
    assert_eq!(tun(Macos).message(), ignored);
}

#[test]
fn a_key_mihomo_ignores_too_is_info_everywhere() {
    for key in ["routing-mark: 7", "interface-name: en0", "dialer-proxy: x"] {
        let text =
            format!("proxy-groups:\n  - {{name: g, type: select, proxies: [DIRECT], {key}}}\n");
        let name = key.split(':').next().unwrap();
        let path = format!("proxy-groups.g.{name}");
        assert_warns_on(&text, "not_applied", &path, NOWHERE);
    }
    for key in [
        "ws-path: /x",
        "ws-path: /x, ws-opts: {path: /y}",
        "ws-headers: {Host: h}",
        "ws-headers: {Host: h}, ws-opts: {headers: {Host: other}}",
    ] {
        assert_warns_on(&ws_node("ws", key), "proxy_option", "proxies[0]", NOWHERE);
    }
}

fn ws_node(network: &str, keys: &str) -> String {
    format!(
        "proxies:\n  - {{name: w, type: vmess, server: x, port: 1, uuid: u, cipher: auto, network: {network}, {keys}}}\n"
    )
}

#[test]
fn a_notice_about_a_node_names_the_key_and_the_node() {
    let found = notice(
        &ws_node("ws", "ws-path: /x"),
        "proxy_option",
        "proxies[0]",
        Linux,
    );
    assert_eq!(found.key(), Some("ws-path"));
    let subject = found.subject().unwrap();
    assert_eq!(
        (subject.kind.as_str(), subject.name.as_str()),
        ("node", "w")
    );
    assert!(found.message().starts_with("w: "), "{}", found.message());
}

fn about(warning: &Warning) -> (&str, &str) {
    let subject = warning.subject().unwrap();
    (subject.kind.as_str(), subject.name.as_str())
}

#[test]
fn an_ignored_key_is_named_at_info_too() {
    let found = notice(
        "tun: {include-package: [a]}\n",
        "unsupported_key",
        "tun.include-package",
        Linux,
    );
    assert_eq!(found.level(), Level::Info);
    assert_eq!(found.key(), Some("tun.include-package"));
}

#[test]
fn a_note_on_the_default_tuic_listener_is_about_it() {
    let found = notice(
        "tuic-server: {enable: true, listen: '127.0.0.1:7900', \
         users: {9d0cb9d0-964f-4ef6-897d-6c6b3ccf9e68: pw}, cwnd: 4294967296}\n",
        "listener_option",
        "tuic-server.cwnd",
        Linux,
    );
    assert_eq!(about(&found), ("listener", "DEFAULT-TUIC"));
}

#[test]
fn a_node_set_aside_for_its_dialer_is_named() {
    let found = notice(
        "proxies:\n  - {name: ts, type: easytier}\n  \
         - {name: b, type: socks5, server: 127.0.0.1, port: 1, dialer-proxy: ts}\n",
        "proxy_quarantined",
        "proxies.b",
        Linux,
    );
    assert_eq!(about(&found), ("node", "b"));
}

#[test]
fn a_notice_about_a_listener_option_names_the_listener() {
    let text = "listeners: [{name: in, type: http, port: 7000, certificate: cert.pem}]\n";
    let found = notice(text, "listener_option", "listeners[0]", Linux);
    assert_eq!(about(&found), ("listener", "in"));
    assert!(found.key().is_some());
    assert!(found.message().starts_with("in: "), "{}", found.message());
}

#[test]
fn a_removed_ws_key_names_its_replacement_without_quoting_values() {
    for network in ["ws", "httpupgrade", "tcp"] {
        for (keys, option) in [
            ("ws-path: /s3cr3t", "path"),
            ("ws-path: /s3cr3t, ws-opts: {path: /other}", "path"),
            ("ws-headers: {Host: s3cr3t}", "headers"),
            (
                "ws-headers: {Host: s3cr3t}, ws-opts: {headers: {Host: s3cr3t}}",
                "headers",
            ),
        ] {
            let found = notice(&ws_node(network, keys), "proxy_option", "proxies[0]", Linux);
            assert_eq!(
                found.message(),
                format!(
                    "w: ws-{option} is ignored: it was removed. WebSocket uses ws-opts.{option}"
                )
            );
        }
    }
}

const LOW_PORTS: &str = "\
port: 80
socks-port: 81
mixed-port: 1023
redir-port: 83
tproxy-port: 1
dns: {enable: true, listen: '0.0.0.0:53'}
listeners:
  - {name: low, type: http, port: 80}
  - {name: some, type: http, port: '1000-1030,443,0,8080'}
ss-config: ss://aes-128-gcm:pw@127.0.0.1:443,127.0.0.1:8443
vmess-config: vmess://u:b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443
tuic-server: {enable: true, listen: '127.0.0.1:443', token: [t]}
tunnels: ['tcp,127.0.0.1:53,a.test:53', 'tcp,127.0.0.1:5353,a.test:53']
";

type Opened = (Vec<u16>, String, Vec<(String, Vec<u16>)>, Vec<u16>);

fn opened(profile: &Profile) -> Opened {
    let general = &profile.general;
    let listeners = profile.inbounds.listeners.iter().map(|def| {
        let ports = def.binds.addrs().iter().map(SocketAddr::port).collect();
        (def.name.clone(), ports)
    });
    let tunnels = profile.inbounds.tunnels.iter();
    (
        vec![
            general.port,
            general.socks_port,
            general.mixed_port,
            general.redir_port,
            general.tproxy_port,
        ],
        profile.dns.listen.clone(),
        listeners.collect(),
        tunnels.map(|tunnel| tunnel.address.port()).collect(),
    )
}

fn listener(name: &str, ports: impl IntoIterator<Item = u16>) -> (String, Vec<u16>) {
    (name.to_owned(), ports.into_iter().collect())
}

fn privileged(profile: &Profile) -> Vec<Warning> {
    let mut found = profile.warnings();
    found.retain(|warning| warning.code() == "privileged_port");
    found
}

#[test]
fn android_keeps_port_zero_in_a_range_and_on_its_own() {
    for (ports, expected) in [
        ("0-1", vec![0]),
        ("0,1", vec![0]),
        ("0-1025", vec![0, 1024, 1025]),
        ("1-1023", vec![]),
    ] {
        let text = format!("listeners: [{{name: x, type: http, port: '{ports}'}}]");
        let profile = loaded(&text, Android);
        assert_eq!(opened(&profile).2, [listener("x", expected)], "{ports}");
        assert_eq!(privileged(&profile).len(), 1, "{ports}");
    }
}

#[test]
fn android_opens_no_port_below_1024_and_says_so_at_info() {
    let profile = loaded(LOW_PORTS, Android);
    let some = (1024..=1030).chain([0, 8080]);
    assert_eq!(
        opened(&profile),
        (
            vec![0; 5],
            String::new(),
            vec![
                listener("low", []),
                listener("some", some),
                listener("DEFAULT-SHADOWSOCKS", [8443]),
                listener("DEFAULT-VMESS", []),
                listener("DEFAULT-TUIC", []),
            ],
            vec![5353],
        )
    );
    let found = privileged(&profile);
    let named: Vec<_> = found
        .iter()
        .map(|warning| {
            assert_eq!(warning.level(), Level::Info, "{warning:?}");
            let subject = warning.subject().map(|subject| subject.name.as_str());
            (warning.path(), warning.key().unwrap(), subject)
        })
        .collect();
    assert_eq!(
        named,
        [
            ("listeners[0]", "port", Some("low")),
            ("listeners[1]", "port", Some("some")),
            ("ss-config", "ss-config", None),
            ("vmess-config", "vmess-config", None),
            ("tuic-server", "tuic-server", None),
            ("port", "port", None),
            ("socks-port", "socks-port", None),
            ("mixed-port", "mixed-port", None),
            ("redir-port", "redir-port", None),
            ("tproxy-port", "tproxy-port", None),
            ("dns.listen", "dns.listen", None),
            ("tunnels[0]", "tunnels", None),
        ]
    );
    for warning in found {
        let says_dns = warning.message().contains("the TUN still answers DNS");
        assert_eq!(says_dns, warning.path() == "dns.listen", "{warning:?}");
    }
}

#[test]
fn a_desktop_opens_the_ports_the_profile_names() {
    let some = (1000..=1030).chain([443, 0, 8080]);
    for platform in DESKTOP {
        let profile = loaded(LOW_PORTS, *platform);
        assert_eq!(
            opened(&profile),
            (
                vec![80, 81, 1023, 83, 1],
                "0.0.0.0:53".to_owned(),
                vec![
                    listener("low", [80]),
                    listener("some", some.clone()),
                    listener("DEFAULT-SHADOWSOCKS", [443, 8443]),
                    listener("DEFAULT-VMESS", [443]),
                    listener("DEFAULT-TUIC", [443]),
                ],
                vec![53, 5353],
            ),
            "{platform:?}"
        );
        assert_eq!(privileged(&profile), [], "{platform:?}");
    }
}

#[test]
fn android_leaves_alone_what_it_can_open_and_what_is_off() {
    for text in [
        "port: 0\nmixed-port: 1024\n",
        "dns: {enable: true, listen: ':1024'}\n",
        "dns: {enable: true, listen: '127.0.0.1:0'}\n",
        "dns: {enable: false, listen: ':53'}\n",
        "listeners:\n  - {name: in, type: http, port: 1024}\n",
        "listeners:\n  - {name: in, type: http}\n",
        "tunnels: ['tcp,127.0.0.1:1024,a.test:53']\n",
    ] {
        assert_eq!(privileged(&loaded(text, Android)), [], "{text}");
    }
    for listen in [":53", "localhost:53", "[::]:53"] {
        let text = format!("dns: {{enable: true, listen: '{listen}'}}\n");
        assert_eq!(loaded(&text, Android).dns.listen, "", "{listen}");
    }
}
