#![allow(
    clippy::disallowed_methods,
    reason = "the dashboards here are the outside world, not the core's own sockets"
)]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use concord_api::{
    Control, ControlOptions, ControlService, Delivery, EventBus, LogBridge, Origin, Reload,
};
use concord_common::sync::lock;
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::types::*;
use concord_test_support::port_to_bind_later;
use futures_util::StreamExt;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;

const PATIENCE: Duration = Duration::from_secs(10);

const PROFILE: &str = "mixed-port: 0
proxies:
  - {name: local, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: G, type: select, proxies: [DIRECT, local, REJECT]}
  - {name: auto, type: url-test, proxies: [DIRECT, local], url: 'http://127.0.0.1:1/', lazy: true}
rules:
  - DOMAIN-SUFFIX,example.test,REJECT
  - MATCH,G
";

struct Rig {
    control: Arc<Control>,
    bus: Arc<EventBus>,
    port: u16,
    secret: &'static str,
    stop: CancellationToken,
    served: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

static SAFE_PATHS_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static INSECURE_CONTROLLER_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct EnvRestore {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        // SAFETY: serialized by the test's environment lock.
        #[allow(unsafe_code, reason = "test sets process env under a lock")]
        unsafe {
            match &self.prev {
                Some(v) => std::env::set_var(self.key, v),
                None => std::env::remove_var(self.key),
            }
        }
    }
}

impl Rig {
    async fn new(profile_controller: bool) -> Rig {
        Rig::with_profile(profile_controller, PROFILE).await
    }

    async fn with_profile(profile_controller: bool, profile: &str) -> Rig {
        Rig::with_profile_and_safe_paths(profile_controller, profile, &[]).await
    }

    async fn with_profile_and_safe_paths(
        profile_controller: bool,
        profile: &str,
        safe_paths: &[&std::path::Path],
    ) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let bus = EventBus::new();
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            android: false,
            platform: Arc::new(NativePlatform::new()),
        });
        let control = Control::new(
            engine,
            bus.clone(),
            ControlOptions {
                profile_controller,
                ..ControlOptions::default()
            },
        );
        {
            let _guard = SAFE_PATHS_ENV_LOCK.lock().await;
            let _restore = EnvRestore {
                key: "SAFE_PATHS",
                prev: std::env::var_os("SAFE_PATHS"),
            };
            // SAFETY: serialized by SAFE_PATHS_ENV_LOCK.
            #[allow(unsafe_code, reason = "test sets process env under a lock")]
            unsafe {
                if safe_paths.is_empty() {
                    std::env::remove_var("SAFE_PATHS");
                } else {
                    let joined = std::env::join_paths(safe_paths).unwrap();
                    std::env::set_var("SAFE_PATHS", joined);
                }
            }
            control
                .core_init(CoreInitParams {
                    home: dir.path().to_str().unwrap().to_string(),
                    sdk_int: None,
                })
                .await
                .unwrap();
        }
        let port = port_to_bind_later();
        let secret = "s3cret";
        let mut profile = profile.to_string();
        if profile_controller {
            profile.push_str(&format!(
                "external-controller: 127.0.0.1:{port}\nsecret: {secret}\n"
            ));
        }
        std::fs::write(dir.path().join("config.yaml"), profile).unwrap();
        if profile_controller {
            control
                .reload_profile_as(Origin::Host, Reload::Started)
                .await
                .unwrap();
        } else {
            control
                .config_apply(ConfigApplyParams::default())
                .await
                .unwrap();
        }
        let stop = CancellationToken::new();
        let served = tokio::spawn(concord_controller::serve(control.clone(), stop.clone()));
        let rig = Rig {
            control,
            bus,
            port,
            secret,
            stop,
            served,
            _dir: dir,
        };
        if !profile_controller {
            rig.listen(port).await;
        }
        rig.wait_open(port).await;
        rig
    }

    async fn listen(&self, port: u16) {
        self.control
            .config_patch(ConfigPatchParams {
                external_controller: Some(format!("127.0.0.1:{port}")),
                secret: Some(self.secret.to_string()),
                ..ConfigPatchParams::default()
            })
            .await
            .unwrap();
    }

    async fn wait_open(&self, port: u16) {
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the controller did not open {port}");
    }

    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> Reply {
        let auth = format!("Bearer {}", self.secret);
        raw(self.port, method, path, &[("Authorization", &auth)], body).await
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }
}

async fn raw(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> Reply {
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    raw_text(port, method, path, headers, &body).await
}

async fn raw_text(
    port: u16,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Reply {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .expect("the reply did not end")
        .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Reply {
        status,
        head: head.to_ascii_lowercase(),
        body: body.to_string(),
    }
}

/// The first JSON line of a chunked push.
async fn first_line(port: u16, path: &str, secret: &str) -> Value {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut reader = BufReader::new(stream);
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\n\r\n");
    reader
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .unwrap();
    let mut line = String::new();
    loop {
        line.clear();
        timeout(PATIENCE, reader.read_line(&mut line))
            .await
            .expect("no line arrived")
            .unwrap();
        if line.trim_start().starts_with('{') {
            return serde_json::from_str(line.trim()).unwrap();
        }
    }
}

async fn state_events(control: &Control) -> concord_api::EventStream<CoreEvent> {
    control
        .events_watch(EventsWatchParams {
            state: true,
            ..EventsWatchParams::default()
        })
        .await
        .unwrap()
        .events
}

async fn next_change(
    events: &mut concord_api::EventStream<CoreEvent>,
) -> (ChangeOrigin, StateChangeKind) {
    loop {
        match timeout(PATIENCE, events.next()).await {
            Ok(Some(Delivery::Event {
                data: CoreEvent::StateChanged { origin, change, .. },
                ..
            })) => return (origin, change),
            Ok(Some(Delivery::Event { .. })) => {}
            other => panic!("no state change: {:?}", other.map(|item| item.is_some())),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_secret_guards_every_route_and_a_websocket_may_pass_it_as_a_token() {
    let rig = Rig::new(false).await;
    let open = raw(rig.port, "GET", "/", &[], None).await;
    assert_eq!(open.status, 401);
    assert_eq!(open.json(), json!({ "message": "Unauthorized" }));
    let hello = rig.call("GET", "/", None).await;
    assert_eq!(hello.json(), json!({ "hello": "concord" }));
    let version = rig.call("GET", "/version", None).await.json();
    assert_eq!(version["meta"], true);
    assert!(version["version"].as_str().unwrap().starts_with('v'));

    let url = format!("ws://127.0.0.1:{}/memory?token={}", rig.port, rig.secret);
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let first = timeout(PATIENCE, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let first: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
    assert_eq!(first, json!({ "inuse": 0, "oslimit": 0 }));
    let refused = format!("ws://127.0.0.1:{}/memory?token=wrong", rig.port);
    assert!(tokio_tungstenite::connect_async(refused).await.is_err());
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_preflight_needs_no_secret_and_gets_mihomos_cors() {
    let rig = Rig::new(false).await;
    let reply = raw(
        rig.port,
        "OPTIONS",
        "/proxies",
        &[
            ("Origin", "http://board"),
            ("Access-Control-Request-Method", "PUT"),
            ("Access-Control-Request-Headers", "authorization"),
        ],
        None,
    )
    .await;
    assert_eq!(reply.status, 200);
    assert!(reply.head.contains("access-control-allow-origin: *"));
    assert!(reply.head.contains("access-control-allow-methods: put"));
    let actual = raw(rig.port, "GET", "/", &[("Origin", "http://board")], None).await;
    assert!(actual.head.contains("access-control-allow-origin: *"));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_lists_origins_lets_only_those_call_from_a_browser() {
    let rig = Rig::new(false).await;
    // A settings change drops the listener with every connection it accepted and binds again,
    // so once this one ends, the next connection can only reach the new listener.
    let mut held = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    rig.control
        .config_patch(ConfigPatchParams {
            external_controller_cors: Some(ControllerCorsPatch {
                allow_origins: Some(vec!["http://board".into()]),
                allow_private_network: None,
            }),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    let ended = timeout(PATIENCE, held.read(&mut [0; 1]))
        .await
        .expect("the old listener stayed up");
    assert!(!matches!(ended, Ok(1..)), "{ended:?}");
    rig.wait_open(rig.port).await;
    let listed = from_origin(&rig, "http://board").await;
    assert!(
        listed
            .head
            .contains("access-control-allow-origin: http://board")
    );
    let other = from_origin(&rig, "http://other").await;
    assert!(!other.head.contains("access-control-allow-origin"));
    rig.control.shutdown().await;
}

const LISTED_CORS: &str =
    "external-controller-cors: {allow-origins: ['http://board'], allow-private-network: false}\n";

async fn from_origin(rig: &Rig, origin: &str) -> Reply {
    raw(rig.port, "GET", "/", &[("Origin", origin)], None).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_on_its_own_takes_the_allowed_origins_from_its_profile() {
    let rig = Rig::with_profile(true, &format!("{PROFILE}{LISTED_CORS}")).await;
    let listed = from_origin(&rig, "http://board").await;
    assert!(
        listed
            .head
            .contains("access-control-allow-origin: http://board")
    );
    let other = from_origin(&rig, "http://other").await;
    assert!(!other.head.contains("access-control-allow-origin"));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_embedded_core_ignores_the_profiles_allowed_origins_and_notes_it() {
    let rig = Rig::with_profile(false, &format!("{PROFILE}{LISTED_CORS}")).await;
    let applied = rig
        .control
        .config_apply(ConfigApplyParams::default())
        .await
        .unwrap();
    assert!(
        applied.warnings.iter().any(|warning| {
            warning.code.as_deref() == Some("host_owned_key")
                && warning.level == "info"
                && warning.path == "external-controller-cors"
        }),
        "{:?}",
        applied.warnings
    );
    let other = from_origin(&rig, "http://other").await;
    assert!(other.head.contains("access-control-allow-origin: *"));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxies_list_groups_and_nodes_and_a_pick_reaches_the_host_as_a_change() {
    let rig = Rig::new(false).await;
    let proxies = rig.call("GET", "/proxies", None).await.json();
    let group = &proxies["proxies"]["G"];
    assert_eq!(group["type"], "Selector");
    assert_eq!(group["now"], "DIRECT");
    assert_eq!(group["all"], json!(["DIRECT", "local", "REJECT"]));
    assert_eq!(proxies["proxies"]["local"]["type"], "Socks5");
    assert!(proxies["proxies"]["local"]["history"].is_array());
    assert!(proxies["proxies"]["GLOBAL"].is_object());
    assert_eq!(rig.call("GET", "/proxies/nope", None).await.status, 404);

    let mut events = state_events(&rig.control).await;
    let put = rig
        .call("PUT", "/proxies/G", Some(json!({ "name": "REJECT" })))
        .await;
    assert_eq!(put.status, 204);
    assert_eq!(
        next_change(&mut events).await,
        (
            ChangeOrigin::Controller,
            StateChangeKind::Selected {
                group: "G".into(),
                proxy: "REJECT".into()
            }
        )
    );
    assert_eq!(
        rig.call("GET", "/proxies/G", None).await.json()["now"],
        "REJECT"
    );
    let general = rig.control.config_general(Empty {}).await.unwrap();
    assert_eq!(
        general.selections.get("G").map(String::as_str),
        Some("REJECT")
    );

    let leaf = rig
        .call("PUT", "/proxies/local", Some(json!({ "name": "x" })))
        .await;
    assert_eq!(leaf.status, 400);
    assert_eq!(leaf.json(), json!({ "message": "Must be a Selector" }));
    let missing = rig
        .call("PUT", "/proxies/G", Some(json!({ "name": "nope" })))
        .await;
    assert_eq!(missing.status, 400);

    let groups = rig.call("GET", "/group", None).await.json();
    let names: Vec<&str> = groups["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"G") && names.contains(&"auto") && !names.contains(&"local"));
    assert_eq!(rig.call("GET", "/group/local", None).await.status, 404);
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delay_test_answers_as_mihomo_does() {
    let rig = Rig::new(false).await;
    let missing_timeout = rig
        .call("GET", "/proxies/local/delay?url=http://127.0.0.1:1/", None)
        .await;
    assert_eq!(missing_timeout.status, 400);
    let failed = rig
        .call(
            "GET",
            "/proxies/local/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=500",
            None,
        )
        .await;
    assert!(
        failed.status == 503 || failed.status == 504,
        "{}",
        failed.status
    );
    let group = rig
        .call(
            "GET",
            "/group/auto/delay?url=http://127.0.0.1:1/&timeout=500",
            None,
        )
        .await;
    assert_eq!(group.status, 504);
    assert_eq!(
        group.json(),
        json!({ "message": "get delay: all proxies timeout" })
    );
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_the_message_limit_is_refused_without_waiting_for_it() {
    let rig = Rig::new(false).await;
    let mut stream = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let request = format!(
        "PATCH /configs HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\
         Authorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{{}}",
        rig.secret,
        concord_proto::MAX_MESSAGE + 1
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let read = timeout(PATIENCE, stream.read_to_end(&mut reply)).await;
    assert!(
        read.is_ok(),
        "the server waited for the whole declared body"
    );
    let text = String::from_utf8_lossy(&reply);
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_changes_what_concord_changes_live_and_a_bundled_key_no_longer_refuses_it() {
    let rig = Rig::new(false).await;
    let configs = rig.call("GET", "/configs", None).await.json();
    assert_eq!(configs["mode"], "rule");
    assert_eq!(configs["log-level"], "info");
    assert!(configs["tun"].is_object());

    let mut events = state_events(&rig.control).await;
    let patch = rig
        .call("PATCH", "/configs", Some(json!({ "mode": "global" })))
        .await;
    assert_eq!(patch.status, 204);
    let (origin, change) = next_change(&mut events).await;
    assert_eq!(origin, ChangeOrigin::Controller);
    assert!(
        matches!(change, StateChangeKind::General(ref general) if general.mode == TunnelMode::Global)
    );
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["mode"],
        "global"
    );

    // A bundled listener-definition key no longer refuses the patch; the rest applies.
    let bundled = rig
        .call(
            "PATCH",
            "/configs",
            Some(json!({ "mode": "direct", "tuic-server": { "enable": true } })),
        )
        .await;
    assert_eq!(bundled.status, 204);
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["mode"],
        "direct"
    );
    let refused = rig
        .call(
            "PATCH",
            "/configs",
            Some(json!({ "mode": "everything", "allow-lan": true })),
        )
        .await;
    assert_eq!(refused.status, 400);
    let configs = rig.call("GET", "/configs", None).await.json();
    assert_eq!(configs["mode"], "direct");
    assert_eq!(configs["allow-lan"], false, "{configs}");

    let tun = rig
        .call(
            "PATCH",
            "/configs",
            Some(json!({ "tun": { "enable": true } })),
        )
        .await;
    assert_eq!(tun.status, 400);
    let reload = rig
        .call("PUT", "/configs", Some(json!({ "path": "" })))
        .await;
    assert_eq!(reload.status, 405);
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_patch_checks_each_duplicate_before_changing_the_running_config() {
    let rig = Rig::new(true).await;
    let auth = format!("Bearer {}", rig.secret);
    let headers = [("Authorization", auth.as_str())];
    let patch = async |body: &str| raw_text(rig.port, "PATCH", "/configs", &headers, body).await;
    let before = rig.call("GET", "/configs", None).await.json();
    let ipv6 = !before["ipv6"].as_bool().unwrap();
    for body in [
        format!(r#"{{"mode":"global","ipv6":[],"ipv6":{ipv6}}}"#),
        format!(r#"{{"mode":"global","IPv6":"wrong","ipv6":{ipv6}}}"#),
        r#"{"mode":"global","tun":{"enable":[],"enable":false}}"#.to_string(),
        r#"{"mode":"global","tun":{"device":[]},"TUN":{"device":"utun-k"}}"#.to_string(),
        r#"{"mode":"sideways","MODE":"global"}"#.to_string(),
        r#"{"mode":"global","find-process-mode":"invalid","Find-Process-Mode":"always"}"#
            .to_string(),
        r#"{"mode":"global","lan-allowed-ips":["10.0.0.0/8","bad"],"LAN-ALLOWED-IPS":[]}"#
            .to_string(),
        r#"{"mode":"global","lan-disallowed-ips":["::/129"],"LAN-DISALLOWED-IPS":[]}"#.to_string(),
    ] {
        let refused = patch(&body).await;
        assert_eq!(refused.status, 400, "{body}: {}", refused.body);
        let active = rig.call("GET", "/configs", None).await.json();
        assert_eq!(active["mode"], before["mode"], "{body}");
        assert_eq!(active["ipv6"], before["ipv6"], "{body}");
        assert_eq!(active["tun"], before["tun"], "{body}");
        assert_eq!(
            active["find-process-mode"], before["find-process-mode"],
            "{body}"
        );
        assert_eq!(
            active["lan-allowed-ips"], before["lan-allowed-ips"],
            "{body}"
        );
        assert_eq!(
            active["lan-disallowed-ips"], before["lan-disallowed-ips"],
            "{body}"
        );
    }

    let legal = format!(r#"{{"ipv6":{},"IPv6":{ipv6},"Mode":"global"}}"#, !ipv6);
    assert_eq!(patch(&legal).await.status, 204);
    let active = rig.call("GET", "/configs", None).await.json();
    assert_eq!(active["mode"], "global");
    assert_eq!(active["ipv6"], ipv6);
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_patch_folds_known_keys_and_preserves_unknown_tun_keys() {
    let rig = Rig::new(true).await;
    let auth = format!("Bearer {}", rig.secret);
    let headers = [("Authorization", auth.as_str())];
    let patch = async |body: &str| raw_text(rig.port, "PATCH", "/configs", &headers, body).await;
    let before = rig.call("GET", "/configs", None).await.json();
    let refused = patch(r#"{"mode":"global","find-proceſs-mode":[]}"#).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    let active = rig.call("GET", "/configs", None).await.json();
    assert_eq!(active["mode"], before["mode"]);
    assert_eq!(active["find-process-mode"], before["find-process-mode"]);
    let applied =
        patch(r#"{"mode":"global","tun":{"enable":false,"vendor-opt":1,"VENDOR-OPT":null}}"#).await;
    assert_eq!(applied.status, 204, "{}", applied.body);
    let active = rig.call("GET", "/configs", None).await.json();
    assert_eq!(active["mode"], "global");
    assert_eq!(active["tun"], before["tun"]);
    let legal = r#"{"mode":"global","Find-Proceſs-Mode":"ALWAYS","tun":{"StacK":[],"vendor-opt":1,"vendor-opt":null}}"#;
    assert_eq!(patch(legal).await.status, 204);
    let active = rig.call("GET", "/configs", None).await.json();
    assert_eq!(active["mode"], "global");
    assert_eq!(active["find-process-mode"], "always");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_core_on_its_own_takes_the_controller_from_its_profile_and_reloads_a_payload() {
    let rig = Rig::new(true).await;
    assert_eq!(rig.call("GET", "/", None).await.status, 200);
    let pick = rig
        .call("PUT", "/proxies/G", Some(json!({ "name": "REJECT" })))
        .await;
    assert_eq!(pick.status, 204, "{}", pick.body);
    let payload = format!("{PROFILE}mode: direct\n");
    let reload = rig
        .call("PUT", "/configs", Some(json!({ "payload": payload })))
        .await;
    assert_eq!(reload.status, 204, "{}", reload.body);
    let configs = rig.call("GET", "/configs", None).await.json();
    assert_eq!(configs["mode"], "direct", "{configs}");
    assert_eq!(
        rig.call("GET", "/proxies/G", None).await.json()["now"],
        "REJECT",
        "a reload keeps the picks, as mihomo's cache file does"
    );
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tun_stack_is_reported_as_concords_own_and_a_patch_stack_is_ignored() {
    let rig = Rig::with_profile(true, &format!("{PROFILE}tun: {{stack: system}}\n")).await;
    let reported = |configs: Value| configs["tun"].get("stack").cloned();
    assert_eq!(
        reported(rig.call("GET", "/configs", None).await.json()),
        Some(json!("gvisor"))
    );
    for stack in [json!("gvisor"), json!("bogus"), json!(1)] {
        let patch = json!({ "tun": { "enable": false, "stack": stack } });
        assert_eq!(rig.call("PATCH", "/configs", Some(patch)).await.status, 204);
    }
    assert_eq!(
        reported(rig.call("GET", "/configs", None).await.json()),
        Some(json!("gvisor"))
    );
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_connections_and_providers_have_mihomos_shape() {
    let rig = Rig::new(false).await;
    let rules = rig.call("GET", "/rules", None).await.json();
    let first = &rules["rules"][0];
    assert_eq!(first["index"], 0);
    assert_eq!(first["payload"], "example.test");
    assert_eq!(first["proxy"], "REJECT");
    assert_eq!(first["size"], -1);

    let connections = rig.call("GET", "/connections", None).await.json();
    for key in ["downloadTotal", "uploadTotal", "connections", "memory"] {
        assert!(connections.get(key).is_some(), "{key}");
    }
    assert_eq!(rig.call("DELETE", "/connections", None).await.status, 204);
    assert_eq!(
        rig.call("DELETE", "/connections/123", None).await.status,
        204
    );
    assert_eq!(
        rig.call(
            "DELETE",
            "/connections/00000000-0000-4000-8000-00000000007b",
            None
        )
        .await
        .status,
        204
    );
    let page = rig
        .call("GET", "/rules?offset=1&limit=1", None)
        .await
        .json();
    assert_eq!(page["rules"].as_array().unwrap().len(), 1);
    assert_eq!(page["rules"][0]["index"], 1);
    let past = rig.call("GET", "/rules?offset=9999", None).await.json();
    assert!(past["rules"].as_array().unwrap().is_empty());

    let providers = rig.call("GET", "/providers/proxies", None).await.json();
    assert_eq!(
        providers["providers"]["default"]["vehicleType"],
        "Compatible"
    );
    assert_eq!(
        rig.call("GET", "/providers/rules", None).await.json(),
        json!({ "providers": {} })
    );
    assert_eq!(
        rig.call("GET", "/providers/proxies/nope", None)
            .await
            .status,
        404
    );

    let traffic = first_line(rig.port, "/traffic", rig.secret).await;
    for key in ["up", "down", "upTotal", "downTotal"] {
        assert!(traffic.get(key).is_some(), "{key}");
    }
    assert_eq!(
        rig.call("POST", "/cache/fakeip/flush", None).await.status,
        204
    );
    assert_eq!(rig.call("POST", "/restart", None).await.status, 405);
    assert_eq!(rig.call("GET", "/nowhere", None).await.status, 404);
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_address_moves_the_controller_and_an_empty_one_closes_it() {
    let rig = Rig::new(false).await;
    let moved = port_to_bind_later();
    rig.listen(moved).await;
    rig.wait_open(moved).await;
    assert!(TcpStream::connect(("127.0.0.1", rig.port)).await.is_err());
    rig.control
        .config_patch(ConfigPatchParams {
            external_controller: Some(String::new()),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", moved)).await.is_err() {
            rig.control.shutdown().await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the controller stayed open");
}

async fn wait_closed(port: u16) {
    timeout(PATIENCE, async {
        while TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the old controller listener stayed open");
}

async fn patch_controller(rig: &Rig, address: String, secret: String) {
    rig.control
        .config_patch(ConfigPatchParams {
            external_controller: Some(address),
            secret: Some(secret),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_loopback_controller_without_a_secret_is_refused_until_it_gets_one() {
    let _env = INSECURE_CONTROLLER_ENV_LOCK.lock().await;
    let rig = Rig::new(false).await;
    let mut port = port_to_bind_later();
    while port == rig.port {
        port = port_to_bind_later();
    }
    patch_controller(&rig, format!("0.0.0.0:{port}"), String::new()).await;
    wait_closed(rig.port).await;
    for _ in 0..25 {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "the controller served a non-loopback address with no secret"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    patch_controller(&rig, format!("0.0.0.0:{port}"), "s3cret".to_string()).await;
    rig.wait_open(port).await;
    assert_eq!(status(port, "s3cret").await, Some(200));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_loopback_controller_without_a_secret_still_serves() {
    let _env = INSECURE_CONTROLLER_ENV_LOCK.lock().await;
    let rig = Rig::new(false).await;
    let mut port = port_to_bind_later();
    while port == rig.port {
        port = port_to_bind_later();
    }
    patch_controller(&rig, format!("127.0.0.1:{port}"), String::new()).await;
    rig.wait_open(port).await;
    assert_eq!(status(port, "").await, Some(200));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_insecure_controller_opt_in_serves_a_non_loopback_address_without_a_secret() {
    let _env = INSECURE_CONTROLLER_ENV_LOCK.lock().await;
    let _restore = EnvRestore {
        key: "CONCORD_ALLOW_INSECURE_CONTROLLER",
        prev: std::env::var_os("CONCORD_ALLOW_INSECURE_CONTROLLER"),
    };
    // SAFETY: serialized by INSECURE_CONTROLLER_ENV_LOCK with the other controller env test.
    #[allow(unsafe_code, reason = "test sets process env under a lock")]
    unsafe {
        std::env::set_var("CONCORD_ALLOW_INSECURE_CONTROLLER", "1");
    }
    let rig = Rig::new(false).await;
    let mut port = port_to_bind_later();
    while port == rig.port {
        port = port_to_bind_later();
    }
    patch_controller(&rig, format!("0.0.0.0:{port}"), String::new()).await;
    rig.wait_open(port).await;
    assert_eq!(status(port, "").await, Some(200));
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_controller_returns_only_after_its_sessions_end() {
    let mut rig = Rig::new(false).await;
    let stream = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let mut reader = BufReader::new(stream);
    let request = format!(
        "GET /traffic HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
        rig.secret
    );
    reader
        .get_mut()
        .write_all(request.as_bytes())
        .await
        .unwrap();
    let mut head = String::new();
    timeout(PATIENCE, reader.read_line(&mut head))
        .await
        .expect("the push did not start")
        .unwrap();
    rig.stop.cancel();
    timeout(PATIENCE, &mut rig.served)
        .await
        .expect("serve did not return")
        .unwrap();
    let mut rest = Vec::new();
    timeout(PATIENCE, reader.read_to_end(&mut rest))
        .await
        .expect("the push outlived the controller")
        .unwrap();
    assert!(TcpStream::connect(("127.0.0.1", rig.port)).await.is_err());
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_controller_outlives_an_engine_stop() {
    let rig = Rig::new(false).await;
    rig.control.engine_start(Empty {}).await.unwrap();
    rig.control.engine_stop(Empty {}).await.unwrap();
    assert_eq!(rig.call("GET", "/proxies", None).await.status, 200);
    rig.control.shutdown().await;
}

/// Serves whatever `body` holds at the time of each request.
#[tokio::test]
async fn connections_past_the_limit_wait_for_a_place() {
    let rig = Rig::new(false).await;
    let mut socket = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let upgrade = format!(
        "GET /traffic?token={} HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        rig.secret
    );
    socket.write_all(upgrade.as_bytes()).await.unwrap();
    assert!(read_http_head(&mut socket).await);
    let mut idle = Vec::new();
    for _ in 1..256 {
        idle.push(TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap());
    }
    let mut waiting = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    waiting
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut byte = [0];
    assert!(
        timeout(Duration::from_millis(300), waiting.read(&mut byte))
            .await
            .is_err(),
        "a connection past the limit was served"
    );
    drop(socket);
    timeout(PATIENCE, waiting.read_exact(&mut byte))
        .await
        .expect("the WebSocket's place was not given back")
        .unwrap();
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_client_that_stalls_is_dropped() {
    let rig = Rig::new(false).await;
    let mut idle = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    idle.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    assert!(read_http_head(&mut idle).await);
    let mut body = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let request = format!(
        "PATCH /configs HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer {}\r\n\
         Expect: 100-continue\r\nContent-Length: 10\r\n\r\n",
        rig.secret
    );
    body.write_all(request.as_bytes()).await.unwrap();
    assert!(read_http_head(&mut body).await);
    // Both of the controller's timers are set; only they and the guard remain.
    tokio::time::pause();
    let guard = Duration::from_secs(300);
    let mut rest = Vec::new();
    timeout(guard, idle.read_to_end(&mut rest))
        .await
        .expect("an idle connection was kept")
        .unwrap();
    rest.clear();
    timeout(guard, body.read_to_end(&mut rest))
        .await
        .expect("a stalled body was waited for")
        .unwrap();
    assert!(rest.starts_with(b"HTTP/1.1 400"), "{rest:?}");
    tokio::time::resume();
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_websocket_that_declares_a_long_frame_is_closed() {
    let rig = Rig::new(false).await;
    let mut socket = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let upgrade = format!(
        "GET /traffic?token={} HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        rig.secret
    );
    socket.write_all(upgrade.as_bytes()).await.unwrap();
    assert!(read_http_head(&mut socket).await);
    // A masked text frame's header declaring 1 MiB, and none of its payload.
    socket
        .write_all(&[0x81, 0xff, 0, 0, 0, 0, 0, 0x10, 0, 0, 1, 2, 3, 4])
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        let mut buf = [0; 1024];
        while matches!(socket.read(&mut buf).await, Ok(1..)) {}
    })
    .await
    .expect("the controller waited for the frame");
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_connections_interval_has_a_floor() {
    let rig = Rig::new(false).await;
    let url = format!(
        "ws://127.0.0.1:{}/connections?interval=1&token={}",
        rig.port, rig.secret
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let mut frames = 0;
    let _ = timeout(Duration::from_millis(500), async {
        while socket.next().await.is_some() {
            frames += 1;
        }
    })
    .await;
    assert!((1..=7).contains(&frames), "{frames} frames in 500 ms");
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_two_providers_share_reaches_the_one_the_path_names() {
    let answering = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let answers = answering.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = answering.accept().await {
            tokio::spawn(serve_http_connect_204(stream));
        }
    });
    let nodes = |kind: &str, port: u16, extra: &str| {
        format!("proxies:\n  - {{name: n, type: {kind}, server: 127.0.0.1, port: {port}}}\n{extra}")
    };
    let rules = |domain: &str| format!("payload:\n  - '{domain}'\n");
    let first = Arc::new(Mutex::new(nodes("socks5", 1, "")));
    let second = Arc::new(Mutex::new(nodes("http", answers, "")));
    let ruled = Arc::new(Mutex::new(rules("example.test")));
    let (socks, http, domains) = (
        subscription(first.clone()).await,
        subscription(second.clone()).await,
        subscription(ruled.clone()).await,
    );
    let rig = Rig::with_profile(
        false,
        &format!(
            "mixed-port: 0
proxy-providers:
  first: {{type: http, url: 'http://{socks}/p', path: providers/1.yaml, interval: 0}}
  second: {{type: http, url: 'http://{http}/p', path: providers/2.yaml, interval: 0}}
rule-providers:
  first: {{type: http, behavior: domain, url: 'http://{domains}/r', path: providers/r.yaml}}
proxy-groups:
  - {{name: Only, type: select, use: [second]}}
  - {{name: Both, type: select, use: [first, second]}}
rules:
  - RULE-SET,first,REJECT
  - MATCH,DIRECT
"
        ),
    )
    .await;
    let count = async || {
        let listed = rig.call("GET", "/providers/rules", None).await.json();
        listed["providers"]["first"]["ruleCount"].clone()
    };
    let members = async || {
        let listed = rig
            .call("GET", "/providers/proxies/first", None)
            .await
            .json();
        listed["proxies"].as_array().map_or(0, Vec::len)
    };
    for (provider, kind) in [("first", "Socks5"), ("second", "Http")] {
        let path = format!("/providers/proxies/{provider}");
        let update = rig.call("PUT", &path, None).await;
        assert_eq!(update.status, 204, "{}", update.body);
        let member = rig.call("GET", &format!("{path}/n"), None).await.json();
        assert_eq!(member["type"], kind, "{member}");
    }
    let update = rig.call("PUT", "/providers/rules/first", None).await;
    assert_eq!(update.status, 204, "{}", update.body);

    *lock(&first) = nodes("socks5", 1, "  - {name: m, type: direct}\n");
    *lock(&ruled) = "payload:\n  - 'a.test'\n  - 'b.test'\n".to_string();
    let rules_before = count().await;
    let update = rig.call("PUT", "/providers/proxies/first", None).await;
    assert_eq!(update.status, 204, "{}", update.body);
    assert_eq!((members().await, count().await), (2, rules_before));
    *lock(&first) = nodes("socks5", 1, "");
    let update = rig.call("PUT", "/providers/rules/first", None).await;
    assert_eq!(update.status, 204, "{}", update.body);
    assert_eq!((members().await, count().await), (2, json!(2)));

    *lock(&second) = nodes("http", answers, "  - {name: m, type: direct}\n");
    let missing = rig.call("PUT", "/providers/rules/second", None).await;
    assert_eq!(missing.status, 404, "{}", missing.body);
    let listed = rig
        .call("GET", "/providers/proxies/second", None)
        .await
        .json();
    assert_eq!(
        listed["proxies"].as_array().map(Vec::len),
        Some(1),
        "{listed}"
    );

    // `Only` takes the node of `second`; a rule reaches the one of `first` by the name.
    let query = "url=http://127.0.0.1:80/&timeout=2000";
    for (path, status) in [
        (
            format!("/providers/proxies/second/n/healthcheck?{query}"),
            200,
        ),
        (
            format!("/providers/proxies/first/n/healthcheck?{query}"),
            503,
        ),
        (format!("/group/Only/delay?{query}"), 200),
        (
            format!("/providers/proxies/first/none/healthcheck?{query}"),
            404,
        ),
        ("/providers/proxies/first/none/healthcheck".to_string(), 404),
    ] {
        let tested = rig.call("GET", &path, None).await;
        assert_eq!(tested.status, status, "{path}: {}", tested.body);
    }
    let both = rig
        .call("GET", &format!("/group/Both/delay?{query}"), None)
        .await;
    assert_eq!(both.status, 200, "{}", both.body);
    assert!(both.json()["n"].as_i64() > Some(0), "{}", both.body);
    // Each already has the tests above; the group adds one to both.
    for (provider, count) in [("first", 2), ("second", 3)] {
        let path = format!("/providers/proxies/{provider}/n");
        let node = rig.call("GET", &path, None).await.json();
        let tests = &node["extra"]["http://127.0.0.1:80/"]["history"];
        assert_eq!(
            tests.as_array().map(Vec::len),
            Some(count),
            "{provider}: {node}"
        );
    }
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_reload_body_of_the_wrong_type_changes_nothing() {
    let rig = Rig::new(true).await;
    let auth = format!("Bearer {}", rig.secret);
    let headers = [("Authorization", auth.as_str())];
    let put = |body| raw_text(rig.port, "PUT", "/configs", &headers, body);
    for body in [
        r#"["mode: global\nrules: ['MATCH,REJECT']", null]"#,
        r#"[null, "mode: global\nrules: ['MATCH,REJECT']"]"#,
        r#"{"path": 1}"#,
        r#"{"Path": 1}"#,
        r#"{"PAYLOAD": [], "payload": "mode: global"}"#,
        r#"{"Payload":[],"Payload":"mode: global"}"#,
        r#"{"payload": "rules: []", "path": []}"#,
        "[]",
    ] {
        let working = rig._dir.path().join("config.yaml");
        let before = std::fs::read(&working).unwrap();
        let refused = put(body).await;
        assert_eq!(refused.status, 400, "{body}: {}", refused.body);
        assert_eq!(std::fs::read(&working).unwrap(), before, "{body}");
        let running = rig.call("GET", "/configs", None).await.json();
        assert_eq!(running["mode"], "rule", "{body}: {running}");
    }
    let applied = put(r#"{"payload":"mode: rule","PAYLOAD":"mode: rule","payload":"mode: global","Payload":null,"Path":"/ignored.yaml"}"#).await;
    assert_eq!(applied.status, 204, "{}", applied.body);
    let running = rig.call("GET", "/configs", None).await.json();
    assert_eq!(running["mode"], "global");
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_proxy_delay_keeps_the_callers_timeout_over_the_nodes_own() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(600)).await;
                serve_http_connect_204(stream).await;
            });
        }
    });
    let rig = Rig::with_profile(
        false,
        &format!(
            "mixed-port: 0
proxies:
  - {{name: s, type: http, server: 127.0.0.1, port: {slow}}}
proxy-groups:
  - {{name: Timed, type: url-test, proxies: [s], url: 'http://127.0.0.1:80/', timeout: 9000, lazy: true}}
rules:
  - MATCH,DIRECT
"
        ),
    )
    .await;
    for (path, status) in [("/proxies/s", 504), ("/group/Timed", 200)] {
        let path = format!("{path}/delay?url=http://127.0.0.1:80/&timeout=100");
        let tested = rig.call("GET", &path, None).await;
        assert_eq!(tested.status, status, "{path}: {}", tested.body);
    }
    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_websocket_of_another_version_is_told_which_to_use() {
    let rig = Rig::new(false).await;
    for (headers, status, told) in [
        (
            "Connection: Upgrade\r\nSec-WebSocket-Version: 8",
            "426",
            true,
        ),
        (
            "Connection: close\r\nSec-WebSocket-Version: 13",
            "400",
            false,
        ),
        (
            "Connection: Upgrade\r\nSec-WebSocket-Version: \u{e9}",
            "426",
            true,
        ),
    ] {
        let mut socket = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
        let upgrade = format!(
            "GET /traffic?token={} HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n{headers}\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            rig.secret
        );
        socket.write_all(upgrade.as_bytes()).await.unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            socket.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(head.starts_with(&format!("http/1.1 {status}")), "{head}");
        assert_eq!(head.contains("sec-websocket-version: 13"), told, "{head}");
    }
    rig.control.shutdown().await;
}

async fn subscription(body: Arc<Mutex<String>>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let body = lock(&body).clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn provider_nodes(groups: &ProxyGroups) -> Vec<&str> {
    groups
        .nodes
        .iter()
        .filter(|node| node.provider.as_deref() == Some("sub"))
        .map(|node| node.name.as_str())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_update_from_a_dashboard_reaches_the_host_through_the_proxy_feed() {
    let body = Arc::new(Mutex::new(
        "proxies:\n  - {name: one, type: socks5, server: 127.0.0.1, port: 1}\n".to_string(),
    ));
    let server = subscription(body.clone()).await;
    let rig = Rig::with_profile(
        false,
        &format!(
            "mixed-port: 0
geox-url: {{mmdb: 'http://{server}/m', asn: 'http://{server}/a', geosite: 'http://{server}/g'}}
proxy-providers:
  sub: {{type: http, url: 'http://{server}/p', path: providers/p.yaml, interval: 0}}
proxy-groups:
  - {{name: G, type: select, use: [sub]}}
rules:
  - MATCH,DIRECT
"
        ),
    )
    .await;
    for _ in 0..200 {
        let groups = rig.control.proxy_groups(Empty {}).await.unwrap();
        if provider_nodes(&groups) == ["one"] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let mut feed = rig
        .control
        .proxy_watch(ProxyWatchParams::default())
        .await
        .unwrap();
    let mut resources = rig
        .control
        .events_watch(EventsWatchParams::default())
        .await
        .unwrap()
        .events;
    assert_eq!(provider_nodes(feed.snapshot.as_ref().unwrap()), ["one"]);
    *lock(&body) =
        "proxies:\n  - {name: two, type: socks5, server: 127.0.0.1, port: 1}\n".to_string();
    let update = rig.call("PUT", "/providers/proxies/sub", None).await;
    assert_eq!(update.status, 204, "{}", update.body);

    let delta = loop {
        match timeout(PATIENCE, feed.events.next()).await {
            Ok(Some(Delivery::Event { data, .. })) if !data.nodes.is_empty() => break data,
            Ok(Some(_)) => {}
            other => panic!("no proxy delta: {:?}", other.map(|item| item.is_some())),
        }
    };
    assert!(delta.nodes.iter().any(|node| node.name == "two"));
    assert!(delta.removed.iter().any(|name| name == "one"));
    let groups = rig.control.proxy_groups(Empty {}).await.unwrap();
    assert_eq!(provider_nodes(&groups), ["two"]);
    let provider = rig.call("GET", "/providers/proxies/sub", None).await.json();
    assert_eq!(provider["proxies"][0]["name"], "two");
    while next_resource(&mut resources).await
        != (
            ResourceKind::ProxyProvider,
            "sub".into(),
            ResourcePhase::Updating,
        )
    {}
    assert_eq!(
        next_resource(&mut resources).await,
        (
            ResourceKind::ProxyProvider,
            "sub".into(),
            ResourcePhase::Updated
        )
    );

    let geo = rig.call("POST", "/configs/geo", None).await;
    assert_eq!(
        geo.status, 500,
        "the server answers with a provider, not a database"
    );
    let mut failed = Vec::new();
    while failed.len() < 3 {
        let (kind, name, phase) = next_resource(&mut resources).await;
        assert_eq!(kind, ResourceKind::Geo);
        if phase == ResourcePhase::Failed {
            failed.push(name);
        }
    }
    failed.sort();
    assert_eq!(failed, ["ASN", "GEOSITE", "MMDB"]);
    rig.control.shutdown().await;
}

async fn next_resource(
    events: &mut concord_api::EventStream<CoreEvent>,
) -> (ResourceKind, String, ResourcePhase) {
    loop {
        match timeout(PATIENCE, events.next()).await {
            Ok(Some(Delivery::Event {
                data:
                    CoreEvent::ResourceUpdate {
                        kind, name, phase, ..
                    },
                ..
            })) => return (kind, name, phase),
            Ok(Some(Delivery::Event { .. })) => {}
            other => panic!("no resource update: {:?}", other.map(|item| item.is_some())),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_stream_filters_by_the_level_it_asks_for_and_not_the_profiles() {
    let rig = Rig::with_profile(false, &format!("log-level: warning\n{PROFILE}")).await;
    let _logging = tracing::subscriber::set_default(tracing_subscriber::registry().with(
        LogBridge::new(rig.bus.gate().clone(), rig.bus.clone(), false),
    ));
    let reading = tokio::spawn(first_line(rig.port, "/logs?level=info", rig.secret));
    timeout(PATIENCE, async {
        while rig.bus.topic_counts()[0] == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the log stream did not open");
    tracing::debug!("below what the stream asked for");
    tracing::info!("[TCP] below the profile's level");
    let line = reading.await.unwrap();
    assert_eq!(
        line,
        json!({"type": "info", "payload": "[TCP] below the profile's level"})
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_get_connections_snapshots_without_subscribing_and_matches_websocket() {
    let proxy = port_to_bind_later();
    let rig = Rig::with_profile(
        false,
        &format!("mixed-port: {proxy}\nrules:\n  - MATCH,DIRECT\n"),
    )
    .await;
    rig.control.engine_start(Empty {}).await.unwrap();

    let empty = rig.call("GET", "/connections", None).await.json();
    assert_eq!(empty["connections"], json!([]));
    assert_eq!(rig.bus.topic_counts()[4], 0);
    assert_eq!(rig.bus.subscribers(), 0);

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let mut clients = Vec::new();
    let mut peers = Vec::new();
    for idx in 0..12usize {
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
            .await
            .unwrap();
        client
            .write_all(format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut ok = [0u8; 39];
        client.read_exact(&mut ok).await.unwrap();
        let (mut far, _) = target.accept().await.unwrap();
        let payload = format!("msg-{idx:02}");
        client.write_all(payload.as_bytes()).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        far.read_exact(&mut received).await.unwrap();
        clients.push(client);
        peers.push(far);
    }

    let get_body = rig.call("GET", "/connections", None).await.json();
    assert_eq!(rig.bus.topic_counts()[4], 0);
    assert_eq!(rig.bus.subscribers(), 0);
    let get_conns = get_body["connections"].as_array().unwrap();
    assert_eq!(get_conns.len(), 12);
    let ids: Vec<String> = get_conns
        .iter()
        .map(|item| {
            let text = item["id"].as_str().unwrap();
            assert_eq!(text.split('-').count(), 5, "{text}");
            text.to_string()
        })
        .collect();
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]), "{ids:?}");
    assert!(get_body["uploadTotal"].as_i64().unwrap() >= 72);
    assert!(get_body["memory"].is_u64());

    let url = format!(
        "ws://127.0.0.1:{}/connections?token={}",
        rig.port, rig.secret
    );
    let (mut socket, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let first = timeout(PATIENCE, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ws_body: Value = serde_json::from_str(first.to_text().unwrap()).unwrap();
    assert_eq!(rig.bus.topic_counts()[4], 0);
    assert_eq!(rig.bus.subscribers(), 0);
    assert_eq!(get_body["connections"], ws_body["connections"]);
    assert_eq!(get_body["uploadTotal"], ws_body["uploadTotal"]);
    assert_eq!(get_body["downloadTotal"], ws_body["downloadTotal"]);

    assert_eq!(
        rig.call("DELETE", "/connections/not-a-number", None)
            .await
            .status,
        204
    );
    assert_eq!(
        rig.call("DELETE", "/connections/999999999", None)
            .await
            .status,
        204
    );
    let target_id = ids[0].clone();
    assert_eq!(
        rig.call("DELETE", &format!("/connections/{target_id}"), None)
            .await
            .status,
        204
    );
    timeout(PATIENCE, async {
        loop {
            let after = rig.call("GET", "/connections", None).await.json();
            let list = after["connections"].as_array().unwrap();
            if list.len() == 11
                && !list
                    .iter()
                    .any(|item| item["id"].as_str() == Some(target_id.as_str()))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("DELETE /connections/{id} did not close the connection");

    drop((socket, clients, peers));
    rig.control.shutdown().await;
}

async fn open_proxied(proxy: u16, target: &TcpListener) -> (TcpStream, TcpStream) {
    let target_port = target.local_addr().unwrap().port();
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 39];
    client.read_exact(&mut ok).await.unwrap();
    let (far, _) = target.accept().await.unwrap();
    (client, far)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_rest_and_ws_emit_matching_wire_bytes() {
    let proxy = port_to_bind_later();
    let rig = Rig::with_profile(
        false,
        &format!("mixed-port: {proxy}\nrules:\n  - MATCH,DIRECT\n"),
    )
    .await;
    rig.control.engine_start(Empty {}).await.unwrap();

    let empty_reply = rig.call("GET", "/connections", None).await;
    assert_eq!(empty_reply.status, 200);
    let empty_rest = empty_reply.body.strip_suffix('\n').unwrap();
    let empty_rest_mem = serde_json::from_str::<Value>(empty_rest).unwrap()["memory"]
        .as_u64()
        .unwrap();
    assert_eq!(
        empty_rest,
        format!(
            r#"{{"downloadTotal":0,"uploadTotal":0,"connections":[],"memory":{empty_rest_mem}}}"#
        )
    );

    let ws_url = format!(
        "ws://127.0.0.1:{}/connections?interval=200&token={}",
        rig.port, rig.secret
    );
    let (mut empty_socket, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let empty_ws_frame = timeout(PATIENCE, empty_socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let empty_ws = empty_ws_frame.to_text().unwrap();
    let empty_ws_mem = serde_json::from_str::<Value>(empty_ws).unwrap()["memory"]
        .as_u64()
        .unwrap();
    assert_eq!(
        empty_ws,
        format!(
            r#"{{"downloadTotal":0,"uploadTotal":0,"connections":[],"memory":{empty_ws_mem}}}"#
        )
    );
    drop(empty_socket);

    let mut watch_with = rig
        .control
        .connection_watch(ConnectionWatchParams {
            counters: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut watch_without = rig
        .control
        .connection_watch(ConnectionWatchParams {
            counters: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(watch_with.snapshot.as_ref().unwrap().connections.is_empty());
    assert!(
        watch_without
            .snapshot
            .as_ref()
            .unwrap()
            .connections
            .is_empty()
    );

    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut clients = Vec::new();
    let mut peers = Vec::new();
    for idx in 0..3usize {
        let (mut client, mut far) = open_proxied(proxy, &target).await;
        let payload = format!("payload-{idx}");
        client.write_all(payload.as_bytes()).await.unwrap();
        let mut received = vec![0u8; payload.len()];
        far.read_exact(&mut received).await.unwrap();
        clients.push(client);
        peers.push(far);
    }

    let mut seen_with = 0usize;
    let mut seen_without = 0usize;
    timeout(PATIENCE, async {
        while seen_with < 3 {
            if let Some(Delivery::Event { data, .. }) = watch_with.events.next().await {
                seen_with += data.opened.len();
            }
        }
        while seen_without < 3 {
            if let Some(Delivery::Event { data, .. }) = watch_without.events.next().await {
                assert!(
                    data.counters.is_empty(),
                    "counters=false must not emit live counter updates while connections are open"
                );
                seen_without += data.opened.len();
            }
        }
    })
    .await
    .unwrap();

    let (mut socket, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let ws_first = timeout(PATIENCE, socket.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let ws_raw = ws_first.to_text().unwrap();

    let rest_reply = rig.call("GET", "/connections", None).await;
    assert_eq!(rest_reply.status, 200);
    let rest_raw = rest_reply.body.strip_suffix('\n').unwrap();

    let (rest_prefix, rest_mem_tail) = rest_raw.rsplit_once(",\"memory\":").unwrap();
    let (ws_prefix, ws_mem_tail) = ws_raw.rsplit_once(",\"memory\":").unwrap();
    assert_eq!(rest_prefix, ws_prefix);
    assert!(
        rest_mem_tail
            .strip_suffix('}')
            .unwrap()
            .parse::<u64>()
            .is_ok()
    );
    assert!(
        ws_mem_tail
            .strip_suffix('}')
            .unwrap()
            .parse::<u64>()
            .is_ok()
    );

    let parsed: Value = serde_json::from_str(rest_raw).unwrap();
    let top_keys: Vec<&str> = parsed
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        top_keys,
        ["downloadTotal", "uploadTotal", "connections", "memory"]
    );
    assert_eq!(parsed["connections"].as_array().unwrap().len(), 3);

    drop((socket, watch_with, watch_without, clients, peers));
    rig.control.shutdown().await;
}

async fn read_http_head(stream: &mut TcpStream) -> bool {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read_exact(&mut byte).await.is_err() {
            return false;
        }
        head.push(byte[0]);
    }
    true
}

async fn serve_http_connect_204(mut stream: TcpStream) {
    if !read_http_head(&mut stream).await {
        return;
    }
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    while read_http_head(&mut stream).await {
        if stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
    }
}

fn group_delay_profile(nodes: &[(String, u16)]) -> String {
    let mut profile = String::from("mixed-port: 0\nproxies:\n");
    for (name, port) in nodes {
        profile.push_str(&format!(
            "  - {{name: {name}, type: http, server: 127.0.0.1, port: {port}}}\n"
        ));
    }
    profile.push_str("proxy-groups:\n  - {name: G, type: select, proxies: [");
    for (idx, (name, _)) in nodes.iter().enumerate() {
        if idx > 0 {
            profile.push_str(", ");
        }
        profile.push_str(name);
    }
    profile.push_str("]}\nrules:\n  - MATCH,DIRECT\n");
    profile
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_delay_caps_concurrent_probes() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let arrived = Arc::new(AtomicUsize::new(0));
    let (arrived_tx, mut arrived_rx) = tokio::sync::watch::channel(0usize);
    let (release_wave1_tx, release_wave1_rx) = tokio::sync::watch::channel(false);
    let (release_wave2_tx, release_wave2_rx) = tokio::sync::watch::channel(false);

    let accept_task = {
        let arrived = arrived.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let seen = arrived.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = arrived_tx.send(seen);
                let mut wave1 = release_wave1_rx.clone();
                let mut wave2 = release_wave2_rx.clone();
                tokio::spawn(async move {
                    if seen <= 10 {
                        let _ = wave1.wait_for(|&go| go).await;
                    } else if seen <= 20 {
                        let _ = wave2.wait_for(|&go| go).await;
                    }
                    serve_http_connect_204(stream).await;
                });
            }
        })
    };

    let nodes: Vec<(String, u16)> = (0..25)
        .map(|idx| (format!("n{idx:02}"), proxy_port))
        .collect();
    let rig = Rig::with_profile(false, &group_delay_profile(&nodes)).await;
    let port = rig.port;
    let secret = rig.secret;
    let request = tokio::spawn(async move {
        let auth = format!("Bearer {secret}");
        raw(
            port,
            "GET",
            "/group/G/delay?url=http://127.0.0.1:80/generate_204&timeout=5000",
            &[("Authorization", &auth)],
            None,
        )
        .await
    });

    timeout(PATIENCE, arrived_rx.wait_for(|&count| count >= 10))
        .await
        .expect("first wave of 10 probes did not arrive")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        arrived.load(Ordering::SeqCst),
        10,
        "an 11th probe started while the first wave of 10 was still in flight"
    );

    let _ = release_wave1_tx.send(true);
    timeout(PATIENCE, arrived_rx.wait_for(|&count| count >= 20))
        .await
        .expect("second wave of 10 probes did not arrive")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        arrived.load(Ordering::SeqCst),
        20,
        "a 21st probe started while the second wave of 10 was still in flight"
    );

    let _ = release_wave2_tx.send(true);
    let reply = timeout(PATIENCE, request)
        .await
        .expect("group delay did not complete")
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.body);
    let body = reply.json();
    let delays = body.as_object().unwrap();
    assert_eq!(delays.len(), nodes.len(), "{body}");
    for (name, _) in &nodes {
        assert!(delays[name].as_i64().unwrap() > 0, "{name}: {body}");
    }
    assert_eq!(arrived.load(Ordering::SeqCst), nodes.len());

    accept_task.abort();
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn group_delay_timeout_applies_per_probe_after_queueing() {
    let blackhole = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let blackhole_port = blackhole.local_addr().unwrap().port();
    let blackhole_task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = blackhole.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while matches!(stream.read(&mut buf).await, Ok(1..)) {}
            });
        }
    });

    let fast = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let fast_port = fast.local_addr().unwrap().port();
    let first_fast_at = Arc::new(Mutex::new(None::<Instant>));
    let fast_task = {
        let first_fast_at = first_fast_at.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = fast.accept().await {
                let mut recorded = lock(&first_fast_at);
                if recorded.is_none() {
                    *recorded = Some(Instant::now());
                }
                drop(recorded);
                tokio::spawn(serve_http_connect_204(stream));
            }
        })
    };

    let mut nodes = Vec::with_capacity(15);
    for idx in 0..10 {
        nodes.push((format!("slow{idx:02}"), blackhole_port));
    }
    for idx in 0..5 {
        nodes.push((format!("fast{idx:02}"), fast_port));
    }
    let rig = Rig::with_profile(false, &group_delay_profile(&nodes)).await;

    let started = Instant::now();
    let reply = rig
        .call(
            "GET",
            "/group/G/delay?url=http://127.0.0.1:80/generate_204&timeout=400",
            None,
        )
        .await;
    assert_eq!(reply.status, 200, "{}", reply.body);

    let first_fast = lock(&first_fast_at).expect("queued fast probes never ran");
    let queued_for = first_fast.saturating_duration_since(started);
    assert!(
        queued_for >= Duration::from_millis(300),
        "fast probes started after only {queued_for:?} instead of queueing behind 10 slow probes"
    );

    let body = reply.json();
    let delays = body.as_object().unwrap();
    assert_eq!(delays.len(), 5, "{body}");
    for idx in 0..5 {
        let name = format!("fast{idx:02}");
        assert!(delays[&name].as_i64().unwrap() > 0, "{name}: {body}");
    }
    for idx in 0..10 {
        assert!(!delays.contains_key(&format!("slow{idx:02}")), "{body}");
    }

    blackhole_task.abort();
    fast_task.abort();
    rig.control.shutdown().await;
}

async fn expect_rejected_via_proxy(proxy: u16, target: &str) {
    let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy))
        .await
        .unwrap();
    client
        .write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 39];
    timeout(PATIENCE, client.read_exact(&mut ok))
        .await
        .expect("CONNECT reply timed out")
        .unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(PATIENCE, client.read(&mut buf))
        .await
        .expect("rejected stream did not close")
        .unwrap();
    assert_eq!(n, 0, "expected rejected connection to close with EOF");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rules_extra_counts_hits_and_misses_and_patch_disable_toggles_until_reload() {
    let proxy = port_to_bind_later();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let profile = format!(
        "mixed-port: {proxy}\n\
         rules:\n\
           - DST-PORT,{target_port},REJECT\n\
           - MATCH,DIRECT\n"
    );
    let rig = Rig::with_profile(true, &profile).await;
    rig.control.engine_start(Empty {}).await.unwrap();

    let initial = rig.call("GET", "/rules", None).await.json();
    let r0 = &initial["rules"][0]["extra"];
    let r1 = &initial["rules"][1]["extra"];
    assert_eq!(
        r0,
        &json!({
            "disabled": false,
            "hitCount": 0,
            "hitAt": "1970-01-01T00:00:00Z",
            "missCount": 0,
            "missAt": "1970-01-01T00:00:00Z",
        })
    );
    assert_eq!(r1, r0);

    // First connection hits rule 0 (REJECT); rule 1 is not evaluated.
    let target_addr = format!("127.0.0.1:{target_port}");
    expect_rejected_via_proxy(proxy, &target_addr).await;

    let after_hit = rig.call("GET", "/rules", None).await.json();
    assert_eq!(after_hit["rules"][0]["extra"]["hitCount"], 1);
    assert_eq!(after_hit["rules"][0]["extra"]["missCount"], 0);
    assert_ne!(
        after_hit["rules"][0]["extra"]["hitAt"],
        "1970-01-01T00:00:00Z"
    );
    assert_eq!(after_hit["rules"][1]["extra"]["hitCount"], 0);
    assert_eq!(after_hit["rules"][1]["extra"]["missCount"], 0);

    // Disable rule 0 via PATCH /rules/disable; traffic now falls through to rule 1 (DIRECT).
    let disable = rig
        .call("PATCH", "/rules/disable", Some(json!({ "0": true })))
        .await;
    assert_eq!(disable.status, 204, "{}", disable.body);

    let (client, far) = open_proxied(proxy, &target).await;
    drop((client, far));

    let after_disable = rig.call("GET", "/rules", None).await.json();
    assert_eq!(after_disable["rules"][0]["extra"]["disabled"], true);
    assert_eq!(after_disable["rules"][0]["extra"]["hitCount"], 1);
    assert_eq!(after_disable["rules"][0]["extra"]["missCount"], 0);
    assert_eq!(after_disable["rules"][1]["extra"]["hitCount"], 1);
    assert_ne!(
        after_disable["rules"][1]["extra"]["hitAt"],
        "1970-01-01T00:00:00Z"
    );

    // Re-enable rule 0: traffic is rejected again and hitCount increments.
    let enable = rig
        .call("PATCH", "/rules/disable", Some(json!({ "0": false })))
        .await;
    assert_eq!(enable.status, 204, "{}", enable.body);
    expect_rejected_via_proxy(proxy, &target_addr).await;
    let after_reenable = rig.call("GET", "/rules", None).await.json();
    assert_eq!(after_reenable["rules"][0]["extra"]["disabled"], false);
    assert_eq!(after_reenable["rules"][0]["extra"]["hitCount"], 2);

    // Out-of-range / negative / empty payloads succeed with 204; malformed payloads get 400.
    assert_eq!(
        rig.call(
            "PATCH",
            "/rules/disable",
            Some(json!({ "-1": true, "99": true }))
        )
        .await
        .status,
        204
    );
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({})))
            .await
            .status,
        204
    );
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({ "abc": true })))
            .await
            .status,
        400
    );
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({ "0": "yes" })))
            .await
            .status,
        400
    );
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!([true])))
            .await
            .status,
        400
    );

    // Disable rule 0, then clear it via null (Go encoding/json map[int]bool treats null as false).
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({ "0": true })))
            .await
            .status,
        204
    );
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({ "0": null })))
            .await
            .status,
        204
    );
    assert_eq!(
        rig.call("GET", "/rules", None).await.json()["rules"][0]["extra"]["disabled"],
        false
    );

    // Disable rule 0 again, then reload via PUT /configs: disabled and counters reset.
    assert_eq!(
        rig.call("PATCH", "/rules/disable", Some(json!({ "0": true })))
            .await
            .status,
        204
    );
    let reload = rig
        .call("PUT", "/configs", Some(json!({ "payload": profile })))
        .await;
    assert_eq!(reload.status, 204, "{}", reload.body);
    let after_reload = rig.call("GET", "/rules", None).await.json();
    assert_eq!(after_reload["rules"][0]["extra"]["disabled"], false);
    assert_eq!(after_reload["rules"][0]["extra"]["hitCount"], 0);
    assert_eq!(after_reload["rules"][1]["extra"]["hitCount"], 0);

    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedded_controller_allows_patch_rules_disable() {
    let proxy = port_to_bind_later();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let profile = format!(
        "mixed-port: {proxy}\n\
         rules:\n\
           - DST-PORT,{target_port},REJECT\n\
           - MATCH,DIRECT\n"
    );
    let rig = Rig::with_profile(false, &profile).await;
    rig.control.engine_start(Empty {}).await.unwrap();

    let disable = rig
        .call("PATCH", "/rules/disable", Some(json!({ "0": true })))
        .await;
    assert_eq!(disable.status, 204, "{}", disable.body);

    let (client, far) = open_proxied(proxy, &target).await;
    drop((client, far));

    let rules = rig.call("GET", "/rules", None).await.json();
    assert_eq!(rules["rules"][0]["extra"]["disabled"], true);
    assert_eq!(rules["rules"][1]["extra"]["hitCount"], 1);

    assert_eq!(rig.call("GET", "/rules/disable", None).await.status, 405);

    rig.control.shutdown().await;
}

#[tokio::test]
async fn a_selection_succeeds_when_its_file_cannot_be_written_and_retries_later() {
    let rig = Rig::new(true).await;
    let file = rig._dir.path().join("selected.bin");
    std::fs::create_dir(&file).unwrap();
    let choose = || rig.call("PUT", "/proxies/G", Some(json!({"name": "REJECT"})));
    assert_eq!(choose().await.status, 204);
    assert_eq!(
        rig.call("GET", "/proxies/G", None).await.json()["now"],
        "REJECT"
    );
    std::fs::remove_dir(&file).unwrap();
    assert_eq!(choose().await.status, 204);
    assert!(file.is_file());
    rig.stop.cancel();
    rig.served.await.unwrap();
}

/// The status the controller answers a `GET /version` with, or `None` when nothing answered.
async fn status(port: u16, secret: &str) -> Option<u16> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let request = format!(
        "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nAuthorization: Bearer {secret}\r\n\r\n"
    );
    let mut reply = Vec::new();
    stream.write_all(request.as_bytes()).await.ok()?;
    timeout(PATIENCE, stream.read_to_end(&mut reply))
        .await
        .ok()?
        .ok()?;
    std::str::from_utf8(reply.get(9..12)?).ok()?.parse().ok()
}

async fn takes_the_new_secret(rig: &Rig, new: &str, change: impl std::future::Future<Output = ()>) {
    assert_eq!(status(rig.port, rig.secret).await, Some(200));
    change.await;
    timeout(PATIENCE, async {
        while status(rig.port, rig.secret).await == Some(200) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the old secret was still admitted");
    timeout(PATIENCE, async {
        while status(rig.port, new).await != Some(200) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the new secret was never admitted");
    assert_eq!(status(rig.port, rig.secret).await, Some(401));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rotated_secret_takes_effect() {
    let rig = Rig::new(false).await;
    takes_the_new_secret(&rig, "tightened", async {
        rig.control
            .config_apply(ConfigApplyParams {
                host: Some(HostSettings {
                    secret: Some("tightened".into()),
                    ..HostSettings::default()
                }),
                ..ConfigApplyParams::default()
            })
            .await
            .unwrap();
    })
    .await;
    rig.stop.cancel();
    rig.served.await.unwrap();
}

fn with_controller(profile: &str, port: u16, secret: &str) -> String {
    format!("{profile}external-controller: 127.0.0.1:{port}\nsecret: {secret}\n")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_profile_load_takes_its_secret() {
    let rig = Rig::new(true).await;
    takes_the_new_secret(&rig, "tightened", async {
        std::fs::write(
            rig._dir.path().join("config.yaml"),
            with_controller(PROFILE, rig.port, "tightened"),
        )
        .unwrap();
        rig.control
            .reload_profile_as(Origin::Host, Reload::Started)
            .await
            .unwrap();
    })
    .await;
    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dashboard_reload_beside_a_profile_load_leaves_the_controller_to_the_load() {
    let rig = Rig::new(true).await;
    for round in 0..20 {
        let (loaded, dashboard) = (format!("loaded{round}"), format!("dashboard{round}"));
        std::fs::write(
            rig._dir.path().join("config.yaml"),
            with_controller(PROFILE, rig.port, &loaded),
        )
        .unwrap();
        let load = rig.control.reload_profile_as(Origin::Host, Reload::Started);
        let reload = async {
            tokio::time::sleep(Duration::from_millis(2)).await;
            rig.control
                .reload_profile_as(
                    Origin::Controller,
                    Reload::Text(with_controller(PROFILE, rig.port, &dashboard)),
                )
                .await
        };
        let (load, reload) = tokio::join!(load, reload);
        load.unwrap();
        reload.unwrap();
        assert_eq!(
            rig.control.external_controller().borrow().secret,
            loaded,
            "round {round}"
        );
    }
    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_selector_switch_supports_utf8_emoji_and_case_insensitive_name() {
    let profile = "mixed-port: 0
proxies:
  - {name: local, type: socks5, server: 127.0.0.1, port: 1}
proxy-groups:
  - {name: G, type: select, proxies: [DIRECT, local, REJECT]}
  - {name: '🚀 节点选择', type: select, proxies: [DIRECT, local, REJECT]}
  - {name: auto, type: url-test, proxies: [DIRECT, local], url: 'http://127.0.0.1:1/', lazy: true}
rules:
  - MATCH,G
";
    let rig = Rig::with_profile(true, profile).await;

    // ASCII selector switch
    let put_ascii = rig
        .call("PUT", "/proxies/G", Some(json!({"name": "REJECT"})))
        .await;
    assert_eq!(put_ascii.status, 204);
    let get_ascii = rig.call("GET", "/proxies/G", None).await;
    assert_eq!(get_ascii.status, 200);
    assert_eq!(get_ascii.json()["now"], "REJECT");

    // Case-insensitive "Name" key
    let put_ci = rig
        .call("PUT", "/proxies/G", Some(json!({"Name": "DIRECT"})))
        .await;
    assert_eq!(put_ci.status, 204);
    assert_eq!(
        rig.call("GET", "/proxies/G", None).await.json()["now"],
        "DIRECT"
    );

    // Percent-encoded UTF-8 + emoji selector group ("🚀 节点选择")
    let encoded = "/proxies/%F0%9F%9A%80%20%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9";
    let put_utf8 = rig
        .call("PUT", encoded, Some(json!({"name": "REJECT"})))
        .await;
    assert_eq!(put_utf8.status, 204);
    let get_utf8 = rig.call("GET", encoded, None).await;
    assert_eq!(get_utf8.status, 200);
    assert_eq!(get_utf8.json()["now"], "REJECT");

    let put_utf8_back = rig
        .call("PUT", encoded, Some(json!({"name": "DIRECT"})))
        .await;
    assert_eq!(put_utf8_back.status, 204);
    assert_eq!(rig.call("GET", encoded, None).await.json()["now"], "DIRECT");

    // URLTest pinning + unfixing
    assert_eq!(
        rig.call("PUT", "/proxies/auto", Some(json!({"name": "local"})))
            .await
            .status,
        204
    );
    assert_eq!(
        rig.call("GET", "/proxies/auto", None).await.json()["fixed"],
        "local"
    );
    assert_eq!(rig.call("DELETE", "/proxies/auto", None).await.status, 204);
    assert_eq!(
        rig.call("GET", "/proxies/auto", None).await.json()["fixed"],
        ""
    );

    // Invalid cases
    assert_eq!(
        rig.call(
            "PUT",
            "/proxies/no-such-group",
            Some(json!({"name": "DIRECT"}))
        )
        .await
        .status,
        404
    );
    assert_eq!(
        rig.call("PUT", "/proxies/local", Some(json!({"name": "DIRECT"})))
            .await
            .status,
        400
    );
    assert_eq!(
        rig.call("PUT", "/proxies/G", Some(json!({"name": "no-such-member"})))
            .await
            .status,
        400
    );
    assert_eq!(
        rig.call("PUT", "/proxies/G", Some(json!({}))).await.status,
        400
    );
    assert_eq!(
        rig.call("PUT", "/proxies/G", Some(json!({"name": 123})))
            .await
            .status,
        400
    );
    assert_eq!(
        rig.call("PUT", "/proxies/", Some(json!({"name": "DIRECT"})))
            .await
            .status,
        405
    );

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_delay_is_graceful_for_direct_global_and_non_routable_builtins() {
    let rig = Rig::new(true).await;

    // Failing DIRECT & GLOBAL return 200 {"delay": 0}, not 503
    let direct_fail = rig
        .call(
            "GET",
            "/proxies/DIRECT/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=500",
            None,
        )
        .await;
    assert_eq!(direct_fail.status, 200, "body: {}", direct_fail.body);
    assert_eq!(direct_fail.json(), json!({"delay": 0}));

    let global_fail = rig
        .call(
            "GET",
            "/proxies/GLOBAL/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=500",
            None,
        )
        .await;
    assert_eq!(global_fail.status, 200, "body: {}", global_fail.body);
    assert_eq!(global_fail.json(), json!({"delay": 0}));

    // Non-routable built-ins return 200 {"delay": 0} immediately
    let reject_delay = rig
        .call(
            "GET",
            "/proxies/REJECT/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=500",
            None,
        )
        .await;
    assert_eq!(reject_delay.status, 200);
    assert_eq!(reject_delay.json(), json!({"delay": 0}));

    // Missing timeout still returns 400
    assert_eq!(
        rig.call("GET", "/proxies/DIRECT/delay?url=http://127.0.0.1:1/", None)
            .await
            .status,
        400
    );

    // Reachable local 204 server yields real delay >= 1 for DIRECT
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let direct_ok = rig
        .call(
            "GET",
            &format!(
                "/proxies/DIRECT/delay?url=http%3A%2F%2F127.0.0.1%3A{srv_port}%2F&timeout=2000"
            ),
            None,
        )
        .await;
    let _ = server.await;
    assert_eq!(direct_ok.status, 200, "body: {}", direct_ok.body);
    let delay = direct_ok.json()["delay"].as_u64().unwrap();
    assert!(delay >= 1, "expected delay >= 1, got {delay}");

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_external_ui_static_hosting_and_path_fencing() {
    let outside = tempfile::tempdir().unwrap();
    let outside_secret = outside.path().join("outside.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").unwrap();

    let profile = format!("{PROFILE}external-ui: ui\nexternal-ui-name: meta\n");
    let rig = Rig::with_profile(true, &profile).await;

    let ui_root = rig._dir.path().join("ui").join("meta");
    std::fs::create_dir_all(ui_root.join("assets")).unwrap();
    std::fs::write(
        ui_root.join("index.html"),
        "<html><body>Concord UI</body></html>",
    )
    .unwrap();
    std::fs::write(ui_root.join("assets").join("app.js"), "console.log('ok');").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, ui_root.join("leak.txt")).unwrap();

    // 1. GET /ui without auth -> 301 Location: /ui/
    let redirect = raw(rig.port, "GET", "/ui", &[], None).await;
    assert_eq!(redirect.status, 301);
    assert!(
        redirect.head.contains("location: /ui/"),
        "head: {}",
        redirect.head
    );

    // 2. GET /ui/ without auth -> 302 Location: /ui/meta/ (v5 Mihomo redirect semantics)
    let ui_redir = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(ui_redir.status, 302, "head: {}", ui_redir.head);
    assert!(
        ui_redir.head.contains("location: /ui/meta/"),
        "head: {}",
        ui_redir.head
    );

    // 3. GET /ui/meta/ without auth -> 200 HTML + nosniff
    let index = raw(rig.port, "GET", "/ui/meta/", &[], None).await;
    assert_eq!(index.status, 200);
    assert!(
        index
            .head
            .contains("content-type: text/html; charset=utf-8")
    );
    assert!(index.head.contains("x-content-type-options: nosniff"));
    assert_eq!(index.body, "<html><body>Concord UI</body></html>");

    // 4. HEAD /ui/meta/ without auth -> 200 empty body
    let head_resp = raw(rig.port, "HEAD", "/ui/meta/", &[], None).await;
    assert_eq!(head_resp.status, 200);
    assert!(
        head_resp
            .head
            .contains("content-type: text/html; charset=utf-8")
    );
    assert!(head_resp.head.contains("x-content-type-options: nosniff"));
    assert!(head_resp.body.is_empty());

    // 5. GET /ui/meta/assets/app.js without auth -> 200 JS
    let js = raw(rig.port, "GET", "/ui/meta/assets/app.js", &[], None).await;
    assert_eq!(js.status, 200);
    assert!(
        js.head
            .contains("content-type: application/javascript; charset=utf-8")
    );
    assert_eq!(js.body, "console.log('ok');");

    // 6. POST /ui/ with auth -> 405
    assert_eq!(rig.call("POST", "/ui/", None).await.status, 405);

    // 7. Path traversal attempts -> 403, never leak config.yaml
    let trav1 = raw(rig.port, "GET", "/ui/../config.yaml", &[], None).await;
    assert_eq!(trav1.status, 403);
    assert!(!trav1.body.contains("s3cret"));

    let trav2 = raw(rig.port, "GET", "/ui/%2e%2e/config.yaml", &[], None).await;
    assert_eq!(trav2.status, 403);
    assert!(!trav2.body.contains("s3cret"));

    // 8. Symlink escape inside ui dir -> 403, never leak outside file
    #[cfg(unix)]
    {
        let leak = raw(rig.port, "GET", "/ui/meta/leak.txt", &[], None).await;
        assert_eq!(leak.status, 403);
        assert!(!leak.body.contains("TOP_SECRET_OUTSIDE"));
    }

    // 9. API route without auth still returns 401
    let unauth_api = raw(rig.port, "GET", "/proxies", &[], None).await;
    assert_eq!(unauth_api.status, 401);

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_external_ui_unconfigured_and_symlinked_root_return_404() {
    // Unconfigured external-ui -> 404 (NOT 501)
    let rig = Rig::new(true).await;
    let resp = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(resp.status, 404);
    rig.stop.cancel();
    rig.served.await.unwrap();

    // Symlinked external-ui root pointing outside home -> 404
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("index.html"), "ESCAPED_ROOT").unwrap();
        let profile = format!("{PROFILE}external-ui: ui\n");
        let rig = Rig::with_profile(true, &profile).await;
        std::os::unix::fs::symlink(outside.path(), rig._dir.path().join("ui")).unwrap();
        let resp = raw(rig.port, "GET", "/ui/", &[], None).await;
        assert!(
            resp.status == 404 || resp.status == 403,
            "got {}",
            resp.status
        );
        assert!(!resp.body.contains("ESCAPED_ROOT"));
        rig.stop.cancel();
        rig.served.await.unwrap();
    }
}

fn yaml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap()
}

fn yaml_path(path: &std::path::Path) -> String {
    yaml_string(&path.to_string_lossy())
}

#[test]
fn yaml_path_escapes_windows_backslashes() {
    let quoted = yaml_path(std::path::Path::new(r"C:\Users\test\ui"));
    assert_eq!(quoted, r#""C:\\Users\\test\\ui""#);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_external_ui_rejects_home_root_and_sensitive_files() {
    // 1. external-ui: "." resolves to home root -> must reject and never serve config.yaml
    let dot_profile = format!("{PROFILE}external-ui: \".\"\n");
    let rig = Rig::with_profile(true, &dot_profile).await;
    std::fs::write(rig._dir.path().join("index.html"), "ROOT_INDEX").unwrap();

    let cfg = raw(rig.port, "GET", "/ui/config.yaml", &[], None).await;
    assert_eq!(
        cfg.status, 404,
        "external-ui='.' must not serve config.yaml"
    );
    assert!(!cfg.body.contains("s3cret"));

    let idx = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(
        idx.status, 404,
        "external-ui='.' must not serve home root index"
    );
    assert!(!idx.body.contains("ROOT_INDEX"));

    // 2. Absolute path equal to home root -> must also reject
    let abs_profile = format!("{PROFILE}external-ui: {}\n", yaml_path(rig._dir.path()));
    let reload = rig
        .call("PUT", "/configs", Some(json!({ "payload": abs_profile })))
        .await;
    assert_eq!(reload.status, 204, "{}", reload.body);
    let abs_cfg = raw(rig.port, "GET", "/ui/config.yaml", &[], None).await;
    assert_eq!(
        abs_cfg.status, 404,
        "external-ui=<home root> must not serve config.yaml"
    );
    assert!(!abs_cfg.body.contains("s3cret"));

    rig.stop.cancel();
    rig.served.await.unwrap();

    // 3. Even inside a valid subdirectory, sensitive/secret-bearing files are denied (403)
    //    and HEAD returns exact Content-Length without reading body.
    let sub_profile = format!("{PROFILE}external-ui: ui\n");
    let rig = Rig::with_profile(true, &sub_profile).await;
    let ui_root = rig._dir.path().join("ui");
    std::fs::create_dir_all(&ui_root).unwrap();
    let index_html = "<html><body>Safe UI</body></html>";
    std::fs::write(ui_root.join("index.html"), index_html).unwrap();
    std::fs::write(ui_root.join("config.yaml"), "secret: leaked-yaml").unwrap();
    std::fs::write(ui_root.join("backup.yml"), "secret: leaked-yml").unwrap();
    std::fs::write(ui_root.join(".env"), "TOKEN=leaked-env").unwrap();
    std::fs::write(ui_root.join("tls.key"), "PRIVATE-KEY").unwrap();
    std::fs::write(ui_root.join("selected.bin"), "selection-state").unwrap();

    let ok_get = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(ok_get.status, 200);
    assert_eq!(ok_get.body, index_html);

    let ok_head = raw(rig.port, "HEAD", "/ui/", &[], None).await;
    assert_eq!(ok_head.status, 200);
    assert!(ok_head.body.is_empty());
    assert!(
        ok_head
            .head
            .contains(&format!("content-length: {}", index_html.len())),
        "head: {}",
        ok_head.head
    );

    for denied in [
        "/ui/config.yaml",
        "/ui/backup.yml",
        "/ui/.env",
        "/ui/tls.key",
        "/ui/selected.bin",
    ] {
        let resp = raw(rig.port, "GET", denied, &[], None).await;
        assert_eq!(resp.status, 403, "{denied} must be forbidden");
        assert!(!resp.body.contains("leaked"));
        assert!(!resp.body.contains("PRIVATE-KEY"));
    }

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v4_post_restart_and_upgrade_routes() {
    // 1. Standalone rig: POST /restart reloads modified profile and returns 200 {"status":"ok"}
    let rig = Rig::with_profile(true, PROFILE).await;
    let initial = rig.call("GET", "/configs", None).await;
    assert_eq!(initial.status, 200);
    assert_eq!(initial.json()["mode"], "rule");

    // Modify config.yaml on disk to mode: global
    let updated_profile = format!(
        "mode: global\nlog-level: info\nexternal-controller: 127.0.0.1:{}\nsecret: {}\n",
        rig.port, rig.secret
    );
    std::fs::write(rig._dir.path().join("config.yaml"), &updated_profile).unwrap();

    // Unauthenticated POST /restart -> 401
    let unauth_restart = raw(rig.port, "POST", "/restart", &[], None).await;
    assert_eq!(unauth_restart.status, 401);

    // Wrong method GET /restart -> 405
    let get_restart = rig.call("GET", "/restart", None).await;
    assert_eq!(get_restart.status, 405);

    // Authenticated POST /restart -> 200 {"status":"ok"}
    let restart = rig.call("POST", "/restart", None).await;
    assert_eq!(restart.status, 200, "{}", restart.body);
    assert_eq!(restart.json()["status"], "ok");

    let after = rig.call("GET", "/configs", None).await;
    assert_eq!(after.status, 200);
    assert_eq!(after.json()["mode"], "global");

    // 2. POST /upgrade and POST /upgrade/ui -> 403 Forbidden, GET /upgrade -> 405, unauth -> 401
    let unauth_upgrade = raw(rig.port, "POST", "/upgrade", &[], None).await;
    assert_eq!(unauth_upgrade.status, 401);

    let get_upgrade = rig.call("GET", "/upgrade", None).await;
    assert_eq!(get_upgrade.status, 405);

    let post_upgrade = rig.call("POST", "/upgrade", None).await;
    assert_eq!(post_upgrade.status, 403, "{}", post_upgrade.body);
    let upgrade_msg = post_upgrade.json()["message"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        upgrade_msg.contains("disabled") && upgrade_msg.contains("scripts/openclash-install.sh"),
        "unexpected message: {}",
        post_upgrade.body
    );

    let post_upgrade_ui = rig.call("POST", "/upgrade/ui", None).await;
    assert_eq!(post_upgrade_ui.status, 403, "{}", post_upgrade_ui.body);
    assert!(
        post_upgrade_ui.json()["message"]
            .as_str()
            .unwrap_or("")
            .contains("disabled"),
        "unexpected message: {}",
        post_upgrade_ui.body
    );

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v5_external_ui_safe_paths_and_mihomo_semantics() {
    let safe_root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside_secret = outside.path().join("secret.txt");
    std::fs::write(&outside_secret, "TOP_SECRET_OUTSIDE").unwrap();

    let safe_ui = safe_root.path().join("ui");
    let mcxd = safe_ui.join("metacubexd");
    let yacd = safe_ui.join("yacd");
    std::fs::create_dir_all(mcxd.join("assets")).unwrap();
    std::fs::create_dir_all(yacd.join("assets")).unwrap();
    std::fs::write(mcxd.join("index.html"), "<html>metacubexd</html>").unwrap();
    std::fs::write(yacd.join("index.html"), "<html>yacd</html>").unwrap();
    std::fs::write(yacd.join("assets").join("app.js"), "console.log('yacd');").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, mcxd.join("leak.txt")).unwrap();

    // 1. Absolute SAFE_PATHS UI + external-ui-name: metacubexd
    let profile = format!(
        "{PROFILE}external-ui: {}\nexternal-ui-name: metacubexd\n",
        yaml_path(&safe_ui)
    );
    let rig = Rig::with_profile_and_safe_paths(true, &profile, &[safe_root.path()]).await;

    let r_bare = raw(rig.port, "GET", "/ui", &[], None).await;
    assert_eq!(r_bare.status, 301);
    assert!(
        r_bare.head.contains("location: /ui/"),
        "head: {}",
        r_bare.head
    );

    let r_root = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_root.status, 302, "head: {}", r_root.head);
    assert!(
        r_root.head.contains("location: /ui/metacubexd/"),
        "head: {}",
        r_root.head
    );

    let r_query = raw(
        rig.port,
        "GET",
        "/ui/?hostname=127.0.0.1&port=9090",
        &[],
        None,
    )
    .await;
    assert_eq!(r_query.status, 302, "head: {}", r_query.head);
    assert!(
        r_query
            .head
            .contains("location: /ui/metacubexd/?hostname=127.0.0.1&port=9090"),
        "head: {}",
        r_query.head
    );

    let r_mcxd = raw(rig.port, "GET", "/ui/metacubexd/", &[], None).await;
    assert_eq!(r_mcxd.status, 200);
    assert!(r_mcxd.head.contains("x-content-type-options: nosniff"));
    assert_eq!(r_mcxd.body, "<html>metacubexd</html>");

    let r_mcxd_noslash = raw(rig.port, "GET", "/ui/metacubexd", &[], None).await;
    assert_eq!(r_mcxd_noslash.status, 301);
    assert!(
        r_mcxd_noslash.head.contains("location: /ui/metacubexd/"),
        "head: {}",
        r_mcxd_noslash.head
    );

    // 2. Subdir access regardless of external-ui-name
    let r_yacd = raw(rig.port, "GET", "/ui/yacd/", &[], None).await;
    assert_eq!(r_yacd.status, 200);
    assert_eq!(r_yacd.body, "<html>yacd</html>");

    let r_yacd_js = raw(rig.port, "GET", "/ui/yacd/assets/app.js", &[], None).await;
    assert_eq!(r_yacd_js.status, 200);
    assert_eq!(r_yacd_js.body, "console.log('yacd');");

    // 5. Traversal -> 403
    for trav in [
        "/ui/../config.yaml",
        "/ui/%2e%2e/config.yaml",
        "/ui/metacubexd/../../secret.txt",
    ] {
        let resp = raw(rig.port, "GET", trav, &[], None).await;
        assert_eq!(resp.status, 403, "{trav} must return 403");
        assert!(!resp.body.contains("TOP_SECRET_OUTSIDE"));
    }

    // 6. Symlink escape inside safe UI -> 403
    #[cfg(unix)]
    {
        let leak = raw(rig.port, "GET", "/ui/metacubexd/leak.txt", &[], None).await;
        assert_eq!(leak.status, 403);
        assert!(!leak.body.contains("TOP_SECRET_OUTSIDE"));
    }

    rig.stop.cancel();
    rig.served.await.unwrap();

    // 3. No external-ui-name: 404 when root index.html absent, 200 when present
    let profile_no_name = format!("{PROFILE}external-ui: {}\n", yaml_path(&safe_ui));
    let rig = Rig::with_profile_and_safe_paths(true, &profile_no_name, &[safe_root.path()]).await;
    let r_missing = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_missing.status, 404, "must not generate directory listing");

    std::fs::write(safe_ui.join("index.html"), "<html>root-index</html>").unwrap();
    let r_present = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_present.status, 200);
    assert_eq!(r_present.body, "<html>root-index</html>");
    rig.stop.cancel();
    rig.served.await.unwrap();

    // 4. Missing external-ui-name subdir -> no redirect, falls back to root index.html (200) or 404
    let profile_missing_name = format!(
        "{PROFILE}external-ui: {}\nexternal-ui-name: missing\n",
        yaml_path(&safe_ui)
    );
    let rig =
        Rig::with_profile_and_safe_paths(true, &profile_missing_name, &[safe_root.path()]).await;
    let r_fb_ok = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_fb_ok.status, 200);
    assert_eq!(r_fb_ok.body, "<html>root-index</html>");
    std::fs::remove_file(safe_ui.join("index.html")).unwrap();
    let r_fb_404 = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_fb_404.status, 404);
    rig.stop.cancel();
    rig.served.await.unwrap();

    // 6b. Symlinked safe_ui root -> 404 (or 403), never leaks
    #[cfg(unix)]
    {
        let sym_ui = safe_root.path().join("sym_ui");
        std::fs::write(outside.path().join("index.html"), "ESCAPED_SAFE_ROOT").unwrap();
        std::os::unix::fs::symlink(outside.path(), &sym_ui).unwrap();
        let sym_profile = format!("{PROFILE}external-ui: {}\n", yaml_path(&sym_ui));
        let rig = Rig::with_profile_and_safe_paths(true, &sym_profile, &[safe_root.path()]).await;
        let resp = raw(rig.port, "GET", "/ui/", &[], None).await;
        assert!(
            resp.status == 404 || resp.status == 403,
            "got {}",
            resp.status
        );
        assert!(!resp.body.contains("ESCAPED_SAFE_ROOT"));
        rig.stop.cancel();
        rig.served.await.unwrap();
    }

    // 7. Outside SAFE_PATHS -> 404
    let other_tmp = tempfile::tempdir().unwrap();
    let other_ui = other_tmp.path().join("ui");
    std::fs::create_dir_all(&other_ui).unwrap();
    std::fs::write(other_ui.join("index.html"), "OUTSIDE_UI").unwrap();
    let outside_profile = format!("{PROFILE}external-ui: {}\n", yaml_path(&other_ui));
    let rig = Rig::with_profile_and_safe_paths(true, &outside_profile, &[safe_root.path()]).await;
    let r_out = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_out.status, 404);
    assert!(!r_out.body.contains("OUTSIDE_UI"));
    rig.stop.cancel();
    rig.served.await.unwrap();

    // 8a. Non-filesystem SAFE_PATHS root itself as external-ui -> allowed, denylist enforced
    std::fs::write(safe_ui.join(".env"), "SECRET=1").unwrap();
    std::fs::write(safe_ui.join("config.yaml"), "secret: 1").unwrap();
    std::fs::write(safe_ui.join("tls.key"), "KEY").unwrap();
    let exact_safe_profile = format!("{PROFILE}external-ui: {}\n", yaml_path(&safe_ui));
    let rig = Rig::with_profile_and_safe_paths(true, &exact_safe_profile, &[&safe_ui]).await;
    let r_sub = raw(rig.port, "GET", "/ui/metacubexd/", &[], None).await;
    assert_eq!(r_sub.status, 200);
    assert_eq!(r_sub.body, "<html>metacubexd</html>");
    for denied in ["/ui/.env", "/ui/config.yaml", "/ui/tls.key"] {
        let resp = raw(rig.port, "GET", denied, &[], None).await;
        assert_eq!(resp.status, 403, "{denied} must be forbidden");
    }
    rig.stop.cancel();
    rig.served.await.unwrap();

    // 8b. Filesystem root (/ in SAFE_PATHS, external-ui: /) -> always rejected (404)
    #[cfg(unix)]
    {
        let fs_root_profile = format!("{PROFILE}external-ui: \"/\"\n");
        let rig =
            Rig::with_profile_and_safe_paths(true, &fs_root_profile, &[std::path::Path::new("/")])
                .await;
        assert_eq!(raw(rig.port, "GET", "/ui/", &[], None).await.status, 404);
        assert_eq!(
            raw(rig.port, "GET", "/ui/etc/hosts", &[], None)
                .await
                .status,
            404
        );
        rig.stop.cancel();
        rig.served.await.unwrap();
    }

    // 9. Relative external-ui regression: ui serves <home>/ui/index.html, "." -> 404
    let rel_profile = format!("{PROFILE}external-ui: ui\n");
    let rig = Rig::with_profile_and_safe_paths(true, &rel_profile, &[safe_root.path()]).await;
    std::fs::create_dir_all(rig._dir.path().join("ui")).unwrap();
    std::fs::write(rig._dir.path().join("ui").join("index.html"), "REL_INDEX").unwrap();
    let r_rel = raw(rig.port, "GET", "/ui/", &[], None).await;
    assert_eq!(r_rel.status, 200);
    assert_eq!(r_rel.body, "REL_INDEX");
    rig.stop.cancel();
    rig.served.await.unwrap();

    let dot_profile = format!("{PROFILE}external-ui: \".\"\n");
    let rig = Rig::with_profile_and_safe_paths(true, &dot_profile, &[safe_root.path()]).await;
    assert_eq!(raw(rig.port, "GET", "/ui/", &[], None).await.status, 404);
    rig.stop.cancel();
    rig.served.await.unwrap();

    // 10. Invalid external-ui-name (slash/traversal/dot/abs) -> 404 on /ui/ and /ui/metacubexd/
    for bad_name in ["a/b", "a\\b", "..", ".", "/abs"] {
        let bad_profile = format!(
            "{PROFILE}external-ui: {}\nexternal-ui-name: {}\n",
            yaml_path(&safe_ui),
            yaml_string(bad_name)
        );
        let rig = Rig::with_profile_and_safe_paths(true, &bad_profile, &[safe_root.path()]).await;
        assert_eq!(
            raw(rig.port, "GET", "/ui/", &[], None).await.status,
            404,
            "bad external-ui-name {bad_name} must 404 on /ui/"
        );
        assert_eq!(
            raw(rig.port, "GET", "/ui/metacubexd/", &[], None)
                .await
                .status,
            404,
            "bad external-ui-name {bad_name} must 404 on /ui/metacubexd/"
        );
        rig.stop.cancel();
        rig.served.await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v5_external_ui_redirect_normalizes_path_no_protocol_relative() {
    let safe_root = tempfile::tempdir().unwrap();
    let safe_ui = safe_root.path().join("ui");
    let mcxd = safe_ui.join("metacubexd");
    let yacd_assets = safe_ui.join("yacd").join("assets");
    let spaced_dir = safe_ui.join("my dir");
    std::fs::create_dir_all(&mcxd).unwrap();
    std::fs::create_dir_all(&yacd_assets).unwrap();
    std::fs::create_dir_all(&spaced_dir).unwrap();
    std::fs::write(mcxd.join("index.html"), "<html>metacubexd</html>").unwrap();
    std::fs::write(yacd_assets.join("index.html"), "<html>assets</html>").unwrap();
    std::fs::write(spaced_dir.join("index.html"), "<html>spaced</html>").unwrap();

    let profile = format!(
        "{PROFILE}external-ui: {}\nexternal-ui-name: metacubexd\n",
        yaml_path(&safe_ui)
    );
    let rig = Rig::with_profile_and_safe_paths(true, &profile, &[safe_root.path()]).await;

    // P2-1 regression: leading // must never produce protocol-relative Location: //ui/...
    let r_double = rig.call("GET", "//ui/metacubexd", None).await;
    assert_eq!(r_double.status, 301, "head: {}", r_double.head);
    assert!(
        r_double.head.contains("location: /ui/metacubexd/\r\n"),
        "expected normalized location /ui/metacubexd/, got head: {}",
        r_double.head
    );
    assert!(
        !r_double.head.contains("location: //"),
        "must never emit protocol-relative Location: {}",
        r_double.head
    );

    let r_double_q = rig
        .call("GET", "//ui/metacubexd?hostname=127.0.0.1&port=9090", None)
        .await;
    assert_eq!(r_double_q.status, 301, "head: {}", r_double_q.head);
    assert!(
        r_double_q
            .head
            .contains("location: /ui/metacubexd/?hostname=127.0.0.1&port=9090\r\n"),
        "head: {}",
        r_double_q.head
    );

    let r_multi = rig.call("GET", "///ui///yacd///assets?k=v", None).await;
    assert_eq!(r_multi.status, 301, "head: {}", r_multi.head);
    assert!(
        r_multi.head.contains("location: /ui/yacd/assets/?k=v\r\n"),
        "head: {}",
        r_multi.head
    );

    let r_bare_double = rig.call("GET", "//ui?x=1", None).await;
    assert_eq!(r_bare_double.status, 301, "head: {}", r_bare_double.head);
    assert!(
        r_bare_double.head.contains("location: /ui/?x=1\r\n"),
        "head: {}",
        r_bare_double.head
    );

    let r_spaced = rig.call("GET", "//ui/my%20dir", None).await;
    assert_eq!(r_spaced.status, 301, "head: {}", r_spaced.head);
    assert!(
        r_spaced.head.contains("location: /ui/my%20dir/\r\n"),
        "head: {}",
        r_spaced.head
    );

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v7_logs_ws_under_silent_empty_level_structured_and_live_patch() {
    let rig = Rig::with_profile(true, &format!("log-level: silent\n{PROFILE}")).await;
    let _logging = tracing::subscriber::set_default(tracing_subscriber::registry().with(
        LogBridge::new(rig.bus.gate().clone(), rig.bus.clone(), false),
    ));

    // Invalid ?level=bogus returns 400.
    let bogus = rig.call("GET", "/logs?level=bogus", None).await;
    assert_eq!(bogus.status, 400);

    // 1. WebSocket with ?token=<sec>&level=info under log-level: silent receives INFO frames.
    let ws_info_url = format!(
        "ws://127.0.0.1:{}/logs?token={}&level=info",
        rig.port, rig.secret
    );
    let (mut ws_info, _) = tokio_tungstenite::connect_async(&ws_info_url)
        .await
        .expect("WS /logs?token=&level=info failed");

    // 2. WebSocket with empty ?level= defaults to info (NOT 400).
    let ws_empty_url = format!(
        "ws://127.0.0.1:{}/logs?token={}&level=",
        rig.port, rig.secret
    );
    let (mut ws_empty, _) = tokio_tungstenite::connect_async(&ws_empty_url)
        .await
        .expect("WS /logs?token=&level= failed");

    // 3. WebSocket with ?format=structured emits {time, level, message, fields}.
    let ws_struct_url = format!(
        "ws://127.0.0.1:{}/logs?token={}&level=info&format=structured",
        rig.port, rig.secret
    );
    let (mut ws_struct, _) = tokio_tungstenite::connect_async(&ws_struct_url)
        .await
        .expect("WS /logs?format=structured failed");

    timeout(PATIENCE, async {
        while rig.bus.topic_counts()[0] < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("three log subscribers did not attach");

    tracing::info!("[TCP] silent-phase-event");

    let f_info: Value = serde_json::from_str(
        timeout(PATIENCE, ws_info.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        f_info,
        json!({"type": "info", "payload": "[TCP] silent-phase-event"})
    );

    let f_empty: Value = serde_json::from_str(
        timeout(PATIENCE, ws_empty.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        f_empty,
        json!({"type": "info", "payload": "[TCP] silent-phase-event"})
    );

    let f_struct: Value = serde_json::from_str(
        timeout(PATIENCE, ws_struct.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(f_struct["level"], "info");
    assert_eq!(f_struct["message"], "[TCP] silent-phase-event");
    assert_eq!(f_struct["fields"], json!([]));
    assert_eq!(f_struct["time"].as_str().unwrap().len(), 8);

    // 4. PATCH /configs {"log-level": "info"} and back to "silent" keeps active WS intact.
    let patch_info = rig
        .call("PATCH", "/configs", Some(json!({"log-level": "info"})))
        .await;
    assert_eq!(patch_info.status, 204);
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["log-level"],
        "info"
    );

    tracing::info!("[TCP] after-patch-info");
    let f_after_info: Value = serde_json::from_str(
        timeout(PATIENCE, ws_info.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        f_after_info,
        json!({"type": "info", "payload": "[TCP] after-patch-info"})
    );

    let patch_silent = rig
        .call("PATCH", "/configs", Some(json!({"log-level": "silent"})))
        .await;
    assert_eq!(patch_silent.status, 204);
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["log-level"],
        "silent"
    );

    tracing::info!("[TCP] after-patch-silent");
    let f_after_silent: Value = serde_json::from_str(
        timeout(PATIENCE, ws_info.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .to_text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        f_after_silent,
        json!({"type": "info", "payload": "[TCP] after-patch-silent"})
    );

    drop((ws_info, ws_empty, ws_struct));
    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_flush_routes_and_geo_update_interval_validation() {
    let profile = "\
mixed-port: 0
geo-update-interval: 24
proxy-groups:
  - {name: AutoSmart, type: smart, proxies: [DIRECT, REJECT]}
rules:
  - MATCH,AutoSmart
";
    let rig = Rig::with_profile(true, profile).await;

    for path in [
        "/cache/fakeip/flush",
        "/cache/dns/flush",
        "/cache/smart/flush",
    ] {
        assert_eq!(
            raw(rig.port, "POST", path, &[], None).await.status,
            401,
            "unauth POST {path}"
        );
        assert_eq!(
            rig.call("GET", path, None).await.status,
            405,
            "GET {path} must be 405"
        );
        assert_eq!(
            rig.call("POST", path, None).await.status,
            204,
            "POST {path} must be 204"
        );
    }

    // PATCH /configs rejects 0, negative, and overflow geo-update-interval with 400.
    for bad in [json!(0), json!(-1), json!(i64::from(u32::MAX) + 1)] {
        let resp = rig
            .call(
                "PATCH",
                "/configs",
                Some(json!({ "geo-update-interval": bad })),
            )
            .await;
        assert_eq!(resp.status, 400, "bad={bad} body={}", resp.body);
        assert_eq!(
            rig.call("GET", "/configs", None).await.json()["geo-update-interval"],
            24
        );
    }

    let ok = rig
        .call(
            "PATCH",
            "/configs",
            Some(json!({ "geo-update-interval": 12 })),
        )
        .await;
    assert_eq!(ok.status, 204, "{}", ok.body);
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["geo-update-interval"],
        12
    );

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_configs_accepts_safe_paths_and_force_reloads_controller() {
    let safe_root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let safe_profile = safe_root.path().join("alt.yaml");
    let outside_profile = outside.path().join("escape.yaml");
    std::fs::write(&safe_profile, "mode: global\nrules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::write(&outside_profile, "mode: direct\nrules:\n  - MATCH,DIRECT\n").unwrap();

    let rig = Rig::with_profile_and_safe_paths(true, PROFILE, &[safe_root.path()]).await;
    let working_before = std::fs::read_to_string(rig._dir.path().join("config.yaml")).unwrap();

    // Path under SAFE_PATHS succeeds in-place without overwriting <home>/config.yaml.
    let ok = rig
        .call(
            "PUT",
            "/configs",
            Some(json!({ "path": safe_profile.to_string_lossy() })),
        )
        .await;
    assert_eq!(ok.status, 204, "{}", ok.body);
    assert_eq!(
        rig.call("GET", "/configs", None).await.json()["mode"],
        "global"
    );
    assert_eq!(
        std::fs::read_to_string(rig._dir.path().join("config.yaml")).unwrap(),
        working_before
    );

    // Path outside SAFE_PATHS is rejected with 400.
    let rejected = rig
        .call(
            "PUT",
            "/configs",
            Some(json!({ "path": outside_profile.to_string_lossy() })),
        )
        .await;
    assert_eq!(rejected.status, 400, "{}", rejected.body);

    // Symlink inside SAFE_PATHS pointing outside is rejected with 400.
    #[cfg(unix)]
    {
        let link = safe_root.path().join("link.yaml");
        std::os::unix::fs::symlink(&outside_profile, &link).unwrap();
        let sym = rig
            .call(
                "PUT",
                "/configs",
                Some(json!({ "path": link.to_string_lossy() })),
            )
            .await;
        assert_eq!(sym.status, 400, "{}", sym.body);
    }

    // Without ?force=true, PUT /configs does not rotate the controller secret.
    let no_force = rig
        .call(
            "PUT",
            "/configs",
            Some(json!({ "payload": with_controller(PROFILE, rig.port, "ignored-secret") })),
        )
        .await;
    assert_eq!(no_force.status, 204, "{}", no_force.body);
    assert_eq!(rig.call("GET", "/version", None).await.status, 200);

    // With ?force=true, PUT /configs rotates the controller secret.
    takes_the_new_secret(&rig, "forced-secret", async {
        let forced = rig
            .call(
                "PUT",
                "/configs?force=true",
                Some(json!({ "payload": with_controller(PROFILE, rig.port, "forced-secret") })),
            )
            .await;
        assert_eq!(forced.status, 204, "{}", forced.body);
    })
    .await;

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn patch_configs_tun_fields_round_trip_through_get_configs() {
    let rig = Rig::with_profile(true, PROFILE).await;
    let patch = rig
        .call(
            "PATCH",
            "/configs",
            Some(json!({
                "tun": {
                    "route-address": ["10.0.0.0/8"],
                    "route-exclude-address": ["192.168.0.0/16"],
                    "congestion-controller": "bbr",
                    "udp-timeout": 45,
                    "disable-icmp-forwarding": true,
                    "include-interface": ["eth0"],
                    "exclude-interface": ["docker0"],
                    "include-uid": [1000],
                    "exclude-uid": [0],
                    "exclude-src-port": [5353],
                    "exclude-dst-port": [123],
                }
            })),
        )
        .await;
    assert_eq!(patch.status, 204, "{}", patch.body);

    let got = rig.call("GET", "/configs", None).await;
    assert_eq!(got.status, 200);
    let tun = &got.json()["tun"];
    assert_eq!(tun["route-address"], json!(["10.0.0.0/8"]));
    assert_eq!(tun["route-exclude-address"], json!(["192.168.0.0/16"]));
    assert_eq!(tun["congestion-controller"], "bbr");
    assert_eq!(tun["udp-timeout"], 45);
    assert_eq!(tun["disable-icmp-forwarding"], true);
    assert_eq!(tun["include-interface"], json!(["eth0"]));
    assert_eq!(tun["exclude-interface"], json!(["docker0"]));
    assert_eq!(tun["include-uid"], json!([1000]));
    assert_eq!(tun["exclude-uid"], json!([0]));
    assert_eq!(tun["exclude-src-port"], json!([5353]));
    assert_eq!(tun["exclude-dst-port"], json!([123]));

    rig.stop.cancel();
    rig.served.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_and_restart_flush_responses_before_rebinding_controller() {
    let rig = Rig::with_profile(true, PROFILE).await;

    // Hold an idle keep-alive connection and a chunked stream open across the reload
    // to verify neither blocks rebinding past DRAIN_TIMEOUT.
    let mut keep_alive = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    keep_alive
        .write_all(
            format!(
                "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
                rig.secret
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut ka_buf = [0u8; 512];
    let n = timeout(PATIENCE, keep_alive.read(&mut ka_buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&ka_buf[..n])
            .unwrap()
            .contains("200 OK")
    );

    let mut traffic_stream = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    traffic_stream
        .write_all(
            format!(
                "GET /traffic HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {}\r\n\r\n",
                rig.secret
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut traffic_reader = BufReader::new(traffic_stream);
    let mut status_line = String::new();
    timeout(PATIENCE, traffic_reader.read_line(&mut status_line))
        .await
        .unwrap()
        .unwrap();
    assert!(status_line.contains("200 OK"), "{status_line}");

    // PUT /configs?force=true changing secret must flush 204 and rebind quickly.
    let started = Instant::now();
    let forced = rig
        .call(
            "PUT",
            "/configs?force=true",
            Some(json!({ "payload": with_controller(PROFILE, rig.port, "rotated-1") })),
        )
        .await;
    assert_eq!(forced.status, 204, "{}", forced.body);
    timeout(Duration::from_secs(1), async {
        while status(rig.port, "rotated-1").await != Some(200) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("new secret after PUT /configs?force=true did not come up within 1s");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "rebind took {:?}",
        started.elapsed()
    );
    assert_eq!(status(rig.port, rig.secret).await, Some(401));

    // POST /restart changing secret and port must flush 200 {"status":"ok"} and rebind quickly.
    let next_port = port_to_bind_later();
    std::fs::write(
        rig._dir.path().join("config.yaml"),
        with_controller(PROFILE, next_port, "rotated-2"),
    )
    .unwrap();
    let started = Instant::now();
    let restarted = raw(
        rig.port,
        "POST",
        "/restart",
        &[("Authorization", "Bearer rotated-1")],
        None,
    )
    .await;
    assert_eq!(restarted.status, 200, "{}", restarted.body);
    assert_eq!(restarted.json(), json!({ "status": "ok" }));
    timeout(Duration::from_secs(1), async {
        while status(next_port, "rotated-2").await != Some(200) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("new port/secret after POST /restart did not come up within 1s");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "restart rebind took {:?}",
        started.elapsed()
    );
    assert_eq!(status(next_port, "rotated-1").await, Some(401));

    rig.stop.cancel();
    rig.served.await.unwrap();
}

fn dns_wire_query(name: &str) -> Vec<u8> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).unwrap());
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unix_controller_and_doh_answer_without_the_secret() {
    use base64::Engine as _;
    let profile = format!(
        "{PROFILE}hosts:\n  a.test: 1.2.3.4\ndns:\n  enable: true\n  enhanced-mode: redir-host\n  nameserver: [127.0.0.1:1]\nexternal-controller-unix: ctl.sock\nexternal-doh-server: /dns-query\n"
    );
    let rig = Rig::with_profile(true, &profile).await;
    // The plain listener still wants the secret.
    assert_eq!(
        raw(rig.port, "GET", "/version", &[], None).await.status,
        401
    );

    // The Unix socket serves the same routes with no secret, as mihomo's does,
    // and is owner-only where mihomo chmods 0666.
    let socket_path = rig._dir.path().join("ctl.sock");
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
    stream
        .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("\"meta\":true"), "{text}");
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // DoH by GET and POST, no secret on either, answered from hosts.
    let query = dns_wire_query("a.test");
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&query);
    let mut stream = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    stream
        .write_all(
            format!(
                "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8_lossy(&bytes[..split]).to_ascii_lowercase();
    assert!(head.contains("200"), "{head}");
    assert!(head.contains("application/dns-message"), "{head}");
    let answer = &bytes[split..];
    assert_eq!(&answer[..2], &[0x12, 0x34]);
    assert_eq!(&answer[answer.len() - 4..], &[1, 2, 3, 4]);

    let mut stream = TcpStream::connect(("127.0.0.1", rig.port)).await.unwrap();
    let head = format!(
        "POST /dns-query HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
        query.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&query).await.unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(String::from_utf8_lossy(&bytes[..split]).contains("200"));
    assert_eq!(&bytes[bytes.len() - 4..], &[1, 2, 3, 4]);

    // A POST with the wrong content type is refused as mihomo refuses it.
    let reply = raw_text(
        rig.port,
        "POST",
        "/dns-query",
        &[("Content-Type", "text/plain")],
        "x",
    )
    .await;
    assert_eq!(reply.status, 500);
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tls_controller_serves_the_same_routes_over_https() {
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let indent = |pem: &str| {
        pem.lines()
            .map(|line| format!("    {line}\n"))
            .collect::<String>()
    };
    let tls_port = port_to_bind_later();
    let profile = format!(
        "{PROFILE}external-controller-tls: 127.0.0.1:{tls_port}\ntls:\n  certificate: |\n{}  private-key: |\n{}",
        indent(&made.cert.pem()),
        indent(&made.signing_key.serialize_pem())
    );
    let rig = Rig::with_profile(true, &profile).await;
    rig.wait_open(tls_port).await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(made.cert.der().clone()).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(rustls::DEFAULT_VERSIONS)
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let stream = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), stream)
        .await
        .unwrap();
    // No secret over HTTPS is refused, with it the routes answer.
    stream
        .write_all(b"GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&bytes).starts_with("HTTP/1.1 401"),
        "{}",
        String::from_utf8_lossy(&bytes)
    );

    let stream = TcpStream::connect(("127.0.0.1", tls_port)).await.unwrap();
    let mut stream = connector
        .connect("localhost".try_into().unwrap(), stream)
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer {}\r\n\r\n",
                rig.secret
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut bytes = Vec::new();
    timeout(PATIENCE, stream.read_to_end(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("\"meta\":true"), "{text}");
    rig.control.shutdown().await;
}
