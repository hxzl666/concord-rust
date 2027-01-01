use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use concord_common::Origin;
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::types::*;
use concord_test_support::port_to_bind_later;

use super::{Control, ControlOptions, Reload};
use crate::bus::EventBus;

fn embedded() -> Arc<Control> {
    control_with(ControlOptions::default())
}

fn control_with(options: ControlOptions) -> Arc<Control> {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    Control::new(engine, bus, options)
}

async fn init(control: &Control, home: &Path) {
    control
        .core_init(CoreInitParams {
            home: home.to_str().unwrap().to_string(),
            sdk_int: None,
        })
        .await
        .unwrap();
}

/// A config the engine takes and then fails on: the merged profile cannot be saved over a
/// directory.
fn unsavable(home: &Path) -> ConfigApplyParams {
    let profile = home.join("profile.yaml");
    std::fs::write(&profile, "rules:\n  - MATCH,DIRECT\n").unwrap();
    let _ = std::fs::remove_file(home.join("config.yaml"));
    std::fs::create_dir(home.join("config.yaml")).unwrap();
    ConfigApplyParams {
        profile: Some(ProfileRef {
            path: profile.to_str().unwrap().to_string(),
        }),
        ..ConfigApplyParams::default()
    }
}

fn shown(control: &Control) -> (EngineState, Option<String>) {
    let status = control.status.borrow().clone();
    (status.state, status.kind)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_config_the_engine_commits_clears_the_failure() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    control
        .config_apply_as(Origin::Host, unsavable(home.path()))
        .await
        .expect_err("the merged profile cannot be saved over a directory");
    assert_eq!(shown(&control).0, EngineState::Failed);

    std::fs::remove_dir(home.path().join("config.yaml")).unwrap();
    std::fs::write(
        home.path().join("config.yaml"),
        "rules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    control
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();
    assert_eq!(
        shown(&control),
        (EngineState::Configured, None),
        "a config the engine committed left the failure shown"
    );
    control.shutdown().await;
}

/// No home a test can pass fails to open, so the failure is published by hand after an init
/// that reopened the lifetime.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_init_of_a_closed_core_shows_failed() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    control.shutdown().await;
    let before = control.engine.life_ticket().ok();
    assert_eq!(before, None);
    init(&control, home.path()).await;

    let error = concord_proto::ApiError::conflict("created", "the home is not owned");
    control.publish_init(before, Some(&error));
    control.refresh_state();
    assert_eq!(shown(&control).0, EngineState::Failed);
    control.publish_init(before, None);
    control.refresh_state();
    assert_ne!(
        shown(&control).0,
        EngineState::Failed,
        "an init that succeeded left the other's failure shown"
    );
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_the_engine_refuses_leaves_the_log_level() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    std::fs::write(
        home.path().join("config.yaml"),
        "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    control
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();
    let level = control.bus.gate().level();

    control
        .config_patch(ConfigPatchParams {
            log_level: Some(LogLevel::Debug),
            allow_lan: Some(true),
            lan_allowed_ips: Some(vec!["not-a-prefix".into()]),
            ..ConfigPatchParams::default()
        })
        .await
        .expect_err("the LAN list does not parse");
    assert_eq!(control.bus.gate().level(), level);
    assert!(
        !control.engine.general().await.unwrap().allow_lan,
        "the valid half of a refused patch took effect"
    );

    control
        .config_patch(ConfigPatchParams {
            log_level: Some(LogLevel::Debug),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    assert_eq!(control.bus.gate().level(), concord_common::LogLevel::Debug);
    control.shutdown().await;
}

/// Asks the DNS listener for one name, which takes an address of the fake-IP pool.
#[expect(clippy::disallowed_methods, reason = "a client outside the core")]
fn ask_one_name(dns: u16) {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let query = b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
    socket.send_to(query, ("127.0.0.1", dns)).unwrap();
    socket
        .recv(&mut [0; 512])
        .expect("the DNS listener did not answer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_publishes_its_new_secret_before_the_old_fake_ip_saver_writes() {
    let home = tempfile::tempdir().unwrap();
    let dns = port_to_bind_later();
    let profile = |secret: &str, level: &str| {
        format!(
            "secret: {secret}\nlog-level: {level}\nprofile:\n  store-fake-ip: true\n\
             dns:\n  enable: true\n  listen: 127.0.0.1:{dns}\n  enhanced-mode: fake-ip\n  \
             fake-ip-range: 198.18.0.1/16\n  nameserver: ['127.0.0.1:1']\n"
        )
    };
    let config = home.path().join("config.yaml");
    std::fs::write(&config, profile("old", "info")).unwrap();
    let control = control_with(ControlOptions {
        profile_controller: true,
        ..ControlOptions::default()
    });
    init(&control, home.path()).await;
    control
        .reload_profile_as(Origin::Host, Reload::Started)
        .await
        .unwrap();
    control.engine_start(Empty {}).await.unwrap();
    ask_one_name(dns);
    let cache = home.path().join("fake-ip.cache");
    assert!(
        !cache.exists(),
        "the saver wrote before it was told to stop"
    );

    std::fs::write(&config, profile("new", "debug")).unwrap();
    let settings = control.external_controller();
    // Publishing the next settings waits for this borrow, and the commit waits with it.
    let held = settings.borrow();
    let reloading = tokio::spawn({
        let control = control.clone();
        async move {
            control
                .reload_profile_as(Origin::Host, Reload::Started)
                .await
        }
    });
    // `settle` sets the log level just before it publishes. The poll leaves the runtime's
    // timers alone, which the worker blocked on the borrow may leave unfired.
    let deadline = Instant::now() + Duration::from_secs(30);
    while control.bus.gate().level() != concord_common::LogLevel::Debug {
        assert!(Instant::now() < deadline, "the reload never settled");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        !cache.exists(),
        "the old saver wrote before the new secret was published"
    );
    drop(held);
    reloading.await.unwrap().unwrap();
    assert_eq!(settings.borrow().secret, "new");
    assert!(cache.exists(), "the old saver never wrote");
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_controller_overrides_and_inline_profile_survive_reload() {
    use super::ControllerOverrides;

    let home = tempfile::tempdir().unwrap();
    let sentinel_path = home.path().join("config.yaml");
    let sentinel = "# sentinel config must not be overwritten\n";
    std::fs::write(&sentinel_path, sentinel).unwrap();

    let control = control_with(ControlOptions {
        profile_controller: true,
        ..ControlOptions::default()
    });
    init(&control, home.path()).await;
    control.set_cli_controller_overrides(ControllerOverrides {
        address: Some("127.0.0.1:19991".into()),
        secret: Some("cli-secret".into()),
        external_ui: Some("cli-ui".into()),
        ..ControllerOverrides::default()
    });
    control
        .load_started_profile(
            Origin::Host,
            super::StartedProfile::Inline(
                b"mixed-port: 0\nexternal-controller: 127.0.0.1:18888\nsecret: yaml-secret\nexternal-ui: yaml-ui\nrules:\n  - MATCH,DIRECT\n"
                    .to_vec(),
            ),
        )
        .await
        .unwrap();
    let settings = control.external_controller();
    assert_eq!(settings.borrow().address, "127.0.0.1:19991");
    assert_eq!(settings.borrow().secret, "cli-secret");
    assert_eq!(settings.borrow().external_ui, "cli-ui");
    assert_eq!(std::fs::read_to_string(&sentinel_path).unwrap(), sentinel);

    // Reloading via Reload::Started (SIGHUP / POST /restart / PUT /configs {}) re-applies
    // inline bytes and preserves CLI controller overrides without touching config.yaml.
    control
        .reload_profile_as(Origin::Controller, Reload::Started)
        .await
        .unwrap();
    assert_eq!(settings.borrow().address, "127.0.0.1:19991");
    assert_eq!(settings.borrow().secret, "cli-secret");
    assert_eq!(settings.borrow().external_ui, "cli-ui");
    assert_eq!(std::fs::read_to_string(&sentinel_path).unwrap(), sentinel);

    // A payload replaces the working profile and becomes what a later reload
    // reads: it does not roll back to the inline bytes it superseded.
    let payload = "mixed-port: 0\nexternal-controller: 127.0.0.1:18888\nsecret: payload-secret\nexternal-ui: payload-ui\nrules:\n  - MATCH,DIRECT\n";
    control
        .reload_profile_as(Origin::Controller, Reload::Text(payload.to_string()))
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&sentinel_path).unwrap(), payload);
    control.set_cli_controller_overrides(ControllerOverrides::default());
    control
        .reload_profile_as(Origin::Controller, Reload::Started)
        .await
        .unwrap();
    assert_eq!(settings.borrow().address, "127.0.0.1:18888");
    assert_eq!(settings.borrow().secret, "payload-secret");
    assert_eq!(settings.borrow().external_ui, "payload-ui");
    assert_eq!(std::fs::read_to_string(&sentinel_path).unwrap(), payload);

    // Embedded host mode (profile_controller = false) ignores CLI overrides completely.
    let embedded_home = tempfile::tempdir().unwrap();
    std::fs::write(
        embedded_home.path().join("config.yaml"),
        "mixed-port: 0\nexternal-controller: 127.0.0.1:18889\nsecret: yaml-s\n",
    )
    .unwrap();
    let embedded_ctrl = embedded();
    init(&embedded_ctrl, embedded_home.path()).await;
    embedded_ctrl.set_cli_controller_overrides(ControllerOverrides {
        address: Some("127.0.0.1:19992".into()),
        secret: Some("should-not-apply".into()),
        external_ui: Some("should-not-apply".into()),
        ..ControllerOverrides::default()
    });
    embedded_ctrl
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();
    assert_eq!(embedded_ctrl.external_controller().borrow().address, "");
    assert_eq!(embedded_ctrl.external_controller().borrow().secret, "");

    control.shutdown().await;
    embedded_ctrl.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_patch_rejects_non_positive_and_overflow_geo_update_interval() {
    let home = tempfile::tempdir().unwrap();
    std::fs::write(
        home.path().join("config.yaml"),
        "mixed-port: 0\ngeo-update-interval: 24\nrules:\n  - MATCH,DIRECT\n",
    )
    .unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    control
        .config_apply_as(Origin::Host, ConfigApplyParams::default())
        .await
        .unwrap();

    for bad in [0, -1, -10, i64::from(u32::MAX) + 1] {
        let err = control
            .config_patch(ConfigPatchParams {
                geo_update_interval: Some(bad),
                ..ConfigPatchParams::default()
            })
            .await
            .unwrap_err();
        assert_eq!(err.data.kind(), "invalid_params", "bad={bad} err={err:?}");
        assert_eq!(
            control
                .config_general(Empty {})
                .await
                .unwrap()
                .geo_update_interval,
            24
        );
    }

    control
        .config_patch(ConfigPatchParams {
            geo_update_interval: Some(6),
            ..ConfigPatchParams::default()
        })
        .await
        .unwrap();
    assert_eq!(
        control
            .config_general(Empty {})
            .await
            .unwrap()
            .geo_update_interval,
        6
    );
    control.shutdown().await;
}
