#![cfg(unix)]

//! A request belongs to the lifetime of the engine it began in: a shutdown and an init that
//! come between its first step and its commit leave the next lifetime alone.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{
    Control, ControlOptions, ControlService, EventBus, Origin, Reload, StartedProfile,
};
use concord_engine::{Engine, EngineConfig};
use concord_platform::NativePlatform;
use concord_proto::ErrorData;
use concord_proto::types::*;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(20);

fn standalone() -> (Arc<Control>, Arc<Engine>) {
    let bus = EventBus::new();
    let engine = Engine::new(EngineConfig {
        sink: bus.clone(),
        android: false,
        platform: Arc::new(NativePlatform::new()),
    });
    engine.set_profile_controller(true);
    let control = Control::new(
        engine.clone(),
        bus,
        ControlOptions {
            profile_controller: true,
            ..ControlOptions::default()
        },
    );
    (control, engine)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_read_its_profile_before_a_restart_is_refused_in_the_next_home() {
    let (a, b, outside) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (control, engine) = standalone();
    init(&control, a.path()).await;
    let fifo = outside.path().join("profile.yaml");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let reload = tokio::spawn({
        let control = control.clone();
        let fifo = fifo.clone();
        async move {
            control
                .load_started_profile(Origin::Controller, StartedProfile::File(fifo))
                .await
        }
    });
    // Opening the write end returns once the reload has opened the read end, so the reload
    // has its ticket and is inside the read of its profile.
    let mut writer = tokio::task::spawn_blocking({
        let fifo = fifo.clone();
        move || std::fs::OpenOptions::new().write(true).open(fifo).unwrap()
    })
    .await
    .unwrap();

    control.shutdown().await;
    init(&control, b.path()).await;
    writer.write_all(b"rules:\n  - MATCH,DIRECT\n").unwrap();
    drop(writer);

    let error = timeout(PATIENCE, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error.data, ErrorData::Conflict { state: Some(state) } if state == "shutting_down"),
        "{error:?}"
    );
    assert!(
        !b.path().join("config.yaml").exists(),
        "the profile read in the last lifetime was written into the next home"
    );
    assert!(
        !a.path().join("config.yaml").exists(),
        "the profile read in the last lifetime was written before its lifetime was checked"
    );
    assert!(
        engine.general().await.is_none(),
        "the profile read in the last lifetime was applied in the next"
    );
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_started_profile_read_before_the_home_switched_is_refused() {
    let (a, b, outside) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (control, _engine) = standalone();
    init(&control, a.path()).await;
    let fifo = outside.path().join("profile.yaml");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let reload = tokio::spawn({
        let control = control.clone();
        let fifo = fifo.clone();
        async move {
            control
                .load_started_profile(Origin::Controller, StartedProfile::File(fifo))
                .await
        }
    });
    let mut writer = tokio::task::spawn_blocking({
        let fifo = fifo.clone();
        move || std::fs::OpenOptions::new().write(true).open(fifo).unwrap()
    })
    .await
    .unwrap();

    init(&control, b.path()).await;
    writer.write_all(b"rules:\n  - MATCH,DIRECT\n").unwrap();
    drop(writer);

    let error = timeout(PATIENCE, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error.message.contains("the home changed"), "{error:?}");
    assert!(!b.path().join("config.yaml").exists());
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_reload_from_the_last_lifetime_leaves_the_next_one_as_it_is() {
    let (a, b, outside) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (control, _engine) = standalone();
    init(&control, a.path()).await;
    let fifo = outside.path().join("profile.yaml");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let reload = tokio::spawn({
        let control = control.clone();
        let fifo = fifo.clone();
        async move {
            control
                .load_started_profile(Origin::Controller, StartedProfile::File(fifo))
                .await
        }
    });
    let mut writer = tokio::task::spawn_blocking({
        let fifo = fifo.clone();
        move || std::fs::OpenOptions::new().write(true).open(fifo).unwrap()
    })
    .await
    .unwrap();

    control.shutdown().await;
    init(&control, b.path()).await;
    std::fs::write(b.path().join("config.yaml"), "rules:\n  - MATCH,DIRECT\n").unwrap();
    control
        .config_apply(ConfigApplyParams::default())
        .await
        .unwrap();
    let profile = b.path().join("profile.yaml");
    std::fs::write(&profile, "rules:\n  - MATCH,DIRECT\n").unwrap();
    std::fs::remove_file(b.path().join("config.yaml")).unwrap();
    std::fs::create_dir(b.path().join("config.yaml")).unwrap();
    control
        .config_apply(ConfigApplyParams {
            profile: Some(ProfileRef {
                path: profile.to_str().unwrap().to_string(),
            }),
            ..ConfigApplyParams::default()
        })
        .await
        .expect_err("the merged profile cannot be saved over a directory");
    let failed = control
        .engine_state(EngineStateParams::default())
        .await
        .unwrap()
        .snapshot
        .unwrap();
    assert_eq!(failed.state, EngineState::Failed, "{failed:?}");
    let controller = control.external_controller().borrow().clone();
    writer.write_all(b"rules:\n  - MATCH,DIRECT\n").unwrap();
    drop(writer);

    let error = timeout(PATIENCE, reload)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error.data, ErrorData::Conflict { .. }),
        "{error:?}"
    );
    let status = control
        .engine_state(EngineStateParams::default())
        .await
        .unwrap()
        .snapshot
        .unwrap();
    assert_eq!(
        (status.state, status.kind),
        (EngineState::Failed, failed.kind),
        "the refusal of the last lifetime's reload replaced the next one's failure"
    );
    assert_eq!(*control.external_controller().borrow(), controller);
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_refuses_a_pipe_and_takes_a_file_of_any_size() {
    let home = tempfile::tempdir().unwrap();
    let (control, _) = standalone();
    init(&control, home.path()).await;
    let fifo = home.path().join("pipe.yaml");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let huge = home.path().join("huge.yaml");
    let mut text = vec![b'#'; usize::try_from(concord_proto::MAX_MESSAGE).unwrap()];
    text.extend_from_slice(b"\nrules:\n  - MATCH,DIRECT\n");
    std::fs::write(&huge, text).unwrap();
    let reload = |path: &Path| {
        control.reload_profile_as(
            Origin::Controller,
            Reload::Path(path.to_str().unwrap().to_string()),
        )
    };

    let refused = timeout(PATIENCE, reload(&fifo)).await;
    // Lets a read that is still waiting on the pipe end, so a failure does not hang.
    let _writer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&fifo);
    let error = refused
        .expect("the reload waited for a writer")
        .unwrap_err();
    assert_eq!(
        error.data,
        ErrorData::InvalidParams {
            path: Some("path".into())
        },
        "{error:?}"
    );
    assert!(error.message.contains("open "), "{error:?}");
    timeout(PATIENCE, reload(&huge)).await.unwrap().unwrap();
    let started =
        control.load_started_profile(Origin::Controller, StartedProfile::File(huge.clone()));
    timeout(PATIENCE, started).await.unwrap().unwrap();
    control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_queued_across_a_restart_is_refused_before_it_reads() {
    let (a, b, outside) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (control, _engine) = standalone();
    init(&control, a.path()).await;
    let fifo = outside.path().join("profile.yaml");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let first = tokio::spawn({
        let control = control.clone();
        let fifo = fifo.clone();
        async move {
            control
                .load_started_profile(Origin::Controller, StartedProfile::File(fifo))
                .await
        }
    });
    let mut writer = tokio::task::spawn_blocking({
        let fifo = fifo.clone();
        move || std::fs::OpenOptions::new().write(true).open(fifo).unwrap()
    })
    .await
    .unwrap();
    // Queued behind the first reload, which holds the reload lock in its read.
    let queued = tokio::spawn({
        let control = control.clone();
        async move {
            control
                .reload_profile_as(
                    Origin::Controller,
                    Reload::Text("rules:\n  - MATCH,DIRECT\n".to_string()),
                )
                .await
        }
    });
    timeout(PATIENCE, async {
        while control.reload_waiters() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    control.shutdown().await;
    init(&control, b.path()).await;
    writer.write_all(b"rules:\n  - MATCH,DIRECT\n").unwrap();
    drop(writer);

    let _ = timeout(PATIENCE, first).await.unwrap().unwrap();
    let error = timeout(PATIENCE, queued)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(&error.data, ErrorData::Conflict { state: Some(state) } if state == "shutting_down"),
        "{error:?}"
    );
    assert!(
        !b.path().join("config.yaml").exists(),
        "the queued reload wrote into the next home"
    );
    control.shutdown().await;
}
