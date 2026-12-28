//! `concord run`: the core on its own, driven through the same calls an embedding app makes
//! over the control connection (`config.validate`, `core.init`, `config.apply`, `engine.start`).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use concord_api::{
    Control, ControlService, ControllerOverrides, Delivery, EventStream, StartedProfile,
};
use concord_proto::ApiError;
use concord_proto::types::{CoreInitParams, Empty, LogEntry, LogLevel, LogWatchParams};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::cli::{self, ProfileInput};

const CONFIG_FILE: &str = "config.yaml";

#[derive(Debug, PartialEq)]
pub struct Options {
    pub profile: ProfileInput,
    pub home: PathBuf,
    pub age_secret_key: Option<String>,
    pub controller_overrides: ControllerOverrides,
    pub geodata_mode: bool,
    pub memory_watchdog: Option<bool>,
    pub memory_limit: Option<u64>,
    pub memory_safety_margin: Option<u64>,
    pub memory_report_only: Option<bool>,
}

pub async fn run(control: Arc<Control>, options: Options) -> ExitCode {
    let controller_stop = CancellationToken::new();
    let controller = tokio::spawn(concord_controller::serve(
        Arc::clone(&control),
        controller_stop.clone(),
    ));
    let terminated = super::termination();
    tokio::pin!(terminated);
    let mut hangup = Hangup::new();
    // `start` can be dropped at any await: what it has begun to put in force finishes on the engine's own task,
    // which `shut_down` waits for before undoing it.
    let started = tokio::select! {
        // `termination` installs its handlers when first polled, which has to be before `start` sets anything up.
        biased;
        () = &mut terminated => None,
        () = hangup.recv() => Some(Err("SIGHUP before the core had started".to_owned())),
        started = start(&control, &options) => Some(started),
    };
    let code = match started {
        None => ExitCode::SUCCESS,
        Some(Ok(home)) => {
            tracing::info!("started");
            serve(&control, &options, &home, terminated, hangup).await;
            ExitCode::SUCCESS
        }
        Some(Err(message)) => {
            eprintln!(
                "{}",
                format_log_line(now_millis(), LogLevel::Error, &message)
            );
            ExitCode::FAILURE
        }
    };
    controller_stop.cancel();
    let _ = controller.await;
    super::shut_down(&control).await;
    code
}

async fn start(control: &Arc<Control>, options: &Options) -> Result<PathBuf, String> {
    if let Some(ref key) = options.age_secret_key {
        concord_engine::ops::verify_age_secret_key(key).map_err(|err| err.to_string())?;
    }
    if let ProfileInput::InlineBase64(ref raw) = options.profile {
        cli::decode_base64_config(raw).map_err(|err| format!("<inline>: {err}"))?;
    }
    let home = std::path::absolute(&options.home)
        .map_err(|err| format!("{}: {err}", options.home.display()))?;
    std::fs::create_dir_all(&home).map_err(|err| format!("{}: {err}", home.display()))?;
    control.bus().gate().silence();
    let logs = watch_logs(control).await.map_err(|err| err.to_string())?;
    tokio::spawn(print_logs(Arc::clone(control), logs));
    control
        .core_init(CoreInitParams {
            home: home.to_string_lossy().into_owned(),
            sdk_int: None,
        })
        .await
        .map_err(|err| err.to_string())?;
    control.set_cli_controller_overrides(options.controller_overrides.clone());
    control.set_cli_age_secret_key(options.age_secret_key.clone());
    control.set_cli_watchdog_options(concord_proto::types::Options {
        memory_watchdog: options.memory_watchdog,
        memory_limit: options.memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
        ..Default::default()
    });
    load(control, options, &home).await?;
    if options.geodata_mode {
        tracing::warn!(
            "{}: {}",
            cli::WARN_GEODATA_MODE.flag,
            cli::WARN_GEODATA_MODE.message
        );
    }
    control
        .engine_start(Empty {})
        .await
        .map_err(|err| err.to_string())?;
    Ok(home)
}

/// Applies the profile `-f` or `-config` names, or the working copy itself, without overwriting
/// `<home>/config.yaml`. A bad edit followed by SIGHUP leaves the running config and the working
/// copy alone.
async fn load(control: &Control, options: &Options, home: &Path) -> Result<(), String> {
    let (label, started) = match &options.profile {
        ProfileInput::File(config) => {
            let source = std::path::absolute(config)
                .map_err(|err| format!("{}: {err}", config.display()))?;
            (source.display().to_string(), StartedProfile::File(source))
        }
        ProfileInput::InlineBase64(raw) => {
            let bytes = cli::decode_base64_config(raw).map_err(|err| format!("<inline>: {err}"))?;
            ("<inline>".to_owned(), StartedProfile::Inline(bytes))
        }
        ProfileInput::DefaultHomeConfig => (
            home.join(CONFIG_FILE).display().to_string(),
            StartedProfile::Working,
        ),
    };
    let applied = control
        .load_started_profile(concord_api::Origin::Host, started)
        .await
        .map_err(|err| format!("{label}: {err}"))?;
    for warning in applied.warnings {
        if warning.level == "warning" {
            tracing::warn!("{}: {}", warning.path, warning.message);
        } else {
            tracing::info!("{}: {}", warning.path, warning.message);
        }
    }
    Ok(())
}

async fn serve(
    control: &Control,
    options: &Options,
    home: &Path,
    mut terminated: Pin<&mut impl Future<Output = ()>>,
    mut hangup: Hangup,
) {
    loop {
        tokio::select! {
            () = &mut terminated => return,
            () = hangup.recv() => {}
        }
        let reloaded = tokio::select! {
            () = &mut terminated => return,
            reloaded = load(control, options, home) => reloaded,
        };
        match reloaded {
            Ok(()) => tracing::info!("reloaded the config"),
            Err(message) => tracing::error!("reload: {message}"),
        }
    }
}

/// Leaves the level to the log gate, which `config.apply` sets from the profile's `log-level`.
async fn watch_logs(control: &Control) -> Result<EventStream<LogEntry>, ApiError> {
    let subscription = control
        .log_watch(LogWatchParams {
            level: Some(LogLevel::Debug),
            ..Default::default()
        })
        .await?;
    Ok(subscription.events)
}

async fn print_logs(control: Arc<Control>, mut events: EventStream<LogEntry>) {
    while let Some(delivery) = events.next().await {
        match delivery {
            Delivery::Event { data, .. } => {
                println!("{}", format_log_line(data.time, data.level, &data.text));
            }
            Delivery::Resync => match watch_logs(&control).await {
                Ok(fresh) => events = fresh,
                Err(_) => return,
            },
        }
    }
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn format_log_line(millis: i64, level: LogLevel, text: &str) -> String {
    let secs = millis.div_euclid(1000);
    let offset_secs = concord_platform::local_utc_offset(secs);
    let offset = time::UtcOffset::from_whole_seconds(offset_secs).unwrap_or(time::UtcOffset::UTC);
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .to_offset(offset);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} [{}] {}",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        label(level),
        text
    )
}

fn label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warning => "WARNING",
        LogLevel::Error | LogLevel::Silent => "ERROR",
    }
}

#[cfg(unix)]
struct Hangup(Option<tokio::signal::unix::Signal>);

#[cfg(unix)]
impl Hangup {
    fn new() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        Hangup(signal(SignalKind::hangup()).ok())
    }

    async fn recv(&mut self) {
        if let Some(signal) = &mut self.0
            && signal.recv().await.is_some()
        {
            return;
        }
        std::future::pending().await
    }
}

#[cfg(windows)]
struct Hangup;

#[cfg(windows)]
impl Hangup {
    fn new() -> Self {
        Hangup
    }

    async fn recv(&mut self) {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Action, CliResult, EnvDefaults, parse_cli};

    fn parse_args(args: &[&str]) -> CliResult<Action> {
        let env = EnvDefaults {
            user_home: Some(PathBuf::from("/tmp")),
            ..Default::default()
        };
        parse_cli(args.iter().map(|arg| (*arg).to_owned()), &env)
    }

    #[test]
    fn config_and_directory_are_read_in_either_spelling() {
        let expected = Action::Run(Options {
            profile: ProfileInput::File(PathBuf::from("a.yaml")),
            home: PathBuf::from("home"),
            age_secret_key: None,
            controller_overrides: ControllerOverrides::default(),
            geodata_mode: false,
            memory_watchdog: None,
            memory_limit: None,
            memory_safety_margin: None,
            memory_report_only: None,
        });
        assert_eq!(parse_args(&["-c", "a.yaml", "-d", "home"]), Ok(expected));
        let expected = Action::Run(Options {
            profile: ProfileInput::File(PathBuf::from("a.yaml")),
            home: PathBuf::from("home"),
            age_secret_key: None,
            controller_overrides: ControllerOverrides::default(),
            geodata_mode: false,
            memory_watchdog: Some(true),
            memory_limit: Some(104_857_600),
            memory_safety_margin: Some(5_242_880),
            memory_report_only: Some(true),
        });
        assert_eq!(
            parse_args(&[
                "--directory",
                "home",
                "--config",
                "a.yaml",
                "--memory-watchdog",
                "--memory-limit",
                "104857600",
                "--memory-safety-margin",
                "5242880",
                "--memory-report-only",
            ]),
            Ok(expected)
        );
        let Ok(Action::Run(options)) = parse_args(&["-d", "home", "-f", "a.yaml"]) else {
            panic!("-f is -c")
        };
        assert_eq!(options.profile, ProfileInput::File(PathBuf::from("a.yaml")));
    }

    async fn standalone_control(home: &Path) -> Arc<Control> {
        let bus = concord_api::EventBus::new();
        let engine = concord_engine::Engine::new(concord_engine::EngineConfig {
            sink: bus.clone(),
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::new()),
        });
        let control = Control::new(
            engine,
            bus,
            concord_api::ControlOptions {
                privileged: false,
                capabilities: Vec::new(),
                build: "test".to_owned(),
                profile_controller: true,
            },
        );
        control
            .core_init(CoreInitParams {
                home: home.to_string_lossy().into_owned(),
                sdk_int: None,
            })
            .await
            .unwrap();
        control
    }

    #[tokio::test]
    async fn a_profile_refused_on_load_changes_neither_the_working_file_nor_the_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        let working = dir.path().join(CONFIG_FILE);
        let good = "mixed-port: 0\nlog-level: warning\n";
        let bad = "mixed-port: 0\nlog-level: debug\nproxy-providers:\n  \
                   p: {type: file, path: p.yaml, payload: [{name: n, type: direct}]}\n\
                   proxy-groups:\n  - {name: p, type: select, proxies: [DIRECT]}\n";
        let sentinel = "# sentinel working config\n";
        std::fs::write(&config, good).unwrap();
        std::fs::write(&working, sentinel).unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            profile: ProfileInput::File(config.clone()),
            home: dir.path().to_path_buf(),
            age_secret_key: None,
            controller_overrides: ControllerOverrides::default(),
            geodata_mode: false,
            memory_watchdog: None,
            memory_limit: None,
            memory_safety_margin: None,
            memory_report_only: None,
        };
        load(&control, &options, dir.path()).await.unwrap();
        let level = control
            .engine()
            .general()
            .await
            .map(|general| general.log_level);
        assert!(level.is_some());

        let put = control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(bad.into()),
            )
            .await
            .unwrap_err();
        assert!(put.message.contains("duplicate provider name"), "{put:?}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), sentinel);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        std::fs::write(&config, bad).unwrap();
        let sighup = load(&control, &options, dir.path()).await.unwrap_err();
        assert!(sighup.contains("duplicate provider name"), "{sighup}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), sentinel);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        control.shutdown().await;
    }

    #[tokio::test]
    async fn cli_watchdog_options_survive_sighup_and_controller_reload() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        std::fs::write(&config, "mixed-port: 0\n").unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            profile: ProfileInput::File(config.clone()),
            home: dir.path().to_path_buf(),
            age_secret_key: None,
            controller_overrides: ControllerOverrides::default(),
            geodata_mode: false,
            memory_watchdog: Some(true),
            memory_limit: Some(256 << 20),
            memory_safety_margin: Some(16 << 20),
            memory_report_only: Some(true),
        };
        control.set_cli_watchdog_options(concord_proto::types::Options {
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
            ..Default::default()
        });
        load(&control, &options, dir.path()).await.unwrap();
        control.engine_start(Empty {}).await.unwrap();

        let cli_want = concord_engine::WatchdogConfig {
            enabled: true,
            memory_limit: 256 << 20,
            safety_margin: 16 << 20,
            report_only: true,
        };
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        // Host patch overrides startup CLI (`host > CLI > YAML`).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(128 << 20),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let host_want = concord_engine::WatchdogConfig {
            memory_limit: 128 << 20,
            ..cli_want
        };
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Controller reload preserves both host patch and startup CLI.
        control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(
                    "mixed-port: 0\nlog-level: info\nmemory-limit: 536870912\n".into(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // SIGHUP reloads YAML while preserving both host patch and startup CLI.
        std::fs::write(
            &config,
            "mixed-port: 0\nlog-level: warning\nmemory-limit: 536870912\n",
        )
        .unwrap();
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Host patch `0` clears the host override and falls back to startup CLI (not YAML).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        control.shutdown().await;
    }

    #[test]
    fn help_wins_and_unknown_or_dangling_arguments_are_refused() {
        assert_eq!(parse_args(&["-c", "a.yaml", "-h"]), Ok(Action::Help));
        assert!(parse_args(&["-x"]).is_err());
        assert!(parse_args(&["-d", "home", "-c"]).is_err());
    }

    #[test]
    fn v4_format_log_line_matches_mihomo_timestamped_style() {
        let line = format_log_line(
            1_700_000_000_000,
            LogLevel::Info,
            "[TCP] 127.0.0.1:1234 --> example.com:443 match MATCH using DIRECT",
        );
        // Must match: YYYY-MM-DD HH:MM:SS [INFO] [TCP] ...
        let parts: Vec<&str> = line.splitn(4, ' ').collect();
        assert_eq!(parts.len(), 4, "unexpected format: {line}");
        assert_eq!(parts[0].len(), 10, "date part: {}", parts[0]);
        assert_eq!(parts[1].len(), 8, "time part: {}", parts[1]);
        assert_eq!(parts[2], "[INFO]");
        assert_eq!(
            parts[3],
            "[TCP] 127.0.0.1:1234 --> example.com:443 match MATCH using DIRECT"
        );
    }
}
