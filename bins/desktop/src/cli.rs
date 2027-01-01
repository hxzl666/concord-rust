//! Unified Mihomo-compatible CLI parser and mode dispatcher for `concord`.
//!
//! Accepts Go `flag`-style flags (`-flag val`, `-flag=val`, `--flag val`, `--flag=val`) in any
//! order, preserves embedded host IPC mode (`concord <port|socket-path>`), 0-arg `"Arguments error"`,
//! and legacy Concord subcommand/flags (`run`, `-c`, `--config`, `--directory`, `--android`,
//! `--json`, `--memory-*`).

use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use concord_api::ControllerOverrides;

use crate::{check, standalone};

const BASE64_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

pub const USAGE: &str = "\
Usage: concord [run] [options]
       concord -t [options]
       concord -v | -h

Mihomo-compatible options:
  -d, --directory <dir>          Home directory for working config, geo data and caches
                                 [env: CLASH_HOME_DIR, default: ~/.config/concord]
  -f, -c, --config <file>        Clash profile YAML file to load or test
                                 [env: CLASH_CONFIG_FILE, default: <dir>/config.yaml]
  -config <base64>               Base64-encoded inline Clash profile (single-dash only)
                                 [env: CLASH_CONFIG_STRING]
  -age-secret-key <key>          Age secret key to decrypt an age-encrypted profile
  -ext-ctl <addr>                Override external-controller TCP listen address
                                 [env: CLASH_OVERRIDE_EXTERNAL_CONTROLLER]
  -ext-ui <dir>                  Override external-ui dashboard directory
                                 [env: CLASH_OVERRIDE_EXTERNAL_UI]
  -secret <secret>               Override external controller API secret
                                 [env: CLASH_OVERRIDE_SECRET]
  -ext-ctl-unix <path>           Override external-controller-unix socket path
                                 [env: CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX]
  -ext-ctl-tls <addr>            Override external-controller-tls listen address
                                 [env: CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS]
  -ext-ctl-routing-mark <mark>   Override external-controller-routing-mark (Linux SO_MARK)
                                 [env: CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK]
  -ext-ctl-pipe <name>           [unsupported] Named pipe controller (Windows only in mihomo)
                                 [env: CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE]
  -m                             [inert] Accepted with warning; native geo databases always used
  -t                             Test configuration file(s) and exit (0 = ok, 1 = failed)
  -v, --version                  Print Mihomo-compatible version string and exit
  -h, -help, --help              Print this help and exit

Legacy Concord options:
      --android                  (-t only) Check profile as the Android build loads it
      --json                     (-t only) Emit JSON instead of Mihomo-compatible text
      --memory-watchdog          Enable the process memory watchdog (Available mode)
      --memory-limit <bytes>     Enable the watchdog with a process memory limit in bytes
      --memory-safety-margin <b> Safety margin in bytes for the memory watchdog
      --memory-report-only       Log memory pressure without closing connections

Environment variables (CLI flags always take precedence):
  CLASH_HOME_DIR, CLASH_CONFIG_FILE, CLASH_CONFIG_STRING,
  CLASH_OVERRIDE_EXTERNAL_CONTROLLER, CLASH_OVERRIDE_EXTERNAL_UI,
  CLASH_OVERRIDE_SECRET, CLASH_OVERRIDE_EXTERNAL_CONTROLLER_{UNIX,TLS,PIPE,ROUTING_MARK},
  CONCORD_FAKE_VERSION

The source profile is read in place and not overwritten; SIGHUP re-reads it.
";

/// Environment variable defaults captured once so unit tests can inject deterministic values
/// without mutating process-global state.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvDefaults {
    pub home_dir: Option<String>,
    pub config_file: Option<String>,
    pub config_string: Option<String>,
    pub override_ext_ui: Option<String>,
    pub override_ext_ctl: Option<String>,
    pub override_secret: Option<String>,
    pub override_ext_ctl_unix: Option<String>,
    pub override_ext_ctl_tls: Option<String>,
    pub override_ext_ctl_pipe: Option<String>,
    pub override_ext_ctl_routing_mark: Option<String>,
    pub fake_version: Option<String>,
    pub user_home: Option<PathBuf>,
}

impl EnvDefaults {
    pub fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub fn from_lookup(mut get: impl FnMut(&str) -> Option<String>) -> Self {
        let non_empty = |val: Option<String>| val.filter(|s| !s.is_empty());
        let home_var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
        Self {
            home_dir: non_empty(get("CLASH_HOME_DIR")),
            config_file: non_empty(get("CLASH_CONFIG_FILE")),
            config_string: non_empty(get("CLASH_CONFIG_STRING")),
            override_ext_ui: non_empty(get("CLASH_OVERRIDE_EXTERNAL_UI")),
            override_ext_ctl: non_empty(get("CLASH_OVERRIDE_EXTERNAL_CONTROLLER")),
            override_secret: non_empty(get("CLASH_OVERRIDE_SECRET")),
            override_ext_ctl_unix: non_empty(get("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_UNIX")),
            override_ext_ctl_tls: non_empty(get("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_TLS")),
            override_ext_ctl_pipe: non_empty(get("CLASH_OVERRIDE_EXTERNAL_CONTROLLER_PIPE")),
            override_ext_ctl_routing_mark: non_empty(get(
                "CLASH_OVERRIDE_EXTERNAL_CONTROLLER_ROUTING_MARK",
            )),
            fake_version: non_empty(get("CONCORD_FAKE_VERSION")),
            user_home: non_empty(get(home_var)).map(PathBuf::from),
        }
    }

    pub fn has_clash_profile_env(&self) -> bool {
        self.home_dir.is_some() || self.config_file.is_some() || self.config_string.is_some()
    }

    pub fn default_home(&self) -> Option<PathBuf> {
        self.user_home
            .as_ref()
            .map(|h| h.join(".config").join("concord"))
    }
}

/// Top-level entry point dispatch result.
#[derive(Debug, PartialEq)]
pub enum Dispatch {
    /// Zero arguments and no `CLASH_*` profile env vars -> `"Arguments error"`, exit 1.
    NoArgs,
    /// Host IPC mode (`concord <port|socket-path>` with stdin session token).
    Embedded { address: String },
    /// Standalone CLI action (`-h`, `-v`, `-t`, or run).
    Cli(Action),
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Help,
    Version(String),
    Check(check::Options),
    Run(standalone::Options),
    /// Honest fail-fast for explicitly unsupported Mihomo runtime options (e.g. `-ext-ctl-unix`).
    Unsupported(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProfileInput {
    File(PathBuf),
    InlineBase64(String),
    DefaultHomeConfig,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CliWarning {
    pub flag: &'static str,
    pub message: &'static str,
}

pub const WARN_GEODATA_MODE: CliWarning = CliWarning {
    flag: "-m",
    message: "geodata-mode has no effect in Concord; native geo databases are always used",
};

const UNSUPPORTED_EXT_CTL_PIPE_MSG: &str =
    "not supported by Concord (the Windows named-pipe controller is not implemented)";

pub fn version_line(env: &EnvDefaults) -> String {
    let pkg = env!("CARGO_PKG_VERSION");
    let ver = env
        .fake_version
        .clone()
        .unwrap_or_else(|| format!("v1.19.0-concord-{pkg}"));
    let os = std::env::consts::OS;
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        "arm" => "armv7",
        other => other,
    };
    format!("Mihomo Meta {ver} {os} {arch} (concord v{pkg})")
}

/// A command-line error, shown to the person who typed the flags.
#[derive(Debug, PartialEq, Eq)]
pub struct CliError(String);

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliError {}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        CliError(message)
    }
}

impl From<&str> for CliError {
    fn from(message: &str) -> Self {
        CliError(message.to_owned())
    }
}

impl std::ops::Deref for CliError {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for CliError {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for CliError {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

pub type CliResult<T> = Result<T, CliError>;

pub fn decode_base64_config(raw: &str) -> CliResult<Vec<u8>> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err("the profile is empty".into());
    }
    let bytes = BASE64_INDIFFERENT
        .decode(cleaned.as_bytes())
        .map_err(|err| CliError::from(format!("invalid base64 config: {err}")))?;
    if bytes.is_empty() {
        return Err("the profile is empty".into());
    }
    Ok(bytes)
}

/// Decides between no-args error, embedded host IPC mode, and unified CLI mode.
pub fn dispatch(argv: Vec<String>, env: &EnvDefaults) -> CliResult<Dispatch> {
    let Some(first) = argv.first() else {
        if env.has_clash_profile_env() {
            return parse_cli(std::iter::empty(), env).map(Dispatch::Cli);
        }
        return Ok(Dispatch::NoArgs);
    };
    if first == "run" {
        return parse_cli(argv.into_iter().skip(1), env).map(Dispatch::Cli);
    }
    if first.starts_with('-') {
        return parse_cli(argv, env).map(Dispatch::Cli);
    }
    Ok(Dispatch::Embedded {
        address: first.clone(),
    })
}

#[derive(Default)]
struct RawFlags {
    home: Option<String>,
    file: Option<String>,
    inline: Option<String>,
    age_secret_key: Option<String>,
    ext_ui: Option<String>,
    ext_ctl: Option<String>,
    secret: Option<String>,
    ext_ctl_unix: Option<String>,
    ext_ctl_tls: Option<String>,
    ext_ctl_pipe: Option<String>,
    ext_ctl_routing_mark: Option<String>,
    test: bool,
    version: bool,
    help: bool,
    geodata_mode: bool,
    android: bool,
    json: bool,
    memory_watchdog: Option<bool>,
    memory_report_only: Option<bool>,
    memory_limit: Option<u64>,
    memory_safety_margin: Option<u64>,
}

impl RawFlags {
    fn set_value(&mut self, flag: &str, value: String) -> bool {
        let slot = match flag {
            "-d" | "--d" | "-directory" | "--directory" => &mut self.home,
            "-f" | "--f" | "-c" | "--c" | "--config" => &mut self.file,
            "-config" => &mut self.inline,
            "-age-secret-key" | "--age-secret-key" => &mut self.age_secret_key,
            "-ext-ui" | "--ext-ui" => &mut self.ext_ui,
            "-ext-ctl" | "--ext-ctl" => &mut self.ext_ctl,
            "-secret" | "--secret" => &mut self.secret,
            "-ext-ctl-unix" | "--ext-ctl-unix" => &mut self.ext_ctl_unix,
            "-ext-ctl-tls" | "--ext-ctl-tls" => &mut self.ext_ctl_tls,
            "-ext-ctl-pipe" | "--ext-ctl-pipe" => &mut self.ext_ctl_pipe,
            "-ext-ctl-routing-mark" | "--ext-ctl-routing-mark" => &mut self.ext_ctl_routing_mark,
            _ => return false,
        };
        *slot = Some(value);
        true
    }

    fn set_bool(&mut self, flag: &str, value: bool) -> bool {
        match flag {
            "-t" | "--t" => self.test = value,
            "-v" | "--v" | "-version" | "--version" => self.version = value,
            "-h" | "--h" | "-help" | "--help" => self.help = value,
            "-m" | "--m" => self.geodata_mode = value,
            "-android" | "--android" => self.android = value,
            "-json" | "--json" => self.json = value,
            "-memory-watchdog" | "--memory-watchdog" => self.memory_watchdog = Some(value),
            "-memory-report-only" | "--memory-report-only" => self.memory_report_only = Some(value),
            _ => return false,
        }
        true
    }

    fn set_bytes(&mut self, flag: &str, raw: String) -> Option<CliResult<()>> {
        let slot = match flag {
            "-memory-limit" | "--memory-limit" => &mut self.memory_limit,
            "-memory-safety-margin" | "--memory-safety-margin" => &mut self.memory_safety_margin,
            _ => return None,
        };
        Some(
            raw.parse::<u64>()
                .map(|bytes| *slot = Some(bytes))
                .map_err(|_| {
                    CliError::from(format!(
                        "invalid value \"{raw}\" for flag {flag}: invalid byte count"
                    ))
                }),
        )
    }
}

fn scan_flags(args: impl IntoIterator<Item = String>) -> CliResult<RawFlags> {
    let mut raw = RawFlags::default();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            if let Some(pos) = iter.next() {
                return Err(format!("unexpected argument: {pos}").into());
            }
            break;
        }
        if !arg.starts_with('-') {
            return Err(format!("unexpected argument: {arg}").into());
        }
        if arg == "-" {
            return Err("flag provided but not defined: -".into());
        }
        let (flag, eq_val) = match arg.split_once('=') {
            Some((flag, val)) => (flag, Some(val)),
            None => (arg.as_str(), None),
        };
        if is_value_flag(flag) {
            let value = take_value(flag, eq_val, &mut iter)?;
            if let Some(result) = raw.set_bytes(flag, value.clone()) {
                result?;
            } else {
                raw.set_value(flag, value);
            }
        } else if is_bool_flag(flag) {
            raw.set_bool(flag, parse_go_bool(flag, eq_val)?);
        } else {
            return Err(format!("flag provided but not defined: {flag}").into());
        }
    }
    Ok(raw)
}

fn is_value_flag(flag: &str) -> bool {
    RawFlags::default().set_value(flag, String::new())
        || RawFlags::default().set_bytes(flag, String::new()).is_some()
}

fn is_bool_flag(flag: &str) -> bool {
    RawFlags::default().set_bool(flag, false)
}

/// Parses unified Mihomo + legacy Concord flags (after any leading `run` has been stripped).
pub fn parse_cli(args: impl IntoIterator<Item = String>, env: &EnvDefaults) -> CliResult<Action> {
    let raw = scan_flags(args)?;
    // Strict mode precedence: Help > Check > Version > Run.
    if raw.help {
        return Ok(Action::Help);
    }
    let resolved = Resolved::of(raw, env);
    if resolved.raw.test {
        return resolved.check_action(env);
    }
    if resolved.raw.version {
        return Ok(Action::Version(version_line(env)));
    }
    resolved.run_action(env)
}

struct Resolved {
    raw: RawFlags,
    home: Option<PathBuf>,
    ext_ui: Option<String>,
    ext_ctl: Option<String>,
    secret: Option<String>,
    ext_ctl_unix: Option<String>,
    ext_ctl_tls: Option<String>,
    ext_ctl_pipe: Option<String>,
    ext_ctl_routing_mark: Option<String>,
    age_secret_key: Option<String>,
}

fn pick(cli: Option<String>, env: Option<String>) -> Option<String> {
    cli.or(env).filter(|s| !s.is_empty())
}

impl Resolved {
    fn of(mut raw: RawFlags, env: &EnvDefaults) -> Self {
        Resolved {
            home: pick(raw.home.take(), env.home_dir.clone()).map(PathBuf::from),
            ext_ui: pick(raw.ext_ui.take(), env.override_ext_ui.clone()),
            ext_ctl: pick(raw.ext_ctl.take(), env.override_ext_ctl.clone()),
            secret: pick(raw.secret.take(), env.override_secret.clone()),
            ext_ctl_unix: pick(raw.ext_ctl_unix.take(), env.override_ext_ctl_unix.clone()),
            ext_ctl_tls: pick(raw.ext_ctl_tls.take(), env.override_ext_ctl_tls.clone()),
            ext_ctl_pipe: pick(raw.ext_ctl_pipe.take(), env.override_ext_ctl_pipe.clone()),
            ext_ctl_routing_mark: pick(
                raw.ext_ctl_routing_mark.take(),
                env.override_ext_ctl_routing_mark.clone(),
            ),
            age_secret_key: raw.age_secret_key.take().filter(|s| !s.is_empty()),
            raw,
        }
    }

    /// mihomo's `-ext-ctl-routing-mark` is an int applied only when non-zero, so an
    /// explicit 0 leaves the profile's mark; a value that does not parse fails as
    /// Go's flag parsing does, in check mode too.
    fn routing_mark(&self) -> CliResult<Option<u32>> {
        match self.ext_ctl_routing_mark.as_deref() {
            None => Ok(None),
            Some(raw) => raw
                .parse::<i64>()
                .map(|mark| (mark != 0).then_some(mark as u32))
                .map_err(|_| {
                    CliError::from(format!(
                        "invalid value \"{raw}\" for flag -ext-ctl-routing-mark: parse error"
                    ))
                }),
        }
    }

    fn check_action(mut self, env: &EnvDefaults) -> CliResult<Action> {
        self.routing_mark()?;
        let mut cli_warnings = Vec::new();
        if self.raw.geodata_mode {
            cli_warnings.push(WARN_GEODATA_MODE);
        }
        if self.ext_ctl_pipe.is_some() {
            cli_warnings.push(CliWarning {
                flag: "-ext-ctl-pipe",
                message: UNSUPPORTED_EXT_CTL_PIPE_MSG,
            });
        }
        let source = if let Some(b64) = self.raw.inline.take() {
            check::CheckSource::InlineBase64(b64)
        } else if let Some(path) = self.raw.file.take().filter(|s| !s.is_empty()) {
            check::CheckSource::File(path)
        } else if let Some(b64) = env.config_string.clone() {
            check::CheckSource::InlineBase64(b64)
        } else if let Some(path) = env.config_file.clone() {
            check::CheckSource::File(path)
        } else if let Some(ref home) = self.home {
            check::CheckSource::File(home.join("config.yaml").to_string_lossy().into_owned())
        } else {
            return Err("-t requires a config file (-f/-c/-config) or home directory (-d)".into());
        };
        Ok(Action::Check(check::Options {
            source,
            home: self.home,
            android: self.raw.android,
            json: self.raw.json,
            age_secret_key: self.age_secret_key,
            ext_ui: self.ext_ui,
            cli_warnings,
        }))
    }

    fn run_action(mut self, env: &EnvDefaults) -> CliResult<Action> {
        if self.raw.android {
            return Err("--android requires -t".into());
        }
        if self.raw.json {
            return Err("--json requires -t".into());
        }
        if self.ext_ctl_pipe.is_some() {
            return Ok(Action::Unsupported(format!(
                "-ext-ctl-pipe is {UNSUPPORTED_EXT_CTL_PIPE_MSG}"
            )));
        }
        let ext_ctl_routing_mark = self.routing_mark()?;
        let home = match self.home {
            Some(home) => home,
            None => env
                .default_home()
                .ok_or_else(|| CliError::from("no home directory is known; pass -d"))?,
        };
        let profile = if let Some(b64) = self.raw.inline.take() {
            ProfileInput::InlineBase64(b64)
        } else if let Some(path) = self.raw.file.take().filter(|s| !s.is_empty()) {
            ProfileInput::File(PathBuf::from(path))
        } else if let Some(b64) = env.config_string.clone() {
            ProfileInput::InlineBase64(b64)
        } else if let Some(path) = env.config_file.clone() {
            ProfileInput::File(PathBuf::from(path))
        } else {
            ProfileInput::DefaultHomeConfig
        };
        Ok(Action::Run(standalone::Options {
            profile,
            home,
            age_secret_key: self.age_secret_key,
            controller_overrides: ControllerOverrides {
                address: self.ext_ctl,
                tls_address: self.ext_ctl_tls,
                unix_address: self.ext_ctl_unix,
                routing_mark: ext_ctl_routing_mark,
                secret: self.secret,
                external_ui: self.ext_ui,
            },
            geodata_mode: self.raw.geodata_mode,
            memory_watchdog: self.raw.memory_watchdog,
            memory_limit: self.raw.memory_limit,
            memory_safety_margin: self.raw.memory_safety_margin,
            memory_report_only: self.raw.memory_report_only,
        }))
    }
}

fn take_value(
    flag_token: &str,
    eq_val: Option<&str>,
    iter: &mut impl Iterator<Item = String>,
) -> CliResult<String> {
    match eq_val {
        Some(v) => Ok(v.to_owned()),
        None => iter
            .next()
            .ok_or_else(|| CliError::from(format!("flag needs an argument: {flag_token}"))),
    }
}

fn parse_go_bool(flag_token: &str, eq_val: Option<&str>) -> CliResult<bool> {
    let Some(raw) = eq_val else {
        return Ok(true);
    };
    match raw {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!("invalid boolean value \"{raw}\" for {flag_token}: parse error").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn base_env() -> EnvDefaults {
        EnvDefaults {
            user_home: Some(PathBuf::from("/users/tester")),
            ..Default::default()
        }
    }

    #[test]
    fn mode_disambiguation_preserves_zero_arg_embedded_and_cli() {
        let env = base_env();
        assert_eq!(dispatch(vec_s(&[]), &env), Ok(Dispatch::NoArgs));
        assert_eq!(
            dispatch(vec_s(&["12345"]), &env),
            Ok(Dispatch::Embedded {
                address: "12345".into()
            })
        );
        assert_eq!(
            dispatch(vec_s(&["/tmp/core.sock"]), &env),
            Ok(Dispatch::Embedded {
                address: "/tmp/core.sock".into()
            })
        );
        assert_eq!(
            dispatch(vec_s(&[r"\\.\pipe\concord"]), &env),
            Ok(Dispatch::Embedded {
                address: r"\\.\pipe\concord".into()
            })
        );

        let mut env_with_home = base_env();
        env_with_home.home_dir = Some("/etc/openclash".into());
        match dispatch(vec_s(&[]), &env_with_home) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(opts.home, PathBuf::from("/etc/openclash"));
                assert_eq!(opts.profile, ProfileInput::DefaultHomeConfig);
            }
            other => panic!("expected Run from CLASH_HOME_DIR, got {other:?}"),
        }

        // Lone '-' is a CLI error, never embedded IPC.
        let err = dispatch(vec_s(&["-"]), &env).unwrap_err();
        assert_eq!(err, "flag provided but not defined: -");
    }

    #[test]
    fn check_mode_accepts_all_mihomo_orders_and_equals_forms() {
        let env = base_env();
        for argv in [
            vec_s(&["-t", "-d", "/etc/openclash", "-f", "/etc/openclash/a.yaml"]),
            vec_s(&["-d", "/etc/openclash", "-f", "/etc/openclash/a.yaml", "-t"]),
            vec_s(&["-d=/etc/openclash", "-f=/etc/openclash/a.yaml", "-t=true"]),
            vec_s(&["--d=/etc/openclash", "--f=/etc/openclash/a.yaml", "--t=1"]),
            vec_s(&[
                "run",
                "-d",
                "/etc/openclash",
                "-c",
                "/etc/openclash/a.yaml",
                "-t=TRUE",
            ]),
        ] {
            match dispatch(argv, &env) {
                Ok(Dispatch::Cli(Action::Check(opts))) => {
                    assert_eq!(
                        opts.source,
                        check::CheckSource::File("/etc/openclash/a.yaml".into())
                    );
                    assert_eq!(opts.home, Some(PathBuf::from("/etc/openclash")));
                }
                other => panic!("expected Check, got {other:?}"),
            }
        }

        // Default <home>/config.yaml when only -d is given.
        match dispatch(vec_s(&["-t", "-d", "/etc/openclash"]), &env) {
            Ok(Dispatch::Cli(Action::Check(opts))) => {
                assert_eq!(
                    opts.source,
                    check::CheckSource::File("/etc/openclash/config.yaml".into())
                );
            }
            other => panic!("expected default config.yaml, got {other:?}"),
        }
    }

    #[test]
    fn single_dash_config_is_base64_and_double_dash_config_is_file() {
        let env = base_env();
        // Base64 value with trailing '=' padding preserved via split_once('=').
        match dispatch(vec_s(&["-t", "-config=bW9kZTogcnVsZQo="]), &env) {
            Ok(Dispatch::Cli(Action::Check(opts))) => {
                assert_eq!(
                    opts.source,
                    check::CheckSource::InlineBase64("bW9kZTogcnVsZQo=".into())
                );
            }
            other => panic!("expected InlineBase64, got {other:?}"),
        }

        match dispatch(vec_s(&["-t", "--config", "/tmp/cfg.yaml"]), &env) {
            Ok(Dispatch::Cli(Action::Check(opts))) => {
                assert_eq!(
                    opts.source,
                    check::CheckSource::File("/tmp/cfg.yaml".into())
                );
            }
            other => panic!("expected File for --config, got {other:?}"),
        }

        // Secret containing '=' is preserved.
        match dispatch(vec_s(&["-d", "/tmp/h", "-secret=a=b=c"]), &env) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(opts.controller_overrides.secret.as_deref(), Some("a=b=c"));
            }
            other => panic!("expected Run, got {other:?}"),
        }
    }

    #[test]
    fn go_bool_parsing_and_repeated_flags_last_wins() {
        let env = base_env();
        // -t then -t=false => Run mode.
        match dispatch(vec_s(&["-t", "-d", "/tmp/h", "-t=false"]), &env) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(opts.home, PathBuf::from("/tmp/h"));
            }
            other => panic!("expected Run after -t=false, got {other:?}"),
        }
        // Invalid bool names flag and value.
        let err = dispatch(vec_s(&["-t=maybe"]), &env).unwrap_err();
        assert_eq!(err, "invalid boolean value \"maybe\" for -t: parse error");
        let err = dispatch(vec_s(&["-m=2"]), &env).unwrap_err();
        assert_eq!(err, "invalid boolean value \"2\" for -m: parse error");
    }

    #[test]
    fn mode_precedence_and_version_format() {
        let env = base_env();
        assert_eq!(
            dispatch(vec_s(&["-t", "-v", "-h"]), &env),
            Ok(Dispatch::Cli(Action::Help))
        );
        match dispatch(vec_s(&["-t", "-v", "-f", "a.yaml"]), &env) {
            Ok(Dispatch::Cli(Action::Check(_))) => {}
            other => panic!("expected Check to beat Version, got {other:?}"),
        }
        match dispatch(vec_s(&["-d", "/tmp/h", "-v"]), &env) {
            Ok(Dispatch::Cli(Action::Version(line))) => {
                assert!(line.starts_with("Mihomo Meta v1.19.0-concord-"));
                let field3 = line.split_whitespace().nth(2);
                assert_eq!(field3, Some("v1.19.0-concord-0.2.2"));
            }
            other => panic!("expected Version, got {other:?}"),
        }

        let mut fake = base_env();
        fake.fake_version = Some("v1.20.0-test".into());
        match dispatch(vec_s(&["--version"]), &fake) {
            Ok(Dispatch::Cli(Action::Version(line))) => {
                assert_eq!(line.split_whitespace().nth(2), Some("v1.20.0-test"));
            }
            other => panic!("expected fake Version, got {other:?}"),
        }
    }

    #[test]
    fn env_defaults_and_cli_precedence() {
        let env = EnvDefaults::from_lookup(|k| match k {
            "HOME" => Some("/users/u".into()),
            "CLASH_HOME_DIR" => Some("/env/home".into()),
            "CLASH_CONFIG_FILE" => Some("/env/cfg.yaml".into()),
            "CLASH_OVERRIDE_EXTERNAL_CONTROLLER" => Some("127.0.0.1:9091".into()),
            "CLASH_OVERRIDE_EXTERNAL_UI" => Some("/env/ui".into()),
            "CLASH_OVERRIDE_SECRET" => Some("envsec".into()),
            _ => None,
        });

        match dispatch(
            vec_s(&["-ext-ctl", "127.0.0.1:9092", "-secret", "clisec"]),
            &env,
        ) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(opts.home, PathBuf::from("/env/home"));
                assert_eq!(
                    opts.profile,
                    ProfileInput::File(PathBuf::from("/env/cfg.yaml"))
                );
                assert_eq!(
                    opts.controller_overrides.address.as_deref(),
                    Some("127.0.0.1:9092")
                );
                assert_eq!(opts.controller_overrides.secret.as_deref(), Some("clisec"));
                assert_eq!(
                    opts.controller_overrides.external_ui.as_deref(),
                    Some("/env/ui")
                );
            }
            other => panic!("expected Run with CLI winning over env, got {other:?}"),
        }
    }

    #[test]
    fn the_pipe_warns_in_check_and_fails_fast_in_run() {
        let env = base_env();
        match dispatch(
            vec_s(&[
                "-t",
                "-f",
                "a.yaml",
                "-ext-ctl-pipe",
                r"\\.\pipe\clash",
                "-m",
            ]),
            &env,
        ) {
            Ok(Dispatch::Cli(Action::Check(opts))) => {
                assert_eq!(opts.cli_warnings.len(), 2);
                assert_eq!(opts.cli_warnings[0].flag, "-m");
                assert_eq!(opts.cli_warnings[1].flag, "-ext-ctl-pipe");
            }
            other => panic!("expected Check with warnings, got {other:?}"),
        }
        match dispatch(
            vec_s(&["-d", "/tmp/h", "-ext-ctl-pipe", r"\\.\pipe\clash"]),
            &env,
        ) {
            Ok(Dispatch::Cli(Action::Unsupported(msg))) => {
                assert!(msg.contains("-ext-ctl-pipe"), "msg={msg}");
            }
            other => panic!("expected Unsupported for -ext-ctl-pipe, got {other:?}"),
        }
    }

    #[test]
    fn unix_tls_and_routing_mark_overrides_reach_the_run() {
        let env = base_env();
        match dispatch(
            vec_s(&[
                "-d",
                "/tmp/h",
                "-ext-ctl-unix",
                "/tmp/c.sock",
                "-ext-ctl-tls",
                "127.0.0.1:9443",
                "-ext-ctl-routing-mark",
                "6666",
            ]),
            &env,
        ) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(
                    opts.controller_overrides.unix_address.as_deref(),
                    Some("/tmp/c.sock")
                );
                assert_eq!(
                    opts.controller_overrides.tls_address.as_deref(),
                    Some("127.0.0.1:9443")
                );
                assert_eq!(opts.controller_overrides.routing_mark, Some(6666));
            }
            other => panic!("expected Run, got {other:?}"),
        }
        // An explicit 0 leaves the profile's mark, as mihomo applies it only non-zero.
        match dispatch(vec_s(&["-d", "/tmp/h", "-ext-ctl-routing-mark", "0"]), &env) {
            Ok(Dispatch::Cli(Action::Run(opts))) => {
                assert_eq!(opts.controller_overrides.routing_mark, None);
            }
            other => panic!("expected Run, got {other:?}"),
        }
        assert!(
            dispatch(
                vec_s(&["-t", "-f", "a.yaml", "-ext-ctl-routing-mark", "x"]),
                &env
            )
            .is_err()
        );
    }

    #[test]
    fn error_messages_match_go_flag_style() {
        let env = base_env();
        assert_eq!(
            dispatch(vec_s(&["-t", "-z"]), &env).unwrap_err(),
            "flag provided but not defined: -z"
        );
        assert_eq!(
            dispatch(vec_s(&["--bogus"]), &env).unwrap_err(),
            "flag provided but not defined: --bogus"
        );
        assert_eq!(
            dispatch(vec_s(&["-t", "-f"]), &env).unwrap_err(),
            "flag needs an argument: -f"
        );
        assert_eq!(
            dispatch(vec_s(&["-d"]), &env).unwrap_err(),
            "flag needs an argument: -d"
        );
        assert_eq!(
            dispatch(vec_s(&["-d", "/tmp/h", "--memory-limit", "abc"]), &env).unwrap_err(),
            "invalid value \"abc\" for flag --memory-limit: invalid byte count"
        );
        assert_eq!(
            dispatch(vec_s(&["-d", "/tmp/h", "extra"]), &env).unwrap_err(),
            "unexpected argument: extra"
        );
        assert_eq!(
            dispatch(vec_s(&["-d", "/tmp/h", "--", "extra"]), &env).unwrap_err(),
            "unexpected argument: extra"
        );
        assert_eq!(
            dispatch(vec_s(&["-d", "/tmp/h", "--android"]), &env).unwrap_err(),
            "--android requires -t"
        );
        assert_eq!(
            dispatch(vec_s(&["-d", "/tmp/h", "--json"]), &env).unwrap_err(),
            "--json requires -t"
        );
        assert_eq!(
            dispatch(vec_s(&["-t"]), &env).unwrap_err(),
            "-t requires a config file (-f/-c/-config) or home directory (-d)"
        );
    }

    #[test]
    fn base64_decoding_handles_padded_unpadded_whitespace_and_invalid() {
        assert_eq!(
            decode_base64_config("bW9kZTogcnVsZQo=").unwrap(),
            b"mode: rule\n"
        );
        assert_eq!(
            decode_base64_config("  bW9kZTogcnVsZQo \n").unwrap(),
            b"mode: rule\n"
        );
        assert!(decode_base64_config("!!!not-base64!!!").is_err());
        assert!(decode_base64_config("   ").is_err());
    }
}
