//! `concord -t ...`: loads a profile without running it and prints Mihomo-compatible
//! text output (or JSON with `--json`). Exits 0 when it loads and 1 when it does not.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::json;

use crate::cli::{self, CliWarning};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckSource {
    File(String),
    InlineBase64(String),
}

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub source: CheckSource,
    pub home: Option<PathBuf>,
    pub android: bool,
    pub json: bool,
    pub age_secret_key: Option<String>,
    pub ext_ui: Option<String>,
    pub cli_warnings: Vec<CliWarning>,
}

fn fail(label: &str, json_mode: bool, reason: &str) -> ExitCode {
    if json_mode {
        println!("{}", json!({ "error": reason }));
    } else {
        eprintln!("configuration file {label} test failed: {reason}");
    }
    ExitCode::FAILURE
}

pub async fn run(options: Options) -> ExitCode {
    let label = match &options.source {
        CheckSource::File(path) => path.clone(),
        CheckSource::InlineBase64(_) => "<inline>".to_owned(),
    };

    for warning in &options.cli_warnings {
        if options.json {
            eprintln!("[WARNING] {}: {}", warning.flag, warning.message);
        } else {
            println!("[WARNING] {}: {}", warning.flag, warning.message);
        }
    }

    if let Some(ref ext_ui) = options.ext_ui
        && ext_ui.contains('\0')
    {
        return fail(
            &label,
            options.json,
            "invalid -ext-ui path: contains NUL byte",
        );
    }

    if let Some(ref key) = options.age_secret_key
        && let Err(failure) = concord_engine::ops::verify_age_secret_key(key)
    {
        return fail(&label, options.json, &failure.to_string());
    }

    let home = options.home.as_deref().and_then(|dir| {
        if dir.is_dir() {
            let resolved = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
            Some(Arc::new(concord_platform::HomeDir::new(resolved)))
        } else {
            None
        }
    });

    let context = concord_engine::ops::LoadContext {
        home,
        android: options.android,
        age_secret_key: options.age_secret_key,
    };

    let result = match options.source {
        CheckSource::File(path) => {
            concord_engine::ops::check_config(
                concord_platform::CallerScope::Standalone,
                path,
                context,
            )
            .await
        }
        CheckSource::InlineBase64(raw) => match cli::decode_base64_config(&raw) {
            Ok(bytes) => concord_engine::ops::check_config_bytes(bytes, context).await,
            Err(reason) => return fail(&label, options.json, &reason.to_string()),
        },
    };

    match result {
        Ok(warnings) => {
            if options.json {
                println!("{}", json!({ "warnings": warnings }));
            } else {
                for w in &warnings {
                    let tag = if w.level().as_str() == "warning" {
                        "WARNING"
                    } else {
                        "INFO"
                    };
                    println!("[{tag}] {}: {}", w.path(), w.message());
                }
                println!("configuration file {label} test is successful");
            }
            ExitCode::SUCCESS
        }
        Err(failure) => fail(&label, options.json, &failure.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Action, CliError, CliResult, EnvDefaults, parse_cli};

    fn parse(list: &[&str]) -> CliResult<Options> {
        let mut argv = vec!["-t".to_owned()];
        argv.extend(list.iter().map(|s| (*s).to_owned()));
        match parse_cli(argv, &EnvDefaults::default())? {
            Action::Check(opts) => Ok(opts),
            other => Err(CliError::from(format!("expected Check, got {other:?}"))),
        }
    }

    #[test]
    fn a_check_needs_a_profile() {
        assert_eq!(
            parse(&["-c", "a.yaml", "--android"]),
            Ok(Options {
                source: CheckSource::File("a.yaml".into()),
                home: None,
                android: true,
                json: false,
                age_secret_key: None,
                ext_ui: None,
                cli_warnings: Vec::new(),
            })
        );
        assert_eq!(
            parse(&["-c", "a.yaml", "--json"]),
            Ok(Options {
                source: CheckSource::File("a.yaml".into()),
                home: None,
                android: false,
                json: true,
                age_secret_key: None,
                ext_ui: None,
                cli_warnings: Vec::new(),
            })
        );
        assert!(parse(&[]).is_err());
        assert!(parse(&["-c"]).is_err());
        assert!(parse(&["-x"]).is_err());
    }
}
