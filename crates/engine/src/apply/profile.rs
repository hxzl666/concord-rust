use std::io;
use std::sync::Arc;

use concord_config::mitm::modules::{ModuleTexts, Unreadable};
use concord_config::{ConfigError, LoadOptions, Platform, Profile, RawConfig};
use concord_platform::{HomeDir, ReplaceError};

use super::{ApplyError, Shared, capabilities};
use crate::error::Failure;
use crate::ops::{LoadContext, on_parse_stack};

type Staged = Result<(RawConfig, Option<Vec<u8>>), ApplyError>;

/// A [`ProfileSource`](crate::ProfileSource) once every file its caller names has been read.
pub(crate) enum Source {
    Working,
    Started,
    Merged {
        path: String,
        read: io::Result<Vec<u8>>,
        overlay: String,
    },
    Replacement {
        bytes: Vec<u8>,
        persist: bool,
    },
}

/// A profile that replaces the working one must read and parse, or the apply changes nothing.
fn replacement(bytes: &[u8], age_secret_key: Option<&str>) -> Result<RawConfig, Failure> {
    if bytes.is_empty() {
        return Err(Failure::Config(concord_config::ConfigError::new(
            "the profile is empty",
        )));
    }
    concord_config::parse_raw_with_key(bytes, age_secret_key).map_err(Failure::Config)
}

fn merged(
    path: String,
    read: io::Result<Vec<u8>>,
    overlay: &str,
    age_secret_key: Option<&str>,
) -> Staged {
    let source_bytes = read.map_err(|source| ApplyError::Open { path, source })?;
    let merged = concord_config::merge_document(&source_bytes, overlay, age_secret_key)?;
    drop(source_bytes);
    let raw = RawConfig::from_document(merged)?;
    let text = concord_config::raw_to_yaml(&raw);
    Ok((raw, Some(text.into_bytes())))
}

fn working(home: &HomeDir, path: &std::path::Path, age_secret_key: Option<&str>) -> Staged {
    let bytes = home.read(path).map_err(|err| ApplyError::Open {
        path: path.display().to_string(),
        source: err,
    })?;
    Ok((
        concord_config::parse_raw_with_key(&bytes, age_secret_key)?,
        None,
    ))
}

/// The profile and the text to save as the working profile once it is installed. A profile that
/// replaces the working one and does not load is a `Failure`; the built-in default may stand in
/// for one rejected with an `ApplyError`.
pub(crate) async fn read_profile(
    shared: &Shared,
    home: &Arc<HomeDir>,
    source: Source,
    age_secret_key: Option<String>,
) -> Result<Result<(Profile, Option<Vec<u8>>), ApplyError>, Failure> {
    let android = shared.android;
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        let key = age_secret_key.as_deref();
        let (staged, replaces) = match source {
            Source::Working => (working(&home, &path, key), false),
            Source::Merged {
                path,
                read,
                overlay,
            } => (merged(path, read, &overlay, key), false),
            Source::Replacement { bytes, persist } => {
                let raw = replacement(&bytes, key)?;
                let save = persist.then_some(bytes);
                (Ok((raw, save)), true)
            }
            Source::Started => {
                let bytes = home.read(&path).map_err(|source| Failure::Open {
                    path: path.display().to_string(),
                    source,
                })?;
                (Ok((replacement(&bytes, key)?, None)), true)
            }
        };
        let (raw, save) = match staged {
            Ok(staged) => staged,
            Err(err) => return Ok(Err(err)),
        };
        let context = LoadContext {
            home: Some(home.clone()),
            android,
            age_secret_key,
        };
        match load(raw, &context) {
            Ok(profile) => Ok(Ok((profile, save))),
            Err(err) if replaces => Err(Failure::Config(err)),
            Err(err) => Ok(Err(ApplyError::from(err))),
        }
    })
    .await?
}

/// Loads `raw` as an apply does, with the modules the MITM section names read from the context's
/// home when it has one.
pub(crate) fn load(raw: RawConfig, context: &LoadContext) -> Result<Profile, ConfigError> {
    let modules = context
        .home
        .as_deref()
        .map(|home| module_texts(home, &raw.mitm))
        .unwrap_or_default();
    let options = LoadOptions {
        capabilities: capabilities(),
        platform: if context.android {
            Platform::Android
        } else {
            Platform::TARGET
        },
        age_secret_key: context.age_secret_key.clone(),
        modules,
    };
    concord_config::load_raw(raw, &options)
}

pub(crate) async fn save_profile(home: &Arc<HomeDir>, bytes: Vec<u8>) -> Result<(), Failure> {
    let home = home.clone();
    on_parse_stack(move || {
        let path = home.join("config.yaml");
        match home.replace_private(&path, &bytes) {
            Ok(()) => Ok(()),
            Err(ReplaceError::Unsynced(err)) => {
                tracing::warn!("the profile was saved and may not survive a power loss: {err}");
                Ok(())
            }
            Err(ReplaceError::Kept(err)) => Err(Failure::core(ApplyError::Save(err).to_string())),
        }
    })
    .await?
}

/// The text of each module the `mitm` section names by a path in the MITM directory, or why
/// it cannot be read.
fn module_texts(home: &HomeDir, section: &concord_config::Map) -> ModuleTexts {
    let dir = home.join(concord_config::mitm::modules::MITM_DIR);
    concord_config::mitm::modules::module_paths(section)
        .into_iter()
        .map(|(name, path)| {
            let inside = std::path::Path::new(&path)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)));
            let text = if inside {
                home.read(dir.join(&path))
                    .map_err(|err| Unreadable(err.to_string()))
                    .and_then(|bytes| {
                        String::from_utf8(bytes).map_err(|err| Unreadable(err.to_string()))
                    })
            } else {
                Err(Unreadable(format!(
                    "{path} is not a path inside the MITM directory"
                )))
            };
            (name, text)
        })
        .collect()
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn a_save_that_replaced_the_profile_succeeds_without_a_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        // Write and search permission let the rename through and refuse the open that syncs
        // the directory.
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o300)).unwrap();
        let sync_open = std::fs::File::open(dir.path()).map(drop);
        assert_eq!(
            sync_open.map_err(|err| err.kind()),
            Err(std::io::ErrorKind::PermissionDenied),
            "this user bypasses file modes, so the save would never miss its sync"
        );
        let saved = save_profile(&home, b"mode: rule\n".to_vec()).await;
        std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
        saved.unwrap();
        let written = std::fs::read(dir.path().join("config.yaml")).unwrap();
        assert_eq!(written, b"mode: rule\n");
    }

    #[tokio::test]
    async fn a_save_that_kept_the_old_profile_fails() {
        let dir = tempfile::tempdir().unwrap();
        let home = Arc::new(HomeDir::new(dir.path()));
        std::fs::create_dir_all(dir.path().join("config.yaml/occupied")).unwrap();
        assert!(save_profile(&home, b"mode: rule\n".to_vec()).await.is_err());
    }
}
