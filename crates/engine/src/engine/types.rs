use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use concord_common::{CoreOptions, EventSink};
use concord_platform::{HomeDir, Platform};

use crate::apply;
use crate::error::Failure;

pub struct EngineConfig {
    pub sink: Arc<dyn EventSink>,
    pub android: bool,
    pub platform: Arc<dyn Platform>,
}

/// Where an apply reads its profile.
pub enum ProfileSource {
    /// The working profile; one that cannot be read or loaded leaves the built-in default.
    Working,
    /// The working profile as a core running on its own reloads it: one that cannot be read,
    /// is empty or does not load changes nothing, and it is not written back.
    Started,
    /// A host's profile with its overlay merged over it, saved as the working profile once
    /// installed.
    Merged { path: String, overlay: String },
    /// A whole profile that replaces the working one once installed. One that is empty or does
    /// not load changes nothing.
    Text(Vec<u8>),
    /// As `Text`, but held by the host: never written to the working profile.
    Inline(Vec<u8>),
    /// As `Text`, from [`super::Engine::read_profile_file`] or [`super::Engine::read_started_file`].
    File(ProfileFile),
    /// A profile file read in place without overwriting `<home>/config.yaml`.
    InPlaceFile(ProfileFile),
}

/// A profile file read before its apply waited for the config, and the home it was read in.
pub struct ProfileFile {
    pub(crate) bytes: Vec<u8>,
    pub(crate) home: Arc<HomeDir>,
}

pub struct SetupRequest {
    pub source: ProfileSource,
    pub selected: BTreeMap<String, String>,
    pub options: CoreOptions,
}

/// What an apply installs: the profile its request asked for, or the built-in default in place
/// of one it rejected.
pub(crate) struct Candidate {
    pub(crate) built: apply::Built,
    pub(crate) limits: concord_mitm::Limits,
    pub(crate) save: Option<Vec<u8>>,
    pub(crate) rejected: Option<Failure>,
}

pub(crate) type LifecycleObserver = Arc<dyn Fn() + Send + Sync>;

/// How a commit a request handed over ended.
pub enum Outcome<'a> {
    /// The request's own profile or patch is in force, as `general`.
    Installed {
        general: &'a concord_config::general::General,
        tls: &'a concord_config::tls::TlsConfig,
    },
    /// The built-in default is in force in place of the request's rejected profile.
    InstalledDefault { log_level: concord_common::LogLevel },
    /// The commit stopped before it installed anything.
    Failed(&'a Failure),
}

/// Run by the task that commits a config once its outcome is settled: a setup's as soon as the
/// config is in force, while the service handover may still be going on; an update's after its
/// own reconcile. The config guard is still held, so callbacks run in commit order whether or
/// not their request still waits. It may change its caller's own state and make synchronous
/// engine calls; an engine method that waits for the config guard never returns.
pub type OnCommitted = Box<dyn FnOnce(Outcome<'_>) + Send>;

/// What a host sets on whichever runtime is in force. The lock is held while a value is
/// written there and while a committed config's runtime is installed, so that one misses no
/// change.
#[derive(Default)]
pub(crate) struct RuntimeSettings {
    pub(crate) system_dns: Option<Vec<SocketAddr>>,
    /// True while the external controller is configured; gates per-rule stats allocation.
    pub(crate) rule_stats: bool,
}
