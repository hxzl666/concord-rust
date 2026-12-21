use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use concord_download::Spilled;
use concord_platform::{HomeDir, ReplaceError};
use sha2::{Digest as _, Sha256};

/// Held while one source's body is read, written or published. It holds the digest of the body
/// last published, which only the holder changes.
pub type CacheGate = tokio::sync::Mutex<Option<[u8; 32]>>;

pub type CacheGuard = tokio::sync::OwnedMutexGuard<Option<[u8; 32]>>;

/// A body to publish and, unless it was read from the source's own file, where it is cached.
pub enum Payload {
    Read(Vec<u8>),
    Downloaded(Spilled, PathBuf),
    SideLoad(Vec<u8>, PathBuf),
}

impl Payload {
    /// What tells bodies apart, so collision resistant: an equal one is not parsed again.
    pub fn sha256(&self) -> [u8; 32] {
        match self {
            Payload::Downloaded(spilled, _) => spilled.sha256(),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Sha256::digest(bytes).into(),
        }
    }

    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match self {
            Payload::Downloaded(spilled, _) => Ok(parse(&spilled.bytes_bounded(limit)?)),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Ok(parse(bytes)),
        }
    }
}

/// Rewrites the cache of a downloaded or side-loaded body, whether or not it changed, and gives
/// the gate back for publishing.
pub async fn commit_cache(
    provider: &str,
    gate: CacheGuard,
    home: &Arc<HomeDir>,
    payload: Arc<Payload>,
) -> io::Result<CacheGuard> {
    if matches!(*payload, Payload::Read(_)) {
        return Ok(gate);
    }
    let home = home.clone();
    let (gate, written) = with_cache_gate(gate, move || match &*payload {
        Payload::Read(_) => Ok(()),
        Payload::Downloaded(spilled, dest) => spilled.replace(&home, dest),
        Payload::SideLoad(bytes, dest) => home.replace_atomic(dest, bytes),
    })
    .await
    .map_err(|err| {
        io::Error::other(format!(
            "cache commit task failed (disk state unknown): {err}"
        ))
    })?;
    match written {
        Ok(()) => {}
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("[Provider] {provider} cache replaced but directory sync failed: {err}")
        }
        Err(ReplaceError::Kept(err)) => return Err(err),
    }
    Ok(gate)
}

/// Keeps the gate in the blocking task until its I/O completes, including on cancellation.
pub async fn with_cache_gate<T: Send + 'static>(
    gate: CacheGuard,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(CacheGuard, T), tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || (gate, work())).await
}

/// True when a local cache file's modification time is older than `interval`.
pub fn is_stale(modified: Option<SystemTime>, interval: Duration) -> bool {
    modified
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age > interval)
}

/// Logs why a source's local file could not be used; one that does not exist yet says nothing.
pub fn warn_unusable_cache(provider: &str, path: &Path, err: &dyn std::error::Error) {
    let missing = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound);
    if !missing {
        tracing::warn!(
            "[Provider] {provider} local cache unusable ({}): {err}",
            path.display()
        );
    }
}
