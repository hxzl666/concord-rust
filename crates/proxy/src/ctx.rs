use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use concord_common::Tasks;
use concord_common::budget::{DEFAULT_RESOURCE_LIMIT, read_to_vec_bounded};
use concord_net::LoopbackGuard;
use concord_platform::HomeDir;
use concord_tls::{TlsError, TrustStore};

pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

#[derive(Clone)]
pub struct BuildCtx {
    pub trust: Arc<TrustStore>,
    /// `None` on Android, where DIRECT does not check for loops.
    pub loopback: Option<Arc<LoopbackGuard>>,
    pub clock: Clock,
    pub home: Option<Arc<HomeDir>>,
    /// Every task a built node or its sessions start; the engine stops them on shutdown.
    pub tasks: Tasks,
}

impl BuildCtx {
    pub fn new(trust: Arc<TrustStore>, tasks: Tasks) -> Self {
        BuildCtx {
            trust,
            loopback: None,
            clock: Arc::new(SystemTime::now),
            home: None,
            tasks,
        }
    }

    pub fn with_loopback(mut self, guard: Option<Arc<LoopbackGuard>>) -> Self {
        self.loopback = guard;
        self
    }

    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_home(mut self, home: Arc<HomeDir>) -> Self {
        self.home = Some(home);
        self
    }

    /// The error names `field`: the value may be a key written where a path was meant.
    pub(crate) fn read_file(&self, field: &str, path: &str) -> Result<Vec<u8>, BuildError> {
        read_profile_file(self.home.as_deref(), path)
            .map_err(|err| BuildError::invalid(format!("{field}: {err}")))
    }
}

fn read_profile_file(home: Option<&HomeDir>, path: &str) -> io::Result<Vec<u8>> {
    match home {
        Some(home) => {
            let resolved = home.confine_profile_file_read(path).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path is not subpath of home directory",
                )
            })?;
            home.read_bounded_safe(&resolved, DEFAULT_RESOURCE_LIMIT)
        }
        None => read_to_vec_bounded(std::fs::File::open(path)?, DEFAULT_RESOURCE_LIMIT),
    }
}

/// Tries in-memory PEM parsing first; on failure, confines and reads the file through
/// `HomeDir` so elevated runs stay handle-relative and a path containing `"-----BEGIN"`
/// can never bypass confinement.
pub(crate) fn read_pem_or_file(
    home: Option<&HomeDir>,
    value: &str,
    is_valid_pem: fn(&[u8]) -> bool,
) -> io::Result<String> {
    if is_valid_pem(value.as_bytes()) {
        return Ok(value.to_owned());
    }
    let bytes = read_profile_file(home, value)?;
    String::from_utf8(bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, format!("invalid UTF-8: {err}")))
}

#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Tls(#[from] TlsError),
}

impl BuildError {
    pub fn unsupported(message: impl Into<String>) -> Self {
        BuildError::Unsupported(message.into())
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        BuildError::Invalid(message.into())
    }

    pub fn is_unsupported(&self) -> bool {
        matches!(self, BuildError::Unsupported(_))
    }
}
