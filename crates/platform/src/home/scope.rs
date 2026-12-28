use std::sync::Arc;

use super::HomeDir;

/// Identifies whether a caller-supplied file path crosses an embedded host boundary or comes
/// from a standalone CLI / direct library call.
#[derive(Clone, Debug)]
pub enum CallerScope {
    /// Standalone CLI (`concord -t`, `concord run`) or direct library/test call without an
    /// embedded host boundary: always uses ordinary filesystem reads.
    Standalone,
    /// Embedded host core (`Control::host_owned() == true`): if `Some(home)` and elevated,
    /// confines strictly inside `home` via handle-relative `HomeDir` I/O; if `None` while
    /// elevated (`elevated_uninit || HomeDir::process_is_elevated()`), fails closed with
    /// `PermissionDenied`; when unprivileged, preserves ordinary reads (external paths and
    /// shared-store symlinks).
    Embedded {
        home: Option<Arc<HomeDir>>,
        elevated_uninit: bool,
    },
}

impl CallerScope {
    pub fn embedded(home: Option<Arc<HomeDir>>, elevated_uninit: bool) -> Self {
        CallerScope::Embedded {
            home,
            elevated_uninit,
        }
    }
}
