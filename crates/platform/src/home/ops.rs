use std::io;
use std::path::Path;

#[cfg(unix)]
use super::secure;
#[cfg(windows)]
use super::win_secure;
use super::{HomeDir, Resolved};

#[cfg(unix)]
pub(super) fn is_unsupported_dir_sync(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
    ) || err.raw_os_error() == Some(libc::EINVAL)
        || err.raw_os_error() == Some(libc::ENOTSUP)
        || err.raw_os_error() == Some(libc::EOPNOTSUPP)
}

#[cfg(unix)]
pub(super) fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt as _;
    // Without O_DIRECTORY a FIFO here would block until a writer opens it.
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(parent)?;
    match dir.sync_all() {
        Err(err) if is_unsupported_dir_sync(&err) => Ok(()),
        other => other,
    }
}

#[cfg(not(unix))]
pub(super) fn sync_parent_dir(_parent: &Path) -> io::Result<()> {
    Ok(())
}

impl HomeDir {
    /// Returns `true` only when `path` is a regular file (never following symlinks, rejecting
    /// directories, FIFOs, sockets, and hard-linked files on elevated backends).
    pub fn is_regular_file(&self, path: impl AsRef<Path>) -> io::Result<bool> {
        let opened = match self.resolve(path)? {
            Resolved::Plain(confined) => {
                return match std::fs::symlink_metadata(&confined) {
                    Ok(meta) => Ok(meta.file_type().is_file()),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                    Err(err) => Err(err),
                };
            }
            #[cfg(unix)]
            Resolved::Unix { base, names, .. } => secure::open_read_entry(base, &names),
            #[cfg(windows)]
            Resolved::Windows { base, names, guard } => {
                win_secure::open_read_entry(&base, &names, guard)
            }
        };
        match opened {
            Ok(super::HomeEntry::File { .. }) => Ok(true),
            Ok(super::HomeEntry::Dir(_)) => Ok(false),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::io;
    use std::os::unix::fs::MetadataExt as _;

    use super::super::{Backend, HomeDir};

    #[test]
    fn only_a_regular_file_of_one_link_counts_when_elevated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        std::fs::write(dir.path().join("linked"), b"x").unwrap();
        std::fs::hard_link(dir.path().join("linked"), dir.path().join("alias")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("file"), dir.path().join("soft")).unwrap();
        let owner = std::fs::metadata(dir.path()).unwrap();

        for (home, linked) in [
            (HomeDir::from_backend(dir.path(), |_| Backend::Plain), true),
            (
                HomeDir::with_owner(dir.path(), owner.uid(), owner.gid()),
                false,
            ),
        ] {
            for (name, expected) in [
                ("file", true),
                ("dir", false),
                ("missing", false),
                ("alias", linked),
            ] {
                assert_eq!(home.is_regular_file(name).unwrap(), expected, "{name}");
            }
            let err = home.is_regular_file("soft").unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        }
    }
}
