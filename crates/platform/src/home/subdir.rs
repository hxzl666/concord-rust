use std::io;
use std::path::{Path, PathBuf};

use super::{HomeDir, invalid};

impl HomeDir {
    pub fn confine_profile_file(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        Ok(self.join(self.profile_relative(path.as_ref())?))
    }

    /// Like [`Self::confine_profile_file`], falling back to read-only `SAFE_PATHS` entries
    /// for absolute paths outside the home directory (never bypassing protected host state inside home).
    pub fn confine_profile_file_read(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let path = path.as_ref();
        if self.confined_relative(path).is_ok() {
            return self.confine_profile_file(path);
        }
        self.confine_safe_path(path)
    }

    /// Like [`Self::confine_profile_file`], additionally requiring a non-empty relative path
    /// below the home root so neither the lexical nor canonical home root itself is accepted.
    pub fn confine_profile_subdir(&self, path: impl AsRef<Path>) -> io::Result<PathBuf> {
        let relative = self.profile_relative(path.as_ref())?;
        if relative.as_os_str().is_empty() {
            return Err(invalid("must be a subdirectory of home directory"));
        }
        Ok(self.join(relative))
    }

    fn profile_relative(&self, path: &Path) -> io::Result<PathBuf> {
        let relative = self.confined_relative(path)?;
        if let Some(first) = relative.components().next() {
            let text = first.as_os_str().to_string_lossy();
            let lower = text.to_ascii_lowercase();
            if lower == "mitm"
                || lower.starts_with("database.sqlite")
                || lower == "shared_preferences.json"
            {
                return Err(invalid("profile cannot access protected host state"));
            }
        }
        Ok(relative)
    }
}
