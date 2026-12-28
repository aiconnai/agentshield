//! Atomic file persistence helpers with durability (`sync_all`).
//!
//! Crate-private leaf module shared by `baseline`, `egress`, and `fix`.

use std::borrow::Cow;
use std::io::{self, Write};
use std::path::Path;

/// Atomically write `bytes` to `path`, preserving existing file permissions
/// and refusing non-regular or read-only existing destinations.
///
/// Uses `persist_noclobber` when creating a new file and `persist` when
/// replacing an existing regular file, syncing file contents before rename.
pub(crate) fn write_atomic_replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let (destination, permissions) = match path.canonicalize() {
        Ok(destination) => {
            let metadata = std::fs::metadata(&destination)?;
            let permissions = metadata.permissions();
            if !metadata.is_file() || permissions.readonly() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "destination must be a writable regular file",
                ));
            }
            std::fs::OpenOptions::new().write(true).open(&destination)?;
            (Cow::Owned(destination), Some(permissions))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (Cow::Borrowed(path), None),
        Err(error) => return Err(error),
    };
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.flush()?;
    let existed = permissions.is_some();
    if let Some(permissions) = permissions {
        file.as_file().set_permissions(permissions)?;
    }
    file.as_file().sync_all()?;
    if existed {
        file.persist(destination.as_ref()).map_err(|e| e.error)?;
    } else {
        file.persist_noclobber(destination.as_ref())
            .map_err(|e| e.error)?;
    }
    Ok(())
}
