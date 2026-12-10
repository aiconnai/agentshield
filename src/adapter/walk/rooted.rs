//! Checked directory and regular-file access for scans and detection probes.

use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(any(unix, windows)), allow(dead_code))]
pub(in crate::adapter) enum EntryKind {
    Directory,
    File,
    Link,
    Other,
}

#[derive(Debug)]
pub(in crate::adapter) struct CheckedDir {
    path: PathBuf,
    inner: platform::Directory,
}

impl CheckedDir {
    pub(in crate::adapter) fn open(path: &Path) -> io::Result<Self> {
        if path.as_os_str().is_empty() {
            return Err(unsafe_type());
        }
        let absolute = platform_absolute(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            inner: platform::Directory::open(&absolute)?,
        })
    }

    pub(in crate::adapter) fn path(&self) -> &Path {
        &self.path
    }

    pub(in crate::adapter) fn ancestor(&self, path: &Path) -> io::Result<Self> {
        let parent = Self::open(path)?;
        let absolute = lexical_absolute(&self.path)?;
        let parent_path = lexical_absolute(path)?;
        let suffix = absolute
            .strip_prefix(parent_path)
            .map_err(|_| unsafe_type())?;
        let opened = parent.inner.subdir(suffix)?;
        if !self.inner.same_directory(&opened)? {
            return Err(unsafe_type());
        }
        Ok(parent)
    }

    pub(in crate::adapter) fn open_file(&self, path: &Path) -> io::Result<(File, Metadata)> {
        let relative = self.relative_path(path)?;
        let name = relative.file_name().ok_or_else(unsafe_type)?;
        let parent = relative.parent().ok_or_else(unsafe_type)?;
        self.inner.subdir(parent)?.open_file(name)
    }

    pub(in crate::adapter) fn kind(&self, path: &Path) -> io::Result<EntryKind> {
        let relative = self.relative_path(path)?;
        if relative.as_os_str().is_empty() {
            return Ok(EntryKind::Directory);
        }
        let name = relative.file_name().ok_or_else(unsafe_type)?;
        let parent = relative.parent().ok_or_else(unsafe_type)?;
        self.inner.subdir(parent)?.kind(name)
    }

    pub(in crate::adapter) fn is_file(&self, path: &Path) -> bool {
        self.kind(path).is_ok_and(|kind| kind == EntryKind::File)
    }

    pub(in crate::adapter) fn entries(&self, path: &Path) -> io::Result<Vec<WalkEntry>> {
        let directory = self.inner.subdir(self.relative_path(path)?)?;
        let entries = directory.entries()?;
        let mut entries: Vec<_> = entries
            .into_iter()
            .map(|(name, kind)| WalkEntry {
                path: path.join(name),
                kind,
            })
            .collect();
        entries.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        Ok(entries)
    }

    fn relative_path<'a>(&self, path: &'a Path) -> io::Result<&'a Path> {
        let relative = path.strip_prefix(&self.path).map_err(|_| unsafe_type())?;
        if relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
        {
            Ok(relative)
        } else {
            Err(unsafe_type())
        }
    }
}

#[derive(Debug)]
pub(in crate::adapter) struct WalkEntry {
    path: PathBuf,
    pub(in crate::adapter) kind: EntryKind,
}

impl WalkEntry {
    pub(in crate::adapter) fn path(&self) -> &Path {
        &self.path
    }
}

pub(super) fn root_entry(path: &Path) -> WalkEntry {
    WalkEntry {
        path: path.to_path_buf(),
        kind: EntryKind::Directory,
    }
}

pub(super) fn unsafe_type() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "path is outside the checked root or has an unsafe file type",
    )
}

#[cfg(any(unix, windows))]
fn require_regular(kind: EntryKind) -> io::Result<()> {
    match kind {
        EntryKind::File => Ok(()),
        EntryKind::Directory => Err(io::ErrorKind::IsADirectory.into()),
        EntryKind::Link | EntryKind::Other => Err(unsafe_type()),
    }
}

#[cfg(windows)]
fn platform_absolute(path: &Path) -> io::Result<PathBuf> {
    // Use native lexical resolution for drive-relative and UNC paths before
    // checking the actual components during Directory::open.
    std::path::absolute(path)
}

#[cfg(not(windows))]
fn platform_absolute(path: &Path) -> io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    // macOS exposes these system directories through fixed aliases. Open the
    // physical system path directly so ordinary temporary directories work.
    #[cfg(target_os = "macos")]
    for (alias, physical) in [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ] {
        if let Ok(suffix) = absolute.strip_prefix(alias) {
            return Ok(Path::new(physical).join(suffix));
        }
    }
    Ok(absolute)
}

#[cfg(all(test, windows))]
mod windows_tests {
    use std::path::Prefix;

    use super::*;

    #[test]
    fn drive_relative_path_opens_a_directory_on_the_current_drive() {
        let cwd = std::env::current_dir().unwrap();
        let Some(Component::Prefix(prefix)) = cwd.components().next() else {
            return;
        };
        let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
            return;
        };
        let relative = PathBuf::from(format!("{}:src", char::from(drive)));
        assert!(!relative.is_absolute());
        let directory = CheckedDir::open(&relative).unwrap();
        assert!(directory.is_file(&relative.join("lib.rs")));
    }

    #[test]
    fn absolute_unc_prefixes_are_preserved_lexically() {
        for raw in [r"\\server\share\project", r"\\?\UNC\server\share\project"] {
            let path = Path::new(raw);
            assert_eq!(platform_absolute(path).unwrap(), path);
        }
    }
}

// Git metadata pointers are only compared lexically. Opening their verified
// targets still uses CheckedDir and never uses this as a symlink resolution.
pub(in crate::adapter) fn lexical_absolute(path: &Path) -> io::Result<PathBuf> {
    let mut normalized = PathBuf::new();
    let absolute = platform_absolute(path)?;
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            _ => normalized.push(component.as_os_str()),
        }
    }
    Ok(normalized)
}

#[cfg(unix)]
mod platform {
    use std::os::unix::ffi::OsStrExt;
    use std::sync::Arc;

    use rustix::fd::OwnedFd;
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat};
    use rustix::io::Errno;

    use super::*;

    #[derive(Debug, Clone)]
    pub(super) struct Directory(Arc<OwnedFd>);

    // As in discovery, every directory component is opened from its verified
    // parent. File opens use NONBLOCK so a raced special file cannot stall us.
    const DIR_FLAGS: OFlags = OFlags::DIRECTORY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const DIR_READ_FLAGS: OFlags = DIR_FLAGS.union(OFlags::RDONLY);
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    const DIR_SEARCH_FLAGS: OFlags = DIR_FLAGS.union(OFlags::PATH);
    // Darwin sys/fcntl.h defines O_SEARCH as O_EXEC | O_DIRECTORY. rustix
    // exposes O_DIRECTORY, and O_EXEC has the stable Darwin value below.
    #[cfg(target_vendor = "apple")]
    const DIR_SEARCH_FLAGS: OFlags = DIR_FLAGS.union(OFlags::from_bits_retain(0x4000_0000));
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_vendor = "apple"
    )))]
    const DIR_SEARCH_FLAGS: OFlags = DIR_READ_FLAGS;
    const FILE_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);

    impl Directory {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let root = Self(Arc::new(open("/", DIR_SEARCH_FLAGS, Mode::empty())?));
            let relative = path
                .strip_prefix(Path::new("/"))
                .map_err(|_| unsafe_type())?;
            root.subdir(relative)
        }

        pub(super) fn subdir(&self, path: &Path) -> io::Result<Self> {
            let mut current = self.clone();
            for component in path.components() {
                let name = match component {
                    Component::Normal(name) => name,
                    Component::ParentDir => OsStr::new(".."),
                    Component::CurDir => continue,
                    _ => return Err(unsafe_type()),
                };
                let handle = match openat(current.0.as_ref(), name, DIR_SEARCH_FLAGS, Mode::empty())
                {
                    Ok(handle) => handle,
                    Err(Errno::NOTDIR)
                        if current.kind(name).is_ok_and(|kind| kind == EntryKind::File) =>
                    {
                        return Err(io::ErrorKind::NotADirectory.into());
                    }
                    Err(error) => return Err(open_error(error)),
                };
                current = Self(Arc::new(handle));
            }
            Ok(current)
        }

        pub(super) fn same_directory(&self, other: &Self) -> io::Result<bool> {
            let left = fstat(self.0.as_ref())?;
            let right = fstat(other.0.as_ref())?;
            Ok((left.st_dev, left.st_ino) == (right.st_dev, right.st_ino))
        }

        pub(super) fn open_file(&self, name: &OsStr) -> io::Result<(File, Metadata)> {
            // Reject special files before opening, then validate the opened
            // handle too because a directory entry may have changed.
            require_regular(self.kind(name)?)?;
            let file = File::from(
                openat(self.0.as_ref(), name, FILE_FLAGS, Mode::empty()).map_err(open_error)?,
            );
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(unsafe_type());
            }
            Ok((file, metadata))
        }

        pub(super) fn kind(&self, name: &OsStr) -> io::Result<EntryKind> {
            let stat = statat(self.0.as_ref(), name, AtFlags::SYMLINK_NOFOLLOW)?;
            Ok(entry_kind(FileType::from_raw_mode(stat.st_mode)))
        }

        pub(super) fn entries(&self) -> io::Result<Vec<(OsString, EntryKind)>> {
            let handle = openat(self.0.as_ref(), ".", DIR_READ_FLAGS, Mode::empty())?;
            let mut entries = Vec::new();
            for entry in Dir::new(handle)? {
                let entry = entry?;
                let name = OsStr::from_bytes(entry.file_name().to_bytes());
                if name == "." || name == ".." {
                    continue;
                }
                let kind = match entry.file_type() {
                    FileType::Unknown => match self.kind(name) {
                        Ok(kind) => kind,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                        Err(error) => return Err(error),
                    },
                    kind => entry_kind(kind),
                };
                entries.push((name.to_os_string(), kind));
            }
            Ok(entries)
        }
    }

    fn open_error(error: Errno) -> io::Error {
        match error {
            Errno::LOOP | Errno::NOTDIR => unsafe_type(),
            _ => error.into(),
        }
    }

    fn entry_kind(kind: FileType) -> EntryKind {
        match kind {
            FileType::Directory => EntryKind::Directory,
            FileType::RegularFile => EntryKind::File,
            FileType::Symlink => EntryKind::Link,
            _ => EntryKind::Other,
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::fs::OpenOptions;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Prefix;
    use std::sync::Arc;

    use super::*;

    // OPEN_REPARSE_POINT rejects links and junctions at every component.
    // Denying delete and write sharing pins the checked ancestor chain while
    // subsequently opening a descendant or enumerating a directory by path.
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const REPARSE_POINT: u32 = 0x0000_0400;

    #[derive(Debug, Clone)]
    pub(super) struct Directory {
        path: PathBuf,
        held: Vec<Arc<File>>,
    }

    impl Directory {
        pub(super) fn open(path: &Path) -> io::Result<Self> {
            let mut components = path.components();
            let Some(Component::Prefix(prefix)) = components.next() else {
                return Err(unsafe_type());
            };
            if !matches!(
                prefix.kind(),
                Prefix::Disk(_)
                    | Prefix::VerbatimDisk(_)
                    | Prefix::UNC(_, _)
                    | Prefix::VerbatimUNC(_, _)
            ) || !matches!(components.next(), Some(Component::RootDir))
            {
                return Err(unsafe_type());
            }
            let mut root = PathBuf::from(prefix.as_os_str());
            root.push(r"\");
            let handle = Arc::new(open_checked(&root, true)?.0);
            Self {
                path: root,
                held: vec![handle],
            }
            .subdir(components.as_path())
        }

        pub(super) fn subdir(&self, path: &Path) -> io::Result<Self> {
            let mut result = self.clone();
            for component in path.components() {
                match component {
                    Component::Normal(name) if !name.to_string_lossy().contains(':') => {
                        result.path.push(name);
                        result
                            .held
                            .push(Arc::new(open_checked(&result.path, true)?.0));
                    }
                    Component::ParentDir if result.held.len() > 1 => {
                        result.path.pop();
                        result.held.pop();
                    }
                    Component::CurDir => {}
                    _ => return Err(unsafe_type()),
                }
            }
            Ok(result)
        }

        pub(super) fn same_directory(&self, other: &Self) -> io::Result<bool> {
            // Both ancestor chains are held without delete or write sharing.
            Ok(self.path == other.path)
        }

        pub(super) fn open_file(&self, name: &OsStr) -> io::Result<(File, Metadata)> {
            require_regular(self.kind(name)?)?;
            open_checked(&self.path.join(name), false)
        }

        pub(super) fn kind(&self, name: &OsStr) -> io::Result<EntryKind> {
            if name.to_string_lossy().contains(':') {
                return Err(unsafe_type());
            }
            let metadata = std::fs::symlink_metadata(self.path.join(name))?;
            Ok(entry_kind(&metadata))
        }

        pub(super) fn entries(&self) -> io::Result<Vec<(OsString, EntryKind)>> {
            std::fs::read_dir(&self.path)?
                .map(|entry| {
                    let name = entry?.file_name();
                    let kind = self.kind(&name)?;
                    Ok((name, kind))
                })
                .collect()
        }
    }

    fn open_checked(path: &Path, directory: bool) -> io::Result<(File, Metadata)> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ)
            .open(path)?;
        let expected = if directory {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let metadata = file.metadata()?;
        match entry_kind(&metadata) {
            actual if actual == expected => Ok((file, metadata)),
            EntryKind::File => Err(io::ErrorKind::NotADirectory.into()),
            EntryKind::Directory => Err(io::ErrorKind::IsADirectory.into()),
            EntryKind::Link | EntryKind::Other => Err(unsafe_type()),
        }
    }

    fn entry_kind(metadata: &Metadata) -> EntryKind {
        if metadata.file_attributes() & REPARSE_POINT != 0 {
            EntryKind::Link
        } else if metadata.is_dir() {
            EntryKind::Directory
        } else if metadata.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform {
    use super::*;

    #[derive(Debug)]
    pub(super) struct Directory;

    impl Directory {
        pub(super) fn open(_: &Path) -> io::Result<Self> {
            unsupported()
        }
        pub(super) fn subdir(&self, _: &Path) -> io::Result<Self> {
            unsupported()
        }
        pub(super) fn same_directory(&self, _: &Self) -> io::Result<bool> {
            unsupported()
        }
        pub(super) fn open_file(&self, _: &OsStr) -> io::Result<(File, Metadata)> {
            unsupported()
        }
        pub(super) fn kind(&self, _: &OsStr) -> io::Result<EntryKind> {
            unsupported()
        }
        pub(super) fn entries(&self) -> io::Result<Vec<(OsString, EntryKind)>> {
            unsupported()
        }
    }

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "checked filesystem access is unavailable",
        ))
    }
}
