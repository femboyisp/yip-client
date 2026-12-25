//! Writing files as root without being redirected (#60 security review).
//!
//! [`TrustedDir`] opens a directory once, `O_DIRECTORY|O_NOFOLLOW`, checks on
//! that descriptor that it is owned by the expected uid and not group- or
//! world-writable, and then does every operation relative to the
//! descriptor (`openat`, `renameat`, `statat`, `unlinkat`). A directory
//! swapped or symlinked after the check cannot redirect a write, and the
//! final path component is never followed.
//!
//! [`TrustedDir::replace`] writes a randomly named `O_CREAT|O_EXCL|O_NOFOLLOW`
//! 0600 temp file, sets owner and mode on its descriptor before any data,
//! fsyncs it, renames it over the target, and fsyncs the directory.

use crate::errors::YipError;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The owner a directory must have before root writes into it.
pub const TRUSTED_DIR_OWNER: u32 = 0;

/// Final permissions and owner of a written file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMeta {
    pub mode: u32,
    /// `(uid, gid)`; `None` keeps the writer's.
    pub owner: Option<(u32, u32)>,
}

fn io_err(what: impl std::fmt::Display, e: impl std::fmt::Display) -> YipError {
    YipError::Io(format!("{what}: {e}"))
}

/// A random temp-file suffix. A failing RNG is an error, not a weaker name.
pub fn random_suffix() -> Result<String, YipError> {
    let mut b = [0u8; 12];
    getrandom::fill(&mut b).map_err(|e| io_err("random temp name", e))?;
    Ok(crate::certificate::hex_encode(&b))
}

fn check_name(name: &str) -> Result<(), YipError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(YipError::Io(format!("bad file name {name:?}")));
    }
    Ok(())
}

/// Split `path` into its directory and file name.
pub fn split(path: &Path) -> Result<(PathBuf, String), YipError> {
    let name = path
        .file_name()
        .ok_or_else(|| YipError::Io(format!("{} has no file name", path.display())))?
        .to_string_lossy()
        .into_owned();
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((dir, name))
}

/// A held exclusive lock (`flock`); released when dropped.
#[derive(Debug)]
pub struct DirLock(File);

impl Drop for DirLock {
    /// Unlock explicitly: a child forked by another thread holds a copy of
    /// the descriptor until it execs, and closing ours alone would leave the
    /// lock held until then.
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use rustix::fs::{AtFlags, Mode, OFlags};
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A directory opened and checked once; see the module docs.
    #[derive(Debug)]
    pub struct TrustedDir {
        fd: OwnedFd,
        path: PathBuf,
    }

    impl TrustedDir {
        /// Open `dir` (not through a symlink) and require it to be owned by
        /// `owner` and not group/world-writable.
        pub fn open(dir: &Path, owner: u32) -> Result<Self, YipError> {
            let fd = rustix::fs::open(
                dir,
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| io_err(format!("refusing to write in {}", dir.display()), e))?;
            let st = rustix::fs::fstat(&fd).map_err(|e| io_err(dir.display(), e))?;
            if st.st_uid != owner {
                return Err(YipError::Io(format!(
                    "refusing to write in {}: owned by uid {}, not {owner}",
                    dir.display(),
                    st.st_uid
                )));
            }
            if (st.st_mode as u32) & 0o022 != 0 {
                return Err(YipError::Io(format!(
                    "refusing to write in {}: it is group- or world-writable ({:o})",
                    dir.display(),
                    (st.st_mode as u32) & 0o777
                )));
            }
            Ok(Self {
                fd,
                path: dir.to_path_buf(),
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Create `name` new and owner-only; never an existing file, never
        /// through a symlink.
        pub fn create_private(&self, name: &str) -> Result<File, YipError> {
            check_name(name)?;
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| io_err(format!("creating {}", self.path.join(name).display()), e))?;
            Ok(File::from(fd))
        }

        /// The mode and owner of the regular file `name`, if there is one.
        pub fn meta(&self, name: &str) -> Option<FileMeta> {
            check_name(name).ok()?;
            let st = rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
            ((st.st_mode as u32) & 0o170000 == 0o100000).then_some(FileMeta {
                mode: (st.st_mode as u32) & 0o7777,
                owner: Some((st.st_uid, st.st_gid)),
            })
        }

        /// A path that runs exactly the file `name` in this (checked)
        /// directory, valid while the returned [`ExecPath`] lives. `name`
        /// must be a regular file (not a symlink) owned by `owner` and not
        /// group- or world-writable. On Linux the path goes through this
        /// descriptor (`/proc/self/fd/N/name`), so a directory swapped or
        /// renamed after the check cannot change what runs.
        pub fn checked_exec(&self, name: &str, owner: u32) -> Result<ExecPath, YipError> {
            check_name(name)?;
            let shown = self.path.join(name);
            let st = rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|e| io_err(format!("refusing to run {}", shown.display()), e))?;
            if (st.st_mode as u32) & 0o170000 != 0o100000 {
                return Err(YipError::Io(format!(
                    "refusing to run {}: not a regular file",
                    shown.display()
                )));
            }
            if st.st_uid != owner || (st.st_mode as u32) & 0o022 != 0 {
                return Err(YipError::Io(format!(
                    "refusing to run {}: owned by uid {} with mode {:o} (want uid {owner}, \
                     not group- or world-writable)",
                    shown.display(),
                    st.st_uid,
                    (st.st_mode as u32) & 0o7777
                )));
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::AsRawFd;
                // A duplicate without close-on-exec, so a script's
                // interpreter can open the path too.
                let fd = rustix::io::dup(&self.fd).map_err(|e| io_err("dup", e))?;
                let path = PathBuf::from(format!("/proc/self/fd/{}/{name}", fd.as_raw_fd()));
                Ok(ExecPath {
                    _fd: Some(fd),
                    path,
                })
            }
            #[cfg(not(target_os = "linux"))]
            Ok(ExecPath {
                _fd: None,
                path: shown,
            })
        }

        /// Read the regular file `name` (not through a symlink).
        pub fn read(&self, name: &str) -> Result<Vec<u8>, YipError> {
            check_name(name)?;
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| io_err(format!("reading {}", self.path.join(name).display()), e))?;
            let mut f = File::from(fd);
            let mut buf = Vec::new();
            f.read_to_end(&mut buf)?;
            Ok(buf)
        }

        /// Replace `name` with `data`; see the module docs.
        pub fn replace(&self, name: &str, data: &[u8], meta: FileMeta) -> Result<(), YipError> {
            check_name(name)?;
            let tmp = format!(".{name}.yip-{}.tmp", random_suffix()?);
            let f = self.create_private(&tmp)?;
            let result = (|| -> Result<(), YipError> {
                let mut f = f;
                if let Some((uid, gid)) = meta.owner {
                    std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
                }
                // fchmod after fchown (chown clears set-id bits), before data.
                f.set_permissions(std::fs::Permissions::from_mode(meta.mode))?;
                f.write_all(data)?;
                f.sync_all()?;
                drop(f);
                rustix::fs::renameat(&self.fd, tmp.as_str(), &self.fd, name)
                    .map_err(|e| io_err(format!("renaming over {name}"), e))?;
                rustix::fs::fsync(&self.fd).map_err(|e| io_err("fsync directory", e))?;
                Ok(())
            })();
            if result.is_err() {
                let _ = rustix::fs::unlinkat(&self.fd, tmp.as_str(), AtFlags::empty());
            }
            result
        }

        /// Take the exclusive lock file `name`, failing at once if another
        /// process holds it. A stale file left by a crash is not a lock.
        pub fn lock(&self, name: &str) -> Result<DirLock, YipError> {
            check_name(name)?;
            let fd = rustix::fs::openat(
                &self.fd,
                name,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| io_err(format!("lock {}", self.path.join(name).display()), e))?;
            let f = File::from(fd);
            if f.metadata()?.uid()
                != rustix::fs::fstat(&self.fd)
                    .map(|s| s.st_uid)
                    .unwrap_or(u32::MAX)
            {
                return Err(YipError::Io(format!(
                    "lock {} is not owned by the directory's owner",
                    self.path.join(name).display()
                )));
            }
            f.try_lock().map_err(|e| {
                YipError::Io(format!(
                    "another upgrade is running (lock {}: {e})",
                    self.path.join(name).display()
                ))
            })?;
            Ok(DirLock(f))
        }
    }
}

/// See `TrustedDir::checked_exec`.
#[derive(Debug)]
pub struct ExecPath {
    #[cfg(unix)]
    _fd: Option<std::os::fd::OwnedFd>,
    pub path: PathBuf,
}

#[cfg(not(unix))]
mod imp {
    use super::*;

    /// Windows: no POSIX owner/mode; the install directory's ACLs apply.
    #[derive(Debug)]
    pub struct TrustedDir {
        path: PathBuf,
    }

    impl TrustedDir {
        pub fn open(dir: &Path, _owner: u32) -> Result<Self, YipError> {
            if !dir.is_dir() {
                return Err(YipError::Io(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
            Ok(Self {
                path: dir.to_path_buf(),
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn create_private(&self, name: &str) -> Result<File, YipError> {
            check_name(name)?;
            Ok(std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.path.join(name))?)
        }

        pub fn meta(&self, name: &str) -> Option<FileMeta> {
            std::fs::symlink_metadata(self.path.join(name))
                .ok()
                .filter(|m| m.is_file())
                .map(|_| FileMeta {
                    mode: 0o644,
                    owner: None,
                })
        }

        pub fn read(&self, name: &str) -> Result<Vec<u8>, YipError> {
            check_name(name)?;
            Ok(std::fs::read(self.path.join(name))?)
        }

        pub fn checked_exec(&self, name: &str, _owner: u32) -> Result<ExecPath, YipError> {
            check_name(name)?;
            Ok(ExecPath {
                path: self.path.join(name),
            })
        }

        pub fn replace(&self, name: &str, data: &[u8], _meta: FileMeta) -> Result<(), YipError> {
            check_name(name)?;
            let tmp = format!(".{name}.yip-{}.tmp", random_suffix()?);
            let mut f = self.create_private(&tmp)?;
            let r = f.write_all(data).and_then(|_| f.sync_all()).and_then(|_| {
                drop(f);
                std::fs::rename(self.path.join(&tmp), self.path.join(name))
            });
            if r.is_err() {
                let _ = std::fs::remove_file(self.path.join(&tmp));
            }
            Ok(r?)
        }

        pub fn lock(&self, name: &str) -> Result<DirLock, YipError> {
            check_name(name)?;
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.path.join(name))?;
            f.try_lock()
                .map_err(|e| YipError::Io(format!("another upgrade is running: {e}")))?;
            Ok(DirLock(f))
        }
    }
}

pub use imp::TrustedDir;

/// [`TrustedDir::replace`] for a path.
pub fn secure_replace(
    path: &Path,
    data: &[u8],
    meta: FileMeta,
    trusted_owner: u32,
) -> Result<(), YipError> {
    let (dir, name) = split(path)?;
    TrustedDir::open(&dir, trusted_owner)?.replace(&name, data, meta)
}

/// Whether `dir` may be written by root ([`TrustedDir::open`] succeeds).
pub fn check_dir_trusted(dir: &Path, owner: u32) -> Result<(), YipError> {
    TrustedDir::open(dir, owner).map(|_| ())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn me(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().uid()
    }

    #[test]
    fn refuses_untrusted_directories() {
        let dir = tempfile::tempdir().unwrap();
        let owner = me(dir.path());
        let meta = FileMeta {
            mode: 0o600,
            owner: None,
        };
        let e = TrustedDir::open(dir.path(), owner.wrapping_add(1)).unwrap_err();
        assert!(e.to_string().contains("owned by uid"), "{e}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let e = check_dir_trusted(dir.path(), owner).unwrap_err();
        assert!(e.to_string().contains("world-writable"), "{e}");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        secure_replace(&dir.path().join("f"), b"x", meta, owner).unwrap();
        assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), b"x");
        // A symlinked directory is not followed (O_NOFOLLOW on the dir).
        let link = dir.path().join("linkdir");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert!(TrustedDir::open(&link, owner).is_err());
        assert!(check_dir_trusted(&dir.path().join("nope"), owner).is_err());
        assert!(check_dir_trusted(&dir.path().join("f"), owner).is_err());
        let td = TrustedDir::open(dir.path(), owner).unwrap();
        assert_eq!(td.path(), dir.path());
        for bad in ["", ".", "..", "a/b"] {
            assert!(td.create_private(bad).is_err());
        }
        assert!(split(Path::new("/")).is_err());
        assert_eq!(split(Path::new("f")).unwrap().0, PathBuf::from("."));
    }

    #[test]
    fn never_follows_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let td = TrustedDir::open(dir.path(), me(dir.path())).unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"precious").unwrap();
        // A planted symlink at a temp name is refused, not followed.
        std::os::unix::fs::symlink(&outside, dir.path().join(".planted.tmp")).unwrap();
        assert!(td.create_private(".planted.tmp").is_err());
        // A dangling one too: nothing is created through it.
        std::os::unix::fs::symlink(dir.path().join("through"), dir.path().join(".dangling"))
            .unwrap();
        assert!(td.create_private(".dangling").is_err());
        assert!(!dir.path().join("through").exists());
        // Reads and metadata do not follow a symlink either.
        std::os::unix::fs::symlink(&outside, dir.path().join("lnk")).unwrap();
        assert!(td.read("lnk").is_err());
        assert!(td.meta("lnk").is_none());
        assert_eq!(std::fs::read(&outside).unwrap(), b"precious");
        // A symlink at the destination is replaced, its target untouched.
        let meta = FileMeta {
            mode: 0o600,
            owner: None,
        };
        td.replace("lnk", b"restored", meta).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"precious");
        assert!(std::fs::symlink_metadata(dir.path().join("lnk"))
            .unwrap()
            .is_file());
        assert_eq!(td.read("lnk").unwrap(), b"restored");
        // No temp files left behind.
        assert!(!std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".yip-")));
    }

    #[test]
    fn modes_are_never_wider_than_final() {
        let dir = tempfile::tempdir().unwrap();
        let td = TrustedDir::open(dir.path(), me(dir.path())).unwrap();
        let f = td.create_private(".fresh").unwrap();
        let created = f.metadata().unwrap().mode() & 0o7777;
        assert_eq!(created, 0o600);
        drop(f);
        let m = std::fs::metadata(dir.path()).unwrap();
        for final_mode in [0o600, 0o640, 0o644, 0o700, 0o755] {
            assert_eq!(created & !final_mode, 0, "{final_mode:o}");
            let name = format!("f{final_mode:o}");
            td.replace(
                &name,
                b"data",
                FileMeta {
                    mode: final_mode,
                    owner: Some((m.uid(), m.gid())),
                },
            )
            .unwrap();
            assert_eq!(td.meta(&name).unwrap().mode, final_mode);
        }
        assert!(td.meta("absent").is_none());
    }

    #[test]
    fn lock_is_exclusive_and_ignores_stale_files() {
        let dir = tempfile::tempdir().unwrap();
        let td = TrustedDir::open(dir.path(), me(dir.path())).unwrap();
        // A stale lock file from a crash is not a lock.
        std::fs::write(dir.path().join("l"), b"").unwrap();
        let held = td.lock("l").unwrap();
        let e = td.lock("l").unwrap_err();
        assert!(e.to_string().contains("another upgrade"), "{e}");
        drop(held);
        td.lock("l").unwrap();
        // A symlink in place of the lock is refused.
        std::os::unix::fs::symlink(dir.path().join("l"), dir.path().join("l2")).unwrap();
        assert!(td.lock("l2").is_err());
    }

    #[test]
    fn random_suffixes_differ() {
        assert_ne!(random_suffix().unwrap(), random_suffix().unwrap());
    }
}
