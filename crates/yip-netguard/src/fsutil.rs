//! Safe file replacement for a helper that runs as root, following the
//! `secure_replace` pattern of the upgrade tooling (yip-client #60):
//! * the directory must not be group- or world-writable, so nobody else can
//!   swap files in it;
//! * data goes to a randomly named temp file opened
//!   `O_CREAT | O_EXCL | O_NOFOLLOW` (never an existing file or a symlink),
//!   with the final mode set before anything is written;
//! * it is fsynced, renamed over the target (which replaces a symlink at
//!   the target rather than following it), and the directory is fsynced.

use crate::{NetguardError, Result};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::Path;

/// An unpredictable hex suffix for temp file names.
pub fn random_suffix() -> String {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(d.as_nanos());
    }
    format!("{:016x}", h.finish())
}

/// Fails if `dir` is writable by its group or by everyone.
pub fn check_dir_private(dir: &Path) -> Result<()> {
    let meta = std::fs::metadata(dir)?;
    if !meta.is_dir() {
        return Err(NetguardError::State(format!(
            "{} is not a directory",
            dir.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(NetguardError::State(format!(
                "refusing to write in {}: it is group- or world-writable",
                dir.display()
            )));
        }
    }
    Ok(())
}

fn open_new(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode).custom_flags(nofollow_flag());
    }
    #[cfg(not(unix))]
    let _ = mode;
    opts.open(path)
}

/// `O_NOFOLLOW` for [`std::os::unix::fs::OpenOptionsExt::custom_flags`].
#[cfg(target_os = "linux")]
pub fn nofollow_flag() -> i32 {
    libc::O_NOFOLLOW
}

/// `O_NOFOLLOW` is only used on Linux.
#[cfg(all(unix, not(target_os = "linux")))]
pub fn nofollow_flag() -> i32 {
    0
}

/// Atomically replaces `dir/name` with `data`, readable per `mode`.
pub fn replace(dir: &Path, name: &str, data: &[u8], mode: u32) -> Result<()> {
    check_dir_private(dir)?;
    let tmp = dir.join(format!(".{name}.yip-netguard-{}.tmp", random_suffix()));
    let result = (|| -> std::io::Result<()> {
        let mut f = open_new(&tmp, mode)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The umask may have narrowed the create mode.
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, dir.join(name))?;
        #[cfg(unix)]
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result.map_err(Into::into)
}

/// Rewrites an existing file in place (for a bind-mounted target, where a
/// rename fails with `EBUSY`), refusing to follow a symlink.
pub fn rewrite_in_place(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nofollow_flag());
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_writes_with_mode_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        replace(dir.path(), "f", b"one", 0o600).unwrap();
        replace(dir.path(), "f", b"two", 0o644).unwrap();
        assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.path().join("f"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o644);
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn replace_swaps_a_symlink_instead_of_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, dir.path().join("f")).unwrap();
        replace(dir.path(), "f", b"new", 0o600).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(!std::fs::symlink_metadata(dir.path().join("f"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_writable_dirs_and_symlinked_in_place_targets() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(replace(&open, "f", b"x", 0o600).is_err());
        assert!(check_dir_private(&dir.path().join("missing")).is_err());
        let file = dir.path().join("plain");
        std::fs::write(&file, "x").unwrap();
        assert!(check_dir_private(&file).is_err());

        let target = dir.path().join("t");
        std::fs::write(&target, "orig").unwrap();
        let link = dir.path().join("l");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(rewrite_in_place(&link, b"evil").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "orig");
        rewrite_in_place(&target, b"new").unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
    }

    #[test]
    fn suffixes_differ() {
        assert_ne!(random_suffix(), random_suffix());
    }
}
