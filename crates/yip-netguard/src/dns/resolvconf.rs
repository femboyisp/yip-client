//! The resolv.conf fallback for systems without systemd-resolved or
//! NetworkManager (Void, Alpine).
//!
//! The change is reversible from the file alone, so no backup copy is kept.
//! Applying does three things:
//! * it puts a marked block at the top with the mesh nameserver(s) and a
//!   `search` line holding the mesh domains followed by the original search
//!   domains;
//! * it comments out the original `search`/`domain` lines (glibc only honours
//!   the last one) with a recognisable prefix;
//! * in `route_all` mode it comments out the original `nameserver` lines too.
//!
//! Reverting deletes the block and uncomments the prefixed lines, which also
//! works after the file was edited elsewhere in the meantime. Applying
//! reverts first, so it is idempotent.
//!
//! This is not split DNS: glibc asks the first nameserver for every name, so
//! the mesh server has to answer or forward everything (yipd's stub does).
//! When it answers REFUSED or times out, glibc moves on to the original
//! nameservers that follow, unless `route_all` disabled them.

use super::{Backend, SplitDnsConfig};
use crate::Result;
use std::io::Write;
use std::path::Path;

/// Default resolv.conf path.
pub const DEFAULT_PATH: &str = "/etc/resolv.conf";
/// First line of the managed block.
pub const BEGIN_MARK: &str = "# BEGIN yip-netguard (mesh DNS, removed on disconnect)";
/// Last line of the managed block.
pub const END_MARK: &str = "# END yip-netguard";
/// Prefix for original lines disabled while the block is present.
pub const DISABLED_PREFIX: &str = "#yip-netguard-off# ";

fn keyword(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or("")
}

/// Removes the managed block and re-enables the lines it disabled.
pub fn strip(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut in_block = false;
    for line in content.lines() {
        if line == BEGIN_MARK {
            in_block = true;
            continue;
        }
        if in_block {
            if line == END_MARK {
                in_block = false;
                continue;
            }
            // A block whose end marker was lost ends at the first line that
            // the block itself could not have written.
            if matches!(keyword(line), "nameserver" | "search") {
                continue;
            }
            in_block = false;
        }
        out.push_str(line.strip_prefix(DISABLED_PREFIX).unwrap_or(line));
        out.push('\n');
    }
    out
}

/// Returns `content` with the managed block for `cfg` applied. `cfg` must
/// come from [`SplitDnsConfig::validated`] and use port 53.
pub fn apply(content: &str, cfg: &SplitDnsConfig) -> Result<String> {
    cfg.require_port_53(Backend::ResolvConf)?;
    let base = strip(content);

    let mut search: Vec<String> = cfg.domains.clone();
    for line in base.lines() {
        if matches!(keyword(line), "search" | "domain") {
            for d in line.split_whitespace().skip(1) {
                if !search.iter().any(|s| s == d) {
                    search.push(d.to_string());
                }
            }
        }
    }

    let mut out = String::new();
    out.push_str(BEGIN_MARK);
    out.push('\n');
    for s in &cfg.servers {
        out.push_str(&format!("nameserver {}\n", s.ip()));
    }
    if !search.is_empty() {
        out.push_str(&format!("search {}\n", search.join(" ")));
    }
    out.push_str(END_MARK);
    out.push('\n');
    for line in base.lines() {
        let disable = match keyword(line) {
            "search" | "domain" => true,
            "nameserver" => cfg.route_all,
            _ => false,
        };
        if disable {
            out.push_str(DISABLED_PREFIX);
        }
        out.push_str(line);
        out.push('\n');
    }
    Ok(out)
}

/// Writes `content` to `path`. A regular file is replaced atomically
/// (temporary file and rename beside the real target, so a symlinked
/// resolv.conf stays a symlink). A bind-mounted file, where rename fails
/// with `EBUSY` (containers, `ip netns exec`), is rewritten in place.
pub fn write_file(path: &Path, content: &str) -> Result<()> {
    let target = std::fs::canonicalize(path)?;
    let dir = target.parent().unwrap_or_else(|| Path::new("/"));
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "resolv.conf".into());
    let tmp = dir.join(format!(".{name}.yip-netguard.tmp"));
    let atomic = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &target)
    })();
    match atomic {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            // EBUSY: the target is a mount point.
            if e.raw_os_error() == Some(16) {
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&target)?;
                f.write_all(content.as_bytes())?;
                f.sync_all()?;
                Ok(())
            } else {
                Err(e.into())
            }
        }
    }
}

/// Applies the managed block to the file at `path`.
pub fn apply_file(path: &Path, cfg: &SplitDnsConfig) -> Result<()> {
    let current = std::fs::read_to_string(path)?;
    let next = apply(&current, cfg)?;
    if next != current {
        write_file(path, &next)?;
    }
    Ok(())
}

/// Removes the managed block from the file at `path`, if present.
pub fn revert_file(path: &Path) -> Result<()> {
    let current = std::fs::read_to_string(path)?;
    let next = strip(&current);
    if next != current {
        write_file(path, &next)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIG: &str = "# Generated by dhcpcd\nsearch lan example.org\nnameserver 192.168.1.1\nnameserver 2001:db8::1\noptions edns0\n";

    fn cfg(route_all: bool) -> SplitDnsConfig {
        SplitDnsConfig {
            link: "yip0".into(),
            servers: vec!["[fd00:7969::53]:53".parse().unwrap()],
            domains: vec!["home.yip".into()],
            route_all,
        }
    }

    #[test]
    fn apply_prepends_block_and_merges_search() {
        let out = apply(ORIG, &cfg(false)).unwrap();
        let expected = format!(
            "{BEGIN_MARK}\nnameserver fd00:7969::53\nsearch home.yip lan example.org\n{END_MARK}\n# Generated by dhcpcd\n{DISABLED_PREFIX}search lan example.org\nnameserver 192.168.1.1\nnameserver 2001:db8::1\noptions edns0\n"
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn route_all_disables_original_nameservers() {
        let out = apply(ORIG, &cfg(true)).unwrap();
        assert!(out.contains(&format!("{DISABLED_PREFIX}nameserver 192.168.1.1")));
        assert!(out.contains(&format!("{DISABLED_PREFIX}nameserver 2001:db8::1")));
        let active: Vec<&str> = out
            .lines()
            .filter(|l| l.starts_with("nameserver"))
            .collect();
        assert_eq!(active, vec!["nameserver fd00:7969::53"]);
    }

    #[test]
    fn apply_is_idempotent_and_strip_restores() {
        let once = apply(ORIG, &cfg(false)).unwrap();
        let twice = apply(&once, &cfg(false)).unwrap();
        assert_eq!(once, twice);
        assert_eq!(strip(&once), ORIG);
        assert_eq!(strip(&apply(ORIG, &cfg(true)).unwrap()), ORIG);
        assert_eq!(strip(ORIG), ORIG);
    }

    #[test]
    fn strip_survives_lost_end_marker_and_later_edits() {
        let applied = apply(ORIG, &cfg(false)).unwrap();
        let broken = applied.replace(&format!("{END_MARK}\n"), "");
        assert_eq!(strip(&broken), ORIG);
        // Something appended a line while the block was there.
        let edited = format!("{applied}nameserver 9.9.9.9\n");
        assert_eq!(strip(&edited), format!("{ORIG}nameserver 9.9.9.9\n"));
    }

    #[test]
    fn apply_on_empty_file_and_multiple_servers() {
        let c = SplitDnsConfig {
            servers: vec![
                "10.7.0.1:53".parse().unwrap(),
                "[fd00::1]:53".parse().unwrap(),
            ],
            domains: vec![],
            route_all: true,
            ..cfg(true)
        };
        let out = apply("", &c).unwrap();
        assert_eq!(
            out,
            format!("{BEGIN_MARK}\nnameserver 10.7.0.1\nnameserver fd00::1\n{END_MARK}\n")
        );
        assert_eq!(strip(&out), "");
    }

    #[test]
    fn apply_rejects_non_53_port() {
        let c = SplitDnsConfig {
            servers: vec!["[::1]:5353".parse().unwrap()],
            ..cfg(false)
        };
        assert!(apply(ORIG, &c).is_err());
    }

    #[test]
    fn file_apply_and_revert_keep_symlink_and_mode() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.conf");
        std::fs::write(&real, ORIG).unwrap();
        let link = dir.path().join("resolv.conf");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(not(unix))]
        std::fs::copy(&real, &link).unwrap();

        apply_file(&link, &cfg(false)).unwrap();
        apply_file(&link, &cfg(false)).unwrap();
        let content = std::fs::read_to_string(&link).unwrap();
        assert!(content.starts_with(BEGIN_MARK));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink());
            let mode = std::fs::metadata(&real).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
        revert_file(&link).unwrap();
        revert_file(&link).unwrap();
        assert_eq!(std::fs::read_to_string(&link).unwrap(), ORIG);
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn missing_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("none");
        assert!(apply_file(&p, &cfg(false)).is_err());
        assert!(revert_file(&p).is_err());
        assert!(write_file(&p, "x").is_err());
    }
}
