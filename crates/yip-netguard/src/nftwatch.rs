//! Wakes the kill-switch watcher as soon as the nftables ruleset changes.
//!
//! Without policy routing, nothing blocks between another program's
//! `nft flush ruleset` (a firewall reload) and the watcher's re-arm. The
//! watcher therefore listens to `nft monitor` and runs a pass on every
//! ruleset event, which shrinks that gap to the time a pass takes (the
//! event, `nft list table`, the arm transaction): milliseconds, not the
//! poll interval. The poll stays as the fallback. When `nft monitor` ends
//! or cannot start, it is started again after [`RESTART_DELAY`], and the
//! poll keeps running meanwhile.

use std::io::BufRead;
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::time::Duration;

/// How long to wait before starting `nft monitor` again after it ended.
pub const RESTART_DELAY: Duration = Duration::from_secs(1);

/// What the event source tells the watcher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `nft monitor` was started (its subscription follows within moments).
    Started,
    /// The ruleset changed (any `nft monitor` line).
    Changed,
    /// `nft monitor` ended or could not start; it is restarted.
    SourceEnded(String),
}

/// Whether an `nft monitor` line is worth a pass: anything but a blank
/// line and the harmless `# new generation ...` comment. Any other comment
/// counts, notably `# ERROR: We lost some netlink events!`, after which the
/// kernel must be checked.
pub fn is_change(line: &str) -> bool {
    let l = line.trim();
    !l.is_empty() && !l.starts_with("# new generation")
}

/// Runs `nft monitor` in a background thread for as long as the process
/// lives, sending an [`Event`] per change and per restart. Returns at once.
/// Stops when the receiver is gone.
pub fn spawn(nft: &str, tx: Sender<Event>) {
    let nft = nft.to_string();
    std::thread::spawn(move || loop {
        let ended = match Command::new(&nft)
            .args(["monitor", "ruleset"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                if tx.send(Event::Started).is_err() {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                let out = child.stdout.take().expect("piped stdout");
                for line in std::io::BufReader::new(out).lines() {
                    match line {
                        Ok(l) if is_change(&l) => {
                            if tx.send(Event::Changed).is_err() {
                                let _ = child.kill();
                                let _ = child.wait();
                                return;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                let _ = child.kill();
                match child.wait() {
                    Ok(st) => format!("nft monitor ended ({st})"),
                    Err(e) => format!("nft monitor ended: {e}"),
                }
            }
            Err(e) => format!("cannot start nft monitor: {e}"),
        };
        if tx.send(Event::SourceEnded(ended)).is_err() {
            return;
        }
        std::thread::sleep(RESTART_DELAY);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_any_event_line() {
        assert!(is_change("delete table inet yip_killswitch"));
        assert!(is_change("add rule inet filter input accept"));
        assert!(!is_change(""));
        assert!(!is_change("   "));
        assert!(!is_change("# new generation 7 by process 12 (nft)"));
        assert!(is_change("# ERROR: We lost some netlink events!"));
        assert!(is_change("# something else"));
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_nft_is_reported_and_retried() {
        let (tx, rx) = std::sync::mpsc::channel();
        spawn("/nonexistent/nft", tx);
        for _ in 0..2 {
            match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
                Event::SourceEnded(why) => assert!(why.contains("cannot start"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
    }

    /// A fake `nft` that prints two events and exits: both arrive, then the
    /// end is reported, then it is started again.
    #[cfg(unix)]
    #[test]
    fn events_arrive_and_an_ended_source_restarts() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("nft");
        std::fs::write(
            &fake,
            "#!/bin/sh\necho '# new generation 1'\necho 'delete table inet yip_killswitch'\necho 'add table inet yip_killswitch'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        spawn(fake.to_str().unwrap(), tx);
        let next = || rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(next(), Event::Started);
        assert_eq!(next(), Event::Changed);
        assert_eq!(next(), Event::Changed);
        assert!(matches!(next(), Event::SourceEnded(_)));
        assert_eq!(next(), Event::Started, "started again");
        assert_eq!(next(), Event::Changed);
    }
}
