//! Persisted state, so the kill switch and DNS settings outlive the GUI and
//! can be re-armed at boot (`yip-netguard killswitch restore`).

use crate::dns::DnsState;
use crate::killswitch::ArmedState;
use crate::{NetguardError, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a command waits for another one that holds a lock.
pub const LOCK_WAIT: Duration = Duration::from_secs(30);

/// Default state directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/yip-netguard";
const KILLSWITCH_FILE: &str = "killswitch.json";
const DNS_FILE: &str = "dns.json";
const KILLSWITCH_LOCK: &str = ".killswitch.lock";
const DNS_LOCK: &str = ".dns.lock";

/// A state file as read: absent, valid, or unreadable as JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Saved<T> {
    /// No file.
    None,
    /// The saved value.
    Valid(T),
    /// The file exists but does not parse: why.
    Corrupt(String),
}

impl<T> Saved<T> {
    /// The value, if valid.
    pub fn valid(self) -> Option<T> {
        match self {
            Saved::Valid(v) => Some(v),
            _ => None,
        }
    }
}

/// Held while a command reads and changes the state and the system, so the
/// watcher, the boot restore and the GUI's commands never interleave (a
/// disarm cannot be undone by a watcher pass that read the state just
/// before). Released on drop.
#[derive(Debug)]
pub struct StateLock {
    _file: std::fs::File,
}

/// Reads and writes the state files in one directory.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
}

impl Default for StateStore {
    fn default() -> Self {
        Self::new(DEFAULT_STATE_DIR)
    }
}

impl StateStore {
    /// A store in `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The state directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Takes the kill-switch lock, waiting up to [`LOCK_WAIT`] for another
    /// command that holds it. Take it once per command (a second take in
    /// the same process would wait for itself).
    pub fn lock_killswitch(&self) -> Result<StateLock> {
        self.lock_killswitch_within(LOCK_WAIT)
    }

    /// [`Self::lock_killswitch`] with its own deadline (the watcher waits
    /// less, so it is never stuck behind a hung command).
    pub fn lock_killswitch_within(&self, wait: Duration) -> Result<StateLock> {
        self.lock(KILLSWITCH_LOCK, wait)
    }

    /// Takes the DNS lock, waiting up to [`LOCK_WAIT`]. Separate from the
    /// kill-switch lock, so a hung D-Bus or nmcli call cannot hold up the
    /// kill switch.
    pub fn lock_dns(&self) -> Result<StateLock> {
        self.lock(DNS_LOCK, LOCK_WAIT)
    }

    /// The DNS lock if it is free right now, `None` if another command
    /// holds it (the watcher then skips its DNS pass).
    pub fn try_lock_dns(&self) -> Result<Option<StateLock>> {
        match self.lock(DNS_LOCK, Duration::ZERO) {
            Ok(l) => Ok(Some(l)),
            Err(NetguardError::Busy(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Takes the lock file `name` in the state directory (created `0600`),
    /// waiting up to `wait` for whoever holds it.
    fn lock(&self, name: &str, wait: Duration) -> Result<StateLock> {
        self.ensure_dir()?;
        self.check_owner()?;
        crate::fsutil::check_dir_private(&self.dir)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(crate::fsutil::nofollow_flag());
        }
        let file = opts.open(self.dir.join(name))?;
        let deadline = Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StateLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(NetguardError::Busy(format!(
                        "another yip-netguard command has held {name} for over {}s",
                        wait.as_secs()
                    )))
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
            }
        }
    }

    /// The armed kill switch, if any.
    pub fn killswitch(&self) -> Result<Option<ArmedState>> {
        self.load(KILLSWITCH_FILE)
    }

    /// The kill-switch state file as read, telling a corrupt file from a
    /// missing one.
    pub fn killswitch_saved(&self) -> Result<Saved<ArmedState>> {
        self.load_saved(KILLSWITCH_FILE)
    }

    /// Moves a corrupt kill-switch file aside (`killswitch.json.corrupt-...`)
    /// and returns where it went.
    pub fn quarantine_killswitch(&self) -> Result<PathBuf> {
        self.quarantine(KILLSWITCH_FILE)
    }

    /// Records the armed kill switch.
    pub fn save_killswitch(&self, st: &ArmedState) -> Result<()> {
        self.save(KILLSWITCH_FILE, st)
    }

    /// Forgets the kill-switch configuration.
    pub fn clear_killswitch(&self) -> Result<()> {
        self.forget(KILLSWITCH_FILE)
    }

    /// The applied DNS configuration, if any.
    pub fn dns(&self) -> Result<Option<DnsState>> {
        self.load(DNS_FILE)
    }

    /// The DNS state file as read, telling a corrupt file from a missing one.
    pub fn dns_saved(&self) -> Result<Saved<DnsState>> {
        self.load_saved(DNS_FILE)
    }

    /// Moves a corrupt DNS state file aside and returns where it went.
    pub fn quarantine_dns(&self) -> Result<PathBuf> {
        self.quarantine(DNS_FILE)
    }

    /// Records the applied DNS configuration.
    pub fn save_dns(&self, st: &DnsState) -> Result<()> {
        self.save(DNS_FILE, st)
    }

    /// Forgets the DNS configuration.
    pub fn clear_dns(&self) -> Result<()> {
        self.forget(DNS_FILE)
    }

    fn load_saved<T: DeserializeOwned>(&self, name: &str) -> Result<Saved<T>> {
        match std::fs::read_to_string(self.dir.join(name)) {
            Ok(s) => Ok(match serde_json::from_str(&s) {
                Ok(v) => Saved::Valid(v),
                Err(e) => Saved::Corrupt(format!("{name}: {e}")),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Saved::None),
            // Not UTF-8 is as unreadable as bad JSON.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                Ok(Saved::Corrupt(format!("{name}: {e}")))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn quarantine(&self, name: &str) -> Result<PathBuf> {
        let to = self
            .dir
            .join(format!("{name}.corrupt-{}", crate::fsutil::random_suffix()));
        std::fs::rename(self.dir.join(name), &to)?;
        Ok(to)
    }

    /// The state directory must belong to root or to this process's user:
    /// another owner could make it writable or swap its files.
    #[cfg(target_os = "linux")]
    fn check_owner(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(&self.dir)?.uid();
        // The owner of /proc/self is this process's effective uid.
        let me = std::fs::metadata("/proc/self")?.uid();
        if owner != 0 && owner != me {
            return Err(NetguardError::State(format!(
                "refusing to use {}: it is owned by uid {owner}, not by root or uid {me}",
                self.dir.display()
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn check_owner(&self) -> Result<()> {
        Ok(())
    }

    fn ensure_dir(&self) -> Result<()> {
        if !self.dir.exists() {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&self.dir)?;
        }
        Ok(())
    }

    fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        match std::fs::read_to_string(self.dir.join(name)) {
            Ok(s) => serde_json::from_str(&s)
                .map(Some)
                .map_err(|e| NetguardError::State(format!("{name}: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        self.ensure_dir()?;
        self.check_owner()?;
        let json = serde_json::to_string_pretty(value)
            .map_err(|e| NetguardError::State(format!("{name}: {e}")))?;
        crate::fsutil::replace(&self.dir, name, json.as_bytes(), 0o600)
    }

    fn forget(&self, name: &str) -> Result<()> {
        match std::fs::remove_file(self.dir.join(name)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::Backend;

    #[test]
    fn round_trips_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("nested"));
        assert!(store.killswitch().unwrap().is_none());
        assert!(store.dns().unwrap().is_none());
        store.clear_killswitch().unwrap();

        let armed = ArmedState {
            config: crate::nft::KillSwitchConfig::new("yip0"),
            cgroup_id: Some(42),
            mesh: Vec::new(),
            mesh4_unknown: false,
            mesh6_unknown: false,
            pending: false,
        };
        store.save_killswitch(&armed).unwrap();
        assert_eq!(store.killswitch().unwrap(), Some(armed));
        let st = DnsState {
            backend: Backend::ResolvConf,
            link: "yip0".into(),
            resolv_conf: Some("/etc/resolv.conf".into()),
            config: Some(crate::dns::SplitDnsConfig {
                link: "yip0".into(),
                servers: vec!["10.0.0.53:53".parse().unwrap()],
                domains: vec!["home.yip".into()],
                route_all: false,
            }),
            strict: true,
        };
        store.save_dns(&st).unwrap();
        assert_eq!(store.dns().unwrap(), Some(st));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(store.dir().join("killswitch.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        store.clear_killswitch().unwrap();
        store.clear_dns().unwrap();
        assert!(store.killswitch().unwrap().is_none());
        assert!(store.dns().unwrap().is_none());
    }

    #[test]
    fn a_corrupt_file_is_told_apart_and_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("s"));
        assert_eq!(store.killswitch_saved().unwrap(), Saved::None);
        store
            .save_dns(&DnsState {
                backend: Backend::Resolved,
                link: "yip0".into(),
                resolv_conf: None,
                config: None,
                strict: false,
            })
            .unwrap();
        std::fs::write(store.dir().join("killswitch.json"), "{nope").unwrap();
        assert!(matches!(
            store.killswitch_saved().unwrap(),
            Saved::Corrupt(_)
        ));
        assert!(matches!(store.dns_saved().unwrap(), Saved::Valid(_)));
        let moved = store.quarantine_killswitch().unwrap();
        assert!(moved.exists());
        assert!(moved.to_string_lossy().contains("killswitch.json.corrupt-"));
        assert_eq!(store.killswitch_saved().unwrap(), Saved::None);
    }

    #[test]
    fn the_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::new(dir.path().join("s"));
        let held = store.lock_killswitch().unwrap();
        let f = std::fs::File::open(store.dir().join(".killswitch.lock")).unwrap();
        assert!(matches!(
            f.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        // The DNS lock is a different one.
        let _dns = store.lock_dns().unwrap();
        drop(held);
        f.try_lock().unwrap();
    }

    #[test]
    fn corrupt_state_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("killswitch.json"), "{nope").unwrap();
        let store = StateStore::new(dir.path());
        assert!(matches!(store.killswitch(), Err(NetguardError::State(_))));
        assert_eq!(StateStore::default().dir(), Path::new(DEFAULT_STATE_DIR));
    }
}
