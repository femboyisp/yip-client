//! Persisted state, so the kill switch and DNS settings outlive the GUI and
//! can be re-armed at boot (`yip-netguard killswitch restore`).

use crate::dns::DnsState;
use crate::killswitch::ArmedState;
use crate::{NetguardError, Result};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Default state directory.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/yip-netguard";
const KILLSWITCH_FILE: &str = "killswitch.json";
const DNS_FILE: &str = "dns.json";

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

    /// The armed kill switch, if any.
    pub fn killswitch(&self) -> Result<Option<ArmedState>> {
        self.load(KILLSWITCH_FILE)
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

    /// Records the applied DNS configuration.
    pub fn save_dns(&self, st: &DnsState) -> Result<()> {
        self.save(DNS_FILE, st)
    }

    /// Forgets the DNS configuration.
    pub fn clear_dns(&self) -> Result<()> {
        self.forget(DNS_FILE)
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
    fn corrupt_state_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("killswitch.json"), "{nope").unwrap();
        let store = StateStore::new(dir.path());
        assert!(matches!(store.killswitch(), Err(NetguardError::State(_))));
        assert_eq!(StateStore::default().dir(), Path::new(DEFAULT_STATE_DIR));
    }
}
