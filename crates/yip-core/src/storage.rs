use crate::errors::YipError;
use std::collections::HashMap;
use std::sync::RwLock;

pub trait SecretStore: Send + Sync {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError>;
    fn get_secret(&self, key: &str) -> Result<String, YipError>;
    fn delete_secret(&self, key: &str) -> Result<(), YipError>;
}

#[derive(Debug, Clone)]
pub struct KeyringStore {
    service: String,
}

impl KeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    pub fn service(&self) -> &str {
        &self.service
    }
}

impl SecretStore for KeyringStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry
            .set_password(secret)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<String, YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry
            .get_password()
            .map_err(|e| YipError::Keyring(e.to_string()))
    }

    fn delete_secret(&self, key: &str) -> Result<(), YipError> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        entry
            .delete_credential()
            .map_err(|e| YipError::Keyring(e.to_string()))?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct InMemoryStore {
    map: RwLock<HashMap<String, String>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(HashMap::new()),
        }
    }
}

impl Default for InMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretStore for InMemoryStore {
    fn set_secret(&self, key: &str, secret: &str) -> Result<(), YipError> {
        let mut map = self
            .map
            .write()
            .map_err(|e| YipError::Keyring(format!("Lock poisoned: {e}")))?;
        map.insert(key.to_string(), secret.to_string());
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<String, YipError> {
        let map = self
            .map
            .read()
            .map_err(|e| YipError::Keyring(format!("Lock poisoned: {e}")))?;
        map.get(key)
            .cloned()
            .ok_or_else(|| YipError::Keyring(format!("Key '{key}' not found")))
    }

    fn delete_secret(&self, key: &str) -> Result<(), YipError> {
        let mut map = self
            .map
            .write()
            .map_err(|e| YipError::Keyring(format!("Lock poisoned: {e}")))?;
        map.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn test_in_memory_store_poisoned_lock() {
        let store = Arc::new(InMemoryStore::new());
        let store_clone = store.clone();

        let _ = std::thread::spawn(move || {
            let _guard = store_clone.map.write().unwrap();
            panic!("intentional panic to poison lock");
        })
        .join();

        assert!(store.set_secret("k", "v").is_err());
        assert!(store.get_secret("k").is_err());
        assert!(store.delete_secret("k").is_err());
    }
}
