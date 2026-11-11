use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use yip_core::storage::{InMemoryStore, KeyringStore, SecretStore};

#[test]
fn test_in_memory_secret_store() {
    let store = InMemoryStore::new();
    store
        .set_secret("profile-1", "my-ed25519-private-hex")
        .expect("failed to store");
    let retrieved = store.get_secret("profile-1").expect("failed to retrieve");
    assert_eq!(retrieved, "my-ed25519-private-hex");

    store.delete_secret("profile-1").expect("failed to delete");
    assert!(store.get_secret("profile-1").is_err());
}

#[test]
fn test_in_memory_secret_store_default_and_overwrite() {
    let store = InMemoryStore::default();
    assert!(store.get_secret("missing-key").is_err());

    store.set_secret("key1", "val1").unwrap();
    assert_eq!(store.get_secret("key1").unwrap(), "val1");

    store.set_secret("key1", "val2").unwrap();
    assert_eq!(store.get_secret("key1").unwrap(), "val2");

    // deleting a non-existent key should succeed gracefully
    store.delete_secret("missing-key").unwrap();

    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("InMemoryStore"));
}

#[derive(Default)]
struct SharedMockStore {
    data: Mutex<HashMap<(String, String), String>>,
}

struct SharedMockCredential {
    store: Arc<SharedMockStore>,
    service: String,
    user: String,
}

impl keyring::credential::CredentialApi for SharedMockCredential {
    fn set_password(&self, password: &str) -> keyring::Result<()> {
        let mut map = self.store.data.lock().unwrap();
        map.insert(
            (self.service.clone(), self.user.clone()),
            password.to_string(),
        );
        Ok(())
    }

    fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
        let s = std::str::from_utf8(secret)
            .map_err(|e| keyring::Error::Invalid(e.to_string(), "utf8 error".to_string()))?;
        self.set_password(s)
    }

    fn get_password(&self) -> keyring::Result<String> {
        let map = self.store.data.lock().unwrap();
        map.get(&(self.service.clone(), self.user.clone()))
            .cloned()
            .ok_or(keyring::Error::NoEntry)
    }

    fn get_secret(&self) -> keyring::Result<Vec<u8>> {
        self.get_password().map(|s| s.into_bytes())
    }

    fn delete_credential(&self) -> keyring::Result<()> {
        let mut map = self.store.data.lock().unwrap();
        map.remove(&(self.service.clone(), self.user.clone()))
            .map(|_| ())
            .ok_or(keyring::Error::NoEntry)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct SharedMockBuilder {
    store: Arc<SharedMockStore>,
}

impl keyring::credential::CredentialBuilderApi for SharedMockBuilder {
    fn build(
        &self,
        _target: Option<&str>,
        service: &str,
        user: &str,
    ) -> keyring::Result<Box<keyring::credential::Credential>> {
        Ok(Box::new(SharedMockCredential {
            store: self.store.clone(),
            service: service.to_string(),
            user: user.to_string(),
        }))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[test]
fn test_keyring_store_with_mock_builder() {
    let mock_store = Arc::new(SharedMockStore::default());
    let builder = Box::new(SharedMockBuilder {
        store: mock_store.clone(),
    });
    keyring::set_default_credential_builder(builder);

    let store = KeyringStore::new("yip-unit-test");
    assert_eq!(store.service(), "yip-unit-test");
    let cloned_store = store.clone();
    assert_eq!(cloned_store.service(), "yip-unit-test");

    // KeyringStore implements SecretStore
    let secret_store: &dyn SecretStore = &store;

    // Get non-existent secret should fail with Keyring error
    let err = secret_store.get_secret("non-existent").unwrap_err();
    assert!(format!("{err}").contains("Keyring error"));

    // Set secret
    secret_store
        .set_secret("identity-key", "deadbeefcafe0123")
        .unwrap();
    let val = secret_store.get_secret("identity-key").unwrap();
    assert_eq!(val, "deadbeefcafe0123");

    // Overwrite secret
    secret_store
        .set_secret("identity-key", "updated-secret")
        .unwrap();
    let val2 = secret_store.get_secret("identity-key").unwrap();
    assert_eq!(val2, "updated-secret");

    // Delete secret
    secret_store.delete_secret("identity-key").unwrap();
    assert!(secret_store.get_secret("identity-key").is_err());

    // Delete non-existent secret should return Keyring error
    assert!(secret_store.delete_secret("identity-key").is_err());

    let debug_str = format!("{store:?}");
    assert!(debug_str.contains("KeyringStore"));
}
