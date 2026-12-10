#![cfg(target_os = "linux")]

use byngonet_security::{
    StorageKeyProvider, StorageKeyProviderError,
    linux_secret_service::LinuxSecretServiceKeyProvider,
};

#[test]
#[ignore = "requires an isolated GNOME Keyring Secret Service session"]
fn missing_key_returns_not_found_without_creating_key() {
    let provider = LinuxSecretServiceKeyProvider::new("byngonet.integration.read-only-test")
        .expect("test scope should be valid");

    let result = provider.load_key();

    assert!(
        matches!(result, Err(StorageKeyProviderError::NotFound)),
        "expected NotFound, got: {result:?}"
    );
}

#[test]
#[ignore = "requires an isolated GNOME Keyring Secret Service session"]
fn key_creation_retrieval_and_overwrite_protection() {
    let provider = LinuxSecretServiceKeyProvider::new("byngonet.integration.lifecycle-test")
        .expect("test scope should be valid");

    // Explicit test-only unlock. Production provider code must never
    // unlock a collection automatically.
    let service =
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .expect("isolated Secret Service should be reachable");

    let collection = service
        .get_default_collection()
        .expect("isolated default collection should exist");

    if collection
        .is_locked()
        .expect("could not inspect collection lock state")
    {
        collection
            .unlock()
            .expect("explicit test collection unlock failed");
    }

    let created = provider
        .create_key()
        .expect("first explicit creation should create the key");

    assert_eq!(created.len(), 32);

    let loaded = provider
        .load_key()
        .expect("created key should be retrievable");

    assert_eq!(&created[..], &loaded[..]);

    assert!(
        matches!(
            provider.create_key(),
            Err(StorageKeyProviderError::AlreadyExists)
        ),
        "a second creation must not overwrite the existing key"
    );

    let loaded_again = provider
        .load_key()
        .expect("existing key should remain retrievable");

    assert_eq!(&created[..], &loaded_again[..]);
}

#[test]
#[ignore = "requires an isolated GNOME Keyring Secret Service session"]
fn initialize_isolated_default_collection() {
    use secret_service::{EncryptionType, blocking::SecretService};

    let service = SecretService::connect(EncryptionType::Dh)
        .expect("isolated Secret Service should be reachable");

    match service.get_default_collection() {
        Ok(_) => {
            println!("Default collection already exists.");
            return;
        }
        Err(secret_service::Error::NoResult) => {
            println!("No default collection; initializing test collection.");
        }
        Err(error) => panic!("Could not inspect default collection: {error}"),
    }

    let collection = service
        .create_collection("Byngonet isolated integration test", "default")
        .expect("could not create isolated default collection");

    assert!(
        !collection
            .is_locked()
            .expect("could not inspect collection lock state"),
        "new test collection should be unlocked"
    );

    println!("Isolated default collection initialized.");
}

#[test]
#[ignore = "requires an isolated GNOME Keyring session with a previously created key"]
fn existing_key_survives_service_session_restart() {
    // Test setup only: explicitly unlock the isolated collection.
    let service =
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .expect("isolated Secret Service should be reachable");

    let collection = service
        .get_default_collection()
        .expect("isolated default collection should exist");

    if collection
        .is_locked()
        .expect("could not inspect collection lock state")
    {
        collection
            .unlock()
            .expect("explicit test collection unlock failed");
    }

    let provider = LinuxSecretServiceKeyProvider::new("byngonet.integration.lifecycle-test")
        .expect("test scope should be valid");

    let loaded = provider
        .load_key()
        .expect("previously created key should survive service restart");

    assert_eq!(loaded.len(), 32);
}

#[test]
#[ignore = "requires an isolated GNOME Keyring session with a previously created key"]
fn locked_collection_returns_locked_without_unlocking() {
    let service =
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .expect("isolated Secret Service should be reachable");

    let collection = service
        .get_default_collection()
        .expect("isolated default collection should exist");

    if !collection
        .is_locked()
        .expect("could not inspect collection lock state")
    {
        collection
            .lock()
            .expect("test could not lock the collection");
    }

    assert!(
        collection
            .is_locked()
            .expect("could not verify collection lock state"),
        "collection must be locked before testing"
    );

    let provider = LinuxSecretServiceKeyProvider::new("byngonet.integration.lifecycle-test")
        .expect("test scope should be valid");

    assert!(
        matches!(provider.load_key(), Err(StorageKeyProviderError::Locked)),
        "loading from a locked collection must return Locked"
    );

    assert!(
        collection
            .is_locked()
            .expect("could not verify collection lock state"),
        "provider must not unlock the collection"
    );
}

#[test]
#[ignore = "requires an isolated GNOME Keyring session; deliberately creates duplicate test entries"]
fn duplicate_items_fail_closed() {
    use std::collections::HashMap;

    let scope = "byngonet.integration.duplicate-test";

    let service =
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .expect("isolated Secret Service should be reachable");

    let collection = service
        .get_default_collection()
        .expect("isolated default collection should exist");

    if collection
        .is_locked()
        .expect("could not inspect collection lock state")
    {
        collection
            .unlock()
            .expect("explicit test collection unlock failed");
    }

    let first_attributes = HashMap::from([
        ("application", "org.sorabbyngo.byngonet"),
        ("store_scope", scope),
        ("purpose", "storage-encryption-key-v1"),
    ]);

    let second_attributes = HashMap::from([
        ("application", "org.sorabbyngo.byngonet"),
        ("store_scope", scope),
        ("purpose", "storage-encryption-key-v1"),
    ]);

    let first_secret = [0x31_u8; 32];
    let second_secret = [0x72_u8; 32];

    collection
        .create_item(
            "Byngonet duplicate test key one",
            first_attributes,
            &first_secret,
            false,
            "application/octet-stream",
        )
        .expect("could not create first duplicate test item");

    collection
        .create_item(
            "Byngonet duplicate test key two",
            second_attributes,
            &second_secret,
            false,
            "application/octet-stream",
        )
        .expect("could not create second duplicate test item");

    let provider = LinuxSecretServiceKeyProvider::new(scope).expect("test scope should be valid");

    assert!(
        matches!(
            provider.load_key(),
            Err(StorageKeyProviderError::Backend(_))
        ),
        "duplicate matching items must fail closed"
    );
}

#[test]
#[ignore = "requires a fresh isolated GNOME Keyring session without a default collection"]
fn create_key_without_default_collection_does_not_create_collection() {
    use secret_service::{EncryptionType, blocking::SecretService};
    use std::collections::HashMap;

    let scope = "byngonet.integration.no-default-collection-test";

    let service = SecretService::connect(EncryptionType::Dh)
        .expect("isolated Secret Service should be reachable");

    assert!(
        matches!(
            service.get_default_collection(),
            Err(secret_service::Error::NoResult)
        ),
        "test requires no default collection before provider invocation"
    );

    let provider = LinuxSecretServiceKeyProvider::new(scope).expect("test scope should be valid");

    assert!(
        matches!(
            provider.create_key(),
            Err(StorageKeyProviderError::Backend(_))
        ),
        "creation without a default collection must fail with Backend"
    );

    assert!(
        matches!(
            service.get_default_collection(),
            Err(secret_service::Error::NoResult)
        ),
        "provider must not create a default collection"
    );

    let attributes = HashMap::from([
        ("application", "org.sorabbyngo.byngonet"),
        ("store_scope", scope),
        ("purpose", "storage-encryption-key-v1"),
    ]);

    let matching_items = service
        .search_items(attributes)
        .expect("could not inspect matching Secret Service records");

    assert!(
        matching_items.unlocked.is_empty() && matching_items.locked.is_empty(),
        "provider must not publish a key when no default collection exists"
    );
}

#[test]
#[ignore = "requires an isolated GNOME Keyring session; creates malformed test key material"]
fn wrong_length_secret_is_rejected() {
    use std::collections::HashMap;

    let scope = "byngonet.integration.invalid-length-test";

    let service =
        secret_service::blocking::SecretService::connect(secret_service::EncryptionType::Dh)
            .expect("isolated Secret Service should be reachable");

    let collection = service
        .get_default_collection()
        .expect("isolated default collection should exist");

    if collection
        .is_locked()
        .expect("could not inspect collection lock state")
    {
        collection
            .unlock()
            .expect("explicit test collection unlock failed");
    }

    let attributes = HashMap::from([
        ("application", "org.sorabbyngo.byngonet"),
        ("store_scope", scope),
        ("purpose", "storage-encryption-key-v1"),
    ]);

    // Deliberately invalid: storage keys must contain exactly 32 bytes.
    let malformed_secret = [0x41_u8; 31];

    collection
        .create_item(
            "Byngonet invalid-length test key",
            attributes,
            &malformed_secret,
            false,
            "application/octet-stream",
        )
        .expect("could not create malformed test item");

    let provider = LinuxSecretServiceKeyProvider::new(scope).expect("test scope should be valid");

    assert!(
        matches!(
            provider.load_key(),
            Err(StorageKeyProviderError::Backend(_))
        ),
        "a secret that is not exactly 32 bytes must be rejected"
    );
}
