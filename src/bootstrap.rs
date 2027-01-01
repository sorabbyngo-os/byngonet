//! Explicit Linux startup bootstrap for existing Byngonet security stores.
//!
//! Bootstrap never provisions credentials, creates storage keys, creates
//! directories, or infers identity geography. It only opens and loads
//! existing protected stores.

use std::error::Error;
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

use byngonet_security::authority_record::AuthorityRecord;
use byngonet_security::linux_secret_service::LinuxSecretServiceKeyProvider;
use byngonet_security::{
    ActiveIdentity, AuthorityStore, AuthorityStoreError, CountryMapping, PersistentIdentityV2,
    SecureIdentityStore, SecureStoreError, StorageKeyProvider, StorageKeyProviderError,
};

/// Caller-supplied locations and stable Secret Service scopes.
///
/// Both directories must already exist and satisfy the security requirements
/// enforced by their respective stores. The two key scopes must be distinct.
pub struct BootstrapConfig {
    pub identity_directory: PathBuf,
    pub authority_directory: PathBuf,
    pub identity_key_scope: String,
    pub authority_key_scope: String,
}

/// Successfully loaded stores and their authenticated records.
pub struct ReadyStores {
    identity_store: SecureIdentityStore,
    authority_store: AuthorityStore,
    identity: ActiveIdentity,
    authority: AuthorityRecord,
}

impl ReadyStores {
    /// Returns the identity store while retaining ownership of its lock.
    pub fn identity_store(&self) -> &SecureIdentityStore {
        &self.identity_store
    }

    /// Returns the authority store while retaining ownership of its lock.
    pub fn authority_store(&self) -> &AuthorityStore {
        &self.authority_store
    }

    /// Returns the authenticated persistent identity.
    pub fn identity(&self) -> &ActiveIdentity {
        &self.identity
    }

    /// Returns the active V2 identity, or None while a V1 identity is active.
    pub fn identity_v2(&self) -> Option<&PersistentIdentityV2> {
        self.identity.as_v2()
    }

    /// Returns the authenticated authority record.
    pub fn authority(&self) -> &AuthorityRecord {
        &self.authority
    }
}

/// Result of opening the existing security stores.
pub enum BootstrapState {
    /// Both authenticated records were loaded successfully.
    Ready(Box<ReadyStores>),

    /// At least one record is absent. Store handles have been dropped,
    /// releasing their locks before this state is returned.
    ProvisioningRequired {
        identity_missing: bool,
        authority_missing: bool,
    },
}

/// Errors that prevent safe bootstrap.
#[derive(Debug)]
pub enum BootstrapError {
    IdenticalKeyScopes,
    IdentityKeyProvider(StorageKeyProviderError),
    AuthorityKeyProvider(StorageKeyProviderError),
    IdentityStoreOpen(SecureStoreError),
    AuthorityStoreOpen(AuthorityStoreError),
    IdentityLoad(SecureStoreError),
    AuthorityLoad(AuthorityStoreError),
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdenticalKeyScopes => {
                f.write_str("identity and authority key scopes must be distinct")
            }
            Self::IdentityKeyProvider(error) => {
                write!(f, "identity key provider initialization failed: {error}")
            }
            Self::AuthorityKeyProvider(error) => {
                write!(f, "authority key provider initialization failed: {error}")
            }
            Self::IdentityStoreOpen(error) => {
                write!(f, "identity store could not be opened: {error}")
            }
            Self::AuthorityStoreOpen(error) => {
                write!(f, "authority store could not be opened: {error}")
            }
            Self::IdentityLoad(error) => {
                write!(f, "identity record could not be loaded: {error}")
            }
            Self::AuthorityLoad(error) => {
                write!(f, "authority record could not be loaded: {error}")
            }
        }
    }
}

impl Error for BootstrapError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::IdentityKeyProvider(error) | Self::AuthorityKeyProvider(error) => Some(error),
            Self::IdentityStoreOpen(error) | Self::IdentityLoad(error) => Some(error),
            Self::AuthorityStoreOpen(error) | Self::AuthorityLoad(error) => Some(error),
            Self::IdenticalKeyScopes => None,
        }
    }
}

/// Only a missing identity record after successful journal recovery is
/// considered a provisioning condition.
fn is_missing_identity(error: &SecureStoreError) -> bool {
    matches!(
        error,
        SecureStoreError::Io(io_error)
            if io_error.kind() == ErrorKind::NotFound
    )
}

/// AuthorityStore explicitly distinguishes an absent authority record.
fn is_missing_authority(error: &AuthorityStoreError) -> bool {
    matches!(error, AuthorityStoreError::RecordNotFound)
}

/// Open and load both existing protected stores.
///
/// This function does not create directories, storage keys, identities,
/// owner authorities, or recovery credentials.
pub fn bootstrap(
    config: BootstrapConfig,
    mapping: &CountryMapping,
) -> Result<BootstrapState, BootstrapError> {
    if config.identity_key_scope == config.authority_key_scope {
        return Err(BootstrapError::IdenticalKeyScopes);
    }

    let identity_provider = LinuxSecretServiceKeyProvider::new(config.identity_key_scope)
        .map_err(BootstrapError::IdentityKeyProvider)?;

    let authority_provider = LinuxSecretServiceKeyProvider::new(config.authority_key_scope)
        .map_err(BootstrapError::AuthorityKeyProvider)?;

    let identity_provider: Arc<dyn StorageKeyProvider> = Arc::new(identity_provider);
    let authority_provider: Arc<dyn StorageKeyProvider> = Arc::new(authority_provider);

    bootstrap_with_providers(
        config.identity_directory,
        config.authority_directory,
        mapping,
        identity_provider,
        authority_provider,
    )
}

fn bootstrap_with_providers(
    identity_directory: PathBuf,
    authority_directory: PathBuf,
    mapping: &CountryMapping,
    identity_provider: Arc<dyn StorageKeyProvider>,
    authority_provider: Arc<dyn StorageKeyProvider>,
) -> Result<BootstrapState, BootstrapError> {
    let identity_store = SecureIdentityStore::open(identity_directory, identity_provider)
        .map_err(BootstrapError::IdentityStoreOpen)?;

    let authority_store = AuthorityStore::open(authority_directory, authority_provider)
        .map_err(BootstrapError::AuthorityStoreOpen)?;

    // Attempt both loads before classifying either result.
    let identity_result = identity_store.load_active(mapping);
    let authority_result = authority_store.load();

    let identity = match identity_result {
        Ok(identity) => Some(identity),
        Err(error) if is_missing_identity(&error) => None,
        Err(error) => return Err(BootstrapError::IdentityLoad(error)),
    };

    let authority = match authority_result {
        Ok(authority) => Some(authority),
        Err(error) if is_missing_authority(&error) => None,
        Err(error) => return Err(BootstrapError::AuthorityLoad(error)),
    };

    let identity_missing = identity.is_none();
    let authority_missing = authority.is_none();

    if identity_missing || authority_missing {
        // Both store handles are dropped on return, releasing their locks.
        return Ok(BootstrapState::ProvisioningRequired {
            identity_missing,
            authority_missing,
        });
    }

    let identity = match identity {
        Some(identity) => identity,
        None => unreachable!("missing identity was handled above"),
    };

    let authority = match authority {
        Some(authority) => authority,
        None => unreachable!("missing authority was handled above"),
    };

    Ok(BootstrapState::Ready(Box::new(ReadyStores {
        identity_store,
        authority_store,
        identity,
        authority,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn missing_identity_record_is_provisioning_condition() {
        let error = SecureStoreError::Io(io::Error::new(
            ErrorKind::NotFound,
            "identity record absent",
        ));

        assert!(is_missing_identity(&error));
    }

    #[test]
    fn missing_identity_storage_key_is_fatal() {
        let error = SecureStoreError::StorageKeyProvider(StorageKeyProviderError::NotFound);

        assert!(!is_missing_identity(&error));
    }

    #[test]
    fn other_identity_io_errors_are_fatal() {
        let error = SecureStoreError::Io(io::Error::new(
            ErrorKind::PermissionDenied,
            "identity access denied",
        ));

        assert!(!is_missing_identity(&error));
    }

    #[test]
    fn missing_authority_record_is_provisioning_condition() {
        assert!(is_missing_authority(&AuthorityStoreError::RecordNotFound));
    }

    #[test]
    fn authority_io_not_found_is_not_record_absence() {
        let error = AuthorityStoreError::Io(io::Error::new(
            ErrorKind::NotFound,
            "authority storage I/O failure",
        ));

        assert!(!is_missing_authority(&error));
    }

    struct BootstrapTestDirectories {
        root: std::path::PathBuf,
        identity: std::path::PathBuf,
        authority: std::path::PathBuf,
    }

    impl BootstrapTestDirectories {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;

            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("generate test directory suffix");

            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            random.fill(0);

            let root = std::env::temp_dir().join(format!("byngonet-bootstrap-test-{suffix}"));
            let identity = root.join("identity");
            let authority = root.join("authority");

            std::fs::create_dir(&root).expect("create bootstrap test root");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("secure bootstrap test root");

            std::fs::create_dir(&identity).expect("create identity test directory");
            std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o700))
                .expect("secure identity test directory");

            std::fs::create_dir(&authority).expect("create authority test directory");
            std::fs::set_permissions(&authority, std::fs::Permissions::from_mode(0o700))
                .expect("secure authority test directory");

            Self {
                root,
                identity,
                authority,
            }
        }
    }

    impl Drop for BootstrapTestDirectories {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn assert_lock_released(path: &std::path::Path) {
        use rustix::fs::{FlockOperation, flock};
        use std::fs::OpenOptions;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open store lock file");

        flock(&file, FlockOperation::NonBlockingLockExclusive)
            .expect("store lock should have been released by bootstrap");

        flock(&file, FlockOperation::Unlock).expect("release test lock");
    }

    fn assert_lock_held(path: &std::path::Path) {
        use rustix::fs::{FlockOperation, flock};
        use std::fs::OpenOptions;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open store lock file");

        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Err(error) if error == rustix::io::Errno::WOULDBLOCK => {}
            Err(error) => {
                panic!("unexpected error while verifying store lock contention: {error}")
            }
            Ok(()) => {
                panic!("store lock should remain held while ReadyStores is alive")
            }
        }
    }

    use byngonet_security::{Continent, PersistentIdentity, STORAGE_KEY_LENGTH};
    use zeroize::Zeroizing;

    struct FixedKeyProvider {
        key: Zeroizing<[u8; STORAGE_KEY_LENGTH]>,
    }

    impl StorageKeyProvider for FixedKeyProvider {
        fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            Ok(Zeroizing::new(*self.key))
        }

        fn create_key(
            &self,
        ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            Err(StorageKeyProviderError::AlreadyExists)
        }
    }

    fn fixed_provider(value: u8) -> Arc<dyn StorageKeyProvider> {
        Arc::new(FixedKeyProvider {
            key: Zeroizing::new([value; STORAGE_KEY_LENGTH]),
        })
    }

    fn create_test_identity(
        directory: &std::path::Path,
        provider: Arc<dyn StorageKeyProvider>,
        mapping: &CountryMapping,
    ) {
        let store =
            SecureIdentityStore::open(directory, provider).expect("open identity fixture store");

        let identity =
            PersistentIdentity::generate(Continent::Europe, None, mapping, 1_700_000_000_000)
                .expect("generate test identity");

        store
            .create_new(&identity)
            .expect("create identity fixture record");
    }

    fn create_test_v2_identity(
        directory: &std::path::Path,
        provider: Arc<dyn StorageKeyProvider>,
        mapping: &CountryMapping,
    ) {
        create_test_identity(directory, Arc::clone(&provider), mapping);

        let store =
            SecureIdentityStore::open(directory, provider).expect("reopen identity fixture store");

        store
            .migrate_to_v2(mapping, 1_800_000_700_000)
            .expect("migrate identity fixture to V2");
    }

    fn create_test_authority(directory: &std::path::Path, provider: Arc<dyn StorageKeyProvider>) {
        let store =
            AuthorityStore::open(directory, provider).expect("open authority fixture store");

        let (_genesis, _recovery) = store
            .establish(1_700_000_000_000)
            .expect("create authority fixture record");
    }

    #[test]
    fn bootstrap_ready_holds_both_store_locks_until_drop() {
        let directories = BootstrapTestDirectories::new();
        let mapping = CountryMapping::embedded().expect("load validated country mapping");

        create_test_identity(&directories.identity, fixed_provider(0x71), &mapping);
        create_test_authority(&directories.authority, fixed_provider(0x82));

        let state = bootstrap_with_providers(
            directories.identity.clone(),
            directories.authority.clone(),
            &mapping,
            fixed_provider(0x71),
            fixed_provider(0x82),
        )
        .expect("bootstrap with both records present");

        let ready = match state {
            BootstrapState::Ready(ready) => ready,
            BootstrapState::ProvisioningRequired { .. } => {
                panic!("both existing records must produce a Ready state");
            }
        };

        let identity_lock = directories.identity.join(".identity.lock");
        let authority_lock = directories.authority.join(".authority.lock");

        assert_lock_held(&identity_lock);
        assert_lock_held(&authority_lock);

        drop(ready);

        assert_lock_released(&identity_lock);
        assert_lock_released(&authority_lock);
    }

    #[test]
    fn bootstrap_ready_loads_v2_identity() {
        let directories = BootstrapTestDirectories::new();
        let mapping = CountryMapping::embedded().expect("load validated country mapping");

        let identity_provider = fixed_provider(0x91);
        let authority_provider = fixed_provider(0x92);

        create_test_v2_identity(
            &directories.identity,
            Arc::clone(&identity_provider),
            &mapping,
        );
        create_test_authority(&directories.authority, Arc::clone(&authority_provider));

        let state = bootstrap_with_providers(
            directories.identity.clone(),
            directories.authority.clone(),
            &mapping,
            identity_provider,
            authority_provider,
        )
        .expect("bootstrap with active V2 identity");

        let ready = match state {
            BootstrapState::Ready(ready) => ready,
            BootstrapState::ProvisioningRequired { .. } => {
                panic!("active V2 identity and authority must produce Ready");
            }
        };

        assert!(
            matches!(ready.identity(), ActiveIdentity::V2(_)),
            "bootstrap must expose the authenticated active V2 identity"
        );

        let v2 = ready
            .identity_v2()
            .expect("bootstrap must expose a borrowed active V2 identity");

        assert!(
            v2.statement().verify().is_ok(),
            "bootstrap V2 accessor must return the validated identity"
        );
    }

    #[test]
    fn bootstrap_reports_identity_missing_when_authority_exists() {
        let directories = BootstrapTestDirectories::new();
        let mapping = CountryMapping::embedded().expect("load validated country mapping");

        let identity_provider = fixed_provider(0x31);
        let authority_provider = fixed_provider(0x42);

        create_test_authority(&directories.authority, Arc::clone(&authority_provider));

        let state = bootstrap_with_providers(
            directories.identity.clone(),
            directories.authority.clone(),
            &mapping,
            identity_provider,
            authority_provider,
        )
        .expect("bootstrap with existing authority only");

        match state {
            BootstrapState::ProvisioningRequired {
                identity_missing,
                authority_missing,
            } => {
                assert!(identity_missing, "identity should be reported missing");
                assert!(!authority_missing, "authority should be reported present");
            }
            BootstrapState::Ready(_) => {
                panic!("missing identity must not produce a Ready state");
            }
        }

        assert_lock_released(&directories.identity.join(".identity.lock"));
        assert_lock_released(&directories.authority.join(".authority.lock"));
    }

    #[test]
    fn bootstrap_reports_authority_missing_when_identity_exists() {
        let directories = BootstrapTestDirectories::new();
        let mapping = CountryMapping::embedded().expect("load validated country mapping");

        let identity_provider = fixed_provider(0x53);
        let authority_provider = fixed_provider(0x64);

        create_test_identity(
            &directories.identity,
            Arc::clone(&identity_provider),
            &mapping,
        );

        let state = bootstrap_with_providers(
            directories.identity.clone(),
            directories.authority.clone(),
            &mapping,
            identity_provider,
            authority_provider,
        )
        .expect("bootstrap with existing identity only");

        match state {
            BootstrapState::ProvisioningRequired {
                identity_missing,
                authority_missing,
            } => {
                assert!(!identity_missing, "identity should be reported present");
                assert!(authority_missing, "authority should be reported missing");
            }
            BootstrapState::Ready(_) => {
                panic!("missing authority must not produce a Ready state");
            }
        }

        assert_lock_released(&directories.identity.join(".identity.lock"));
        assert_lock_released(&directories.authority.join(".authority.lock"));
    }

    #[test]
    fn bootstrap_reports_both_missing_records_without_provisioning() {
        let directories = BootstrapTestDirectories::new();
        let mapping = CountryMapping::embedded().expect("load validated country mapping");

        let state = bootstrap(
            BootstrapConfig {
                identity_directory: directories.identity.clone(),
                authority_directory: directories.authority.clone(),
                identity_key_scope: "byngonet.bootstrap-test.identity".to_owned(),
                authority_key_scope: "byngonet.bootstrap-test.authority".to_owned(),
            },
            &mapping,
        )
        .expect("bootstrap empty protected stores");

        match state {
            BootstrapState::ProvisioningRequired {
                identity_missing,
                authority_missing,
            } => {
                assert!(identity_missing, "identity should be reported missing");
                assert!(authority_missing, "authority should be reported missing");
            }
            BootstrapState::Ready(_) => {
                panic!("empty stores must not produce a Ready state");
            }
        }

        let mut identity_entries: Vec<String> = std::fs::read_dir(&directories.identity)
            .expect("read identity directory")
            .map(|entry| {
                entry
                    .expect("read identity directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();

        let mut authority_entries: Vec<String> = std::fs::read_dir(&directories.authority)
            .expect("read authority directory")
            .map(|entry| {
                entry
                    .expect("read authority directory entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();

        identity_entries.sort();
        authority_entries.sort();

        assert_eq!(identity_entries, vec![".identity.lock"]);
        assert_eq!(authority_entries, vec![".authority.lock"]);

        use std::os::unix::fs::PermissionsExt;

        let identity_lock = directories.identity.join(".identity.lock");
        let authority_lock = directories.authority.join(".authority.lock");

        let identity_mode = std::fs::metadata(&identity_lock)
            .expect("read identity lock metadata")
            .permissions()
            .mode()
            & 0o777;

        let authority_mode = std::fs::metadata(&authority_lock)
            .expect("read authority lock metadata")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(identity_mode, 0o600, "identity lock must be mode 0600");
        assert_eq!(authority_mode, 0o600, "authority lock must be mode 0600");

        assert_lock_released(&identity_lock);
        assert_lock_released(&authority_lock);
    }
}
