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
    AuthorityStore, AuthorityStoreError, CountryMapping, PersistentIdentity, SecureIdentityStore,
    SecureStoreError, StorageKeyProvider, StorageKeyProviderError,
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
    pub identity_store: SecureIdentityStore,
    pub authority_store: AuthorityStore,
    pub identity: PersistentIdentity,
    pub authority: AuthorityRecord,
}

/// Result of opening the existing security stores.
pub enum BootstrapState {
    /// Both authenticated records were loaded successfully.
    Ready(ReadyStores),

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

    let identity_store = SecureIdentityStore::open(config.identity_directory, identity_provider)
        .map_err(BootstrapError::IdentityStoreOpen)?;

    let authority_store = AuthorityStore::open(config.authority_directory, authority_provider)
        .map_err(BootstrapError::AuthorityStoreOpen)?;

    // Attempt both loads before classifying either result.
    let identity_result = identity_store.load(mapping);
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

    Ok(BootstrapState::Ready(ReadyStores {
        identity_store,
        authority_store,
        identity,
        authority,
    }))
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
}
