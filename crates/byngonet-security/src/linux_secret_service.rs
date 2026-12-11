//! Linux storage-key provider backed by the Freedesktop Secret Service.
//!
//! The provider never unlocks collections or items automatically.
//! Its scope must be stable and supplied by the caller.

use std::collections::HashMap;

use secret_service::{EncryptionType, blocking::SecretService};
use zeroize::Zeroizing;

use crate::storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};

const APPLICATION_ATTRIBUTE: &str = "application";
const STORE_SCOPE_ATTRIBUTE: &str = "store_scope";
const PURPOSE_ATTRIBUTE: &str = "purpose";

const APPLICATION_ID: &str = "org.sorabbyngo.byngonet";
const KEY_PURPOSE: &str = "storage-encryption-key-v1";

const ITEM_LABEL: &str = "Sorabbyngo Byngonet protected storage key";
const CONTENT_TYPE: &str = "application/octet-stream";

/// Linux Secret Service provider for one stable protected-storage scope.
///
/// The scope is supplied by the caller. It must be persisted by the
/// application and reused across restarts. Do not derive it from a mutable
/// filesystem path or from identity key material.
#[derive(Debug, Clone)]
pub struct LinuxSecretServiceKeyProvider {
    scope: String,
}

impl LinuxSecretServiceKeyProvider {
    /// Construct a provider for a stable protected-storage scope.
    ///
    /// Scope values must contain 1–128 ASCII letters, digits, dots,
    /// underscores or hyphens.
    pub fn new(scope: impl Into<String>) -> Result<Self, StorageKeyProviderError> {
        let scope = scope.into();

        if scope.is_empty()
            || scope.len() > 128
            || !scope
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        {
            return Err(StorageKeyProviderError::Backend(
                "invalid protected-storage scope".to_owned(),
            ));
        }

        Ok(Self { scope })
    }

    fn connect() -> Result<SecretService<'static>, StorageKeyProviderError> {
        SecretService::connect(EncryptionType::Dh).map_err(map_secret_service_error)
    }

    fn search<'a>(
        &self,
        service: &'a SecretService<'a>,
    ) -> Result<
        secret_service::SearchItemsResult<secret_service::blocking::Item<'a>>,
        StorageKeyProviderError,
    > {
        let attributes = HashMap::from([
            (APPLICATION_ATTRIBUTE, APPLICATION_ID),
            (STORE_SCOPE_ATTRIBUTE, self.scope.as_str()),
            (PURPOSE_ATTRIBUTE, KEY_PURPOSE),
        ]);

        service
            .search_items(attributes)
            .map_err(map_secret_service_error)
    }

    fn load_from_service(
        &self,
        service: &SecretService<'_>,
    ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
        let results = self.search(service)?;
        let unlocked_count = results.unlocked.len();
        let locked_count = results.locked.len();
        let total_count = unlocked_count + locked_count;

        if total_count == 0 {
            return Err(StorageKeyProviderError::NotFound);
        }

        if total_count > 1 {
            return Err(StorageKeyProviderError::Backend(
                "multiple matching storage-key records exist".to_owned(),
            ));
        }

        if locked_count == 1 {
            return Err(StorageKeyProviderError::Locked);
        }

        let item = results.unlocked.into_iter().next().ok_or_else(|| {
            StorageKeyProviderError::Backend(
                "Secret Service returned an inconsistent search result".to_owned(),
            )
        })?;

        let secret = Zeroizing::new(item.get_secret().map_err(map_secret_service_error)?);

        if secret.len() != STORAGE_KEY_LENGTH {
            return Err(StorageKeyProviderError::Backend(
                "stored key has an invalid length".to_owned(),
            ));
        }

        let mut key = Zeroizing::new([0u8; STORAGE_KEY_LENGTH]);
        key.copy_from_slice(&secret);

        Ok(key)
    }
}

impl StorageKeyProvider for LinuxSecretServiceKeyProvider {
    fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
        let service = Self::connect()?;
        self.load_from_service(&service)
    }

    fn create_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
        let service = Self::connect()?;

        // Search both locked and unlocked records. Never create a replacement
        // when a matching record already exists.
        let existing = self.search(&service)?;
        let existing_count = existing.unlocked.len() + existing.locked.len();

        if existing_count > 1 {
            return Err(StorageKeyProviderError::Backend(
                "multiple matching storage-key records already exist".to_owned(),
            ));
        }

        if existing_count == 1 {
            return Err(StorageKeyProviderError::AlreadyExists);
        }

        // Creation is restricted to the existing default collection.
        // Do not create a collection or unlock one automatically.
        let collection = service
            .get_default_collection()
            .map_err(|error| match error {
                secret_service::Error::NoResult => StorageKeyProviderError::Backend(
                    "the default Secret Service collection does not exist".to_owned(),
                ),
                other => map_secret_service_error(other),
            })?;

        if collection.is_locked().map_err(map_secret_service_error)? {
            return Err(StorageKeyProviderError::Locked);
        }

        let mut candidate = Zeroizing::new([0u8; STORAGE_KEY_LENGTH]);

        getrandom::fill(&mut *candidate).map_err(|error| {
            StorageKeyProviderError::Backend(format!(
                "secure random key generation failed: {error}"
            ))
        })?;

        let attributes = HashMap::from([
            (APPLICATION_ATTRIBUTE, APPLICATION_ID),
            (STORE_SCOPE_ATTRIBUTE, self.scope.as_str()),
            (PURPOSE_ATTRIBUTE, KEY_PURPOSE),
        ]);

        // replace=false is essential: never overwrite an existing item.
        // Secret Service may display an authorization prompt here. This
        // method is only called by the explicit identity-creation flow.
        let _created_item = collection
            .create_item(ITEM_LABEL, attributes, &candidate[..], false, CONTENT_TYPE)
            .map_err(map_secret_service_error)?;

        // Verify that the stored item can be found and read back. This also
        // detects concurrent creators that produced duplicate records.
        let stored = self.load_from_service(&service)?;

        if stored.as_ref() != candidate.as_ref() {
            return Err(StorageKeyProviderError::Backend(
                "created storage key did not verify against the stored key".to_owned(),
            ));
        }

        Ok(candidate)
    }
}

fn is_access_denied_zbus_error(error: &zbus::Error) -> bool {
    match error {
        zbus::Error::FDO(error) => {
            matches!(error.as_ref(), zbus::fdo::Error::AccessDenied(_))
        }
        zbus::Error::MethodError(name, _, _) => {
            name.as_str() == "org.freedesktop.DBus.Error.AccessDenied"
        }
        _ => false,
    }
}

fn map_secret_service_error(error: secret_service::Error) -> StorageKeyProviderError {
    match error {
        secret_service::Error::Locked => StorageKeyProviderError::Locked,
        secret_service::Error::Prompt => StorageKeyProviderError::Cancelled,
        secret_service::Error::Unavailable => StorageKeyProviderError::Unavailable,
        secret_service::Error::ZbusFdo(zbus::fdo::Error::AccessDenied(_)) => {
            StorageKeyProviderError::PermissionDenied
        }
        secret_service::Error::Zbus(error) if is_access_denied_zbus_error(&error) => {
            StorageKeyProviderError::PermissionDenied
        }
        other => StorageKeyProviderError::Backend(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_direct_access_denied_to_permission_denied() {
        let error = secret_service::Error::ZbusFdo(zbus::fdo::Error::AccessDenied(
            "access denied".to_owned(),
        ));

        assert!(matches!(
            map_secret_service_error(error),
            StorageKeyProviderError::PermissionDenied
        ));
    }

    #[test]
    fn maps_nested_access_denied_to_permission_denied() {
        let error = secret_service::Error::Zbus(zbus::Error::FDO(Box::new(
            zbus::fdo::Error::AccessDenied("access denied".to_owned()),
        )));

        assert!(matches!(
            map_secret_service_error(error),
            StorageKeyProviderError::PermissionDenied
        ));
    }

    #[test]
    fn maps_dismissed_prompt_to_cancelled() {
        assert!(matches!(
            map_secret_service_error(secret_service::Error::Prompt),
            StorageKeyProviderError::Cancelled
        ));
    }

    #[test]
    fn maps_locked_service_to_locked() {
        assert!(matches!(
            map_secret_service_error(secret_service::Error::Locked),
            StorageKeyProviderError::Locked
        ));
    }

    #[test]
    fn maps_unavailable_service_to_unavailable() {
        assert!(matches!(
            map_secret_service_error(secret_service::Error::Unavailable),
            StorageKeyProviderError::Unavailable
        ));
    }

    #[test]
    fn preserves_unrecognized_errors_as_backend_errors() {
        assert!(matches!(
            map_secret_service_error(secret_service::Error::Crypto("test failure")),
            StorageKeyProviderError::Backend(_)
        ));
    }

    #[test]
    fn maps_no_result_to_backend_error() {
        let error = map_secret_service_error(secret_service::Error::NoResult);

        assert!(matches!(error, StorageKeyProviderError::Backend(_)));
    }

    #[test]
    fn accepts_stable_scope_values() {
        assert!(LinuxSecretServiceKeyProvider::new("identity-store-01").is_ok());
        assert!(LinuxSecretServiceKeyProvider::new("org.sorabbyngo.primary").is_ok());
    }

    #[test]
    fn rejects_empty_scope() {
        assert!(LinuxSecretServiceKeyProvider::new("").is_err());
    }

    #[test]
    fn rejects_oversized_scope() {
        assert!(LinuxSecretServiceKeyProvider::new("a".repeat(129)).is_err());
    }

    #[test]
    fn rejects_scope_with_unsupported_characters() {
        assert!(LinuxSecretServiceKeyProvider::new("../identity").is_err());
        assert!(LinuxSecretServiceKeyProvider::new("protected store").is_err());
    }
}
