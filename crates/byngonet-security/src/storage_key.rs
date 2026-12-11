//! Protected storage-key provider interface.
//!
//! The provider protects storage keys using an appropriate platform-specific
//! mechanism. The security crate does not prescribe how a platform stores
//! or protects those keys.
//!
//! Key creation is explicit. Loading a missing key must never generate
//! or replace one.

use zeroize::Zeroizing;

/// Length of the symmetric storage encryption key in bytes.
pub const STORAGE_KEY_LENGTH: usize = 32;

/// Errors returned by a storage-key provider.
#[derive(Debug)]
pub enum StorageKeyProviderError {
    /// No storage key exists for this protected store.
    NotFound,

    /// The platform key-protection service is unavailable.
    Unavailable,

    /// The protected key or its containing collection is locked.
    Locked,

    /// A required user authorization prompt was dismissed.
    Cancelled,

    /// Access to the protected key was denied.
    PermissionDenied,

    /// A key already exists and must not be overwritten.
    AlreadyExists,

    /// An implementation-specific provider failure.
    Backend(String),
}

impl std::fmt::Display for StorageKeyProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "protected storage key was not found"),
            Self::Unavailable => write!(f, "storage-key provider is unavailable"),
            Self::Locked => write!(f, "protected storage key is locked"),
            Self::Cancelled => write!(f, "storage-key authorization was cancelled"),
            Self::PermissionDenied => {
                write!(f, "access to protected storage key was denied")
            }
            Self::AlreadyExists => write!(f, "protected storage key already exists"),
            Self::Backend(message) => {
                write!(f, "storage-key provider failure: {message}")
            }
        }
    }
}

impl std::error::Error for StorageKeyProviderError {}

/// Supplies the protected symmetric key used to encrypt protected storage.
///
/// Implementations must ensure:
///
/// - `load_key` never creates or replaces a key.
/// - `create_key` never overwrites an existing key.
/// - Successful operations return exactly 32 bytes of key material.
/// - Returned key material is held in zeroizing memory.
/// - Errors distinguish missing keys, unavailable services, permission
///   failures, locked keys, cancelled authorization, and existing keys.
///
/// The device identity signing key must never be used as the storage key.
pub trait StorageKeyProvider: Send + Sync {
    /// Load an existing protected storage key.
    fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError>;

    /// Explicitly create a protected storage key.
    ///
    /// This must fail with `AlreadyExists` rather than replacing a key.
    fn create_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError>;
}
