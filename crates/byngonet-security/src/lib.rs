//! Security identity foundation for Byngonet.
//!
//! NodeId is an opaque, geographically classified identifier. It is not
//! proof of location, ownership, membership, or authorization.

#![forbid(unsafe_code)]

pub mod cryptography;
pub mod encrypted_storage;
pub mod identity_statement;
pub mod identity_transition;
pub mod mapping;
pub mod node_id;
pub mod persistent_identity;
pub mod protocol_auth;
pub mod session;
pub mod storage_key;

#[cfg(target_os = "linux")]
pub mod linux_secret_service;

pub use cryptography::KeyId;
pub use encrypted_storage::{
    EncryptedStorageError, StoragePurpose, decrypt as decrypt_storage, encrypt as encrypt_storage,
};
pub use identity_statement::{
    IDENTITY_STATEMENT_LENGTH, IdentityStatement, IdentityStatementError,
};
pub use identity_transition::{
    IDENTITY_TRANSITION_LENGTH, IdentityTransition, IdentityTransitionError, TransitionReason,
};
pub use mapping::{Continent, CountryCode, CountryMapping, MappingError};
pub use node_id::{NodeId, NodeIdError};

pub use persistent_identity::{
    PERSISTENT_IDENTITY_RECORD_LENGTH, PersistentIdentity, PersistentIdentityError,
    PreparedIdentityTransition,
};
pub use storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};

pub mod secure_store;
pub use authority_store::{AuthorityStore, AuthorityStoreError};
pub use secure_store::{SecureIdentityStore, SecureStoreError};

pub use session::{
    SecureSession, SessionError as SessionCryptoError, SessionMessage, SessionOffer,
};

pub mod authority_record;
pub mod authority_store;
pub mod owner_authority;

pub mod recovery_backup;

mod recovery_backup_file;
