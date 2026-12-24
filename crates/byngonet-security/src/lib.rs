//! Security identity foundation for Byngonet.
//!
//! NodeId is an opaque, geographically classified identifier. It is not
//! proof of location, ownership, membership, or authorization.

#![forbid(unsafe_code)]

pub mod cryptography;
pub mod encrypted_storage;
pub mod handshake_v2;
pub mod identity_continuity;
pub mod identity_migration;
mod identity_migration_storage;
pub mod identity_statement;
pub mod identity_statement_v2;
pub mod identity_transition;
pub mod mapping;
pub mod node_id;
pub mod node_id_v2;
pub mod peer_trust_record_v2;
pub mod peer_trust_store_v2;
pub mod persistent_identity;
pub mod persistent_identity_v2;
pub mod protocol_auth;
pub mod protocol_auth_v2;
pub mod security_session_v2;
pub mod session;
pub mod session_v2;
pub mod storage_key;
pub mod application_wire_v2;
pub mod wire_v2;

#[cfg(target_os = "linux")]
pub mod linux_secret_service;

pub use cryptography::KeyId;
pub use encrypted_storage::{
    EncryptedStorageError, StoragePurpose, decrypt as decrypt_storage, encrypt as encrypt_storage,
};
pub use identity_continuity::{
    IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH, IdentityContinuityProofError,
    IdentityContinuityProofV1ToV2,
};
pub use identity_statement::{
    IDENTITY_STATEMENT_LENGTH, IdentityStatement, IdentityStatementError,
};

pub use identity_statement_v2::{
    IDENTITY_STATEMENT_V2_LENGTH, IdentityStatementV2, IdentityStatementV2Error,
};
pub use identity_transition::{
    IDENTITY_TRANSITION_LENGTH, IdentityTransition, IdentityTransitionError, TransitionReason,
};
pub use mapping::{Continent, CountryCode, CountryMapping, MappingError};
pub use node_id::{NodeId, NodeIdError};
pub use node_id_v2::{NodeIdV2, NodeIdV2Error};
pub use peer_trust_record_v2::{
    PEER_TRUST_RECORD_V2_LENGTH, PeerTrustRecordV2, PeerTrustRecordV2Error, PeerTrustStateV2,
};
pub use peer_trust_store_v2::{PeerTrustStoreError, PeerTrustStoreV2};
pub use persistent_identity_v2::{
    PERSISTENT_IDENTITY_V2_RECORD_LENGTH, PersistentIdentityV2, PersistentIdentityV2Error,
};

pub use identity_migration::{IdentityMigrationError, IdentityMigrationV1ToV2};
pub use persistent_identity::{
    PERSISTENT_IDENTITY_RECORD_LENGTH, PersistentIdentity, PersistentIdentityError,
    PreparedIdentityTransition,
};
pub use storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};

pub mod secure_store;
pub use authority_store::{AuthorityStore, AuthorityStoreError};
pub use secure_store::{ActiveIdentity, SecureIdentityStore, SecureStoreError};

pub use session::{
    SecureSession, SessionError as SessionCryptoError, SessionMessage, SessionOffer,
};

pub mod authority_record;
pub mod authority_store;
pub mod owner_authority;

pub mod recovery_backup;

mod recovery_backup_file;
