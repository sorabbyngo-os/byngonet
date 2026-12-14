//! Versioned persistent identity record encoding and validation.
//!
//! This module defines the record format only. Filesystem security,
//! atomic writes, and directory handling are implemented separately.

use crate::cryptography::DeviceKeyPair;
use crate::identity_continuity::IdentityContinuityProofV1ToV2;
use crate::identity_migration::{
    IdentityMigrationError,
    IdentityMigrationV1ToV2,
};
use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::identity_statement::{
    IDENTITY_STATEMENT_LENGTH, IdentityStatement, IdentityStatementError,
};
use crate::identity_transition::{IdentityTransition, IdentityTransitionError};
use crate::mapping::{Continent, CountryCode, CountryMapping, MappingError};
use crate::node_id::{NODE_ID_BINARY_LENGTH, NodeId, NodeIdError};
use crate::protocol_auth::{self, ProtocolAuthError, SessionOfferContext};

use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"BYNGID\0\0";
const RECORD_VERSION: u32 = 1;

const HEADER_LENGTH: usize = 8 + 4 + 4;
const STATEMENT_LENGTH_FIELD: usize = 4;
const CHECKSUM_LENGTH: usize = 32;

const PAYLOAD_LENGTH: usize =
    NODE_ID_BINARY_LENGTH + 32 + STATEMENT_LENGTH_FIELD + IDENTITY_STATEMENT_LENGTH;

pub const PERSISTENT_IDENTITY_RECORD_LENGTH: usize =
    HEADER_LENGTH + PAYLOAD_LENGTH + CHECKSUM_LENGTH;

#[derive(Debug)]
pub enum PersistentIdentityError {
    InvalidLength,
    InvalidMagic,
    UnsupportedRecordVersion,
    InvalidPayloadLength,
    InvalidChecksum,
    InvalidNodeId,
    InvalidStatement,
    KeyMismatch,
    RandomGenerationFailed,
    Mapping(MappingError),
    NodeId(NodeIdError),
    Transition(IdentityTransitionError),
    Statement(IdentityStatementError),
}

impl fmt::Display for PersistentIdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "persistent identity record has an invalid length",
            Self::InvalidMagic => "persistent identity record magic is invalid",
            Self::UnsupportedRecordVersion => "persistent identity record version is unsupported",
            Self::InvalidPayloadLength => "persistent identity record payload length is invalid",
            Self::InvalidChecksum => "persistent identity record checksum is invalid",
            Self::InvalidNodeId => "persistent identity NodeId is invalid",
            Self::InvalidStatement => "persistent identity statement is invalid",
            Self::KeyMismatch => "persistent identity key does not match its signed statement",
            Self::RandomGenerationFailed => "secure identity generation failed",
            Self::Mapping(_) => "persistent identity mapping validation failed",
            Self::NodeId(_) => "persistent identity NodeId validation failed",
            Self::Transition(_) => "persistent identity transition validation failed",
            Self::Statement(_) => "persistent identity statement validation failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for PersistentIdentityError {}

/// A validated identity loaded from, or ready for, persistent storage.
///
/// This type does not expose the private key seed.
pub struct PersistentIdentity {
    node_id: NodeId,
    key_pair: DeviceKeyPair,
    statement: IdentityStatement,
}

/// A proposed identity transition containing no private key material.
pub struct PreparedIdentityTransition {
    new_node_id: NodeId,
    new_statement: IdentityStatement,
    transition: IdentityTransition,
}

impl PreparedIdentityTransition {
    pub fn new_node_id(&self) -> &NodeId {
        &self.new_node_id
    }

    pub fn new_statement(&self) -> &IdentityStatement {
        &self.new_statement
    }

    pub fn transition(&self) -> &IdentityTransition {
        &self.transition
    }
}

impl PersistentIdentity {
    #[cfg(test)]
    pub(crate) const fn key_pair(&self) -> &DeviceKeyPair {
        &self.key_pair
    }

    /// Sign a responder handshake challenge without exposing the private key.
    pub fn sign_handshake_response(
        &self,
        initiator: &IdentityStatement,
        protocol_version: u16,
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
    ) -> Result<[u8; 64], ProtocolAuthError> {
        protocol_auth::sign_handshake_response(
            &self.statement,
            &self.key_pair,
            initiator,
            protocol_version,
            initiator_nonce,
            responder_nonce,
        )
    }

    /// Sign the initiator's final handshake proof without exposing the private key.
    pub fn sign_handshake_finish(
        &self,
        responder: &IdentityStatement,
        protocol_version: u16,
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
    ) -> Result<[u8; 64], ProtocolAuthError> {
        protocol_auth::sign_handshake_finish(
            &self.statement,
            &self.key_pair,
            responder,
            protocol_version,
            initiator_nonce,
            responder_nonce,
        )
    }

    /// Sign a session offer using this identity's private key.
    pub fn sign_session_offer(
        &self,
        context: &SessionOfferContext<'_>,
    ) -> Result<[u8; 64], ProtocolAuthError> {
        if context.sender != &self.statement {
            return Err(ProtocolAuthError::IdentityMismatch);
        }
        protocol_auth::sign_session_offer(context, &self.key_pair)
    }

    /// Generate a new identity in memory.
    ///
    /// This does not write to disk. Persistence is handled by the
    /// filesystem-backed store implemented in the next step.
    pub fn generate(
        continent: Continent,
        country: Option<CountryCode>,
        mapping: &CountryMapping,
        issued_at_unix_ms: u64,
    ) -> Result<Self, PersistentIdentityError> {
        let node_id = NodeId::generate(continent, country, mapping)
            .map_err(PersistentIdentityError::NodeId)?;

        let key_pair = DeviceKeyPair::generate()
            .map_err(|_| PersistentIdentityError::RandomGenerationFailed)?;

        let statement = IdentityStatement::create(node_id, &key_pair, issued_at_unix_ms);

        Ok(Self {
            node_id,
            key_pair,
            statement,
        })
    }

    /// Consume this V1 identity and migrate it to a geography-independent V2 identity.
    ///
    /// The existing device keypair is moved into the V2 identity. A fresh
    /// NodeIdV2 is generated, and a signed continuity proof binds the complete
    /// V1 and V2 identity statements.
    ///
    /// This operation only constructs the migration in memory. It does not
    /// modify persistent storage or delete historical V1 records.
    pub fn migrate_to_v2(
        self,
        issued_at_unix_ms: u64,
    ) -> Result<IdentityMigrationV1ToV2, IdentityMigrationError> {
        let Self {
            node_id,
            key_pair,
            statement,
        } = self;

        statement
            .verify()
            .map_err(|_| IdentityMigrationError::InvalidSourceStatement)?;

        if statement.node_id() != &node_id
            || statement.public_key() != key_pair.public_key()
            || statement.key_id() != key_pair.key_id()
        {
            return Err(IdentityMigrationError::SourceIdentityMismatch);
        }

        let new_node_id = NodeIdV2::generate()
            .map_err(IdentityMigrationError::NodeIdGeneration)?;

        let new_statement = IdentityStatementV2::create(
            new_node_id,
            &key_pair,
            issued_at_unix_ms,
        )
        .map_err(IdentityMigrationError::V2Statement)?;

        let proof = IdentityContinuityProofV1ToV2::create(
            &statement,
            &new_statement,
            &key_pair,
            issued_at_unix_ms,
        )
        .map_err(IdentityMigrationError::ContinuityProof)?;

        proof
            .verify(&statement, &new_statement)
            .map_err(IdentityMigrationError::ContinuityProof)?;

        let identity = PersistentIdentityV2::from_migration_parts(
            new_node_id,
            key_pair,
            new_statement,
        )
        .map_err(IdentityMigrationError::DestinationIdentity)?;

        Ok(IdentityMigrationV1ToV2::new(identity, proof))
    }

    /// Prepare a geographic identity transition without modifying this identity.
    ///
    /// A country-marker change preserves the existing random component.
    /// A continent change generates a new random component.
    /// Both statements and the transition are signed by the existing keypair.
    pub fn prepare_transition(
        &self,
        continent: Continent,
        country: Option<CountryCode>,
        mapping: &CountryMapping,
        issued_at_unix_ms: u64,
    ) -> Result<PreparedIdentityTransition, PersistentIdentityError> {
        let new_node_id = if continent == self.node_id.continent() {
            let mut bytes = *self.node_id.as_bytes();

            match country {
                Some(country) => {
                    bytes[3] = 0x01;
                    bytes[4..6].copy_from_slice(country.as_bytes());
                }
                None => {
                    bytes[3] = 0x00;
                    bytes[4..6].copy_from_slice(&[0, 0]);
                }
            }

            NodeId::from_bytes(bytes, mapping).map_err(PersistentIdentityError::NodeId)?
        } else {
            NodeId::generate(continent, country, mapping)
                .map_err(PersistentIdentityError::NodeId)?
        };

        let new_statement =
            IdentityStatement::create(new_node_id, &self.key_pair, issued_at_unix_ms);

        let transition = IdentityTransition::create(
            &self.statement,
            &new_statement,
            &self.key_pair,
            issued_at_unix_ms,
        )
        .map_err(PersistentIdentityError::Transition)?;

        transition
            .verify(&self.statement, &new_statement)
            .map_err(PersistentIdentityError::Transition)?;

        Ok(PreparedIdentityTransition {
            new_node_id,
            new_statement,
            transition,
        })
    }

    /// Materialize a previously prepared transition without modifying this identity.
    ///
    /// The transition and new statement are verified before the existing key is
    /// reconstructed. The temporary seed copy is zeroized immediately.
    pub fn materialize_transition(
        &self,
        prepared: &PreparedIdentityTransition,
    ) -> Result<Self, PersistentIdentityError> {
        if prepared.new_statement.node_id() != &prepared.new_node_id {
            return Err(PersistentIdentityError::KeyMismatch);
        }

        prepared
            .new_statement
            .verify()
            .map_err(PersistentIdentityError::Statement)?;

        prepared
            .transition
            .verify(&self.statement, &prepared.new_statement)
            .map_err(PersistentIdentityError::Transition)?;

        let seed = Zeroizing::new(self.key_pair.persistence_seed());
        let key_pair = DeviceKeyPair::from_seed(&seed);

        if prepared.new_statement.public_key() != key_pair.public_key()
            || prepared.new_statement.key_id() != key_pair.key_id()
        {
            return Err(PersistentIdentityError::KeyMismatch);
        }

        Ok(Self {
            node_id: prepared.new_node_id,
            key_pair,
            statement: prepared.new_statement.clone(),
        })
    }

    /// Decode and cryptographically validate a complete identity record.
    pub(crate) fn from_record_bytes(
        input: &[u8],
        mapping: &CountryMapping,
    ) -> Result<Self, PersistentIdentityError> {
        if input.len() != PERSISTENT_IDENTITY_RECORD_LENGTH {
            return Err(PersistentIdentityError::InvalidLength);
        }

        if input.get(..8) != Some(MAGIC.as_slice()) {
            return Err(PersistentIdentityError::InvalidMagic);
        }

        let version = u32::from_be_bytes(
            input[8..12]
                .try_into()
                .map_err(|_| PersistentIdentityError::InvalidLength)?,
        );

        if version != RECORD_VERSION {
            return Err(PersistentIdentityError::UnsupportedRecordVersion);
        }

        let payload_length = u32::from_be_bytes(
            input[12..16]
                .try_into()
                .map_err(|_| PersistentIdentityError::InvalidLength)?,
        ) as usize;

        if payload_length != PAYLOAD_LENGTH {
            return Err(PersistentIdentityError::InvalidPayloadLength);
        }

        let checksum_offset = HEADER_LENGTH + PAYLOAD_LENGTH;
        let expected_checksum: [u8; 32] = Sha256::digest(&input[..checksum_offset]).into();

        if input[checksum_offset..] != expected_checksum {
            return Err(PersistentIdentityError::InvalidChecksum);
        }

        let mut offset = HEADER_LENGTH;

        let node_bytes: [u8; NODE_ID_BINARY_LENGTH] = read_array(input, &mut offset)?;

        let node_id = NodeId::from_bytes(node_bytes, mapping)
            .map_err(|_| PersistentIdentityError::InvalidNodeId)?;

        let seed = Zeroizing::new(read_array(input, &mut offset)?);
        let key_pair = DeviceKeyPair::from_seed(&seed);

        let statement_length = read_u32(input, &mut offset)? as usize;

        if statement_length != IDENTITY_STATEMENT_LENGTH {
            return Err(PersistentIdentityError::InvalidPayloadLength);
        }

        let statement_end = offset
            .checked_add(statement_length)
            .ok_or(PersistentIdentityError::InvalidLength)?;

        let statement_bytes = input
            .get(offset..statement_end)
            .ok_or(PersistentIdentityError::InvalidLength)?;

        let statement = IdentityStatement::from_bytes(statement_bytes, mapping)
            .map_err(PersistentIdentityError::Statement)?;

        statement
            .verify()
            .map_err(PersistentIdentityError::Statement)?;

        if statement.node_id() != &node_id
            || statement.public_key() != key_pair.public_key()
            || statement.key_id() != key_pair.key_id()
        {
            return Err(PersistentIdentityError::KeyMismatch);
        }

        Ok(Self {
            node_id,
            key_pair,
            statement,
        })
    }

    /// Encode the record for a protected storage backend.
    ///
    /// The returned buffer contains the private key seed in plaintext.
    /// Its memory is zeroized automatically when the buffer is dropped.
    pub(crate) fn to_record_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(Vec::with_capacity(PERSISTENT_IDENTITY_RECORD_LENGTH));

        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&RECORD_VERSION.to_be_bytes());
        output.extend_from_slice(&(PAYLOAD_LENGTH as u32).to_be_bytes());

        output.extend_from_slice(self.node_id.as_bytes());

        let seed = Zeroizing::new(self.key_pair.persistence_seed());
        output.extend_from_slice(&seed[..]);

        let statement = self.statement.to_bytes();

        output.extend_from_slice(&(statement.len() as u32).to_be_bytes());
        output.extend_from_slice(&statement);

        let checksum: [u8; 32] = Sha256::digest(&output).into();
        output.extend_from_slice(&checksum);

        output
    }

    pub const fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub const fn statement(&self) -> &IdentityStatement {
        &self.statement
    }
}

fn read_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], PersistentIdentityError> {
    let end = offset
        .checked_add(N)
        .ok_or(PersistentIdentityError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(PersistentIdentityError::InvalidLength)?;

    *offset = end;

    bytes
        .try_into()
        .map_err(|_| PersistentIdentityError::InvalidLength)
}

fn read_u32(input: &[u8], offset: &mut usize) -> Result<u32, PersistentIdentityError> {
    Ok(u32::from_be_bytes(read_array::<4>(input, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (CountryMapping, PersistentIdentity) {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("KE").unwrap();

        let identity = PersistentIdentity::generate(
            Continent::Africa,
            Some(country),
            &mapping,
            1_800_000_000_000,
        )
        .unwrap();

        (mapping, identity)
    }

    #[test]
    fn v1_to_v2_migration_preserves_key_and_proves_continuity() {
        let (_mapping, identity) = fixture();

        let old_node_id = identity.node_id().as_bytes().to_vec();
        let old_statement = identity.statement().clone();
        let old_public_key = *identity.key_pair().public_key();
        let old_key_id = identity.key_pair().key_id();

        let migration_timestamp = 1_800_000_500_000;

        let migration = identity
            .migrate_to_v2(migration_timestamp)
            .unwrap();

        let new_identity = migration.identity();
        let proof = migration.proof();

        // V2 uses a fresh, geography-independent NodeId.
        assert_ne!(
            new_identity.node_id().as_bytes().as_slice(),
            old_node_id.as_slice()
        );

        // The existing device signing key and KeyId are preserved.
        assert_eq!(new_identity.statement().public_key(), &old_public_key);
        assert_eq!(new_identity.statement().key_id(), old_key_id);
        assert_eq!(new_identity.key_pair().public_key(), &old_public_key);
        assert_eq!(new_identity.key_pair().key_id(), old_key_id);

        // The V2 statement is valid and uses the migration timestamp.
        assert!(new_identity.statement().verify().is_ok());
        assert_eq!(
            new_identity.statement().issued_at_unix_ms(),
            migration_timestamp
        );

        // The proof binds the exact old and new statements.
        assert!(proof.verify(&old_statement, new_identity.statement()).is_ok());
        assert_eq!(proof.key_id(), old_key_id);
        assert_eq!(proof.public_key(), &old_public_key);
        assert_eq!(proof.issued_at_unix_ms(), migration_timestamp);

        // The original V1 statement remains a valid historical statement.
        assert!(old_statement.verify().is_ok());
    }

    #[test]
    fn persistent_record_roundtrips() {
        let (mapping, identity) = fixture();

        let bytes = identity.to_record_bytes();

        assert_eq!(bytes.len(), PERSISTENT_IDENTITY_RECORD_LENGTH);

        let restored = PersistentIdentity::from_record_bytes(&bytes, &mapping).unwrap();

        assert_eq!(restored.node_id(), identity.node_id());
        assert_eq!(
            restored.key_pair().public_key(),
            identity.key_pair().public_key()
        );
        assert_eq!(restored.key_pair().key_id(), identity.key_pair().key_id());
        assert_eq!(restored.statement(), identity.statement());
    }

    #[test]
    fn rejects_truncated_record() {
        let (mapping, identity) = fixture();
        let bytes = identity.to_record_bytes();

        assert!(matches!(
            PersistentIdentity::from_record_bytes(&bytes[..bytes.len() - 1], &mapping),
            Err(PersistentIdentityError::InvalidLength)
        ));
    }

    #[test]
    fn rejects_modified_record_checksum() {
        let (mapping, identity) = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[20] ^= 1;

        assert!(matches!(
            PersistentIdentity::from_record_bytes(&bytes, &mapping),
            Err(PersistentIdentityError::InvalidChecksum)
        ));
    }

    #[test]
    fn rejects_unsupported_record_version() {
        let (mapping, identity) = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[11] = 2;

        assert!(matches!(
            PersistentIdentity::from_record_bytes(&bytes, &mapping),
            Err(PersistentIdentityError::UnsupportedRecordVersion)
        ));
    }

    #[test]
    fn rejects_invalid_magic() {
        let (mapping, identity) = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[0] ^= 1;

        assert!(matches!(
            PersistentIdentity::from_record_bytes(&bytes, &mapping),
            Err(PersistentIdentityError::InvalidMagic)
        ));
    }

    #[test]
    fn prepared_country_transition_preserves_identity_key_and_random_component() {
        let (mapping, identity) = fixture();

        let original_node_id = *identity.node_id().as_bytes();
        let original_statement = identity.statement().to_bytes();
        let original_key_id = identity.key_pair().key_id();

        let country = CountryCode::parse("UG").unwrap();

        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_100_000,
            )
            .unwrap();

        assert_eq!(
            prepared.transition().reason(),
            crate::identity_transition::TransitionReason::CountryMarkerChange
        );

        assert_eq!(
            prepared.new_node_id().random_component(),
            identity.node_id().random_component()
        );

        assert_eq!(prepared.new_node_id().country(), Some(country));

        assert_eq!(
            prepared.new_statement().public_key(),
            identity.key_pair().public_key()
        );

        assert_eq!(prepared.new_statement().key_id(), original_key_id);

        prepared
            .transition()
            .verify(identity.statement(), prepared.new_statement())
            .unwrap();

        assert_eq!(*identity.node_id().as_bytes(), original_node_id);
        assert_eq!(identity.statement().to_bytes(), original_statement);
    }

    #[test]
    fn prepared_continent_transition_uses_new_random_component_and_retains_key() {
        let (mapping, identity) = fixture();

        let original_key_id = identity.key_pair().key_id();
        let original_random = *identity.node_id().random_component();

        let prepared = identity
            .prepare_transition(Continent::Europe, None, &mapping, 1_800_000_200_000)
            .unwrap();

        assert_eq!(
            prepared.transition().reason(),
            crate::identity_transition::TransitionReason::ContinentChange
        );

        assert_eq!(prepared.new_node_id().continent(), Continent::Europe);
        assert_eq!(prepared.new_node_id().country(), None);

        assert_ne!(*prepared.new_node_id().random_component(), original_random);

        assert_eq!(
            prepared.new_statement().public_key(),
            identity.key_pair().public_key()
        );

        assert_eq!(prepared.new_statement().key_id(), original_key_id);

        prepared
            .transition()
            .verify(identity.statement(), prepared.new_statement())
            .unwrap();
    }

    #[test]
    fn materializes_prepared_transition_and_preserves_original_identity() {
        let (mapping, identity) = fixture();

        let original_node_id = *identity.node_id();
        let original_statement = identity.statement().clone();
        let original_public_key = *identity.key_pair().public_key();
        let original_key_id = identity.key_pair().key_id();

        let country = CountryCode::parse("UG").unwrap();

        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_150_000,
            )
            .unwrap();

        let next = identity.materialize_transition(&prepared).unwrap();

        assert_eq!(next.node_id(), prepared.new_node_id());
        assert_eq!(next.statement(), prepared.new_statement());
        assert_eq!(next.key_pair().public_key(), &original_public_key);
        assert_eq!(next.key_pair().key_id(), original_key_id);

        assert_eq!(identity.node_id(), &original_node_id);
        assert_eq!(identity.statement(), &original_statement);
        assert_eq!(identity.key_pair().public_key(), &original_public_key);
        assert_eq!(identity.key_pair().key_id(), original_key_id);

        prepared
            .transition()
            .verify(identity.statement(), next.statement())
            .unwrap();

        let record = next.to_record_bytes();
        let restored = PersistentIdentity::from_record_bytes(&record, &mapping).unwrap();

        assert_eq!(restored.node_id(), next.node_id());
        assert_eq!(restored.statement(), next.statement());
        assert_eq!(restored.key_pair().key_id(), original_key_id);
    }

    #[test]
    fn prepared_transition_survives_serialization_roundtrip() {
        let (mapping, identity) = fixture();

        let country = CountryCode::parse("UG").unwrap();

        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_300_000,
            )
            .unwrap();

        let encoded = prepared.transition().to_bytes();

        let decoded =
            crate::identity_transition::IdentityTransition::from_bytes(&encoded, &mapping).unwrap();

        decoded
            .verify(identity.statement(), prepared.new_statement())
            .unwrap();

        assert_eq!(decoded.to_bytes(), encoded);
        assert_eq!(
            decoded.reason(),
            crate::identity_transition::TransitionReason::CountryMarkerChange
        );
    }

    #[test]
    fn prepared_transition_rejects_country_from_wrong_continent() {
        let (mapping, identity) = fixture();

        let germany = CountryCode::parse("DE").unwrap();

        let result = identity.prepare_transition(
            Continent::Africa,
            Some(germany),
            &mapping,
            1_800_000_400_000,
        );

        assert!(matches!(result, Err(PersistentIdentityError::NodeId(_))));
    }

    #[test]
    fn preparing_transition_does_not_change_original_identity() {
        let (mapping, identity) = fixture();

        let original_node_id = *identity.node_id().as_bytes();
        let original_statement = identity.statement().to_bytes();
        let original_key_id = identity.key_pair().key_id();

        let _prepared = identity
            .prepare_transition(Continent::Europe, None, &mapping, 1_800_000_500_000)
            .unwrap();

        assert_eq!(*identity.node_id().as_bytes(), original_node_id);
        assert_eq!(identity.statement().to_bytes(), original_statement);
        assert_eq!(identity.key_pair().key_id(), original_key_id);
    }
}
