//! Geography-independent V2 persistent device identity.
//!
//! This record format is separate from the historical V1 format.
//! It contains no geographic metadata.
//!
//! The serialized record contains a plaintext private-key seed and must
//! only be used with a protected storage backend.

use std::fmt;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cryptography::DeviceKeyPair;
use crate::identity_statement_v2::{
    IDENTITY_STATEMENT_V2_LENGTH, IdentityStatementV2, IdentityStatementV2Error,
};
use crate::node_id_v2::{NodeIdV2, NodeIdV2Error};

const MAGIC: &[u8; 8] = b"BYNGI2\0\0";
const RECORD_VERSION: u32 = 2;

const HEADER_LENGTH: usize = 8 + 4 + 4;
const NODE_ID_LENGTH: usize = 32;
const PRIVATE_SEED_LENGTH: usize = 32;
const STATEMENT_LENGTH_FIELD: usize = 4;
const CHECKSUM_LENGTH: usize = 32;

const PAYLOAD_LENGTH: usize =
    NODE_ID_LENGTH
    + PRIVATE_SEED_LENGTH
    + STATEMENT_LENGTH_FIELD
    + IDENTITY_STATEMENT_V2_LENGTH;

/// Exact serialized V2 record length: 287 bytes.
pub const PERSISTENT_IDENTITY_V2_RECORD_LENGTH: usize =
    HEADER_LENGTH + PAYLOAD_LENGTH + CHECKSUM_LENGTH;

#[derive(Debug)]
pub enum PersistentIdentityV2Error {
    InvalidLength,
    InvalidMagic,
    UnsupportedRecordVersion,
    InvalidPayloadLength,
    InvalidChecksum,
    InvalidNodeId,
    KeyMismatch,
    RandomGenerationFailed,
    NodeId(NodeIdV2Error),
    Statement(IdentityStatementV2Error),
}

impl fmt::Display for PersistentIdentityV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength =>
                write!(f, "persistent identity V2 record has an invalid length"),
            Self::InvalidMagic =>
                write!(f, "persistent identity V2 record magic is invalid"),
            Self::UnsupportedRecordVersion =>
                write!(f, "persistent identity V2 record version is unsupported"),
            Self::InvalidPayloadLength =>
                write!(f, "persistent identity V2 payload length is invalid"),
            Self::InvalidChecksum =>
                write!(f, "persistent identity V2 checksum is invalid"),
            Self::InvalidNodeId =>
                write!(f, "persistent identity V2 NodeId is invalid"),
            Self::KeyMismatch =>
                write!(f, "persistent identity V2 key does not match its statement"),
            Self::RandomGenerationFailed =>
                write!(f, "persistent identity V2 secure generation failed"),
            Self::NodeId(error) =>
                write!(f, "persistent identity V2 NodeId error: {error}"),
            Self::Statement(error) =>
                write!(f, "persistent identity V2 statement error: {error}"),
        }
    }
}

impl std::error::Error for PersistentIdentityV2Error {}

/// A validated geography-independent device identity.
///
/// Private signing material remains encapsulated in DeviceKeyPair.
pub struct PersistentIdentityV2 {
    node_id: NodeIdV2,
    key_pair: DeviceKeyPair,
    statement: IdentityStatementV2,
}

impl PersistentIdentityV2 {
    /// Construct a V2 identity from migration components.
    ///
    /// The existing keypair is moved into this identity. It is never cloned
    /// or exported as private seed material.
    pub(crate) fn from_migration_parts(
        node_id: NodeIdV2,
        key_pair: DeviceKeyPair,
        statement: IdentityStatementV2,
    ) -> Result<Self, PersistentIdentityV2Error> {
        statement
            .verify()
            .map_err(PersistentIdentityV2Error::Statement)?;

        if statement.node_id() != &node_id
            || statement.public_key() != key_pair.public_key()
            || statement.key_id() != key_pair.key_id()
        {
            return Err(PersistentIdentityV2Error::KeyMismatch);
        }

        Ok(Self {
            node_id,
            key_pair,
            statement,
        })
    }

    /// Generate a new geography-independent identity in memory.
    ///
    /// This does not persist the identity.
    pub fn generate(issued_at_unix_ms: u64) -> Result<Self, PersistentIdentityV2Error> {
        let node_id = NodeIdV2::generate().map_err(|error| match error {
            NodeIdV2Error::Random(_) =>
                PersistentIdentityV2Error::RandomGenerationFailed,
            other => PersistentIdentityV2Error::NodeId(other),
        })?;

        let key_pair = DeviceKeyPair::generate()
            .map_err(|_| PersistentIdentityV2Error::RandomGenerationFailed)?;

        let statement = IdentityStatementV2::create(
            node_id,
            &key_pair,
            issued_at_unix_ms,
        ).map_err(PersistentIdentityV2Error::Statement)?;

        Ok(Self {
            node_id,
            key_pair,
            statement,
        })
    }

    pub const fn node_id(&self) -> &NodeIdV2 {
        &self.node_id
    }

    pub const fn statement(&self) -> &IdentityStatementV2 {
        &self.statement
    }

    /// Sign a V2 responder handshake proof without exposing the private key.
    pub(crate) fn sign_handshake_response_v2(
        &self,
        initiator: &IdentityStatementV2,
        protocol_version: u16,
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
    ) -> Result<[u8; 64], crate::protocol_auth_v2::ProtocolAuthV2Error> {
        crate::protocol_auth_v2::sign_handshake_response_v2(
            &self.statement,
            &self.key_pair,
            initiator,
            protocol_version,
            initiator_nonce,
            responder_nonce,
        )
    }

    /// Sign a V2 initiator handshake proof without exposing the private key.
    pub(crate) fn sign_handshake_finish_v2(
        &self,
        responder: &IdentityStatementV2,
        protocol_version: u16,
        initiator_nonce: &[u8; 32],
        responder_nonce: &[u8; 32],
    ) -> Result<[u8; 64], crate::protocol_auth_v2::ProtocolAuthV2Error> {
        crate::protocol_auth_v2::sign_handshake_finish_v2(
            &self.statement,
            &self.key_pair,
            responder,
            protocol_version,
            initiator_nonce,
            responder_nonce,
        )
    }

    /// Sign a V2 session offer addressed to a specific peer.
    pub(crate) fn sign_session_offer_v2(
        &self,
        peer: &IdentityStatementV2,
        protocol_version: u16,
        ephemeral_public_key: &[u8; 32],
        nonce: &[u8; 32],
        handshake_digest: &[u8; 32],
    ) -> Result<[u8; 64], crate::protocol_auth_v2::ProtocolAuthV2Error> {
        let context = crate::protocol_auth_v2::SessionOfferContextV2 {
            sender: &self.statement,
            peer,
            protocol_version,
            sender_node_id: &self.node_id,
            peer_node_id: peer.node_id(),
            handshake_digest,
            ephemeral_public_key,
            nonce,
        };

        crate::protocol_auth_v2::sign_session_offer_v2(
            &context,
            &self.key_pair,
        )
    }

    #[cfg(test)]
    pub(crate) const fn key_pair(&self) -> &DeviceKeyPair {
        &self.key_pair
    }

    /// Parse and validate a complete V2 record.
    ///
    /// This function is crate-private until the V2 storage lifecycle
    /// and authenticated storage backend are designed.
    pub(crate) fn from_record_bytes(
        input: &[u8],
    ) -> Result<Self, PersistentIdentityV2Error> {
        if input.len() != PERSISTENT_IDENTITY_V2_RECORD_LENGTH {
            return Err(PersistentIdentityV2Error::InvalidLength);
        }

        if &input[..8] != MAGIC {
            return Err(PersistentIdentityV2Error::InvalidMagic);
        }

        let mut version_offset = 8;
        let version = read_u32(input, &mut version_offset)?;

        if version != RECORD_VERSION {
            return Err(PersistentIdentityV2Error::UnsupportedRecordVersion);
        }

        let mut payload_length_offset = 12;
        let payload_length = read_u32(input, &mut payload_length_offset)? as usize;

        if payload_length != PAYLOAD_LENGTH {
            return Err(PersistentIdentityV2Error::InvalidPayloadLength);
        }

        let checksum_offset = HEADER_LENGTH + PAYLOAD_LENGTH;
        let expected_checksum: [u8; CHECKSUM_LENGTH] =
            Sha256::digest(&input[..checksum_offset]).into();

        if input[checksum_offset..] != expected_checksum {
            return Err(PersistentIdentityV2Error::InvalidChecksum);
        }

        let mut offset = HEADER_LENGTH;

        let node_bytes: [u8; NODE_ID_LENGTH] =
            read_array(input, &mut offset)?;

        let node_id = NodeIdV2::from_bytes(node_bytes)
            .map_err(|_| PersistentIdentityV2Error::InvalidNodeId)?;

        let seed = Zeroizing::new(
            read_array::<PRIVATE_SEED_LENGTH>(input, &mut offset)?
        );
        let key_pair = DeviceKeyPair::from_seed(&seed);

        let statement_length = read_u32(input, &mut offset)? as usize;

        if statement_length != IDENTITY_STATEMENT_V2_LENGTH {
            return Err(PersistentIdentityV2Error::InvalidPayloadLength);
        }

        let statement_end = offset
            .checked_add(statement_length)
            .ok_or(PersistentIdentityV2Error::InvalidLength)?;

        if statement_end != checksum_offset {
            return Err(PersistentIdentityV2Error::InvalidPayloadLength);
        }

        let statement_bytes = input
            .get(offset..statement_end)
            .ok_or(PersistentIdentityV2Error::InvalidLength)?;

        let statement = IdentityStatementV2::from_bytes(statement_bytes)
            .map_err(PersistentIdentityV2Error::Statement)?;

        if statement.node_id() != &node_id
            || statement.public_key() != key_pair.public_key()
            || statement.key_id() != key_pair.key_id()
        {
            return Err(PersistentIdentityV2Error::KeyMismatch);
        }

        Ok(Self {
            node_id,
            key_pair,
            statement,
        })
    }

    /// Encode a record for a protected storage backend.
    ///
    /// The output contains a plaintext private-key seed.
    /// Zeroizing clears the output buffer when it is dropped.
    pub(crate) fn to_record_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut output = Zeroizing::new(
            Vec::with_capacity(PERSISTENT_IDENTITY_V2_RECORD_LENGTH)
        );

        output.extend_from_slice(MAGIC);
        output.extend_from_slice(&RECORD_VERSION.to_be_bytes());
        output.extend_from_slice(&(PAYLOAD_LENGTH as u32).to_be_bytes());
        output.extend_from_slice(self.node_id.as_bytes());

        let seed = Zeroizing::new(self.key_pair.persistence_seed());
        output.extend_from_slice(&seed[..]);

        let statement = self.statement.to_bytes();

        output.extend_from_slice(&(statement.len() as u32).to_be_bytes());
        output.extend_from_slice(&statement);

        let checksum: [u8; CHECKSUM_LENGTH] =
            Sha256::digest(&output).into();
        output.extend_from_slice(&checksum);

        output
    }
}

fn read_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], PersistentIdentityV2Error> {
    let end = offset
        .checked_add(N)
        .ok_or(PersistentIdentityV2Error::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(PersistentIdentityV2Error::InvalidLength)?;

    *offset = end;

    bytes.try_into()
        .map_err(|_| PersistentIdentityV2Error::InvalidLength)
}

fn read_u32(
    input: &[u8],
    offset: &mut usize,
) -> Result<u32, PersistentIdentityV2Error> {
    Ok(u32::from_be_bytes(read_array(input, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> PersistentIdentityV2 {
        PersistentIdentityV2::generate(1_800_000_000_000).unwrap()
    }

    fn update_checksum(bytes: &mut [u8]) {
        let checksum_offset = HEADER_LENGTH + PAYLOAD_LENGTH;
        let checksum: [u8; CHECKSUM_LENGTH] =
            Sha256::digest(&bytes[..checksum_offset]).into();

        bytes[checksum_offset..].copy_from_slice(&checksum);
    }

    #[test]
    fn generates_valid_geography_independent_identity() {
        let identity = fixture();

        identity.statement().verify().unwrap();

        assert_eq!(
            identity.statement().node_id(),
            identity.node_id()
        );
        assert_eq!(
            identity.statement().public_key(),
            identity.key_pair().public_key()
        );
    }

    #[test]
    fn record_has_exact_length_and_roundtrips() {
        let identity = fixture();
        let bytes = identity.to_record_bytes();

        assert_eq!(bytes.len(), 287);
        assert_eq!(bytes.len(), PERSISTENT_IDENTITY_V2_RECORD_LENGTH);

        let restored =
            PersistentIdentityV2::from_record_bytes(&bytes).unwrap();

        assert_eq!(restored.node_id(), identity.node_id());
        assert_eq!(
            restored.key_pair().public_key(),
            identity.key_pair().public_key()
        );
        assert_eq!(
            restored.key_pair().key_id(),
            identity.key_pair().key_id()
        );
        assert_eq!(restored.statement(), identity.statement());
        assert_eq!(
            restored.statement().issued_at_unix_ms(),
            identity.statement().issued_at_unix_ms()
        );
    }

    #[test]
    fn rejects_truncated_record() {
        let identity = fixture();
        let bytes = identity.to_record_bytes();

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(
                &bytes[..bytes.len() - 1]
            ),
            Err(PersistentIdentityV2Error::InvalidLength)
        ));
    }

    #[test]
    fn rejects_invalid_magic() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[0] ^= 1;

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::InvalidMagic)
        ));
    }

    #[test]
    fn rejects_unsupported_record_version() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[11] = 3;

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::UnsupportedRecordVersion)
        ));
    }

    #[test]
    fn rejects_invalid_payload_length() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[15] ^= 1;
        update_checksum(&mut bytes);

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::InvalidPayloadLength)
        ));
    }

    #[test]
    fn rejects_modified_checksum() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[20] ^= 1;

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::InvalidChecksum)
        ));
    }

    #[test]
    fn rejects_zero_node_id() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        bytes[HEADER_LENGTH..HEADER_LENGTH + NODE_ID_LENGTH].fill(0);
        update_checksum(&mut bytes);

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::InvalidNodeId)
        ));
    }

    #[test]
    fn rejects_modified_statement_signature() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        // Statement signature begins after its 107-byte signed header.
        let signature_offset = HEADER_LENGTH
            + NODE_ID_LENGTH
            + PRIVATE_SEED_LENGTH
            + STATEMENT_LENGTH_FIELD
            + 107;

        bytes[signature_offset] ^= 1;
        update_checksum(&mut bytes);

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::Statement(
                IdentityStatementV2Error::InvalidSignature
            ))
        ));
    }

    #[test]
    fn rejects_seed_that_does_not_match_statement() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        let seed_offset = HEADER_LENGTH + NODE_ID_LENGTH;
        bytes[seed_offset..seed_offset + PRIVATE_SEED_LENGTH]
            .fill(0x5A);

        update_checksum(&mut bytes);

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::KeyMismatch)
        ));
    }

    #[test]
    fn rejects_modified_nonzero_node_id_even_with_recomputed_checksum() {
        let identity = fixture();
        let mut bytes = identity.to_record_bytes();

        // Change the NodeId while keeping it a valid, nonzero identifier.
        bytes[HEADER_LENGTH] ^= 1;

        update_checksum(&mut bytes);

        assert!(matches!(
            PersistentIdentityV2::from_record_bytes(&bytes),
            Err(PersistentIdentityV2Error::KeyMismatch)
        ));
    }
}
