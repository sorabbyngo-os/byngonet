//! Canonical, signed binding between a NodeId and an Ed25519 public key.

use crate::cryptography::{DeviceKeyPair, KeyId};
use crate::mapping::{CountryMapping, MappingError};
use crate::node_id::{NODE_ID_BINARY_LENGTH, NodeId};

use ed25519_dalek::{Signature, VerifyingKey};
use std::fmt;

const DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-STATEMENT-V1";

const STATEMENT_VERSION: u16 = 1;
const ED25519_ALGORITHM_ID: u16 = 1;

const SIGNED_FIELDS_LENGTH: usize = DOMAIN.len() + 2 + NODE_ID_BINARY_LENGTH + 32 + 32 + 8 + 2;

pub const IDENTITY_STATEMENT_LENGTH: usize = SIGNED_FIELDS_LENGTH + 64;

#[derive(Debug)]
pub enum IdentityStatementError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    UnsupportedSignatureAlgorithm,
    InvalidNodeId,
    InvalidPublicKey,
    InvalidKeyId,
    InvalidSignature,
    Mapping(MappingError),
}

impl fmt::Display for IdentityStatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "identity statement has an invalid length",
            Self::InvalidDomain => "identity statement domain separator is invalid",
            Self::UnsupportedVersion => "identity statement version is unsupported",
            Self::UnsupportedSignatureAlgorithm => {
                "identity statement signature algorithm is unsupported"
            }
            Self::InvalidNodeId => "identity statement NodeId is invalid",
            Self::InvalidPublicKey => "identity statement public key is invalid",
            Self::InvalidKeyId => "identity statement key identifier is invalid",
            Self::InvalidSignature => "identity statement signature is invalid",
            Self::Mapping(_) => "identity statement mapping validation failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for IdentityStatementError {}

impl From<MappingError> for IdentityStatementError {
    fn from(error: MappingError) -> Self {
        Self::Mapping(error)
    }
}

/// A signed assertion that a NodeId is associated with an Ed25519 key.
///
/// The signature covers the domain separator, format version, NodeId,
/// key identifier, public key, issue timestamp, and algorithm identifier.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityStatement {
    node_id: NodeId,
    key_id: KeyId,
    public_key: [u8; 32],
    issued_at_unix_ms: u64,
    signature: [u8; 64],
}

impl IdentityStatement {
    pub(crate) fn create(
        node_id: NodeId,
        key_pair: &DeviceKeyPair,
        issued_at_unix_ms: u64,
    ) -> Self {
        let public_key = *key_pair.public_key();
        let key_id = key_pair.key_id();

        let mut statement = Self {
            node_id,
            key_id,
            public_key,
            issued_at_unix_ms,
            signature: [0u8; 64],
        };

        statement.signature = key_pair.sign(&statement.signing_bytes());

        statement
    }

    pub fn from_bytes(
        input: &[u8],
        mapping: &CountryMapping,
    ) -> Result<Self, IdentityStatementError> {
        if input.len() != IDENTITY_STATEMENT_LENGTH {
            return Err(IdentityStatementError::InvalidLength);
        }

        if input.get(..DOMAIN.len()) != Some(DOMAIN) {
            return Err(IdentityStatementError::InvalidDomain);
        }

        let mut offset = DOMAIN.len();

        let version = read_u16(input, &mut offset)?;

        if version != STATEMENT_VERSION {
            return Err(IdentityStatementError::UnsupportedVersion);
        }

        let node_end = offset + NODE_ID_BINARY_LENGTH;
        let node_bytes: [u8; NODE_ID_BINARY_LENGTH] = input[offset..node_end]
            .try_into()
            .map_err(|_| IdentityStatementError::InvalidNodeId)?;
        offset = node_end;

        let node_id = NodeId::from_bytes(node_bytes, mapping)
            .map_err(|_| IdentityStatementError::InvalidNodeId)?;

        let key_id = KeyId::from_bytes(
            input[offset..offset + 32]
                .try_into()
                .map_err(|_| IdentityStatementError::InvalidLength)?,
        );
        offset += 32;

        let public_key = input[offset..offset + 32]
            .try_into()
            .map_err(|_| IdentityStatementError::InvalidLength)?;
        offset += 32;

        let issued_at_unix_ms = u64::from_be_bytes(
            input[offset..offset + 8]
                .try_into()
                .map_err(|_| IdentityStatementError::InvalidLength)?,
        );
        offset += 8;

        let algorithm = read_u16(input, &mut offset)?;

        if algorithm != ED25519_ALGORITHM_ID {
            return Err(IdentityStatementError::UnsupportedSignatureAlgorithm);
        }

        let signature = input[offset..offset + 64]
            .try_into()
            .map_err(|_| IdentityStatementError::InvalidLength)?;

        Ok(Self {
            node_id,
            key_id,
            public_key,
            issued_at_unix_ms,
            signature,
        })
    }

    /// Verify key identifier, public-key encoding, and Ed25519 signature.
    pub fn verify(&self) -> Result<(), IdentityStatementError> {
        if KeyId::from_public_key(&self.public_key) != self.key_id {
            return Err(IdentityStatementError::InvalidKeyId);
        }

        let verifying_key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| IdentityStatementError::InvalidPublicKey)?;

        let signature = Signature::from_bytes(&self.signature);

        verifying_key
            .verify_strict(&self.signing_bytes(), &signature)
            .map_err(|_| IdentityStatementError::InvalidSignature)
    }

    /// Return the canonical serialized statement, including its signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = self.signing_bytes();
        output.extend_from_slice(&self.signature);
        output
    }

    pub const fn node_id(&self) -> &NodeId {
        &self.node_id
    }

    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub const fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(SIGNED_FIELDS_LENGTH);

        output.extend_from_slice(DOMAIN);
        output.extend_from_slice(&STATEMENT_VERSION.to_be_bytes());
        output.extend_from_slice(self.node_id.as_bytes());
        output.extend_from_slice(self.key_id.as_bytes());
        output.extend_from_slice(&self.public_key);
        output.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        output.extend_from_slice(&ED25519_ALGORITHM_ID.to_be_bytes());

        output
    }
}

impl fmt::Debug for IdentityStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStatement")
            .field("node_id", &self.node_id)
            .field("key_id", &self.key_id)
            .field("issued_at_unix_ms", &self.issued_at_unix_ms)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

fn read_u16(input: &[u8], offset: &mut usize) -> Result<u16, IdentityStatementError> {
    let end = *offset + 2;

    let bytes = input
        .get(*offset..end)
        .ok_or(IdentityStatementError::InvalidLength)?;

    *offset = end;

    Ok(u16::from_be_bytes(
        bytes
            .try_into()
            .map_err(|_| IdentityStatementError::InvalidLength)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptography::DeviceKeyPair;
    use crate::mapping::{Continent, CountryCode};

    fn fixture() -> (CountryMapping, NodeId, DeviceKeyPair) {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("KE").unwrap();

        let node_id = NodeId::generate(Continent::Africa, Some(country), &mapping).unwrap();

        let key_pair = DeviceKeyPair::from_seed(&[0x31; 32]);

        (mapping, node_id, key_pair)
    }

    #[test]
    fn creates_and_verifies_statement() {
        let (_mapping, node_id, key_pair) = fixture();

        let statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        assert!(statement.verify().is_ok());
        assert_eq!(statement.node_id(), &node_id);
        assert_eq!(statement.public_key(), key_pair.public_key());
        assert_eq!(statement.key_id(), key_pair.key_id());
    }

    #[test]
    fn canonical_serialization_roundtrips() {
        let (mapping, node_id, key_pair) = fixture();

        let statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        let bytes = statement.to_bytes();

        assert_eq!(bytes.len(), IDENTITY_STATEMENT_LENGTH);

        let decoded = IdentityStatement::from_bytes(&bytes, &mapping).unwrap();

        assert_eq!(decoded, statement);
        assert!(decoded.verify().is_ok());
    }

    #[test]
    fn rejects_modified_signature() {
        let (_mapping, node_id, key_pair) = fixture();

        let mut statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        statement.signature[0] ^= 0x01;

        assert!(matches!(
            statement.verify(),
            Err(IdentityStatementError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_modified_public_key() {
        let (_mapping, node_id, key_pair) = fixture();

        let mut statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        statement.public_key[0] ^= 0x01;

        assert!(matches!(
            statement.verify(),
            Err(IdentityStatementError::InvalidKeyId)
        ));
    }

    #[test]
    fn rejects_modified_timestamp() {
        let (_mapping, node_id, key_pair) = fixture();

        let mut statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        statement.issued_at_unix_ms += 1;

        assert!(matches!(
            statement.verify(),
            Err(IdentityStatementError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_wrong_domain_separator() {
        let (mapping, node_id, key_pair) = fixture();

        let statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        let mut bytes = statement.to_bytes();
        bytes[0] ^= 0x01;

        assert!(matches!(
            IdentityStatement::from_bytes(&bytes, &mapping),
            Err(IdentityStatementError::InvalidDomain)
        ));
    }

    #[test]
    fn rejects_truncated_statement() {
        let (mapping, node_id, key_pair) = fixture();

        let statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        let mut bytes = statement.to_bytes();
        bytes.pop();

        assert!(matches!(
            IdentityStatement::from_bytes(&bytes, &mapping),
            Err(IdentityStatementError::InvalidLength)
        ));
    }
}
