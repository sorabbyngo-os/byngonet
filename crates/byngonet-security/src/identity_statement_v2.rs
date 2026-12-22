//! Geography-independent version-2 Byngonet identity statements.
//!
//! V2 statements bind a NodeIdV2 to an Ed25519 public signing key.
//! They contain no geographic, country, continent, or locale fields.
//!
//! The existing KeyId derivation is deliberately retained so that
//! an unchanged device signing key retains its established KeyId.

use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};

use crate::cryptography::{DeviceKeyPair, KeyId};
use crate::node_id_v2::NodeIdV2;

pub const IDENTITY_STATEMENT_V2_VERSION: u8 = 2;
pub const IDENTITY_STATEMENT_V2_ALGORITHM_ED25519: u16 = 1;

pub const IDENTITY_STATEMENT_V2_DOMAIN_SEPARATOR: &[u8] =
    b"SORABBYNGO-BYNGONET-IDENTITY-STATEMENT-V2";

pub const IDENTITY_STATEMENT_V2_LENGTH: usize = 1 + 32 + 32 + 32 + 8 + 2 + 64;

const NODE_ID_OFFSET: usize = 1;
const KEY_ID_OFFSET: usize = NODE_ID_OFFSET + 32;
const PUBLIC_KEY_OFFSET: usize = KEY_ID_OFFSET + 32;
const TIMESTAMP_OFFSET: usize = PUBLIC_KEY_OFFSET + 32;
const ALGORITHM_OFFSET: usize = TIMESTAMP_OFFSET + 8;
const SIGNATURE_OFFSET: usize = ALGORITHM_OFFSET + 2;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum IdentityStatementV2Error {
    InvalidLength,
    UnsupportedVersion(u8),
    UnsupportedAlgorithm(u16),
    InvalidPublicKey,
    InvalidNodeId,
    KeyIdMismatch,
    InvalidSignature,
}

impl fmt::Display for IdentityStatementV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                write!(f, "identity statement V2 has an invalid length")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported identity statement version: {version}")
            }
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(f, "unsupported identity signature algorithm: {algorithm}")
            }
            Self::InvalidPublicKey => {
                write!(
                    f,
                    "identity statement contains an invalid Ed25519 public key"
                )
            }
            Self::InvalidNodeId => {
                write!(f, "identity statement contains an invalid NodeId V2")
            }
            Self::KeyIdMismatch => {
                write!(
                    f,
                    "identity statement key identifier does not match its public key"
                )
            }
            Self::InvalidSignature => {
                write!(f, "identity statement signature verification failed")
            }
        }
    }
}

impl std::error::Error for IdentityStatementV2Error {}

/// A signed binding between a geography-independent NodeIdV2 and an
/// Ed25519 device signing identity.
///
/// All fields are public identity metadata. No private signing material
/// is stored in this structure.
#[derive(Clone, Eq, PartialEq)]
pub struct IdentityStatementV2 {
    node_id: NodeIdV2,
    key_id: KeyId,
    public_key: [u8; 32],
    issued_at_unix_ms: u64,
    algorithm: u16,
    signature: [u8; 64],
}

impl IdentityStatementV2 {
    /// Create and sign a V2 identity statement using the device keypair.
    pub(crate) fn create(
        node_id: NodeIdV2,
        keypair: &DeviceKeyPair,
        issued_at_unix_ms: u64,
    ) -> Result<Self, IdentityStatementV2Error> {
        let public_key = *keypair.public_key();
        let key_id = keypair.key_id();

        if KeyId::from_public_key(&public_key) != key_id {
            return Err(IdentityStatementV2Error::KeyIdMismatch);
        }

        let mut statement = Self {
            node_id,
            key_id,
            public_key,
            issued_at_unix_ms,
            algorithm: IDENTITY_STATEMENT_V2_ALGORITHM_ED25519,
            signature: [0u8; 64],
        };

        let message = statement.signing_message();
        statement.signature = keypair.sign(&message);

        statement.verify()?;

        Ok(statement)
    }

    /// Parse a fixed-length serialized statement and verify it.
    pub fn from_bytes(input: &[u8]) -> Result<Self, IdentityStatementV2Error> {
        if input.len() != IDENTITY_STATEMENT_V2_LENGTH {
            return Err(IdentityStatementV2Error::InvalidLength);
        }

        let version = input[0];

        if version != IDENTITY_STATEMENT_V2_VERSION {
            return Err(IdentityStatementV2Error::UnsupportedVersion(version));
        }

        let mut node_id_bytes = [0u8; 32];
        node_id_bytes.copy_from_slice(&input[NODE_ID_OFFSET..KEY_ID_OFFSET]);

        let mut key_id_bytes = [0u8; 32];
        key_id_bytes.copy_from_slice(&input[KEY_ID_OFFSET..PUBLIC_KEY_OFFSET]);

        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&input[PUBLIC_KEY_OFFSET..TIMESTAMP_OFFSET]);

        let issued_at_unix_ms = u64::from_be_bytes(
            input[TIMESTAMP_OFFSET..ALGORITHM_OFFSET]
                .try_into()
                .map_err(|_| IdentityStatementV2Error::InvalidLength)?,
        );

        let algorithm = u16::from_be_bytes(
            input[ALGORITHM_OFFSET..SIGNATURE_OFFSET]
                .try_into()
                .map_err(|_| IdentityStatementV2Error::InvalidLength)?,
        );

        if algorithm != IDENTITY_STATEMENT_V2_ALGORITHM_ED25519 {
            return Err(IdentityStatementV2Error::UnsupportedAlgorithm(algorithm));
        }

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&input[SIGNATURE_OFFSET..]);

        let statement = Self {
            node_id: NodeIdV2::from_bytes(node_id_bytes)
                .map_err(|_| IdentityStatementV2Error::InvalidNodeId)?,
            key_id: KeyId::from_bytes(key_id_bytes),
            public_key,
            issued_at_unix_ms,
            algorithm,
            signature,
        };

        statement.verify()?;

        Ok(statement)
    }

    /// Verify the public-key binding and Ed25519 signature.
    pub fn verify(&self) -> Result<(), IdentityStatementV2Error> {
        if self.algorithm != IDENTITY_STATEMENT_V2_ALGORITHM_ED25519 {
            return Err(IdentityStatementV2Error::UnsupportedAlgorithm(
                self.algorithm,
            ));
        }

        let verifying_key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| IdentityStatementV2Error::InvalidPublicKey)?;

        if verifying_key.is_weak() {
            return Err(IdentityStatementV2Error::InvalidPublicKey);
        }

        if verifying_key.to_bytes() != self.public_key {
            return Err(IdentityStatementV2Error::InvalidPublicKey);
        }

        if KeyId::from_public_key(&self.public_key) != self.key_id {
            return Err(IdentityStatementV2Error::KeyIdMismatch);
        }

        let signature = Signature::from_bytes(&self.signature);
        let message = self.signing_message();

        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|_| IdentityStatementV2Error::InvalidSignature)
    }

    /// Serialize the statement into its canonical fixed-length format.
    pub fn to_bytes(&self) -> [u8; IDENTITY_STATEMENT_V2_LENGTH] {
        let mut output = [0u8; IDENTITY_STATEMENT_V2_LENGTH];

        output[0] = IDENTITY_STATEMENT_V2_VERSION;

        output[NODE_ID_OFFSET..KEY_ID_OFFSET].copy_from_slice(self.node_id.as_bytes());

        output[KEY_ID_OFFSET..PUBLIC_KEY_OFFSET].copy_from_slice(self.key_id.as_bytes());

        output[PUBLIC_KEY_OFFSET..TIMESTAMP_OFFSET].copy_from_slice(&self.public_key);

        output[TIMESTAMP_OFFSET..ALGORITHM_OFFSET]
            .copy_from_slice(&self.issued_at_unix_ms.to_be_bytes());

        output[ALGORITHM_OFFSET..SIGNATURE_OFFSET].copy_from_slice(&self.algorithm.to_be_bytes());

        output[SIGNATURE_OFFSET..].copy_from_slice(&self.signature);

        output
    }

    pub const fn node_id(&self) -> &NodeIdV2 {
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

    pub const fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub const fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    fn signing_message(&self) -> Vec<u8> {
        let mut message = Vec::with_capacity(IDENTITY_STATEMENT_V2_DOMAIN_SEPARATOR.len() + 107);

        message.extend_from_slice(IDENTITY_STATEMENT_V2_DOMAIN_SEPARATOR);

        message.push(IDENTITY_STATEMENT_V2_VERSION);
        message.extend_from_slice(self.node_id.as_bytes());
        message.extend_from_slice(self.key_id.as_bytes());
        message.extend_from_slice(&self.public_key);
        message.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        message.extend_from_slice(&self.algorithm.to_be_bytes());

        message
    }
}

impl fmt::Debug for IdentityStatementV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityStatementV2")
            .field("node_id", &self.node_id)
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key)
            .field("issued_at_unix_ms", &self.issued_at_unix_ms)
            .field("algorithm", &self.algorithm)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cryptography::DeviceKeyPair;

    fn fixture() -> IdentityStatementV2 {
        let node_id = NodeIdV2::from_bytes([0x31; 32]).unwrap();
        let keypair = DeviceKeyPair::from_seed(&[0x42; 32]);

        IdentityStatementV2::create(node_id, &keypair, 1_800_000_000_000).unwrap()
    }

    #[test]
    fn creates_and_verifies_statement() {
        let statement = fixture();

        assert!(statement.verify().is_ok());
        assert_eq!(statement.algorithm(), 1);
        assert_eq!(statement.issued_at_unix_ms(), 1_800_000_000_000);
    }

    #[test]
    fn serialization_roundtrips() {
        let statement = fixture();
        let bytes = statement.to_bytes();

        assert_eq!(bytes.len(), IDENTITY_STATEMENT_V2_LENGTH);

        let parsed = IdentityStatementV2::from_bytes(&bytes).unwrap();

        assert_eq!(parsed, statement);
        assert!(parsed.verify().is_ok());
    }

    #[test]
    fn rejects_invalid_length() {
        assert_eq!(
            IdentityStatementV2::from_bytes(&[0u8; 10]),
            Err(IdentityStatementV2Error::InvalidLength)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut bytes = fixture().to_bytes();
        bytes[0] = 1;

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::UnsupportedVersion(1))
        );
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let mut bytes = fixture().to_bytes();
        bytes[ALGORITHM_OFFSET..SIGNATURE_OFFSET].copy_from_slice(&2u16.to_be_bytes());

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::UnsupportedAlgorithm(2))
        );
    }

    #[test]
    fn rejects_invalid_public_key() {
        let mut bytes = fixture().to_bytes();
        bytes[PUBLIC_KEY_OFFSET..TIMESTAMP_OFFSET].copy_from_slice(&[0x00; 32]);

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::InvalidPublicKey)
        );
    }

    #[test]
    fn rejects_key_id_mismatch() {
        let mut bytes = fixture().to_bytes();
        bytes[KEY_ID_OFFSET] ^= 0x01;

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::KeyIdMismatch)
        );
    }

    #[test]
    fn rejects_signature_tampering() {
        let mut bytes = fixture().to_bytes();
        bytes[SIGNATURE_OFFSET] ^= 0x01;

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::InvalidSignature)
        );
    }

    #[test]
    fn rejects_node_id_tampering() {
        let mut bytes = fixture().to_bytes();
        bytes[NODE_ID_OFFSET] ^= 0x01;

        assert_eq!(
            IdentityStatementV2::from_bytes(&bytes),
            Err(IdentityStatementV2Error::InvalidSignature)
        );
    }

    #[test]
    fn rejects_public_key_tampering() {
        let mut bytes = fixture().to_bytes();
        bytes[PUBLIC_KEY_OFFSET] ^= 0x01;

        assert!(IdentityStatementV2::from_bytes(&bytes).is_err());
    }

    #[test]
    fn statement_binds_node_id_to_signing_key() {
        let first = fixture();

        let other_key = DeviceKeyPair::from_seed(&[0x55; 32]);
        let second =
            IdentityStatementV2::create(*first.node_id(), &other_key, first.issued_at_unix_ms())
                .unwrap();

        assert_ne!(first.key_id(), second.key_id());
        assert_ne!(first.public_key(), second.public_key());
        assert_ne!(first.signature(), second.signature());

        assert!(first.verify().is_ok());
        assert!(second.verify().is_ok());
    }
}
