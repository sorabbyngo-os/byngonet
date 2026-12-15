//! Cryptographic continuity proof for V1-to-V2 device identity migration.
//!
//! This proof establishes possession of the same device signing key across
//! two identity formats. It does not transfer permissions or authorize peers.

use crate::cryptography::{DeviceKeyPair, KeyId};
use crate::identity_statement::IdentityStatement;
use crate::identity_statement_v2::IdentityStatementV2;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

const DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-MIGRATION-V1-TO-V2";
const VERSION: u16 = 1;

const SIGNED_FIELDS_LENGTH: usize = DOMAIN.len() + 2 + 32 + 32 + 32 + 32 + 8;

pub const IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH: usize =
    SIGNED_FIELDS_LENGTH + 64;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum IdentityContinuityProofError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    InvalidPreviousStatement,
    InvalidNewStatement,
    IdentityKeyMismatch,
    StatementMismatch,
    TimestampMismatch,
    InvalidPublicKey,
    InvalidSignature,
}

impl fmt::Display for IdentityContinuityProofError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "identity continuity proof has an invalid length",
            Self::InvalidDomain => "identity continuity proof domain is invalid",
            Self::UnsupportedVersion => "identity continuity proof version is unsupported",
            Self::InvalidPreviousStatement => "previous V1 identity statement is invalid",
            Self::InvalidNewStatement => "new V2 identity statement is invalid",
            Self::IdentityKeyMismatch => "V1 and V2 identity keys do not match",
            Self::StatementMismatch => "identity statements do not match the continuity proof",
            Self::TimestampMismatch => "identity continuity proof timestamp does not match the V2 identity statement",
            Self::InvalidPublicKey => "identity continuity proof public key is invalid",
            Self::InvalidSignature => "identity continuity proof signature is invalid",
        };

        f.write_str(message)
    }
}

impl std::error::Error for IdentityContinuityProofError {}

/// A signed proof that a V1 identity and V2 identity use the same device key.
///
/// The proof is signed once by the retained device key. It is not an
/// independent approval or an authorization grant.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct IdentityContinuityProofV1ToV2 {
    v1_statement_hash: [u8; 32],
    v2_statement_hash: [u8; 32],
    key_id: KeyId,
    public_key: [u8; 32],
    issued_at_unix_ms: u64,
    signature: [u8; 64],
}

impl IdentityContinuityProofV1ToV2 {
    pub(crate) fn create(
        previous: &IdentityStatement,
        new: &IdentityStatementV2,
        key_pair: &DeviceKeyPair,
        issued_at_unix_ms: u64,
    ) -> Result<Self, IdentityContinuityProofError> {
        previous
            .verify()
            .map_err(|_| IdentityContinuityProofError::InvalidPreviousStatement)?;

        new.verify()
            .map_err(|_| IdentityContinuityProofError::InvalidNewStatement)?;

        if issued_at_unix_ms != new.issued_at_unix_ms() {
            return Err(IdentityContinuityProofError::TimestampMismatch);
        }

        if previous.public_key() != new.public_key()
            || previous.key_id() != new.key_id()
            || previous.public_key() != key_pair.public_key()
            || previous.key_id() != key_pair.key_id()
        {
            return Err(IdentityContinuityProofError::IdentityKeyMismatch);
        }

        let mut proof = Self {
            v1_statement_hash: hash_v1_statement(previous),
            v2_statement_hash: hash_v2_statement(new),
            key_id: key_pair.key_id(),
            public_key: *key_pair.public_key(),
            issued_at_unix_ms,
            signature: [0; 64],
        };

        proof.signature = key_pair.sign(&proof.signing_bytes());
        Ok(proof)
    }

    /// Parse the canonical binary representation.
    ///
    /// Parsing checks structure only. Call verify() to authenticate the proof.
    pub fn from_bytes(
        input: &[u8],
    ) -> Result<Self, IdentityContinuityProofError> {
        if input.len() != IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH {
            return Err(IdentityContinuityProofError::InvalidLength);
        }

        if input.get(..DOMAIN.len()) != Some(DOMAIN) {
            return Err(IdentityContinuityProofError::InvalidDomain);
        }

        let mut offset = DOMAIN.len();

        let version = read_u16(input, &mut offset)?;
        if version != VERSION {
            return Err(IdentityContinuityProofError::UnsupportedVersion);
        }

        let v1_statement_hash = read_array::<32>(input, &mut offset)?;
        let v2_statement_hash = read_array::<32>(input, &mut offset)?;
        let key_id = KeyId::from_bytes(read_array::<32>(input, &mut offset)?);
        let public_key = read_array::<32>(input, &mut offset)?;
        let issued_at_unix_ms = u64::from_be_bytes(read_array::<8>(input, &mut offset)?);
        let signature = read_array::<64>(input, &mut offset)?;

        Ok(Self {
            v1_statement_hash,
            v2_statement_hash,
            key_id,
            public_key,
            issued_at_unix_ms,
            signature,
        })
    }

    /// Verify both statements, key continuity, statement binding, and signature.
    pub fn verify(
        &self,
        previous: &IdentityStatement,
        new: &IdentityStatementV2,
    ) -> Result<(), IdentityContinuityProofError> {
        previous
            .verify()
            .map_err(|_| IdentityContinuityProofError::InvalidPreviousStatement)?;

        new.verify()
            .map_err(|_| IdentityContinuityProofError::InvalidNewStatement)?;

        if self.issued_at_unix_ms != new.issued_at_unix_ms() {
            return Err(IdentityContinuityProofError::TimestampMismatch);
        }

        if previous.public_key() != new.public_key()
            || previous.key_id() != new.key_id()
            || previous.public_key() != &self.public_key
            || previous.key_id() != self.key_id
        {
            return Err(IdentityContinuityProofError::IdentityKeyMismatch);
        }

        if hash_v1_statement(previous) != self.v1_statement_hash
            || hash_v2_statement(new) != self.v2_statement_hash
        {
            return Err(IdentityContinuityProofError::StatementMismatch);
        }

        let verifying_key = VerifyingKey::from_bytes(&self.public_key)
            .map_err(|_| IdentityContinuityProofError::InvalidPublicKey)?;

        if verifying_key.is_weak() {
            return Err(IdentityContinuityProofError::InvalidPublicKey);
        }

        verifying_key
            .verify_strict(
                &self.signing_bytes(),
                &Signature::from_bytes(&self.signature),
            )
            .map_err(|_| IdentityContinuityProofError::InvalidSignature)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = self.signing_bytes();
        output.extend_from_slice(&self.signature);
        output
    }

    pub const fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }

    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(SIGNED_FIELDS_LENGTH);
        output.extend_from_slice(DOMAIN);
        output.extend_from_slice(&VERSION.to_be_bytes());
        output.extend_from_slice(&self.v1_statement_hash);
        output.extend_from_slice(&self.v2_statement_hash);
        output.extend_from_slice(self.key_id.as_bytes());
        output.extend_from_slice(&self.public_key);
        output.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());
        output
    }
}

fn hash_v1_statement(statement: &IdentityStatement) -> [u8; 32] {
    Sha256::digest(statement.to_bytes()).into()
}

fn hash_v2_statement(statement: &IdentityStatementV2) -> [u8; 32] {
    Sha256::digest(statement.to_bytes()).into()
}

fn read_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], IdentityContinuityProofError> {
    let end = offset
        .checked_add(N)
        .ok_or(IdentityContinuityProofError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(IdentityContinuityProofError::InvalidLength)?;

    *offset = end;
    bytes
        .try_into()
        .map_err(|_| IdentityContinuityProofError::InvalidLength)
}

fn read_u16(
    input: &[u8],
    offset: &mut usize,
) -> Result<u16, IdentityContinuityProofError> {
    Ok(u16::from_be_bytes(read_array(input, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptography::DeviceKeyPair;
    use crate::mapping::{Continent, CountryCode, CountryMapping};
    use crate::node_id::NodeId;
    use crate::node_id_v2::NodeIdV2;

    fn fixture() -> (
        CountryMapping,
        IdentityStatement,
        IdentityStatementV2,
        DeviceKeyPair,
    ) {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("KE").unwrap();
        let old_node_id =
            NodeId::generate(Continent::Africa, Some(country), &mapping).unwrap();
        let new_node_id = NodeIdV2::from_bytes([0x62; 32]).unwrap();
        let key_pair = DeviceKeyPair::from_seed(&[0x42; 32]);

        let old_statement =
            IdentityStatement::create(old_node_id, &key_pair, 1_800_000_000_000);
        let new_statement =
            IdentityStatementV2::create(new_node_id, &key_pair, 1_800_000_000_001).unwrap();

        (mapping, old_statement, new_statement, key_pair)
    }

    #[test]
    fn creates_verifies_and_roundtrips_proof() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old,
            &new,
            &key_pair,
            1_800_000_000_001,
        )
        .unwrap();

        assert!(proof.verify(&old, &new).is_ok());

        let bytes = proof.to_bytes();
        assert_eq!(bytes.len(), IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH);

        let parsed = IdentityContinuityProofV1ToV2::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, proof);
        assert!(parsed.verify(&old, &new).is_ok());
    }

    #[test]
    fn rejects_invalid_length() {
        assert_eq!(
            IdentityContinuityProofV1ToV2::from_bytes(&[0; 8]),
            Err(IdentityContinuityProofError::InvalidLength)
        );
    }

    #[test]
    fn rejects_invalid_domain() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old, &new, &key_pair, 1_800_000_000_001,
        ).unwrap();

        let mut bytes = proof.to_bytes();
        bytes[0] ^= 1;

        assert_eq!(
            IdentityContinuityProofV1ToV2::from_bytes(&bytes),
            Err(IdentityContinuityProofError::InvalidDomain)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old, &new, &key_pair, 1_800_000_000_001,
        ).unwrap();

        let mut bytes = proof.to_bytes();
        bytes[DOMAIN.len() + 1] ^= 1;

        assert_eq!(
            IdentityContinuityProofV1ToV2::from_bytes(&bytes),
            Err(IdentityContinuityProofError::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_signature_tampering() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old, &new, &key_pair, 1_800_000_000_001,
        ).unwrap();

        let mut bytes = proof.to_bytes();
        *bytes.last_mut().unwrap() ^= 1;

        let parsed = IdentityContinuityProofV1ToV2::from_bytes(&bytes).unwrap();
        assert_eq!(
            parsed.verify(&old, &new),
            Err(IdentityContinuityProofError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_different_v2_statement() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old, &new, &key_pair, 1_800_000_000_001,
        ).unwrap();

        let other_key = DeviceKeyPair::from_seed(&[0x53; 32]);
        let other = IdentityStatementV2::create(
            NodeIdV2::from_bytes([0x63; 32]).unwrap(),
            &other_key,
            1_800_000_000_001,
        ).unwrap();

        assert_eq!(
            proof.verify(&old, &other),
            Err(IdentityContinuityProofError::IdentityKeyMismatch)
        );
    }

    #[test]
    fn rejects_statement_substitution_with_same_key() {
        let (_mapping, old, new, key_pair) = fixture();
        let proof = IdentityContinuityProofV1ToV2::create(
            &old, &new, &key_pair, 1_800_000_000_001,
        ).unwrap();

        let substituted = IdentityStatementV2::create(
            NodeIdV2::from_bytes([0x64; 32]).unwrap(),
            &key_pair,
            1_800_000_000_001,
        ).unwrap();

        assert_eq!(
            proof.verify(&old, &substituted),
            Err(IdentityContinuityProofError::StatementMismatch)
        );
    }

    #[test]
    fn refuses_mismatched_timestamp_during_creation() {
        let (_mapping, old, new, key_pair) = fixture();

        assert_eq!(
            IdentityContinuityProofV1ToV2::create(
                &old,
                &new,
                &key_pair,
                new.issued_at_unix_ms() + 1,
            ),
            Err(IdentityContinuityProofError::TimestampMismatch)
        );
    }

    #[test]
    fn refuses_mismatched_timestamp_during_verification() {
        let (_mapping, old, new, key_pair) = fixture();
        let mut proof = IdentityContinuityProofV1ToV2::create(
            &old,
            &new,
            &key_pair,
            new.issued_at_unix_ms(),
        )
        .unwrap();

        proof.issued_at_unix_ms += 1;

        assert_eq!(
            proof.verify(&old, &new),
            Err(IdentityContinuityProofError::TimestampMismatch)
        );
    }

    #[test]
    fn refuses_different_signing_key_during_creation() {
        let (_mapping, old, new, _key_pair) = fixture();
        let wrong_key = DeviceKeyPair::from_seed(&[0x77; 32]);

        assert!(matches!(
            IdentityContinuityProofV1ToV2::create(
                &old, &new, &wrong_key, 1_800_000_000_001,
            ),
            Err(IdentityContinuityProofError::IdentityKeyMismatch)
        ));
    }
}
