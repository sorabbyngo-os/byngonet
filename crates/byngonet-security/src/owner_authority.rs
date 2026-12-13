//! Owner authority and recovery cryptographic foundation.
//!
//! Owner authority is deliberately separate from device identity.
//! Authority and recovery credentials use independent Ed25519 keypairs.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

const AUTHORITY_ID_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-OWNER-AUTHORITY-ID-V1";

const GENESIS_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-OWNER-AUTHORITY-GENESIS-V1";

const GENESIS_VERSION: u16 = 1;
const ED25519_ALGORITHM_ID: u16 = 1;
const PUBLIC_KEY_LENGTH: usize = 32;
const SIGNATURE_LENGTH: usize = 64;

const SIGNED_FIELDS_LENGTH: usize =
    GENESIS_DOMAIN.len() + 2 + 32 + PUBLIC_KEY_LENGTH + PUBLIC_KEY_LENGTH + 8 + 2;

pub const AUTHORITY_GENESIS_LENGTH: usize = SIGNED_FIELDS_LENGTH + SIGNATURE_LENGTH;

/// Stable identifier for one owner authority.
///
/// The identifier is derived from the authority public key in the
/// genesis record. It remains unchanged during subsequent key rotation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityId([u8; 32]);

impl AuthorityId {
    fn from_genesis_public_key(public_key: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(AUTHORITY_ID_DOMAIN);
        hasher.update(public_key);
        Self(hasher.finalize().into())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for AuthorityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthorityId(")?;
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

/// Errors returned by owner-authority cryptographic operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerAuthorityError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    InvalidAuthorityId,
    InvalidAuthorityPublicKey,
    InvalidRecoveryPublicKey,
    InvalidSignature,
    RandomnessFailed,
}

impl fmt::Display for OwnerAuthorityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "authority record has an invalid length",
            Self::InvalidDomain => "authority record domain is invalid",
            Self::UnsupportedVersion => "authority record version is unsupported",
            Self::UnsupportedAlgorithm => "authority signature algorithm is unsupported",
            Self::InvalidAuthorityId => "authority identifier is invalid",
            Self::InvalidAuthorityPublicKey => "authority public key is invalid",
            Self::InvalidRecoveryPublicKey => "recovery public key is invalid",
            Self::InvalidSignature => "authority genesis signature is invalid",
            Self::RandomnessFailed => "secure random generation failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for OwnerAuthorityError {}

/// Internal Ed25519 signing credential.
///
/// This type deliberately does not implement Clone, Debug or Serialize.
struct SigningCredential {
    signing_key: SigningKey,
    public_key: [u8; PUBLIC_KEY_LENGTH],
}

impl SigningCredential {
    fn generate() -> Result<Self, OwnerAuthorityError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| OwnerAuthorityError::RandomnessFailed)?;

        Ok(Self::from_seed(&seed))
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();

        Self {
            signing_key,
            public_key,
        }
    }

    fn public_key(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.public_key
    }

    fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        self.signing_key.sign(message).to_bytes()
    }

    fn persistence_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }
}

/// Owner authority signing credential.
///
/// It is independent of the device identity key and recovery credential.
pub struct AuthorityKeyPair(SigningCredential);

impl AuthorityKeyPair {
    pub(crate) fn generate() -> Result<Self, OwnerAuthorityError> {
        Ok(Self(SigningCredential::generate()?))
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningCredential::from_seed(seed))
    }

    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0.public_key
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        self.0.sign(message)
    }

    pub(crate) fn persistence_seed(&self) -> Zeroizing<[u8; 32]> {
        self.0.persistence_seed()
    }
}

/// Separately protected owner recovery credential.
///
/// This credential is not accepted for routine authority operations.
pub struct RecoveryKeyPair(SigningCredential);

impl RecoveryKeyPair {
    pub(crate) fn generate() -> Result<Self, OwnerAuthorityError> {
        Ok(Self(SigningCredential::generate()?))
    }

    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningCredential::from_seed(seed))
    }

    pub const fn public_key(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0.public_key
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LENGTH] {
        self.0.sign(message)
    }

    /// Export recovery seed material only for a future explicit,
    /// owner-authorized recovery-backup workflow.
    ///
    /// This is crate-private so ordinary callers cannot accidentally
    /// expose the recovery credential.
    pub(crate) fn backup_seed(&self) -> Zeroizing<[u8; 32]> {
        self.0.persistence_seed()
    }
}

/// Signed genesis record establishing an owner authority.
///
/// The genesis record binds the stable AuthorityId to the initial
/// authority public key and the independent recovery public key.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorityGenesis {
    authority_id: AuthorityId,
    authority_public_key: [u8; PUBLIC_KEY_LENGTH],
    recovery_public_key: [u8; PUBLIC_KEY_LENGTH],
    created_at_unix_ms: u64,
    signature: [u8; SIGNATURE_LENGTH],
}

impl AuthorityGenesis {
    pub(crate) fn create(
        authority: &AuthorityKeyPair,
        recovery: &RecoveryKeyPair,
        created_at_unix_ms: u64,
    ) -> Self {
        let authority_public_key = *authority.public_key();
        let recovery_public_key = *recovery.public_key();

        let authority_id = AuthorityId::from_genesis_public_key(&authority_public_key);

        let mut record = Self {
            authority_id,
            authority_public_key,
            recovery_public_key,
            created_at_unix_ms,
            signature: [0u8; SIGNATURE_LENGTH],
        };

        record.signature = authority.sign(&record.signing_bytes());
        record
    }

    /// Parse the exact canonical genesis-record representation.
    ///
    /// Truncated records, trailing bytes, unsupported versions,
    /// unknown algorithms and invalid signatures are rejected.
    pub fn from_bytes(input: &[u8]) -> Result<Self, OwnerAuthorityError> {
        if input.len() != AUTHORITY_GENESIS_LENGTH {
            return Err(OwnerAuthorityError::InvalidLength);
        }

        if input.get(..GENESIS_DOMAIN.len()) != Some(GENESIS_DOMAIN) {
            return Err(OwnerAuthorityError::InvalidDomain);
        }

        let mut offset = GENESIS_DOMAIN.len();

        let version = read_u16(input, &mut offset)?;

        if version != GENESIS_VERSION {
            return Err(OwnerAuthorityError::UnsupportedVersion);
        }

        let authority_id = AuthorityId(read_array::<32>(input, &mut offset)?);
        let authority_public_key = read_array::<32>(input, &mut offset)?;
        let recovery_public_key = read_array::<32>(input, &mut offset)?;
        let created_at_unix_ms = read_u64(input, &mut offset)?;

        let algorithm = read_u16(input, &mut offset)?;

        if algorithm != ED25519_ALGORITHM_ID {
            return Err(OwnerAuthorityError::UnsupportedAlgorithm);
        }

        let signature = read_array::<64>(input, &mut offset)?;

        let record = Self {
            authority_id,
            authority_public_key,
            recovery_public_key,
            created_at_unix_ms,
            signature,
        };

        record.verify()?;
        Ok(record)
    }

    /// Verify key encodings, the genesis-derived authority ID,
    /// and the authority's domain-separated signature.
    pub fn verify(&self) -> Result<(), OwnerAuthorityError> {
        let expected_id = AuthorityId::from_genesis_public_key(&self.authority_public_key);

        if expected_id != self.authority_id {
            return Err(OwnerAuthorityError::InvalidAuthorityId);
        }

        let authority_key = VerifyingKey::from_bytes(&self.authority_public_key)
            .map_err(|_| OwnerAuthorityError::InvalidAuthorityPublicKey)?;

        if authority_key.is_weak() {
            return Err(OwnerAuthorityError::InvalidAuthorityPublicKey);
        }

        let recovery_key = VerifyingKey::from_bytes(&self.recovery_public_key)
            .map_err(|_| OwnerAuthorityError::InvalidRecoveryPublicKey)?;

        if recovery_key.is_weak() {
            return Err(OwnerAuthorityError::InvalidRecoveryPublicKey);
        }

        let signature = Signature::from_bytes(&self.signature);

        authority_key
            .verify_strict(&self.signing_bytes(), &signature)
            .map_err(|_| OwnerAuthorityError::InvalidSignature)
    }

    /// Return the canonical genesis record including its signature.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = self.signing_bytes();
        output.extend_from_slice(&self.signature);
        output
    }

    pub const fn authority_id(&self) -> &AuthorityId {
        &self.authority_id
    }

    pub const fn authority_public_key(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.authority_public_key
    }

    pub const fn recovery_public_key(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.recovery_public_key
    }

    pub const fn created_at_unix_ms(&self) -> u64 {
        self.created_at_unix_ms
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(SIGNED_FIELDS_LENGTH);

        output.extend_from_slice(GENESIS_DOMAIN);
        output.extend_from_slice(&GENESIS_VERSION.to_be_bytes());
        output.extend_from_slice(self.authority_id.as_bytes());
        output.extend_from_slice(&self.authority_public_key);
        output.extend_from_slice(&self.recovery_public_key);
        output.extend_from_slice(&self.created_at_unix_ms.to_be_bytes());
        output.extend_from_slice(&ED25519_ALGORITHM_ID.to_be_bytes());

        output
    }
}

impl fmt::Debug for AuthorityGenesis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorityGenesis")
            .field("authority_id", &self.authority_id)
            .field("authority_public_key", &"[PUBLIC KEY]")
            .field("recovery_public_key", &"[PUBLIC KEY]")
            .field("created_at_unix_ms", &self.created_at_unix_ms)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

fn read_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], OwnerAuthorityError> {
    let end = offset
        .checked_add(N)
        .ok_or(OwnerAuthorityError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(OwnerAuthorityError::InvalidLength)?;

    let result = bytes
        .try_into()
        .map_err(|_| OwnerAuthorityError::InvalidLength)?;

    *offset = end;
    Ok(result)
}

fn read_u16(input: &[u8], offset: &mut usize) -> Result<u16, OwnerAuthorityError> {
    Ok(u16::from_be_bytes(read_array::<2>(input, offset)?))
}

fn read_u64(input: &[u8], offset: &mut usize) -> Result<u64, OwnerAuthorityError> {
    Ok(u64::from_be_bytes(read_array::<8>(input, offset)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn credentials() -> (AuthorityKeyPair, RecoveryKeyPair) {
        (
            AuthorityKeyPair::from_seed(&[0x31; 32]),
            RecoveryKeyPair::from_seed(&[0x72; 32]),
        )
    }

    #[test]
    fn authority_and_recovery_keys_are_independent() {
        let (authority, recovery) = credentials();

        assert_ne!(authority.public_key(), recovery.public_key());
    }

    #[test]
    fn creates_and_verifies_genesis_record() {
        let (authority, recovery) = credentials();

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        assert!(genesis.verify().is_ok());
        assert_eq!(genesis.authority_public_key(), authority.public_key());
        assert_eq!(genesis.recovery_public_key(), recovery.public_key());
    }

    #[test]
    fn rejects_weak_authority_public_key() {
        let (authority, recovery) = credentials();

        let mut genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let mut weak_key = [0u8; PUBLIC_KEY_LENGTH];
        weak_key[0] = 1;

        genesis.authority_public_key = weak_key;
        genesis.authority_id = AuthorityId::from_genesis_public_key(&weak_key);

        assert_eq!(
            genesis.verify(),
            Err(OwnerAuthorityError::InvalidAuthorityPublicKey)
        );
    }

    #[test]
    fn rejects_weak_recovery_public_key() {
        let (authority, recovery) = credentials();

        let mut genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let mut weak_key = [0u8; PUBLIC_KEY_LENGTH];
        weak_key[0] = 1;

        genesis.recovery_public_key = weak_key;
        genesis.signature = authority.sign(&genesis.signing_bytes());

        assert_eq!(
            genesis.verify(),
            Err(OwnerAuthorityError::InvalidRecoveryPublicKey)
        );
    }

    #[test]
    fn canonical_genesis_record_roundtrips() {
        let (authority, recovery) = credentials();

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let encoded = genesis.to_bytes();

        assert_eq!(encoded.len(), AUTHORITY_GENESIS_LENGTH);

        let decoded = AuthorityGenesis::from_bytes(&encoded).unwrap();

        assert_eq!(decoded, genesis);
        assert!(decoded.verify().is_ok());
    }

    #[test]
    fn rejects_truncated_and_trailing_data() {
        let (authority, recovery) = credentials();

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let mut encoded = genesis.to_bytes();

        assert_eq!(
            AuthorityGenesis::from_bytes(&encoded[..encoded.len() - 1]),
            Err(OwnerAuthorityError::InvalidLength)
        );

        encoded.push(0);

        assert_eq!(
            AuthorityGenesis::from_bytes(&encoded),
            Err(OwnerAuthorityError::InvalidLength)
        );
    }

    #[test]
    fn rejects_modified_signed_fields() {
        let (authority, recovery) = credentials();

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let mut encoded = genesis.to_bytes();

        let authority_key_offset = GENESIS_DOMAIN.len() + 2 + 32;
        encoded[authority_key_offset] ^= 1;

        assert_eq!(
            AuthorityGenesis::from_bytes(&encoded),
            Err(OwnerAuthorityError::InvalidAuthorityId)
        );
    }

    #[test]
    fn rejects_modified_signature() {
        let (authority, recovery) = credentials();

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        let mut encoded = genesis.to_bytes();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;

        assert_eq!(
            AuthorityGenesis::from_bytes(&encoded),
            Err(OwnerAuthorityError::InvalidSignature)
        );
    }

    #[test]
    fn authority_id_is_stable_for_same_genesis_key() {
        let (authority, recovery) = credentials();

        let first = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);
        let second = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_001);

        assert_eq!(first.authority_id(), second.authority_id());
    }
}
