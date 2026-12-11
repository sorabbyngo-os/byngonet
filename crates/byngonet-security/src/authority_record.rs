//! Canonical persistent representation of an owner authority.
//!
//! This record contains the signed authority genesis and the authority
//! private seed. The recovery private seed is deliberately excluded.
//! The caller must encrypt this representation before persistent storage.

use std::fmt;
use zeroize::Zeroizing;

use crate::owner_authority::{
    AUTHORITY_GENESIS_LENGTH, AuthorityGenesis, AuthorityKeyPair, OwnerAuthorityError,
};

const AUTHORITY_RECORD_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-OWNER-AUTHORITY-RECORD-V1";

const AUTHORITY_RECORD_VERSION: u16 = 1;
const AUTHORITY_SEED_LENGTH: usize = 32;

const VERSION_LENGTH: usize = 2;

pub const AUTHORITY_RECORD_LENGTH: usize = AUTHORITY_RECORD_DOMAIN.len()
    + VERSION_LENGTH
    + AUTHORITY_GENESIS_LENGTH
    + AUTHORITY_SEED_LENGTH;

/// Errors produced while creating or parsing an authority record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityRecordError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    AuthorityKeyMismatch,
    Genesis(OwnerAuthorityError),
}

impl fmt::Display for AuthorityRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "authority record length is invalid",
            Self::InvalidDomain => "authority record domain is invalid",
            Self::UnsupportedVersion => "authority record version is unsupported",
            Self::AuthorityKeyMismatch => {
                "authority private key does not match the genesis public key"
            }
            Self::Genesis(error) => return write!(f, "authority genesis is invalid: {error}"),
        };

        f.write_str(message)
    }
}

impl std::error::Error for AuthorityRecordError {}

/// In-memory authority persistence record.
///
/// The authority credential is intentionally not Clone or Debug.
/// Recovery private material is never included.
pub struct AuthorityRecord {
    genesis: AuthorityGenesis,
    authority: AuthorityKeyPair,
}

impl AuthorityRecord {
    /// Construct a record after validating the genesis and key relationship.
    pub(crate) fn new(
        genesis: AuthorityGenesis,
        authority: AuthorityKeyPair,
    ) -> Result<Self, AuthorityRecordError> {
        genesis.verify().map_err(AuthorityRecordError::Genesis)?;

        if authority.public_key() != genesis.authority_public_key() {
            return Err(AuthorityRecordError::AuthorityKeyMismatch);
        }

        Ok(Self { genesis, authority })
    }

    /// Parse the exact canonical binary representation.
    ///
    /// The authority seed is reconstructed only after the fixed header
    /// and genesis record have been validated.
    pub(crate) fn from_bytes(input: &[u8]) -> Result<Self, AuthorityRecordError> {
        if input.len() != AUTHORITY_RECORD_LENGTH {
            return Err(AuthorityRecordError::InvalidLength);
        }

        if input.get(..AUTHORITY_RECORD_DOMAIN.len()) != Some(AUTHORITY_RECORD_DOMAIN) {
            return Err(AuthorityRecordError::InvalidDomain);
        }

        let mut offset = AUTHORITY_RECORD_DOMAIN.len();

        let version = u16::from_be_bytes([input[offset], input[offset + 1]]);
        offset += VERSION_LENGTH;

        if version != AUTHORITY_RECORD_VERSION {
            return Err(AuthorityRecordError::UnsupportedVersion);
        }

        let genesis_end = offset + AUTHORITY_GENESIS_LENGTH;

        let genesis = AuthorityGenesis::from_bytes(&input[offset..genesis_end])
            .map_err(AuthorityRecordError::Genesis)?;

        offset = genesis_end;

        let mut seed = Zeroizing::new([0u8; AUTHORITY_SEED_LENGTH]);
        seed.copy_from_slice(&input[offset..offset + AUTHORITY_SEED_LENGTH]);

        let authority = AuthorityKeyPair::from_seed(&seed);

        Self::new(genesis, authority)
    }

    /// Encode the exact canonical binary representation.
    ///
    /// The returned buffer zeroizes its contents when dropped.
    pub(crate) fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, AuthorityRecordError> {
        self.genesis
            .verify()
            .map_err(AuthorityRecordError::Genesis)?;

        if self.authority.public_key() != self.genesis.authority_public_key() {
            return Err(AuthorityRecordError::AuthorityKeyMismatch);
        }

        let seed = self.authority.persistence_seed();
        let genesis_bytes = self.genesis.to_bytes();

        let mut output = Zeroizing::new(Vec::with_capacity(AUTHORITY_RECORD_LENGTH));

        output.extend_from_slice(AUTHORITY_RECORD_DOMAIN);
        output.extend_from_slice(&AUTHORITY_RECORD_VERSION.to_be_bytes());
        output.extend_from_slice(&genesis_bytes);
        output.extend_from_slice(&seed[..]);

        if output.len() != AUTHORITY_RECORD_LENGTH {
            return Err(AuthorityRecordError::InvalidLength);
        }

        Ok(output)
    }

    pub const fn genesis(&self) -> &AuthorityGenesis {
        &self.genesis
    }

    pub(crate) const fn authority(&self) -> &AuthorityKeyPair {
        &self.authority
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_authority::RecoveryKeyPair;

    fn test_record() -> AuthorityRecord {
        let authority = AuthorityKeyPair::from_seed(&[0x31; 32]);
        let recovery = RecoveryKeyPair::from_seed(&[0x72; 32]);

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        AuthorityRecord::new(genesis, authority).unwrap()
    }

    #[test]
    fn canonical_record_roundtrip() {
        let original = test_record();
        let encoded = original.to_bytes().unwrap();

        assert_eq!(encoded.len(), AUTHORITY_RECORD_LENGTH);

        let restored = AuthorityRecord::from_bytes(&encoded).unwrap();

        assert_eq!(
            restored.genesis().authority_id(),
            original.genesis().authority_id()
        );

        assert_eq!(
            restored.authority().public_key(),
            original.authority().public_key()
        );

        assert_eq!(restored.to_bytes().unwrap().as_slice(), encoded.as_slice());
    }

    #[test]
    fn rejects_wrong_authority_private_seed() {
        let original = test_record();
        let mut encoded = original.to_bytes().unwrap();

        let seed_offset = AUTHORITY_RECORD_DOMAIN.len() + VERSION_LENGTH + AUTHORITY_GENESIS_LENGTH;

        encoded[seed_offset] ^= 0x80;

        assert!(matches!(
            AuthorityRecord::from_bytes(&encoded),
            Err(AuthorityRecordError::AuthorityKeyMismatch)
        ));
    }

    #[test]
    fn rejects_truncated_record() {
        let original = test_record();
        let encoded = original.to_bytes().unwrap();

        assert_eq!(
            AuthorityRecord::from_bytes(&encoded[..encoded.len() - 1]).err(),
            Some(AuthorityRecordError::InvalidLength)
        );
    }

    #[test]
    fn rejects_extended_record() {
        let original = test_record();
        let mut encoded = original.to_bytes().unwrap();
        encoded.push(0);

        assert_eq!(
            AuthorityRecord::from_bytes(&encoded).err(),
            Some(AuthorityRecordError::InvalidLength)
        );
    }

    #[test]
    fn rejects_invalid_domain() {
        let original = test_record();
        let mut encoded = original.to_bytes().unwrap();
        encoded[0] ^= 0x01;

        assert_eq!(
            AuthorityRecord::from_bytes(&encoded).err(),
            Some(AuthorityRecordError::InvalidDomain)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let original = test_record();
        let mut encoded = original.to_bytes().unwrap();

        let version_offset = AUTHORITY_RECORD_DOMAIN.len();
        encoded[version_offset..version_offset + 2].copy_from_slice(&2u16.to_be_bytes());

        assert_eq!(
            AuthorityRecord::from_bytes(&encoded).err(),
            Some(AuthorityRecordError::UnsupportedVersion)
        );
    }
}
