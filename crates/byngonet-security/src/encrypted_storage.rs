//! Authenticated encryption envelope for persistent identity storage.
//!
//! Identity records and transition journals use separate purpose identifiers.
//! The complete envelope header is authenticated as AEAD associated data.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::storage_key::STORAGE_KEY_LENGTH;

const ENVELOPE_MAGIC: &[u8; 8] = b"BYNGENC\0";
const ENVELOPE_VERSION: u16 = 1;
const ALGORITHM_XCHACHA20_POLY1305: u8 = 1;

const NONCE_LENGTH: usize = 24;
const TAG_LENGTH: usize = 16;

const MAGIC_OFFSET: usize = 0;
const VERSION_OFFSET: usize = 8;
const ALGORITHM_OFFSET: usize = 10;
const PURPOSE_OFFSET: usize = 11;
const NONCE_OFFSET: usize = 12;
const LENGTH_OFFSET: usize = 36;
const HEADER_LENGTH: usize = 40;

const MAX_CIPHERTEXT_LENGTH: usize = 16 * 1024 * 1024;

/// Identifies the type of plaintext protected by an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StoragePurpose {
    Identity = 1,
    TransitionJournal = 2,
    AuthorityRecord = 3,
    AuthorityJournal = 4,
    IdentityV2 = 5,
    IdentityMigrationJournal = 6,
    ActiveIdentityMarker = 7,
    PeerTrustRecord = 8,
}

impl StoragePurpose {
    fn from_byte(value: u8) -> Result<Self, EncryptedStorageError> {
        match value {
            1 => Ok(Self::Identity),
            2 => Ok(Self::TransitionJournal),
            3 => Ok(Self::AuthorityRecord),
            4 => Ok(Self::AuthorityJournal),
            5 => Ok(Self::IdentityV2),
            6 => Ok(Self::IdentityMigrationJournal),
            7 => Ok(Self::ActiveIdentityMarker),
            8 => Ok(Self::PeerTrustRecord),
            _ => Err(EncryptedStorageError::InvalidEnvelope),
        }
    }
}

/// Errors produced by the encrypted storage envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptedStorageError {
    InvalidEnvelope,
    UnsupportedVersion,
    UnsupportedAlgorithm,
    PurposeMismatch,
    InvalidLength,
    RandomnessFailed,
    EncryptionFailed,
    AuthenticationFailed,
}

impl std::fmt::Display for EncryptedStorageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEnvelope => write!(f, "encrypted storage envelope is invalid"),
            Self::UnsupportedVersion => {
                write!(f, "encrypted storage envelope version is unsupported")
            }
            Self::UnsupportedAlgorithm => {
                write!(f, "encrypted storage algorithm is unsupported")
            }
            Self::PurposeMismatch => {
                write!(f, "encrypted storage purpose does not match")
            }
            Self::InvalidLength => write!(f, "encrypted storage length is invalid"),
            Self::RandomnessFailed => {
                write!(f, "secure random number generation failed")
            }
            Self::EncryptionFailed => write!(f, "storage encryption failed"),
            Self::AuthenticationFailed => {
                write!(f, "storage authentication or decryption failed")
            }
        }
    }
}

impl std::error::Error for EncryptedStorageError {}

/// Encrypt plaintext into a versioned, purpose-bound envelope.
///
/// A fresh 24-byte nonce is generated for every invocation. The complete
/// envelope header is authenticated as associated data.
pub fn encrypt(
    key: &[u8; STORAGE_KEY_LENGTH],
    purpose: StoragePurpose,
    plaintext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EncryptedStorageError> {
    let ciphertext_length = plaintext
        .len()
        .checked_add(TAG_LENGTH)
        .ok_or(EncryptedStorageError::InvalidLength)?;

    if ciphertext_length > MAX_CIPHERTEXT_LENGTH || ciphertext_length > u32::MAX as usize {
        return Err(EncryptedStorageError::InvalidLength);
    }

    let mut nonce = Zeroizing::new([0u8; NONCE_LENGTH]);
    getrandom::fill(&mut *nonce).map_err(|_| EncryptedStorageError::RandomnessFailed)?;

    let mut header = [0u8; HEADER_LENGTH];
    header[MAGIC_OFFSET..MAGIC_OFFSET + ENVELOPE_MAGIC.len()].copy_from_slice(ENVELOPE_MAGIC);
    header[VERSION_OFFSET..VERSION_OFFSET + 2].copy_from_slice(&ENVELOPE_VERSION.to_be_bytes());
    header[ALGORITHM_OFFSET] = ALGORITHM_XCHACHA20_POLY1305;
    header[PURPOSE_OFFSET] = purpose as u8;
    header[NONCE_OFFSET..NONCE_OFFSET + NONCE_LENGTH].copy_from_slice(&*nonce);
    header[LENGTH_OFFSET..LENGTH_OFFSET + 4]
        .copy_from_slice(&(ciphertext_length as u32).to_be_bytes());

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| EncryptedStorageError::EncryptionFailed)?;

    let ciphertext = Zeroizing::new(
        cipher
            .encrypt(
                XNonce::from_slice(&*nonce),
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| EncryptedStorageError::EncryptionFailed)?,
    );

    if ciphertext.len() != ciphertext_length {
        return Err(EncryptedStorageError::EncryptionFailed);
    }

    let mut envelope = Zeroizing::new(Vec::with_capacity(HEADER_LENGTH + ciphertext.len()));
    envelope.extend_from_slice(&header);
    envelope.extend_from_slice(&ciphertext);

    Ok(envelope)
}

/// Authenticate and decrypt an envelope for the expected purpose.
///
/// The returned plaintext is held in zeroizing memory. No plaintext is
/// returned unless authentication succeeds.
pub fn decrypt(
    key: &[u8; STORAGE_KEY_LENGTH],
    expected_purpose: StoragePurpose,
    envelope: &[u8],
) -> Result<Zeroizing<Vec<u8>>, EncryptedStorageError> {
    if envelope.len() < HEADER_LENGTH + TAG_LENGTH {
        return Err(EncryptedStorageError::InvalidEnvelope);
    }

    let header = &envelope[..HEADER_LENGTH];

    if &header[MAGIC_OFFSET..MAGIC_OFFSET + ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
        return Err(EncryptedStorageError::InvalidEnvelope);
    }

    let version = u16::from_be_bytes([header[VERSION_OFFSET], header[VERSION_OFFSET + 1]]);

    if version != ENVELOPE_VERSION {
        return Err(EncryptedStorageError::UnsupportedVersion);
    }

    if header[ALGORITHM_OFFSET] != ALGORITHM_XCHACHA20_POLY1305 {
        return Err(EncryptedStorageError::UnsupportedAlgorithm);
    }

    let actual_purpose = StoragePurpose::from_byte(header[PURPOSE_OFFSET])?;

    if actual_purpose != expected_purpose {
        return Err(EncryptedStorageError::PurposeMismatch);
    }

    let ciphertext_length = u32::from_be_bytes([
        header[LENGTH_OFFSET],
        header[LENGTH_OFFSET + 1],
        header[LENGTH_OFFSET + 2],
        header[LENGTH_OFFSET + 3],
    ]) as usize;

    if !(TAG_LENGTH..=MAX_CIPHERTEXT_LENGTH).contains(&ciphertext_length)
        || envelope.len() != HEADER_LENGTH + ciphertext_length
    {
        return Err(EncryptedStorageError::InvalidLength);
    }

    let nonce = &header[NONCE_OFFSET..NONCE_OFFSET + NONCE_LENGTH];

    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| EncryptedStorageError::AuthenticationFailed)?;

    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: &envelope[HEADER_LENGTH..],
                aad: header,
            },
        )
        .map_err(|_| EncryptedStorageError::AuthenticationFailed)?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; STORAGE_KEY_LENGTH] {
        [0x5a; STORAGE_KEY_LENGTH]
    }

    #[test]
    fn encrypts_and_decrypts_identity() {
        let key = test_key();
        let plaintext = b"identity plaintext";

        let envelope = encrypt(&key, StoragePurpose::Identity, plaintext).unwrap();
        let restored = decrypt(&key, StoragePurpose::Identity, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
        assert_ne!(&envelope[HEADER_LENGTH..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_transition_journal() {
        let key = test_key();
        let plaintext = b"transition journal plaintext";

        let envelope = encrypt(&key, StoragePurpose::TransitionJournal, plaintext).unwrap();
        let restored = decrypt(&key, StoragePurpose::TransitionJournal, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn generates_a_fresh_nonce_for_each_encryption() {
        let key = test_key();
        let plaintext = b"same plaintext";

        let first = encrypt(&key, StoragePurpose::Identity, plaintext).unwrap();
        let second = encrypt(&key, StoragePurpose::Identity, plaintext).unwrap();

        assert_ne!(
            &first[NONCE_OFFSET..NONCE_OFFSET + NONCE_LENGTH],
            &second[NONCE_OFFSET..NONCE_OFFSET + NONCE_LENGTH]
        );
        assert_ne!(&first[..], &second[..]);
    }

    #[test]
    fn rejects_wrong_key() {
        let key = test_key();
        let wrong_key = [0xA5; STORAGE_KEY_LENGTH];

        let envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        assert_eq!(
            decrypt(&wrong_key, StoragePurpose::Identity, &envelope),
            Err(EncryptedStorageError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_purpose_substitution() {
        let key = test_key();

        let envelope = encrypt(&key, StoragePurpose::Identity, b"identity").unwrap();

        assert_eq!(
            decrypt(&key, StoragePurpose::TransitionJournal, &envelope),
            Err(EncryptedStorageError::PurposeMismatch)
        );
    }

    #[test]
    fn rejects_modified_nonce() {
        let key = test_key();
        let mut envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        envelope[NONCE_OFFSET] ^= 1;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &envelope),
            Err(EncryptedStorageError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_modified_ciphertext() {
        let key = test_key();
        let mut envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        let last = envelope.len() - 1;
        envelope[last] ^= 1;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &envelope),
            Err(EncryptedStorageError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_modified_header() {
        let key = test_key();
        let mut envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        envelope[VERSION_OFFSET + 1] ^= 1;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &envelope),
            Err(EncryptedStorageError::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_truncated_and_extended_envelopes() {
        let key = test_key();
        let envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        assert_eq!(
            decrypt(
                &key,
                StoragePurpose::Identity,
                &envelope[..envelope.len() - 1]
            ),
            Err(EncryptedStorageError::InvalidLength)
        );

        let mut extended = envelope.to_vec();
        extended.push(0);

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &extended),
            Err(EncryptedStorageError::InvalidLength)
        );
    }

    #[test]
    fn rejects_invalid_magic_and_algorithm() {
        let key = test_key();
        let original = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        let mut bad_magic = original.to_vec();
        bad_magic[MAGIC_OFFSET] ^= 1;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &bad_magic),
            Err(EncryptedStorageError::InvalidEnvelope)
        );

        let mut bad_algorithm = original.to_vec();
        bad_algorithm[ALGORITHM_OFFSET] = 0xFF;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &bad_algorithm),
            Err(EncryptedStorageError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn rejects_unknown_purpose() {
        let key = test_key();
        let mut envelope = encrypt(&key, StoragePurpose::Identity, b"secret").unwrap();

        envelope[PURPOSE_OFFSET] = 0xFF;

        assert_eq!(
            decrypt(&key, StoragePurpose::Identity, &envelope),
            Err(EncryptedStorageError::InvalidEnvelope)
        );
    }

    #[test]
    fn rejects_oversized_plaintext() {
        let key = test_key();
        let plaintext = vec![0u8; MAX_CIPHERTEXT_LENGTH];

        assert_eq!(
            encrypt(&key, StoragePurpose::Identity, &plaintext),
            Err(EncryptedStorageError::InvalidLength)
        );
    }
    #[test]
    fn encrypts_and_decrypts_authority_record() {
        let key = test_key();
        let plaintext = b"authority record plaintext";

        let envelope = encrypt(&key, StoragePurpose::AuthorityRecord, plaintext).unwrap();

        let restored = decrypt(&key, StoragePurpose::AuthorityRecord, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_authority_journal() {
        let key = test_key();
        let plaintext = b"authority journal plaintext";

        let envelope = encrypt(&key, StoragePurpose::AuthorityJournal, plaintext).unwrap();

        let restored = decrypt(&key, StoragePurpose::AuthorityJournal, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_v2_identity() {
        let key = test_key();
        let plaintext = b"v2 identity plaintext";

        let envelope = encrypt(&key, StoragePurpose::IdentityV2, plaintext).unwrap();
        let restored = decrypt(&key, StoragePurpose::IdentityV2, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_identity_migration_journal() {
        let key = test_key();
        let plaintext = b"identity migration journal plaintext";

        let envelope =
            encrypt(&key, StoragePurpose::IdentityMigrationJournal, plaintext).unwrap();
        let restored =
            decrypt(&key, StoragePurpose::IdentityMigrationJournal, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_active_identity_marker() {
        let key = test_key();
        let plaintext = b"active identity marker plaintext";

        let envelope = encrypt(&key, StoragePurpose::ActiveIdentityMarker, plaintext).unwrap();
        let restored = decrypt(&key, StoragePurpose::ActiveIdentityMarker, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
    }

    #[test]
    fn encrypts_and_decrypts_peer_trust_record() {
        let key = test_key();
        let plaintext = b"peer trust record plaintext";

        let envelope = encrypt(&key, StoragePurpose::PeerTrustRecord, plaintext).unwrap();
        let restored = decrypt(&key, StoragePurpose::PeerTrustRecord, &envelope).unwrap();

        assert_eq!(&restored[..], plaintext);
        assert_eq!(StoragePurpose::PeerTrustRecord as u8, 8);
    }

    #[test]
    fn rejects_substitution_between_new_identity_purposes() {
        let key = test_key();
        let purposes = [
            StoragePurpose::IdentityV2,
            StoragePurpose::IdentityMigrationJournal,
            StoragePurpose::ActiveIdentityMarker,
            StoragePurpose::PeerTrustRecord,
        ];

        for (index, purpose) in purposes.iter().enumerate() {
            let envelope = encrypt(&key, *purpose, b"purpose-bound data").unwrap();

            for (other_index, other_purpose) in purposes.iter().enumerate() {
                if index != other_index {
                    assert_eq!(
                        decrypt(&key, *other_purpose, &envelope),
                        Err(EncryptedStorageError::PurposeMismatch)
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_authority_record_and_journal_purpose_substitution() {
        let key = test_key();

        let record = encrypt(&key, StoragePurpose::AuthorityRecord, b"record").unwrap();

        let journal = encrypt(&key, StoragePurpose::AuthorityJournal, b"journal").unwrap();

        assert_eq!(
            decrypt(&key, StoragePurpose::AuthorityJournal, &record),
            Err(EncryptedStorageError::PurposeMismatch)
        );

        assert_eq!(
            decrypt(&key, StoragePurpose::AuthorityRecord, &journal),
            Err(EncryptedStorageError::PurposeMismatch)
        );
    }
}
