//! Passphrase-protected owner recovery credential backups.
//!
//! This module provides an independent, versioned encrypted backup format.
//! Backup creation remains crate-private until a trusted owner-authorization
//! boundary is integrated. Verification never returns private key material.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::owner_authority::{
    AUTHORITY_GENESIS_LENGTH, AuthorityGenesis, OwnerAuthorityError, RecoveryKeyPair,
};

const MAGIC: &[u8; 8] = b"BYNGREC\0";
const FORMAT_VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
const CIPHER_XCHACHA20_POLY1305: u8 = 1;

const MEMORY_KIB: u32 = 19 * 1024;
const ITERATIONS: u32 = 2;
const PARALLELISM: u32 = 1;

const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const KEY_LENGTH: usize = 32;
const SEED_LENGTH: usize = 32;
const TAG_LENGTH: usize = 16;
const CIPHERTEXT_LENGTH: usize = SEED_LENGTH + TAG_LENGTH;

const MIN_PASSPHRASE_LENGTH: usize = 12;
const MAX_PASSPHRASE_LENGTH: usize = 1024;

const FIXED_HEADER_LENGTH: usize = 8 + 2 + 1 + 1 + 4 + 4 + 4 + SALT_LENGTH + NONCE_LENGTH + 4 + 4;

const HEADER_LENGTH: usize = FIXED_HEADER_LENGTH + AUTHORITY_GENESIS_LENGTH;
pub(crate) const BACKUP_LENGTH: usize = HEADER_LENGTH + CIPHERTEXT_LENGTH;

/// Errors returned by recovery-backup creation and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryBackupError {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedKdf,
    UnsupportedCipher,
    InvalidKdfParameters,
    InvalidPassphraseLength,
    InvalidPassphraseEncoding,
    RandomnessFailed,
    KdfFailure,
    EncryptionFailure,
    AuthenticationFailed,
    InvalidGenesis(OwnerAuthorityError),
    RecoveryKeyMismatch,
}

impl fmt::Display for RecoveryBackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "recovery backup error: {self:?}")
    }
}

impl std::error::Error for RecoveryBackupError {}

/// Successfully verified backup metadata.
///
/// This object contains public genesis information only. It does not expose
/// the decrypted recovery seed or reconstructed private credential.
pub struct VerifiedRecoveryBackup {
    genesis: AuthorityGenesis,
}

impl VerifiedRecoveryBackup {
    pub const fn genesis(&self) -> &AuthorityGenesis {
        &self.genesis
    }
}

/// Validate the passphrase before performing expensive key derivation.
fn validate_passphrase(passphrase: &[u8]) -> Result<(), RecoveryBackupError> {
    if passphrase.len() < MIN_PASSPHRASE_LENGTH || passphrase.len() > MAX_PASSPHRASE_LENGTH {
        return Err(RecoveryBackupError::InvalidPassphraseLength);
    }

    std::str::from_utf8(passphrase).map_err(|_| RecoveryBackupError::InvalidPassphraseEncoding)?;

    Ok(())
}

fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LENGTH],
) -> Result<Zeroizing<[u8; KEY_LENGTH]>, RecoveryBackupError> {
    let params = Params::new(MEMORY_KIB, ITERATIONS, PARALLELISM, Some(KEY_LENGTH))
        .map_err(|_| RecoveryBackupError::KdfFailure)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);

    argon2
        .hash_password_into(passphrase, salt, &mut key[..])
        .map_err(|_| RecoveryBackupError::KdfFailure)?;

    Ok(key)
}

fn take<'a>(
    input: &'a [u8],
    offset: &mut usize,
    length: usize,
) -> Result<&'a [u8], RecoveryBackupError> {
    let end = offset
        .checked_add(length)
        .ok_or(RecoveryBackupError::InvalidLength)?;

    let value = input
        .get(*offset..end)
        .ok_or(RecoveryBackupError::InvalidLength)?;

    *offset = end;
    Ok(value)
}

fn read_u16(input: &[u8], offset: &mut usize) -> Result<u16, RecoveryBackupError> {
    let bytes = take(input, offset, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(input: &[u8], offset: &mut usize) -> Result<u32, RecoveryBackupError> {
    let bytes = take(input, offset, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Create an encrypted recovery backup.
///
/// This is deliberately crate-private. It must not be exposed to ordinary
/// callers until the trusted application authorization boundary exists.
pub(crate) fn create_backup(
    genesis: &AuthorityGenesis,
    recovery: &RecoveryKeyPair,
    passphrase: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, RecoveryBackupError> {
    genesis
        .verify()
        .map_err(RecoveryBackupError::InvalidGenesis)?;

    if genesis.recovery_public_key() != recovery.public_key() {
        return Err(RecoveryBackupError::RecoveryKeyMismatch);
    }

    validate_passphrase(&passphrase)?;

    let mut salt = [0u8; SALT_LENGTH];
    let mut nonce = [0u8; NONCE_LENGTH];

    getrandom::fill(&mut salt).map_err(|_| RecoveryBackupError::RandomnessFailed)?;

    getrandom::fill(&mut nonce).map_err(|_| RecoveryBackupError::RandomnessFailed)?;

    let genesis_bytes = genesis.to_bytes();

    if genesis_bytes.len() != AUTHORITY_GENESIS_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let mut header = Vec::with_capacity(HEADER_LENGTH);

    header.extend_from_slice(MAGIC);
    header.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
    header.push(KDF_ARGON2ID);
    header.push(CIPHER_XCHACHA20_POLY1305);
    header.extend_from_slice(&MEMORY_KIB.to_be_bytes());
    header.extend_from_slice(&ITERATIONS.to_be_bytes());
    header.extend_from_slice(&PARALLELISM.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(AUTHORITY_GENESIS_LENGTH as u32).to_be_bytes());
    header.extend_from_slice(&genesis_bytes);
    header.extend_from_slice(&(CIPHERTEXT_LENGTH as u32).to_be_bytes());

    if header.len() != HEADER_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let key = derive_key(&passphrase, &salt)?;
    let seed = recovery.backup_seed();

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| RecoveryBackupError::EncryptionFailure)?;

    // Keep the plaintext seed inside a zeroizing buffer throughout
    // encryption, including if the AEAD operation fails.
    let mut encrypted = Zeroizing::new(Vec::with_capacity(CIPHERTEXT_LENGTH));
    encrypted.extend_from_slice(&seed[..]);

    cipher
        .encrypt_in_place(XNonce::from_slice(&nonce), &header, &mut *encrypted)
        .map_err(|_| RecoveryBackupError::EncryptionFailure)?;

    if encrypted.len() != CIPHERTEXT_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let mut output = Zeroizing::new(Vec::with_capacity(BACKUP_LENGTH));
    output.extend_from_slice(&header);
    output.extend_from_slice(&encrypted);

    if output.len() != BACKUP_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    Ok(output)
}

/// Verify a recovery backup independently.
///
/// The passphrase is consumed in zeroizing memory. The decrypted seed and
/// reconstructed recovery credential remain internal and are discarded
/// after their public key is checked against the signed genesis record.
pub fn verify_backup(
    input: &[u8],
    passphrase: Zeroizing<Vec<u8>>,
) -> Result<VerifiedRecoveryBackup, RecoveryBackupError> {
    if input.len() != BACKUP_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    validate_passphrase(&passphrase)?;

    let mut offset = 0;

    if take(input, &mut offset, MAGIC.len())? != MAGIC {
        return Err(RecoveryBackupError::InvalidMagic);
    }

    if read_u16(input, &mut offset)? != FORMAT_VERSION {
        return Err(RecoveryBackupError::UnsupportedVersion);
    }

    if take(input, &mut offset, 1)?[0] != KDF_ARGON2ID {
        return Err(RecoveryBackupError::UnsupportedKdf);
    }

    if take(input, &mut offset, 1)?[0] != CIPHER_XCHACHA20_POLY1305 {
        return Err(RecoveryBackupError::UnsupportedCipher);
    }

    let memory = read_u32(input, &mut offset)?;
    let iterations = read_u32(input, &mut offset)?;
    let parallelism = read_u32(input, &mut offset)?;

    // Reject noncanonical or unexpectedly expensive parameters before KDF.
    if memory != MEMORY_KIB || iterations != ITERATIONS || parallelism != PARALLELISM {
        return Err(RecoveryBackupError::InvalidKdfParameters);
    }

    let mut salt = [0u8; SALT_LENGTH];
    salt.copy_from_slice(take(input, &mut offset, SALT_LENGTH)?);

    let mut nonce = [0u8; NONCE_LENGTH];
    nonce.copy_from_slice(take(input, &mut offset, NONCE_LENGTH)?);

    let genesis_length = read_u32(input, &mut offset)? as usize;

    if genesis_length != AUTHORITY_GENESIS_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let genesis_bytes = take(input, &mut offset, genesis_length)?;

    let genesis =
        AuthorityGenesis::from_bytes(genesis_bytes).map_err(RecoveryBackupError::InvalidGenesis)?;

    let ciphertext_length = read_u32(input, &mut offset)? as usize;

    if ciphertext_length != CIPHERTEXT_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let header_end = offset;
    let ciphertext = take(input, &mut offset, ciphertext_length)?;

    if offset != input.len() {
        return Err(RecoveryBackupError::InvalidLength);
    }

    let key = derive_key(&passphrase, &salt)?;

    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| RecoveryBackupError::EncryptionFailure)?;

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &input[..header_end],
                },
            )
            .map_err(|_| RecoveryBackupError::AuthenticationFailed)?,
    );

    if plaintext.len() != SEED_LENGTH {
        return Err(RecoveryBackupError::InvalidLength);
    }
    let mut seed = Zeroizing::new([0u8; SEED_LENGTH]);
    seed.copy_from_slice(&plaintext);

    let recovery = RecoveryKeyPair::from_seed(&seed);

    if recovery.public_key() != genesis.recovery_public_key() {
        return Err(RecoveryBackupError::RecoveryKeyMismatch);
    }

    Ok(VerifiedRecoveryBackup { genesis })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner_authority::{AuthorityKeyPair, RecoveryKeyPair};

    const TEST_PASSPHRASE: &[u8] = b"correct horse battery staple";

    fn credentials() -> (AuthorityGenesis, RecoveryKeyPair) {
        let authority = AuthorityKeyPair::from_seed(&[0x31; 32]);
        let recovery = RecoveryKeyPair::from_seed(&[0x72; 32]);

        let genesis = AuthorityGenesis::create(&authority, &recovery, 1_800_000_000_000);

        (genesis, recovery)
    }

    fn passphrase() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(TEST_PASSPHRASE.to_vec())
    }

    fn backup() -> Zeroizing<Vec<u8>> {
        let (genesis, recovery) = credentials();
        create_backup(&genesis, &recovery, passphrase()).unwrap()
    }

    #[test]
    fn backup_roundtrip_verifies_recovery_public_key() {
        let (genesis, recovery) = credentials();
        let encoded = create_backup(&genesis, &recovery, passphrase()).unwrap();

        let verified = verify_backup(&encoded, passphrase()).unwrap();

        assert_eq!(
            verified.genesis().recovery_public_key(),
            recovery.public_key()
        );
        assert_eq!(verified.genesis().authority_id(), genesis.authority_id());
    }

    #[test]
    fn rejects_wrong_passphrase() {
        let encoded = backup();

        let result = verify_backup(
            &encoded,
            Zeroizing::new(b"a different secure passphrase".to_vec()),
        );

        assert_eq!(
            result.err(),
            Some(RecoveryBackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let mut encoded = backup();
        let last = encoded.len() - 1;
        encoded[last] ^= 0x80;

        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_truncated_and_extended_backups() {
        let encoded = backup();

        assert_eq!(
            verify_backup(&encoded[..encoded.len() - 1], passphrase()).err(),
            Some(RecoveryBackupError::InvalidLength)
        );

        let mut extended = encoded.to_vec();
        extended.push(0);

        assert_eq!(
            verify_backup(&extended, passphrase()).err(),
            Some(RecoveryBackupError::InvalidLength)
        );
    }

    #[test]
    fn rejects_unsupported_kdf_before_derivation() {
        let mut encoded = backup();
        encoded[10] = 0xFF;

        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::UnsupportedKdf)
        );
    }

    #[test]
    fn rejects_unsupported_format_version() {
        let mut encoded = backup();
        encoded[9] ^= 0x01;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_unsupported_cipher() {
        let mut encoded = backup();
        encoded[11] = 0xFF;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::UnsupportedCipher)
        );
    }

    #[test]
    fn rejects_tampered_salt() {
        let mut encoded = backup();
        encoded[24] ^= 0x01;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_tampered_nonce() {
        let mut encoded = backup();
        encoded[40] ^= 0x01;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::AuthenticationFailed)
        );
    }

    #[test]
    fn rejects_tampered_genesis_signature() {
        let mut encoded = backup();
        let signature_start = 68 + AUTHORITY_GENESIS_LENGTH - 64;
        encoded[signature_start] ^= 0x01;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::InvalidGenesis(
                OwnerAuthorityError::InvalidSignature
            ))
        );
    }

    #[test]
    fn rejects_tampered_ciphertext_length() {
        let mut encoded = backup();
        let length_offset = 68 + AUTHORITY_GENESIS_LENGTH;
        encoded[length_offset + 3] ^= 0x01;
        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::InvalidLength)
        );
    }

    #[test]
    fn rejects_noncanonical_kdf_parameters() {
        let mut encoded = backup();

        // KDF memory parameter starts after magic, version and algorithm IDs.
        encoded[12] ^= 0x01;

        assert_eq!(
            verify_backup(&encoded, passphrase()).err(),
            Some(RecoveryBackupError::InvalidKdfParameters)
        );
    }

    #[test]
    fn rejects_invalid_passphrase_lengths() {
        let encoded = backup();

        assert_eq!(
            verify_backup(&encoded, Zeroizing::new(b"short".to_vec())).err(),
            Some(RecoveryBackupError::InvalidPassphraseLength)
        );

        assert_eq!(
            verify_backup(
                &encoded,
                Zeroizing::new(vec![b'a'; MAX_PASSPHRASE_LENGTH + 1])
            )
            .err(),
            Some(RecoveryBackupError::InvalidPassphraseLength)
        );
    }

    #[test]
    fn rejects_invalid_utf8_passphrase() {
        let encoded = backup();

        assert_eq!(
            verify_backup(&encoded, Zeroizing::new(vec![0xFF; MIN_PASSPHRASE_LENGTH])).err(),
            Some(RecoveryBackupError::InvalidPassphraseEncoding)
        );
    }

    #[test]
    fn rejects_recovery_credential_not_bound_to_genesis() {
        let (genesis, _) = credentials();
        let unrelated = RecoveryKeyPair::from_seed(&[0xA7; 32]);

        assert_eq!(
            create_backup(&genesis, &unrelated, passphrase()).err(),
            Some(RecoveryBackupError::RecoveryKeyMismatch)
        );
    }

    #[test]
    fn backup_does_not_contain_plaintext_recovery_seed() {
        let encoded = backup();
        let seed = [0x72; SEED_LENGTH];

        assert!(!encoded.windows(SEED_LENGTH).any(|window| window == seed));
    }
}
