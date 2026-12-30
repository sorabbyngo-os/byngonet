//! Ed25519 identity key handling.
//!
//! Private signing material stays inside DeviceKeyPair. The public API
//! exposes only the public key, its identifier, and signing operations
//! needed by the identity-statement implementation.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const KEY_ID_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-KEY-ID-V1";
const ED25519_ALGORITHM_ID: u16 = 1;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct KeyId([u8; 32]);

impl KeyId {
    pub fn from_public_key(public_key: &[u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_DOMAIN);
        hasher.update(ED25519_ALGORITHM_ID.to_be_bytes());
        hasher.update(public_key);

        Self(hasher.finalize().into())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Debug for KeyId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyId(")?;
        for byte in self.0 {
            write!(f, "{byte:02X}")?;
        }
        write!(f, ")")
    }
}

/// Holds an Ed25519 private signing key.
///
/// This type deliberately does not implement Clone, Serialize, or Debug.
/// Its private key is never returned by an accessor.
pub(crate) struct DeviceKeyPair {
    signing_key: SigningKey,
    public_key: [u8; 32],
    key_id: KeyId,
}

impl DeviceKeyPair {
    /// Generate a keypair using the operating system CSPRNG.
    pub(crate) fn generate() -> Result<Self, getrandom::Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut seed[..])?;

        let signing_key = SigningKey::from_bytes(&seed);

        let public_key = signing_key.verifying_key().to_bytes();
        let key_id = KeyId::from_public_key(&public_key);

        Ok(Self {
            signing_key,
            public_key,
            key_id,
        })
    }

    /// Construct a keypair from a 32-byte seed.
    ///
    /// Intended for controlled key-import and testing paths. Callers must
    /// protect the supplied seed and clear their own copy after use.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key = signing_key.verifying_key().to_bytes();
        let key_id = KeyId::from_public_key(&public_key);

        Self {
            signing_key,
            public_key,
            key_id,
        }
    }

    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    /// Return a temporary zeroizing copy of the private seed for protected persistence.
    /// The returned seed is cleared automatically when dropped.
    pub(crate) fn persistence_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_has_consistent_identifier() {
        let pair = DeviceKeyPair::generate().unwrap();

        assert_eq!(pair.key_id(), KeyId::from_public_key(pair.public_key()));
    }

    #[test]
    fn same_seed_produces_same_public_identity() {
        let seed = [0x42; 32];

        let first = DeviceKeyPair::from_seed(&seed);
        let second = DeviceKeyPair::from_seed(&seed);

        assert_eq!(first.public_key(), second.public_key());
        assert_eq!(first.key_id(), second.key_id());
    }

    #[test]
    fn different_seeds_produce_different_key_ids() {
        let first = DeviceKeyPair::from_seed(&[0x11; 32]);
        let second = DeviceKeyPair::from_seed(&[0x22; 32]);

        assert_ne!(first.key_id(), second.key_id());
    }
}
