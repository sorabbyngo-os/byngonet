//! Persistent Ed25519 device identity.
//!
//! The private key is generated using the operating system's
//! cryptographically secure random number generator.
//!
//! Identity files contain 32 raw private-key bytes. File permissions
//! restrict access to the owning user, but do not encrypt the key.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::identity::NodeId;

const PRIVATE_KEY_LENGTH: usize = 32;
const IDENTITY_FILENAME: &str = "identity.ed25519";

#[derive(Debug)]
pub enum IdentityError {
    Io(io::Error),
    Random(getrandom::Error),
    InvalidKeyLength,
    InsecurePermissions,
    InvalidPublicKey,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "identity storage error: {error}"),
            Self::Random(error) => write!(f, "secure random generation failed: {error}"),
            Self::InvalidKeyLength => write!(f, "invalid private key length"),
            Self::InsecurePermissions => {
                write!(f, "identity file permissions are too permissive")
            }
            Self::InvalidPublicKey => write!(f, "invalid public key"),
        }
    }
}

impl std::error::Error for IdentityError {}

impl From<io::Error> for IdentityError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<getrandom::Error> for IdentityError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

/// A device's persistent Ed25519 identity.
pub struct DeviceIdentity {
    signing_key: SigningKey,
    node_id: NodeId,
}

impl DeviceIdentity {
    /// Generate a new cryptographic identity.
    pub fn generate() -> Result<Self, IdentityError> {
        let mut secret = [0u8; PRIVATE_KEY_LENGTH];
        getrandom::fill(&mut secret)?;

        let signing_key = SigningKey::from_bytes(&secret);
        secret.fill(0);

        Ok(Self::from_signing_key(signing_key))
    }

    fn from_signing_key(signing_key: SigningKey) -> Self {
        let public_key = signing_key.verifying_key().to_bytes();
        let digest = Sha256::digest(public_key);
        let mut node_bytes = [0u8; 32];
        node_bytes.copy_from_slice(&digest);

        Self {
            signing_key,
            node_id: NodeId::from_bytes(node_bytes),
        }
    }

    /// Return this device's stable node identifier.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Return the public Ed25519 verification key.
    pub fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Sign a message using this device's private key.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Verify a signature against a supplied public key.
    pub fn verify(
        public_key: &[u8; 32],
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), IdentityError> {
        let verifying_key =
            VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::InvalidPublicKey)?;

        verifying_key
            .verify(message, signature)
            .map_err(|_| IdentityError::InvalidPublicKey)
    }

    /// Load an existing identity or create one if none exists.
    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        match Self::load(path) {
            Ok(identity) => Ok(identity),
            Err(IdentityError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                let identity = Self::generate()?;
                identity.save(path)?;
                Ok(identity)
            }
            Err(error) => Err(error),
        }
    }

    /// Load a previously persisted private identity.
    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        let metadata = fs::metadata(path)?;

        if !metadata.is_file() {
            return Err(IdentityError::InvalidKeyLength);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(IdentityError::InsecurePermissions);
            }
        }

        let mut file = OpenOptions::new().read(true).open(path)?;
        let mut secret = Vec::new();
        file.read_to_end(&mut secret)?;

        if secret.len() != PRIVATE_KEY_LENGTH {
            secret.fill(0);
            return Err(IdentityError::InvalidKeyLength);
        }

        let mut key_bytes = [0u8; PRIVATE_KEY_LENGTH];
        key_bytes.copy_from_slice(&secret);
        secret.fill(0);

        let signing_key = SigningKey::from_bytes(&key_bytes);
        key_bytes.fill(0);

        Ok(Self::from_signing_key(signing_key))
    }

    /// Persist the private identity using owner-only filesystem permissions.
    pub fn save(&self, path: &Path) -> Result<(), IdentityError> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "identity path has no parent directory",
            )
        })?;

        fs::create_dir_all(parent)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }

        let temporary_path = temporary_path(path);

        let result = (|| -> Result<(), IdentityError> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);

            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }

            let mut file = options.open(&temporary_path)?;
            file.write_all(&self.signing_key.to_bytes())?;
            file.sync_all()?;
            drop(file);

            fs::rename(&temporary_path, path)?;

            Ok(())
        })();

        if result.is_err() {
            let _ = fs::remove_file(&temporary_path);
        }

        result
    }
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Resolve the default identity storage path.
pub fn default_identity_path() -> Result<PathBuf, IdentityError> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .map(|home| home.join(".local").join("share"))
        })
        .ok_or_else(|| {
            IdentityError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "neither XDG_DATA_HOME nor HOME is available",
            ))
        })?;

    Ok(base
        .join("sorabbyngo")
        .join("byngonet")
        .join(IDENTITY_FILENAME))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir()
            .join(format!("byngonet-identity-{nonce}"))
            .join(IDENTITY_FILENAME)
    }

    #[test]
    fn generated_identity_has_stable_node_id() {
        let identity = DeviceIdentity::generate().unwrap();
        let public_key = identity.public_key();

        let digest = Sha256::digest(public_key);
        let expected = NodeId::from_str(&hex(&digest)).unwrap();

        assert_eq!(identity.node_id(), expected);
    }

    #[test]
    fn signature_verifies_with_public_key() {
        let identity = DeviceIdentity::generate().unwrap();
        let message = b"Byngonet identity authentication";

        let signature = identity.sign(message);

        assert!(DeviceIdentity::verify(&identity.public_key(), message, &signature).is_ok());
    }

    #[test]
    fn modified_message_fails_verification() {
        let identity = DeviceIdentity::generate().unwrap();
        let signature = identity.sign(b"original message");

        assert!(
            DeviceIdentity::verify(&identity.public_key(), b"modified message", &signature)
                .is_err()
        );
    }

    #[test]
    fn persisted_identity_survives_reload() {
        let path = test_path();

        let first = DeviceIdentity::generate().unwrap();
        first.save(&path).unwrap();

        let second = DeviceIdentity::load(&path).unwrap();

        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.public_key(), second.public_key());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn load_or_create_reuses_existing_identity() {
        let path = test_path();

        let first = DeviceIdentity::load_or_create(&path).unwrap();
        let second = DeviceIdentity::load_or_create(&path).unwrap();

        assert_eq!(first.node_id(), second.node_id());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn private_identity_file_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_path();
        let identity = DeviceIdentity::generate().unwrap();
        identity.save(&path).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
