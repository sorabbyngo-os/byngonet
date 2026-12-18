use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    CWD, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, flock, fstat, fsync,
    openat, openat2, renameat_with, unlinkat,
};
use rustix::process::geteuid;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::encrypted_storage::{
    EncryptedStorageError, StoragePurpose, decrypt as decrypt_storage, encrypt as encrypt_storage,
};
use crate::identity_migration::IdentityMigrationError;
use crate::identity_migration_storage::{ActiveIdentityMarker, MigrationJournal, digest_v2_record};
use crate::identity_statement::{IDENTITY_STATEMENT_LENGTH, IdentityStatement};
use crate::identity_transition::{IDENTITY_TRANSITION_LENGTH, IdentityTransition};
use crate::mapping::CountryMapping;
use crate::persistent_identity::{
    PERSISTENT_IDENTITY_RECORD_LENGTH, PersistentIdentity, PersistentIdentityError,
    PreparedIdentityTransition,
};
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};

const IDENTITY_FILE: &str = "identity.record";
const JOURNAL_FILE: &str = "identity.transition";
const IDENTITY_V2_FILE: &str = "identity.v2.record";
const MIGRATION_JOURNAL_FILE: &str = "identity.migration";
const ACTIVE_IDENTITY_FILE: &str = "identity.active";
const JOURNAL_MAGIC: &[u8; 8] = b"BYNGJNL\0";
const JOURNAL_VERSION: u32 = 1;
const JOURNAL_CHECKSUM_LENGTH: usize = 32;
const JOURNAL_HEADER_LENGTH: usize = 24;
const LOCK_FILE: &str = ".identity.lock";
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const ENCRYPTED_ENVELOPE_HEADER_LENGTH: usize = 40;
const ENCRYPTED_ENVELOPE_TAG_LENGTH: usize = 16;
const MAX_ENCRYPTED_FILE_LENGTH: usize = 16 * 1024 * 1024 + ENCRYPTED_ENVELOPE_HEADER_LENGTH;

#[derive(Debug)]
pub enum SecureStoreError {
    Io(std::io::Error),
    PublishedDurabilityUnconfirmed(std::io::Error),
    RemovalDurabilityUnconfirmed(std::io::Error),
    UnsafeDirectory,
    UnsafeFile,
    InvalidRecord(PersistentIdentityError),
    AlreadyExists,
    PendingTransition,
    InvalidJournal,
    PendingMigration,
    InvalidMigrationJournal,
    InvalidActiveIdentityMarker,
    InvalidV2IdentityRecord,
    OrphanedV2Identity,
    MigrationIdentityMismatch,
    V2IdentityActive,
    IdentityMismatch,
    InvalidTransition,
    IdentityMigration(IdentityMigrationError),
    StorageKeyProvider(StorageKeyProviderError),
    EncryptedStorage(EncryptedStorageError),
}

impl std::fmt::Display for SecureStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "identity storage I/O error: {e}"),
            Self::PublishedDurabilityUnconfirmed(e) => write!(
                f,
                "identity storage target was published, but directory durability is unconfirmed: {e}"
            ),
            Self::RemovalDurabilityUnconfirmed(e) => write!(
                f,
                "identity journal was removed, but directory durability is unconfirmed: {e}"
            ),
            Self::UnsafeDirectory => write!(f, "identity storage directory is unsafe"),
            Self::UnsafeFile => write!(f, "identity storage file is unsafe"),
            Self::InvalidRecord(e) => write!(f, "invalid identity record: {e}"),
            Self::AlreadyExists => write!(f, "an identity record already exists"),
            Self::PendingTransition => write!(f, "an identity transition is pending recovery"),
            Self::InvalidJournal => write!(f, "identity transition journal is invalid"),
            Self::PendingMigration => {
                write!(f, "a V1-to-V2 identity migration is pending recovery")
            }
            Self::InvalidMigrationJournal => write!(f, "identity migration journal is invalid"),
            Self::InvalidActiveIdentityMarker => write!(f, "active identity marker is invalid"),
            Self::InvalidV2IdentityRecord => write!(f, "V2 identity record is invalid"),
            Self::OrphanedV2Identity => write!(
                f,
                "a V2 identity record exists without an active marker or migration journal"
            ),
            Self::MigrationIdentityMismatch => {
                write!(f, "identity migration artifacts do not agree")
            }
            Self::V2IdentityActive => {
                write!(f, "V2 identity is active; the V1-only API cannot load it")
            }
            Self::IdentityMismatch => {
                write!(f, "stored identity does not match the requested transition")
            }
            Self::InvalidTransition => write!(f, "identity transition validation failed"),
            Self::IdentityMigration(error) => write!(f, "identity migration failed: {error}"),
            Self::StorageKeyProvider(error) => write!(f, "storage-key provider error: {error}"),
            Self::EncryptedStorage(error) => write!(f, "encrypted storage error: {error}"),
        }
    }
}

impl std::error::Error for SecureStoreError {}

impl From<StorageKeyProviderError> for SecureStoreError {
    fn from(value: StorageKeyProviderError) -> Self {
        Self::StorageKeyProvider(value)
    }
}

impl From<EncryptedStorageError> for SecureStoreError {
    fn from(value: EncryptedStorageError) -> Self {
        Self::EncryptedStorage(value)
    }
}

impl From<std::io::Error> for SecureStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustix::io::Errno> for SecureStoreError {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(value))
    }
}

#[cfg(test)]
#[derive(Default)]
struct TestKeyProvider {
    key: std::sync::Mutex<Option<[u8; STORAGE_KEY_LENGTH]>>,
}

#[cfg(test)]
impl StorageKeyProvider for TestKeyProvider {
    fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
        let guard = self
            .key
            .lock()
            .map_err(|_| StorageKeyProviderError::Backend("test key mutex poisoned".into()))?;

        guard
            .as_ref()
            .copied()
            .map(Zeroizing::new)
            .ok_or(StorageKeyProviderError::NotFound)
    }

    fn create_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
        let mut candidate = [0u8; STORAGE_KEY_LENGTH];

        if getrandom::fill(&mut candidate).is_err() {
            candidate.zeroize();
            return Err(StorageKeyProviderError::Backend(
                "test key generation failed".into(),
            ));
        }

        let mut guard = match self.key.lock() {
            Ok(guard) => guard,
            Err(_) => {
                candidate.zeroize();
                return Err(StorageKeyProviderError::Backend(
                    "test key mutex poisoned".into(),
                ));
            }
        };

        if guard.is_some() {
            candidate.zeroize();
            return Err(StorageKeyProviderError::AlreadyExists);
        }

        *guard = Some(candidate);
        Ok(Zeroizing::new(candidate))
    }
}

#[cfg(test)]
impl TestKeyProvider {
    fn remove_key(&self) {
        let mut guard = self.key.lock().expect("test key mutex");
        if let Some(mut key) = guard.take() {
            key.zeroize();
        }
    }
}

#[cfg(test)]
impl Drop for TestKeyProvider {
    fn drop(&mut self) {
        if let Ok(guard) = self.key.get_mut() {
            if let Some(key) = guard.as_mut() {
                key.zeroize();
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IdentityArtifactState {
    v1_identity: bool,
    v1_transition: bool,
    v2_identity: bool,
    migration_journal: bool,
    active_marker: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityArtifactConfiguration {
    Empty,
    V1Active,
    V1TransitionPending,
    MigrationPending,
    V2Active,
    V2ActiveCleanupPending,
}

impl IdentityArtifactState {
    /// Classify artifact presence without interpreting or trusting file contents.
    ///
    /// Content validation and recovery remain the responsibility of the
    /// corresponding store operations.
    fn classify(&self) -> Result<IdentityArtifactConfiguration, SecureStoreError> {
        if self.active_marker {
            if !self.v1_identity || !self.v2_identity || self.v1_transition {
                return Err(SecureStoreError::InvalidActiveIdentityMarker);
            }

            return Ok(if self.migration_journal {
                IdentityArtifactConfiguration::V2ActiveCleanupPending
            } else {
                IdentityArtifactConfiguration::V2Active
            });
        }

        if self.migration_journal {
            if !self.v1_identity || self.v1_transition {
                return Err(SecureStoreError::MigrationIdentityMismatch);
            }

            return Ok(IdentityArtifactConfiguration::MigrationPending);
        }

        if self.v1_transition {
            if self.v1_identity && !self.v2_identity {
                return Ok(IdentityArtifactConfiguration::V1TransitionPending);
            }

            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        if self.v2_identity {
            return Err(SecureStoreError::OrphanedV2Identity);
        }

        if self.v1_identity {
            return Ok(IdentityArtifactConfiguration::V1Active);
        }

        Ok(IdentityArtifactConfiguration::Empty)
    }
}

/// The identity selected by the durable active-identity state.
pub enum ActiveIdentity {
    V1(PersistentIdentity),
    V2(PersistentIdentityV2),
}

impl ActiveIdentity {
    /// Returns the active V2 identity without cloning or exporting key material.
    pub const fn as_v2(&self) -> Option<&PersistentIdentityV2> {
        match self {
            Self::V1(_) => None,
            Self::V2(identity) => Some(identity),
        }
    }
}

pub struct SecureIdentityStore {
    directory: File,
    _lock: File,
    _path: PathBuf,
    _key_provider: Arc<dyn StorageKeyProvider>,
}

impl SecureIdentityStore {
    /// Open an existing, owner-controlled directory without following
    /// symlinks in any path component.
    ///
    /// The directory must be owned by the effective UID and have mode 0700.
    pub fn open(
        path: impl AsRef<Path>,
        key_provider: Arc<dyn StorageKeyProvider>,
    ) -> Result<Self, SecureStoreError> {
        let path = path.as_ref();

        let directory_fd = openat2(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
        )?;

        let directory = File::from(directory_fd);
        Self::validate_directory(&directory)?;

        let lock_fd = openat(
            directory.as_fd(),
            LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(FILE_MODE),
        )?;

        let lock = File::from(lock_fd);
        Self::validate_file(&lock)?;

        // Keep the exclusive lock for the lifetime of this store handle.
        flock(lock.as_fd(), FlockOperation::LockExclusive)?;

        Ok(Self {
            directory,
            _lock: lock,
            _path: path.to_path_buf(),
            _key_provider: key_provider,
        })
    }

    fn validate_directory(file: &File) -> Result<(), SecureStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_dir()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != DIRECTORY_MODE
        {
            return Err(SecureStoreError::UnsafeDirectory);
        }

        Ok(())
    }

    fn validate_file(file: &File) -> Result<(), SecureStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != FILE_MODE
            || stat.st_nlink != 1
        {
            return Err(SecureStoreError::UnsafeFile);
        }

        Ok(())
    }

    fn load_storage_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, SecureStoreError> {
        self._key_provider
            .load_key()
            .map_err(SecureStoreError::StorageKeyProvider)
    }

    /// Check whether a named artifact exists and is a safe regular file.
    /// Only a genuine ENOENT is treated as absence.
    fn artifact_exists(&self, file_name: &str) -> Result<bool, SecureStoreError> {
        match openat(
            self.directory.as_fd(),
            file_name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                Self::validate_file(&file)?;
                Ok(true)
            }
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(error) => Err(SecureStoreError::from(error)),
        }
    }

    /// Inspect the presence and filesystem safety of all identity artifacts.
    ///
    /// This is inventory only; migration-state validity is checked by callers.
    fn inspect_identity_artifacts(&self) -> Result<IdentityArtifactState, SecureStoreError> {
        Ok(IdentityArtifactState {
            v1_identity: self.artifact_exists(IDENTITY_FILE)?,
            v1_transition: self.artifact_exists(JOURNAL_FILE)?,
            v2_identity: self.artifact_exists(IDENTITY_V2_FILE)?,
            migration_journal: self.artifact_exists(MIGRATION_JOURNAL_FILE)?,
            active_marker: self.artifact_exists(ACTIVE_IDENTITY_FILE)?,
        })
    }

    /// Return the validated filesystem-level identity artifact configuration.
    ///
    /// This classifies artifact presence and safety. Callers still validate
    /// encrypted contents before trusting or recovering an artifact.
    fn identity_artifact_configuration(
        &self,
    ) -> Result<IdentityArtifactConfiguration, SecureStoreError> {
        self.inspect_identity_artifacts()?.classify()
    }

    /// Confirm that no identity exists before allowing first-time key creation.
    fn ensure_identity_absent(&self) -> Result<(), SecureStoreError> {
        match openat(
            self.directory.as_fd(),
            IDENTITY_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                Self::validate_file(&file)?;
                Err(SecureStoreError::AlreadyExists)
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(SecureStoreError::from(error)),
        }
    }

    /// Load an existing key, or explicitly initialize one for a new identity.
    /// This must only be called after confirming that identity and journal
    /// files are absent. A racing creator is handled by reloading its key.
    fn load_or_create_storage_key(
        &self,
    ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, SecureStoreError> {
        match self._key_provider.load_key() {
            Ok(key) => Ok(key),
            Err(StorageKeyProviderError::NotFound) => match self._key_provider.create_key() {
                Ok(key) => Ok(key),
                Err(StorageKeyProviderError::AlreadyExists) => self.load_storage_key(),
                Err(error) => Err(SecureStoreError::StorageKeyProvider(error)),
            },
            Err(error) => Err(SecureStoreError::StorageKeyProvider(error)),
        }
    }

    fn ensure_no_pending_journal(&self) -> Result<(), SecureStoreError> {
        match openat(
            self.directory.as_fd(),
            JOURNAL_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                Self::validate_file(&file)?;
                Err(SecureStoreError::PendingTransition)
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(SecureStoreError::from(error)),
        }
    }

    fn read_journal(&self) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
        let fd = openat(
            self.directory.as_fd(),
            JOURNAL_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;

        let file = File::from(fd);
        Self::validate_file(&file)?;

        let stat = fstat(file.as_fd())?;
        let file_length =
            usize::try_from(stat.st_size).map_err(|_| SecureStoreError::InvalidJournal)?;

        if !(ENCRYPTED_ENVELOPE_HEADER_LENGTH + ENCRYPTED_ENVELOPE_TAG_LENGTH
            ..=MAX_ENCRYPTED_FILE_LENGTH)
            .contains(&file_length)
        {
            return Err(SecureStoreError::InvalidJournal);
        }

        let mut envelope = Zeroizing::new(vec![0u8; file_length]);
        let mut reader = &file;
        reader.read_exact(&mut envelope)?;

        let key = self.load_storage_key()?;
        decrypt_storage(&key, StoragePurpose::TransitionJournal, &envelope)
            .map_err(SecureStoreError::EncryptedStorage)
    }

    /// Read and decrypt a named artifact using its dedicated authenticated
    /// storage purpose. The caller is responsible for parsing the plaintext.
    fn read_encrypted_artifact(
        &self,
        file_name: &str,
        purpose: StoragePurpose,
    ) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
        let fd = openat(
            self.directory.as_fd(),
            file_name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;

        let file = File::from(fd);
        Self::validate_file(&file)?;

        let stat = fstat(file.as_fd())?;
        let file_length =
            usize::try_from(stat.st_size).map_err(|_| SecureStoreError::UnsafeFile)?;

        if !(ENCRYPTED_ENVELOPE_HEADER_LENGTH + ENCRYPTED_ENVELOPE_TAG_LENGTH
            ..=MAX_ENCRYPTED_FILE_LENGTH)
            .contains(&file_length)
        {
            return Err(SecureStoreError::UnsafeFile);
        }

        let mut envelope = Zeroizing::new(vec![0u8; file_length]);
        let mut reader = &file;
        reader.read_exact(&mut envelope)?;

        let key = self.load_storage_key()?;
        decrypt_storage(&key, purpose, &envelope).map_err(SecureStoreError::EncryptedStorage)
    }

    /// Encrypt and atomically publish a new named artifact. Existing targets
    /// are never replaced; callers must resolve them through recovery first.
    fn publish_encrypted_artifact(
        &self,
        file_name: &str,
        purpose: StoragePurpose,
        plaintext: &[u8],
    ) -> Result<(), SecureStoreError> {
        self.publish_encrypted_artifact_with_directory_sync(
            file_name,
            purpose,
            plaintext,
            |directory| fsync(directory),
        )
    }

    fn publish_encrypted_artifact_with_directory_sync(
        &self,
        file_name: &str,
        purpose: StoragePurpose,
        plaintext: &[u8],
        sync_directory: impl FnOnce(&File) -> Result<(), rustix::io::Errno>,
    ) -> Result<(), SecureStoreError> {
        let key = self.load_storage_key()?;
        let envelope = encrypt_storage(&key, purpose, plaintext)
            .map_err(SecureStoreError::EncryptedStorage)?;
        let temporary_name = Self::random_temporary_name("identity-artifact")?;

        self.write_temporary_to_with_directory_sync(
            &temporary_name,
            file_name,
            RenameFlags::NOREPLACE,
            &envelope,
            sync_directory,
        )
    }

    fn load_identity_without_recovery(
        &self,
        mapping: &CountryMapping,
    ) -> Result<PersistentIdentity, SecureStoreError> {
        let fd = openat(
            self.directory.as_fd(),
            IDENTITY_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;

        let file = File::from(fd);
        Self::validate_file(&file)?;

        let stat = fstat(file.as_fd())?;
        let file_length =
            usize::try_from(stat.st_size).map_err(|_| SecureStoreError::UnsafeFile)?;

        if !(ENCRYPTED_ENVELOPE_HEADER_LENGTH + ENCRYPTED_ENVELOPE_TAG_LENGTH
            ..=MAX_ENCRYPTED_FILE_LENGTH)
            .contains(&file_length)
        {
            return Err(SecureStoreError::UnsafeFile);
        }

        let mut envelope = Zeroizing::new(vec![0u8; file_length]);
        let mut reader = &file;
        reader.read_exact(&mut envelope)?;

        let key = self.load_storage_key()?;
        let plaintext = decrypt_storage(&key, StoragePurpose::Identity, &envelope)
            .map_err(SecureStoreError::EncryptedStorage)?;

        if plaintext.len() != PERSISTENT_IDENTITY_RECORD_LENGTH {
            return Err(SecureStoreError::UnsafeFile);
        }

        PersistentIdentity::from_record_bytes(&plaintext, mapping)
            .map_err(SecureStoreError::InvalidRecord)
    }

    /// Load and validate the pending V1-to-V2 migration journal.
    ///
    /// The journal must describe the currently stored V1 identity.
    /// This method is read-only and never activates V2.
    fn load_validated_migration_journal(
        &self,
        mapping: &CountryMapping,
    ) -> Result<MigrationJournal, SecureStoreError> {
        let journal_bytes = self.read_encrypted_artifact(
            MIGRATION_JOURNAL_FILE,
            StoragePurpose::IdentityMigrationJournal,
        )?;

        let journal = MigrationJournal::decode(&journal_bytes, mapping)
            .map_err(|_| SecureStoreError::InvalidMigrationJournal)?;

        let v1_identity = self.load_identity_without_recovery(mapping)?;

        if v1_identity.statement().to_bytes() != journal.v1_statement().to_bytes() {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        Ok(journal)
    }

    /// Load and validate the protected V2 identity record.
    ///
    /// This does not make V2 active. Activation is established separately
    /// by the authenticated active-identity marker.
    fn load_v2_identity_without_activation(
        &self,
    ) -> Result<(PersistentIdentityV2, Zeroizing<Vec<u8>>), SecureStoreError> {
        let record = self.read_encrypted_artifact(IDENTITY_V2_FILE, StoragePurpose::IdentityV2)?;

        let identity = PersistentIdentityV2::from_record_bytes(&record)
            .map_err(|_| SecureStoreError::InvalidV2IdentityRecord)?;

        Ok((identity, record))
    }

    /// Resume a pending V1-to-V2 migration from its durable journal.
    ///
    /// The journal is the sole source of the V2 record during recovery.
    /// Existing V2 data is validated and never overwritten.
    /// V2 becomes active only after its record has been durably published
    /// and validated.
    fn recover_pending_migration(
        &self,
        mapping: &CountryMapping,
    ) -> Result<PersistentIdentityV2, SecureStoreError> {
        let journal = self.load_validated_migration_journal(mapping)?;
        let journal_record = journal.v2_record();

        if self.artifact_exists(IDENTITY_V2_FILE)? {
            let (_, existing_record) = self.load_v2_identity_without_activation()?;

            if existing_record.as_slice() != journal_record {
                return Err(SecureStoreError::MigrationIdentityMismatch);
            }
        } else {
            self.publish_encrypted_artifact(
                IDENTITY_V2_FILE,
                StoragePurpose::IdentityV2,
                journal_record,
            )?;
        }

        let (v2_identity, v2_record) = self.load_v2_identity_without_activation()?;

        if *v2_identity.statement() != *journal.v2_statement()
            || v2_record.as_slice() != journal_record
        {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        journal
            .proof()
            .verify(journal.v1_statement(), journal.v2_statement())
            .map_err(|_| SecureStoreError::InvalidMigrationJournal)?;

        let marker = ActiveIdentityMarker::encode(
            journal.v1_statement(),
            journal.v2_statement(),
            journal.proof(),
            digest_v2_record(v2_record.as_slice()),
        )
        .map_err(|_| SecureStoreError::InvalidActiveIdentityMarker)?;

        self.publish_encrypted_artifact(
            ACTIVE_IDENTITY_FILE,
            StoragePurpose::ActiveIdentityMarker,
            &marker,
        )?;

        let active_identity = self.validate_active_v2_identity(mapping)?;

        self.cleanup_active_v2_migration_journal(mapping)?;

        Ok(active_identity)
    }

    /// Verify that a retained migration journal describes the exact V2
    /// identity authorized by the active marker.
    ///
    /// The active marker and V2 record are validated independently before
    /// comparing them with the journal. This prevents cleanup from removing
    /// a journal belonging to a different migration.
    fn validate_migration_journal_against_active_v2(
        &self,
        mapping: &CountryMapping,
    ) -> Result<(), SecureStoreError> {
        self.validate_active_v2_identity(mapping)?;

        let journal = self.load_validated_migration_journal(mapping)?;

        let marker_bytes = self.read_encrypted_artifact(
            ACTIVE_IDENTITY_FILE,
            StoragePurpose::ActiveIdentityMarker,
        )?;
        let marker = ActiveIdentityMarker::decode(&marker_bytes, mapping)
            .map_err(|_| SecureStoreError::InvalidActiveIdentityMarker)?;

        let (_, active_v2_record) = self.load_v2_identity_without_activation()?;

        if journal.v1_statement().to_bytes() != marker.v1_statement().to_bytes()
            || journal.v2_statement().to_bytes() != marker.v2_statement().to_bytes()
            || journal.proof() != marker.proof()
            || journal.v2_record() != active_v2_record.as_slice()
            || digest_v2_record(journal.v2_record()) != *marker.v2_record_digest()
        {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        Ok(())
    }

    /// Validate the V2 active marker against both the historical V1 identity
    /// and the protected V2 record.
    ///
    /// The marker is the activation authority. A V2 record without a valid
    /// marker is never treated as an active identity.
    fn validate_active_v2_identity(
        &self,
        mapping: &CountryMapping,
    ) -> Result<PersistentIdentityV2, SecureStoreError> {
        let marker_bytes = self
            .read_encrypted_artifact(ACTIVE_IDENTITY_FILE, StoragePurpose::ActiveIdentityMarker)?;

        let marker = ActiveIdentityMarker::decode(&marker_bytes, mapping)
            .map_err(|_| SecureStoreError::InvalidActiveIdentityMarker)?;

        let v1_identity = self.load_identity_without_recovery(mapping)?;

        if v1_identity.statement().to_bytes() != marker.v1_statement().to_bytes() {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        let (v2_identity, v2_record) = self.load_v2_identity_without_activation()?;

        if v2_identity.statement() != marker.v2_statement() {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        marker
            .proof()
            .verify(marker.v1_statement(), marker.v2_statement())
            .map_err(|_| SecureStoreError::InvalidActiveIdentityMarker)?;

        if digest_v2_record(&v2_record) != *marker.v2_record_digest() {
            return Err(SecureStoreError::MigrationIdentityMismatch);
        }

        Ok(v2_identity)
    }

    fn random_temporary_name(prefix: &str) -> Result<String, SecureStoreError> {
        let mut random = [0u8; 16];

        if let Err(error) = getrandom::fill(&mut random) {
            random.zeroize();
            return Err(SecureStoreError::Io(std::io::Error::other(
                error.to_string(),
            )));
        }

        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        random.zeroize();

        Ok(format!(".{prefix}.tmp-{suffix}"))
    }

    fn remove_journal(&self) -> Result<(), SecureStoreError> {
        self.remove_journal_with_directory_sync(|directory| fsync(directory))
    }

    fn remove_journal_with_directory_sync(
        &self,
        sync_directory: impl FnOnce(&File) -> Result<(), rustix::io::Errno>,
    ) -> Result<(), SecureStoreError> {
        unlinkat(
            self.directory.as_fd(),
            JOURNAL_FILE,
            rustix::fs::AtFlags::empty(),
        )?;

        sync_directory(&self.directory).map_err(|error| {
            SecureStoreError::RemovalDurabilityUnconfirmed(std::io::Error::from(error))
        })?;

        Ok(())
    }

    /// Validate the active V2 identity and its retained migration journal
    /// before durably removing the journal.
    fn cleanup_active_v2_migration_journal(
        &self,
        mapping: &CountryMapping,
    ) -> Result<(), SecureStoreError> {
        self.validate_migration_journal_against_active_v2(mapping)?;
        self.remove_migration_journal()
    }

    /// Remove the V1-to-V2 migration journal after validating the artifact.
    ///
    /// The journal contains sensitive migration material. Validate the
    /// opened file before unlinking it, then durably publish the removal.
    fn remove_migration_journal(&self) -> Result<(), SecureStoreError> {
        let fd = match openat(
            self.directory.as_fd(),
            MIGRATION_JOURNAL_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(error) => return Err(SecureStoreError::from(error)),
        };

        let file = File::from(fd);
        Self::validate_file(&file)?;
        drop(file);

        unlinkat(
            self.directory.as_fd(),
            MIGRATION_JOURNAL_FILE,
            rustix::fs::AtFlags::empty(),
        )?;

        fsync(&self.directory).map_err(|error| {
            SecureStoreError::RemovalDurabilityUnconfirmed(std::io::Error::from(error))
        })?;

        Ok(())
    }

    fn replace_identity_record(&self, plaintext: &[u8]) -> Result<(), SecureStoreError> {
        let key = self.load_storage_key()?;
        let envelope = encrypt_storage(&key, StoragePurpose::Identity, plaintext)
            .map_err(SecureStoreError::EncryptedStorage)?;

        let temporary_name = Self::random_temporary_name("identity-replace")?;
        self.write_temporary_to(
            &temporary_name,
            IDENTITY_FILE,
            RenameFlags::empty(),
            &envelope,
        )
    }

    fn recover_pending_transition(&self, mapping: &CountryMapping) -> Result<(), SecureStoreError> {
        let journal_bytes = match self.read_journal() {
            Ok(bytes) => bytes,
            Err(SecureStoreError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        let journal = decode_journal(&journal_bytes, mapping)?;

        // A missing, corrupt, or unrelated current identity is a hard failure.
        // Do not remove the journal or generate another identity.
        let current = self.load_identity_without_recovery(mapping)?;

        let current_statement = current.statement().to_bytes();
        let previous_statement = journal.previous_statement.to_bytes();
        let new_statement = journal.new_identity.statement().to_bytes();

        if current_statement == previous_statement {
            let new_record = journal.new_identity.to_record_bytes();
            self.replace_identity_record(&new_record)?;
        } else if current_statement != new_statement {
            return Err(SecureStoreError::IdentityMismatch);
        }

        // If the new identity was already published, this only cleans up.
        // If it was not published, replacement above completed it first.
        self.remove_journal()
    }

    /// Loads the identity selected by the durable active-identity state.
    ///
    /// Pending V1 transitions and V1-to-V2 migrations are recovered before
    /// returning. Once V2 is active, this method never falls back to V1.
    pub fn load_active(
        &self,
        mapping: &CountryMapping,
    ) -> Result<ActiveIdentity, SecureStoreError> {
        match self.identity_artifact_configuration()? {
            IdentityArtifactConfiguration::Empty => Err(SecureStoreError::Io(
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "identity record not found",
                ),
            )),

            IdentityArtifactConfiguration::V1Active => self
                .load_identity_without_recovery(mapping)
                .map(ActiveIdentity::V1),

            IdentityArtifactConfiguration::V1TransitionPending => {
                self.recover_pending_transition(mapping)?;

                self.load_identity_without_recovery(mapping)
                    .map(ActiveIdentity::V1)
            }

            IdentityArtifactConfiguration::MigrationPending => self
                .recover_pending_migration(mapping)
                .map(ActiveIdentity::V2),

            IdentityArtifactConfiguration::V2Active => self
                .validate_active_v2_identity(mapping)
                .map(ActiveIdentity::V2),

            IdentityArtifactConfiguration::V2ActiveCleanupPending => {
                self.cleanup_active_v2_migration_journal(mapping)?;

                self.validate_active_v2_identity(mapping)
                    .map(ActiveIdentity::V2)
            }
        }
    }

    /// Migrate the active V1 identity to V2 using a durable recovery journal.
    ///
    /// Repeated calls resume interrupted migrations or validate an active V2
    /// identity. Recovery never regenerates an existing V2 identity.
    pub fn migrate_to_v2(
        &self,
        mapping: &CountryMapping,
        issued_at_unix_ms: u64,
    ) -> Result<(), SecureStoreError> {
        match self.identity_artifact_configuration()? {
            IdentityArtifactConfiguration::Empty => {
                return Err(SecureStoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "identity record not found",
                )));
            }
            IdentityArtifactConfiguration::V1TransitionPending => {
                self.recover_pending_transition(mapping)?;
            }
            IdentityArtifactConfiguration::MigrationPending => {
                self.recover_pending_migration(mapping)?;
                return Ok(());
            }
            IdentityArtifactConfiguration::V2Active => {
                self.validate_active_v2_identity(mapping)?;
                return Ok(());
            }
            IdentityArtifactConfiguration::V2ActiveCleanupPending => {
                self.cleanup_active_v2_migration_journal(mapping)?;
                self.validate_active_v2_identity(mapping)?;
                return Ok(());
            }
            IdentityArtifactConfiguration::V1Active => {}
        }

        let v1_identity = self.load_identity_without_recovery(mapping)?;
        let v1_statement = v1_identity.statement().clone();
        let migration = v1_identity
            .migrate_to_v2(issued_at_unix_ms)
            .map_err(SecureStoreError::IdentityMigration)?;
        let (v2_identity, proof) = migration.into_parts();
        let v2_record = v2_identity.to_record_bytes();

        let journal = MigrationJournal::encode(
            &v1_statement,
            v2_identity.statement(),
            &proof,
            &v2_record,
        )
        .map_err(|_| SecureStoreError::InvalidMigrationJournal)?;

        self.publish_encrypted_artifact(
            MIGRATION_JOURNAL_FILE,
            StoragePurpose::IdentityMigrationJournal,
            &journal,
        )?;

        self.recover_pending_migration(mapping)?;
        Ok(())
    }

    /// Loads the existing V1 identity, completing a validated pending
    /// transition before returning it. Missing and corrupt records are never
    /// regenerated. This method refuses to bypass an active V2 identity.
    pub fn load(&self, mapping: &CountryMapping) -> Result<PersistentIdentity, SecureStoreError> {
        match self.identity_artifact_configuration()? {
            IdentityArtifactConfiguration::Empty | IdentityArtifactConfiguration::V1Active => {}
            IdentityArtifactConfiguration::V1TransitionPending => {
                self.recover_pending_transition(mapping)?;
            }
            IdentityArtifactConfiguration::MigrationPending => {
                return Err(SecureStoreError::PendingMigration);
            }
            IdentityArtifactConfiguration::V2Active
            | IdentityArtifactConfiguration::V2ActiveCleanupPending => {
                return Err(SecureStoreError::V2IdentityActive);
            }
        }

        self.load_identity_without_recovery(mapping)
    }

    /// Replace the stored identity using a prepared, signed transition.
    ///
    /// The journal is durably published before the identity record is replaced.
    /// If replacement or cleanup is interrupted, a later load can recover it.
    pub fn transition_identity(
        &self,
        current: &PersistentIdentity,
        prepared: &PreparedIdentityTransition,
        mapping: &CountryMapping,
    ) -> Result<(), SecureStoreError> {
        match self.identity_artifact_configuration()? {
            IdentityArtifactConfiguration::Empty | IdentityArtifactConfiguration::V1Active => {}
            IdentityArtifactConfiguration::V1TransitionPending => {
                return Err(SecureStoreError::PendingTransition);
            }
            IdentityArtifactConfiguration::MigrationPending => {
                return Err(SecureStoreError::PendingMigration);
            }
            IdentityArtifactConfiguration::V2Active
            | IdentityArtifactConfiguration::V2ActiveCleanupPending => {
                return Err(SecureStoreError::V2IdentityActive);
            }
        }

        self.ensure_no_pending_journal()?;

        let stored_current = self.load_identity_without_recovery(mapping)?;

        if stored_current.statement().to_bytes() != current.statement().to_bytes() {
            return Err(SecureStoreError::IdentityMismatch);
        }

        let new_identity = stored_current
            .materialize_transition(prepared)
            .map_err(|_| SecureStoreError::InvalidTransition)?;

        let journal_bytes = encode_journal(
            stored_current.statement(),
            &new_identity,
            prepared.transition(),
        )?;

        let storage_key = self.load_storage_key()?;
        let encrypted_journal = encrypt_storage(
            &storage_key,
            StoragePurpose::TransitionJournal,
            &journal_bytes,
        )
        .map_err(SecureStoreError::EncryptedStorage)?;

        let journal_temp = Self::random_temporary_name("identity-journal")?;

        self.write_temporary_to(
            &journal_temp,
            JOURNAL_FILE,
            RenameFlags::NOREPLACE,
            &encrypted_journal,
        )
        .map_err(|error| match error {
            SecureStoreError::Io(ref io_error)
                if io_error.kind() == std::io::ErrorKind::AlreadyExists =>
            {
                SecureStoreError::PendingTransition
            }
            other => other,
        })?;

        let new_record = new_identity.to_record_bytes();
        self.replace_identity_record(&new_record)?;

        self.remove_journal()
    }

    /// Create the first identity atomically. This operation never overwrites
    /// an existing identity record.
    pub fn create_new(&self, identity: &PersistentIdentity) -> Result<(), SecureStoreError> {
        match self.identity_artifact_configuration()? {
            IdentityArtifactConfiguration::Empty => {}
            IdentityArtifactConfiguration::V1Active => {
                return Err(SecureStoreError::AlreadyExists);
            }
            IdentityArtifactConfiguration::V1TransitionPending => {
                return Err(SecureStoreError::PendingTransition);
            }
            IdentityArtifactConfiguration::MigrationPending => {
                return Err(SecureStoreError::PendingMigration);
            }
            IdentityArtifactConfiguration::V2Active
            | IdentityArtifactConfiguration::V2ActiveCleanupPending => {
                return Err(SecureStoreError::V2IdentityActive);
            }
        }

        self.ensure_no_pending_journal()?;
        self.ensure_identity_absent()?;

        // Only explicit first-time creation may initialize a missing key.
        // Existing orphan keys are reused; existing keys are never replaced.
        let storage_key = self.load_or_create_storage_key()?;

        let plaintext = identity.to_record_bytes();
        let envelope = encrypt_storage(&storage_key, StoragePurpose::Identity, &plaintext)
            .map_err(SecureStoreError::EncryptedStorage)?;

        let temporary_name = Self::random_temporary_name("identity")?;
        self.write_temporary_and_publish(&temporary_name, &envelope)
    }

    fn write_temporary_and_publish(
        &self,
        temporary_name: &str,
        bytes: &[u8],
    ) -> Result<(), SecureStoreError> {
        self.write_temporary_to(temporary_name, IDENTITY_FILE, RenameFlags::NOREPLACE, bytes)
            .map_err(|error| match error {
                SecureStoreError::Io(ref io_error)
                    if io_error.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    SecureStoreError::AlreadyExists
                }
                other => other,
            })
    }

    fn write_temporary_to(
        &self,
        temporary_name: &str,
        target_name: &str,
        rename_flags: RenameFlags,
        bytes: &[u8],
    ) -> Result<(), SecureStoreError> {
        self.write_temporary_to_with_directory_sync(
            temporary_name,
            target_name,
            rename_flags,
            bytes,
            |directory| fsync(directory),
        )
    }

    fn write_temporary_to_with_directory_sync(
        &self,
        temporary_name: &str,
        target_name: &str,
        rename_flags: RenameFlags,
        bytes: &[u8],
        sync_directory: impl FnOnce(&File) -> Result<(), rustix::io::Errno>,
    ) -> Result<(), SecureStoreError> {
        let fd: OwnedFd = openat(
            self.directory.as_fd(),
            temporary_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(FILE_MODE),
        )?;

        let file = File::from(fd);

        let write_result = (|| -> Result<(), SecureStoreError> {
            Self::validate_file(&file)?;

            let mut writer = &file;
            writer.write_all(bytes)?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(error) = write_result {
            let _ = unlinkat(
                self.directory.as_fd(),
                temporary_name,
                rustix::fs::AtFlags::empty(),
            );
            return Err(error);
        }

        if let Err(error) = renameat_with(
            self.directory.as_fd(),
            temporary_name,
            self.directory.as_fd(),
            target_name,
            rename_flags,
        ) {
            let _ = unlinkat(
                self.directory.as_fd(),
                temporary_name,
                rustix::fs::AtFlags::empty(),
            );
            return Err(SecureStoreError::from(error));
        }

        // Rename has succeeded. Do not remove the published target if the
        // following directory synchronization fails.
        sync_directory(&self.directory).map_err(|error| {
            SecureStoreError::PublishedDurabilityUnconfirmed(std::io::Error::from(error))
        })?;

        Ok(())
    }
}

struct DecodedJournal {
    previous_statement: IdentityStatement,
    new_identity: PersistentIdentity,
}

fn encode_journal(
    previous_statement: &IdentityStatement,
    new_identity: &PersistentIdentity,
    transition: &IdentityTransition,
) -> Result<Zeroizing<Vec<u8>>, SecureStoreError> {
    let previous_bytes = previous_statement.to_bytes();
    let new_record = new_identity.to_record_bytes();
    let transition_bytes = transition.to_bytes();

    if previous_bytes.len() != IDENTITY_STATEMENT_LENGTH
        || new_record.len() != PERSISTENT_IDENTITY_RECORD_LENGTH
        || transition_bytes.len() != IDENTITY_TRANSITION_LENGTH
    {
        return Err(SecureStoreError::InvalidJournal);
    }

    let previous_len =
        u32::try_from(previous_bytes.len()).map_err(|_| SecureStoreError::InvalidJournal)?;
    let record_len =
        u32::try_from(new_record.len()).map_err(|_| SecureStoreError::InvalidJournal)?;
    let transition_len =
        u32::try_from(transition_bytes.len()).map_err(|_| SecureStoreError::InvalidJournal)?;

    let payload_len = previous_bytes
        .len()
        .checked_add(new_record.len())
        .and_then(|length| length.checked_add(transition_bytes.len()))
        .ok_or(SecureStoreError::InvalidJournal)?;

    let total_len = JOURNAL_HEADER_LENGTH
        .checked_add(payload_len)
        .and_then(|length| length.checked_add(JOURNAL_CHECKSUM_LENGTH))
        .ok_or(SecureStoreError::InvalidJournal)?;

    let mut output = Zeroizing::new(Vec::with_capacity(total_len));

    output.extend_from_slice(JOURNAL_MAGIC);
    output.extend_from_slice(&JOURNAL_VERSION.to_be_bytes());
    output.extend_from_slice(&previous_len.to_be_bytes());
    output.extend_from_slice(&record_len.to_be_bytes());
    output.extend_from_slice(&transition_len.to_be_bytes());

    output.extend_from_slice(&previous_bytes);
    output.extend_from_slice(new_record.as_slice());
    output.extend_from_slice(&transition_bytes);

    let checksum: [u8; JOURNAL_CHECKSUM_LENGTH] = Sha256::digest(&output[..]).into();
    output.extend_from_slice(&checksum);

    if output.len() != total_len {
        return Err(SecureStoreError::InvalidJournal);
    }

    Ok(output)
}

fn decode_journal(
    bytes: &[u8],
    mapping: &CountryMapping,
) -> Result<DecodedJournal, SecureStoreError> {
    if bytes.len() < JOURNAL_HEADER_LENGTH + JOURNAL_CHECKSUM_LENGTH || &bytes[..8] != JOURNAL_MAGIC
    {
        return Err(SecureStoreError::InvalidJournal);
    }

    let version = u32::from_be_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| SecureStoreError::InvalidJournal)?,
    );
    if version != JOURNAL_VERSION {
        return Err(SecureStoreError::InvalidJournal);
    }

    let previous_len = u32::from_be_bytes(
        bytes[12..16]
            .try_into()
            .map_err(|_| SecureStoreError::InvalidJournal)?,
    ) as usize;

    let record_len = u32::from_be_bytes(
        bytes[16..20]
            .try_into()
            .map_err(|_| SecureStoreError::InvalidJournal)?,
    ) as usize;

    let transition_len = u32::from_be_bytes(
        bytes[20..24]
            .try_into()
            .map_err(|_| SecureStoreError::InvalidJournal)?,
    ) as usize;

    if previous_len != IDENTITY_STATEMENT_LENGTH
        || record_len != PERSISTENT_IDENTITY_RECORD_LENGTH
        || transition_len != IDENTITY_TRANSITION_LENGTH
    {
        return Err(SecureStoreError::InvalidJournal);
    }

    let payload_end = JOURNAL_HEADER_LENGTH
        .checked_add(previous_len)
        .and_then(|length| length.checked_add(record_len))
        .and_then(|length| length.checked_add(transition_len))
        .ok_or(SecureStoreError::InvalidJournal)?;

    let expected_len = payload_end
        .checked_add(JOURNAL_CHECKSUM_LENGTH)
        .ok_or(SecureStoreError::InvalidJournal)?;

    if bytes.len() != expected_len {
        return Err(SecureStoreError::InvalidJournal);
    }

    let expected_checksum: [u8; JOURNAL_CHECKSUM_LENGTH] =
        Sha256::digest(&bytes[..payload_end]).into();

    if bytes[payload_end..] != expected_checksum {
        return Err(SecureStoreError::InvalidJournal);
    }

    let previous_start = JOURNAL_HEADER_LENGTH;
    let previous_end = previous_start + previous_len;
    let record_end = previous_end + record_len;
    let transition_end = record_end + transition_len;

    let previous_statement =
        IdentityStatement::from_bytes(&bytes[previous_start..previous_end], mapping)
            .map_err(|_| SecureStoreError::InvalidJournal)?;

    let new_identity =
        PersistentIdentity::from_record_bytes(&bytes[previous_end..record_end], mapping)
            .map_err(|_| SecureStoreError::InvalidJournal)?;

    let transition = IdentityTransition::from_bytes(&bytes[record_end..transition_end], mapping)
        .map_err(|_| SecureStoreError::InvalidJournal)?;

    transition
        .verify(&previous_statement, new_identity.statement())
        .map_err(|_| SecureStoreError::InvalidTransition)?;

    Ok(DecodedJournal {
        previous_statement,
        new_identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::{Continent, CountryCode};
    use std::fs;
    use std::io::{Seek, SeekFrom};
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Clone, Copy)]
    enum ScriptedLoad {
        Missing,
        Locked,
    }

    #[derive(Clone, Copy)]
    enum ScriptedCreate {
        Locked,
        AlreadyExistsRace,
    }

    struct ScriptedKeyProvider {
        key: std::sync::Mutex<Option<[u8; STORAGE_KEY_LENGTH]>>,
        load_behavior: ScriptedLoad,
        create_behavior: ScriptedCreate,
        load_calls: std::sync::atomic::AtomicUsize,
        create_calls: std::sync::atomic::AtomicUsize,
    }

    impl ScriptedKeyProvider {
        fn new(load_behavior: ScriptedLoad, create_behavior: ScriptedCreate) -> Self {
            Self {
                key: std::sync::Mutex::new(None),
                load_behavior,
                create_behavior,
                load_calls: std::sync::atomic::AtomicUsize::new(0),
                create_calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl StorageKeyProvider for ScriptedKeyProvider {
        fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.load_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

            let guard = self.key.lock().map_err(|_| {
                StorageKeyProviderError::Backend("scripted key mutex poisoned".into())
            })?;

            if let Some(key) = guard.as_ref() {
                return Ok(Zeroizing::new(*key));
            }

            match self.load_behavior {
                ScriptedLoad::Missing => Err(StorageKeyProviderError::NotFound),
                ScriptedLoad::Locked => Err(StorageKeyProviderError::Locked),
            }
        }

        fn create_key(
            &self,
        ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.create_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);

            match self.create_behavior {
                ScriptedCreate::Locked => Err(StorageKeyProviderError::Locked),
                ScriptedCreate::AlreadyExistsRace => {
                    let mut candidate = [0u8; STORAGE_KEY_LENGTH];
                    if getrandom::fill(&mut candidate).is_err() {
                        candidate.zeroize();
                        return Err(StorageKeyProviderError::Backend(
                            "scripted key generation failed".into(),
                        ));
                    }

                    let mut guard = match self.key.lock() {
                        Ok(guard) => guard,
                        Err(_) => {
                            candidate.zeroize();
                            return Err(StorageKeyProviderError::Backend(
                                "scripted key mutex poisoned".into(),
                            ));
                        }
                    };

                    if guard.is_some() {
                        candidate.zeroize();
                        return Err(StorageKeyProviderError::AlreadyExists);
                    }

                    *guard = Some(candidate);
                    candidate.zeroize();

                    Err(StorageKeyProviderError::AlreadyExists)
                }
            }
        }
    }

    impl Drop for ScriptedKeyProvider {
        fn drop(&mut self) {
            if let Ok(guard) = self.key.get_mut() {
                if let Some(key) = guard.as_mut() {
                    key.zeroize();
                }
            }
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("test randomness");

            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            random.zeroize();

            let path = std::env::temp_dir().join(format!("byngonet-security-test-{suffix}"));

            fs::create_dir(&path).expect("create test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("set test directory permissions");

            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture() -> (CountryMapping, PersistentIdentity) {
        let mapping = CountryMapping::embedded().expect("embedded mapping");
        let country = CountryCode::parse("KE").expect("country code");

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_millis() as u64;

        let identity =
            PersistentIdentity::generate(Continent::Africa, Some(country), &mapping, timestamp)
                .expect("generate identity");

        (mapping, identity)
    }

    fn install_test_migration_journal(store: &SecureIdentityStore, mapping: &CountryMapping) {
        let v1_identity = store
            .load_identity_without_recovery(mapping)
            .expect("load V1 identity for migration fixture");
        let v1_statement = v1_identity.statement().clone();

        let migration = v1_identity
            .migrate_to_v2(1_800_000_700_000)
            .expect("prepare V2 migration fixture");
        let v2_record = migration.identity().to_record_bytes();

        let journal_bytes = MigrationJournal::encode(
            &v1_statement,
            migration.identity().statement(),
            migration.proof(),
            &v2_record,
        )
        .expect("encode migration journal fixture");

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                &journal_bytes,
            )
            .expect("publish migration journal fixture");
    }

    fn install_test_active_v2_identity(
        store: &SecureIdentityStore,
        mapping: &CountryMapping,
        leave_journal: bool,
    ) {
        let v1_identity = store
            .load_identity_without_recovery(mapping)
            .expect("load V1 identity for active V2 fixture");
        let v1_statement = v1_identity.statement().clone();

        let migration = v1_identity
            .migrate_to_v2(1_800_000_700_000)
            .expect("prepare active V2 fixture");

        let v2_record = migration.identity().to_record_bytes();

        let journal_bytes = MigrationJournal::encode(
            &v1_statement,
            migration.identity().statement(),
            migration.proof(),
            &v2_record,
        )
        .expect("encode active V2 migration journal");

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                &journal_bytes,
            )
            .expect("publish active V2 migration journal");

        store
            .publish_encrypted_artifact(
                IDENTITY_V2_FILE,
                StoragePurpose::IdentityV2,
                &v2_record,
            )
            .expect("publish active V2 identity record");

        let (reloaded_v2, reloaded_record) = store
            .load_v2_identity_without_activation()
            .expect("reload active V2 identity record");
        assert_eq!(
            reloaded_v2.statement(),
            migration.identity().statement(),
            "reloaded V2 statement must match migration"
        );

        let marker_bytes = ActiveIdentityMarker::encode(
            &v1_statement,
            migration.identity().statement(),
            migration.proof(),
            digest_v2_record(&reloaded_record),
        )
        .expect("encode active V2 marker");

        store
            .publish_encrypted_artifact(
                ACTIVE_IDENTITY_FILE,
                StoragePurpose::ActiveIdentityMarker,
                &marker_bytes,
            )
            .expect("publish active V2 marker");

        if !leave_journal {
            store
                .cleanup_active_v2_migration_journal(mapping)
                .expect("validate and remove completed migration journal");
        }

        store
            .validate_active_v2_identity(mapping)
            .expect("validate complete active V2 identity");

        let expected_configuration = if leave_journal {
            IdentityArtifactConfiguration::V2ActiveCleanupPending
        } else {
            IdentityArtifactConfiguration::V2Active
        };

        assert_eq!(
            store.identity_artifact_configuration().unwrap(),
            expected_configuration
        );
    }

    #[test]
    fn load_active_recovers_after_migration_journal_directory_sync_failure() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .expect("open store");
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).expect("create V1 identity");

        let v1_statement = v1_identity.statement().clone();
        let migration = v1_identity
            .migrate_to_v2(1_800_000_700_000)
            .expect("prepare V2 migration");
        let expected_v2_statement = migration.identity().statement().clone();
        let v2_record = migration.identity().to_record_bytes();

        let journal_bytes = MigrationJournal::encode(
            &v1_statement,
            migration.identity().statement(),
            migration.proof(),
            &v2_record,
        )
        .expect("encode migration journal");

        let publication = store.publish_encrypted_artifact_with_directory_sync(
            MIGRATION_JOURNAL_FILE,
            StoragePurpose::IdentityMigrationJournal,
            &journal_bytes,
            |_| Err(rustix::io::Errno::IO),
        );

        assert!(
            matches!(
                publication,
                Err(SecureStoreError::PublishedDurabilityUnconfirmed(_))
            ),
            "publication should report uncertain directory durability"
        );

        assert!(
            store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "renamed migration journal must remain available for recovery"
        );

        assert_eq!(
            store.identity_artifact_configuration().unwrap(),
            IdentityArtifactConfiguration::MigrationPending
        );

        let recovered = store
            .load_active(&mapping)
            .expect("load_active must recover the published migration journal");

        let ActiveIdentity::V2(recovered) = recovered else {
            panic!("recovery must activate the journal-authorized V2 identity");
        };

        assert_eq!(
            recovered.statement(),
            &expected_v2_statement,
            "recovery must use the exact V2 identity authorized by the journal"
        );

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("original V1 identity must remain preserved");

        assert_eq!(
            stored_v1.statement(),
            &v1_statement,
            "migration recovery must preserve V1 historical identity"
        );

        assert!(
            !store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "successful recovery must clean up the migration journal"
        );

        assert_eq!(
            store.identity_artifact_configuration().unwrap(),
            IdentityArtifactConfiguration::V2Active
        );

        store
            .validate_active_v2_identity(&mapping)
            .expect("recovered V2 identity must validate");
    }

    #[test]
    fn pending_migration_recovers_from_journal_only() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        let journal = store
            .load_validated_migration_journal(&mapping)
            .expect("load migration journal");

        let recovered = store
            .recover_pending_migration(&mapping)
            .expect("journal-only migration must recover");

        assert_eq!(
            recovered.statement(),
            journal.v2_statement(),
            "recovered identity must match the journal's V2 statement"
        );

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("V1 historical identity must remain readable");

        assert_eq!(
            stored_v1.statement(),
            v1_identity.statement(),
            "recovery must preserve the original V1 identity"
        );

        assert!(
            !store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "successful recovery must remove the migration journal"
        );

        assert!(
            store.artifact_exists(ACTIVE_IDENTITY_FILE).unwrap(),
            "successful recovery must publish the active marker"
        );

        store
            .validate_active_v2_identity(&mapping)
            .expect("recovered active V2 identity must validate");

        assert_eq!(
            store.identity_artifact_configuration().unwrap(),
            IdentityArtifactConfiguration::V2Active
        );
    }

    #[test]
    fn pending_migration_reuses_existing_v2_record() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        let journal = store
            .load_validated_migration_journal(&mapping)
            .expect("load migration journal");

        let expected_record = journal.v2_record().to_vec();

        store
            .publish_encrypted_artifact(
                IDENTITY_V2_FILE,
                StoragePurpose::IdentityV2,
                &expected_record,
            )
            .expect("publish journal-authorized V2 record");

        let recovered = store
            .recover_pending_migration(&mapping)
            .expect("migration with existing V2 record must recover");

        let (_, recovered_record) = store
            .load_v2_identity_without_activation()
            .expect("reload recovered V2 record");

        assert_eq!(
            recovered_record.as_slice(),
            expected_record.as_slice(),
            "recovery must preserve the exact journal-authorized V2 record"
        );

        assert_eq!(
            recovered.statement(),
            journal.v2_statement(),
            "recovered identity must match the journal statement"
        );

        assert!(
            !store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "successful recovery must remove the journal"
        );

        store
            .validate_active_v2_identity(&mapping)
            .expect("recovered active V2 identity must validate");
    }

    #[test]
    fn pending_migration_rejects_mismatched_existing_v2_record() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        let journal = store
            .load_validated_migration_journal(&mapping)
            .expect("load migration journal");

        let authorized_record = journal.v2_record().to_vec();

        let migration_source = store
            .load_identity_without_recovery(&mapping)
            .expect("load original V1 identity for alternate migration");

        let different_migration = migration_source
            .migrate_to_v2(1_800_000_700_001)
            .expect("prepare a different valid V2 identity");

        let different_record = different_migration.identity().to_record_bytes();

        assert_ne!(
            authorized_record.as_slice(),
            different_record.as_slice(),
            "test records must differ"
        );

        store
            .publish_encrypted_artifact(
                IDENTITY_V2_FILE,
                StoragePurpose::IdentityV2,
                &different_record,
            )
            .expect("publish mismatched V2 record");

        assert!(matches!(
            store.recover_pending_migration(&mapping),
            Err(SecureStoreError::MigrationIdentityMismatch)
        ));

        let (_, stored_record) = store
            .load_v2_identity_without_activation()
            .expect("mismatched V2 record must remain untouched");

        assert_eq!(
            stored_record.as_slice(),
            different_record.as_slice(),
            "recovery must not overwrite a mismatched V2 record"
        );

        assert!(
            store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "failed recovery must preserve the migration journal"
        );

        assert!(
            !store.artifact_exists(ACTIVE_IDENTITY_FILE).unwrap(),
            "failed recovery must not publish an active marker"
        );

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("V1 identity must remain readable");

        assert_eq!(
            stored_v1.statement(),
            v1_identity.statement(),
            "failed recovery must preserve V1"
        );
    }

    #[test]
    fn migration_journal_matches_active_v2_identity() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, true);

        store
            .validate_migration_journal_against_active_v2(&mapping)
            .expect("matching migration journal must validate");
    }

    #[test]
    fn migration_journal_mismatch_with_active_v2_identity_is_rejected() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();
        let (mapping, v1_identity) = fixture();

        store.create_new(&v1_identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, true);

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("load stored V1 identity");

        let stored_v1_statement = stored_v1.statement().clone();

        let different_migration = stored_v1
            .migrate_to_v2(1_800_000_800_000)
            .expect("prepare a different valid V2 migration");

        let different_record = different_migration.identity().to_record_bytes();
        let different_journal = MigrationJournal::encode(
            &stored_v1_statement,
            different_migration.identity().statement(),
            different_migration.proof(),
            &different_record,
        )
        .expect("encode different valid migration journal");

        store
            .remove_migration_journal()
            .expect("remove original test journal");

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                &different_journal,
            )
            .expect("publish different valid migration journal");

        assert!(matches!(
            store.validate_migration_journal_against_active_v2(&mapping),
            Err(SecureStoreError::MigrationIdentityMismatch)
        ));
    }

    #[test]
    fn artifact_exists_distinguishes_missing_and_safe_files() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        assert!(!store.artifact_exists("probe.record").unwrap());

        let artifact = directory.path().join("probe.record");
        fs::write(&artifact, b"test artifact").unwrap();
        fs::set_permissions(&artifact, fs::Permissions::from_mode(FILE_MODE as u32)).unwrap();

        assert!(store.artifact_exists("probe.record").unwrap());
    }

    #[test]
    fn artifact_exists_rejects_symlinks() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        let target = directory.path().join("target");
        fs::write(&target, b"target").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(FILE_MODE as u32)).unwrap();

        symlink(&target, directory.path().join("linked.record")).unwrap();

        assert!(store.artifact_exists("linked.record").is_err());
    }

    #[test]
    fn identity_artifact_state_exhaustively_checks_all_combinations() {
        for mask in 0u8..32 {
            let state = IdentityArtifactState {
                v1_identity: mask & 0b00001 != 0,
                v1_transition: mask & 0b00010 != 0,
                v2_identity: mask & 0b00100 != 0,
                migration_journal: mask & 0b01000 != 0,
                active_marker: mask & 0b10000 != 0,
            };

            let expected = match mask {
                0b00000 => Some(IdentityArtifactConfiguration::Empty),
                0b00001 => Some(IdentityArtifactConfiguration::V1Active),
                0b00011 => Some(IdentityArtifactConfiguration::V1TransitionPending),
                0b01001 | 0b01101 => Some(IdentityArtifactConfiguration::MigrationPending),
                0b10101 => Some(IdentityArtifactConfiguration::V2Active),
                0b11101 => Some(IdentityArtifactConfiguration::V2ActiveCleanupPending),
                _ => None,
            };

            assert_eq!(
                state.classify().ok(),
                expected,
                "unexpected classification for artifact mask {mask:05b}"
            );
        }
    }

    #[test]
    fn identity_artifact_state_classifies_supported_states() {
        let cases = [
            (
                IdentityArtifactState {
                    v1_identity: false,
                    v1_transition: false,
                    v2_identity: false,
                    migration_journal: false,
                    active_marker: false,
                },
                IdentityArtifactConfiguration::Empty,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: false,
                    v2_identity: false,
                    migration_journal: false,
                    active_marker: false,
                },
                IdentityArtifactConfiguration::V1Active,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: true,
                    v2_identity: false,
                    migration_journal: false,
                    active_marker: false,
                },
                IdentityArtifactConfiguration::V1TransitionPending,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: false,
                    v2_identity: false,
                    migration_journal: true,
                    active_marker: false,
                },
                IdentityArtifactConfiguration::MigrationPending,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: false,
                    v2_identity: true,
                    migration_journal: true,
                    active_marker: false,
                },
                IdentityArtifactConfiguration::MigrationPending,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: false,
                    v2_identity: true,
                    migration_journal: false,
                    active_marker: true,
                },
                IdentityArtifactConfiguration::V2Active,
            ),
            (
                IdentityArtifactState {
                    v1_identity: true,
                    v1_transition: false,
                    v2_identity: true,
                    migration_journal: true,
                    active_marker: true,
                },
                IdentityArtifactConfiguration::V2ActiveCleanupPending,
            ),
        ];

        for (state, expected) in cases {
            assert_eq!(state.classify().unwrap(), expected);
        }
    }

    #[test]
    fn identity_artifact_state_rejects_orphaned_v2_identity() {
        let state = IdentityArtifactState {
            v1_identity: true,
            v1_transition: false,
            v2_identity: true,
            migration_journal: false,
            active_marker: false,
        };

        assert!(matches!(
            state.classify(),
            Err(SecureStoreError::OrphanedV2Identity)
        ));
    }

    #[test]
    fn identity_artifact_state_rejects_active_marker_without_v2() {
        let state = IdentityArtifactState {
            v1_identity: true,
            v1_transition: false,
            v2_identity: false,
            migration_journal: false,
            active_marker: true,
        };

        assert!(matches!(
            state.classify(),
            Err(SecureStoreError::InvalidActiveIdentityMarker)
        ));
    }

    #[test]
    fn identity_artifact_state_rejects_conflicting_journals() {
        let state = IdentityArtifactState {
            v1_identity: true,
            v1_transition: true,
            v2_identity: false,
            migration_journal: true,
            active_marker: false,
        };

        assert!(matches!(
            state.classify(),
            Err(SecureStoreError::MigrationIdentityMismatch)
        ));
    }

    #[test]
    fn identity_artifact_inventory_reports_empty_store() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        assert_eq!(
            store.inspect_identity_artifacts().unwrap(),
            IdentityArtifactState {
                v1_identity: false,
                v1_transition: false,
                v2_identity: false,
                migration_journal: false,
                active_marker: false,
            }
        );
    }

    #[test]
    fn identity_artifact_inventory_reports_v1_only_store() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        let identity_path = directory.path().join(IDENTITY_FILE);
        fs::write(&identity_path, b"v1 identity placeholder").unwrap();
        fs::set_permissions(&identity_path, fs::Permissions::from_mode(FILE_MODE as u32)).unwrap();

        assert_eq!(
            store.inspect_identity_artifacts().unwrap(),
            IdentityArtifactState {
                v1_identity: true,
                v1_transition: false,
                v2_identity: false,
                migration_journal: false,
                active_marker: false,
            }
        );
    }

    #[test]
    fn identity_artifact_inventory_reports_all_five_artifacts() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        for file_name in [
            IDENTITY_FILE,
            JOURNAL_FILE,
            IDENTITY_V2_FILE,
            MIGRATION_JOURNAL_FILE,
            ACTIVE_IDENTITY_FILE,
        ] {
            let artifact_path = directory.path().join(file_name);
            fs::write(&artifact_path, b"test artifact").unwrap();
            fs::set_permissions(&artifact_path, fs::Permissions::from_mode(FILE_MODE as u32))
                .unwrap();
        }

        assert_eq!(
            store.inspect_identity_artifacts().unwrap(),
            IdentityArtifactState {
                v1_identity: true,
                v1_transition: true,
                v2_identity: true,
                migration_journal: true,
                active_marker: true,
            }
        );
    }

    #[test]
    fn reports_published_target_when_directory_sync_fails() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .expect("open store");

        let temporary_name = SecureIdentityStore::random_temporary_name("test-publish").unwrap();
        let target_name = "published-test-record";

        let result = store.write_temporary_to_with_directory_sync(
            &temporary_name,
            target_name,
            RenameFlags::NOREPLACE,
            b"published contents",
            |_| Err(rustix::io::Errno::IO),
        );

        assert!(matches!(
            result,
            Err(SecureStoreError::PublishedDurabilityUnconfirmed(_))
        ));

        assert_eq!(
            fs::read(directory.path().join(target_name)).unwrap(),
            b"published contents"
        );
        assert!(
            !directory.path().join(&temporary_name).exists(),
            "temporary name should have been consumed by rename"
        );
    }

    #[test]
    fn reports_removed_journal_when_directory_sync_fails() {
        let directory = TestDirectory::new();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .expect("open store");

        let journal_path = directory.path().join(JOURNAL_FILE);
        fs::write(&journal_path, b"journal contents").unwrap();
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(FILE_MODE)).unwrap();

        let result = store.remove_journal_with_directory_sync(|_| Err(rustix::io::Errno::IO));

        assert!(matches!(
            result,
            Err(SecureStoreError::RemovalDurabilityUnconfirmed(_))
        ));
        assert!(
            !journal_path.exists(),
            "journal unlink should have happened before directory sync"
        );
    }

    #[test]
    fn storage_key_load_failure_never_attempts_key_creation() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();

        let provider = Arc::new(ScriptedKeyProvider::new(
            ScriptedLoad::Locked,
            ScriptedCreate::Locked,
        ));

        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();
        let result = store.create_new(&identity);

        assert!(matches!(
            result,
            Err(SecureStoreError::StorageKeyProvider(
                StorageKeyProviderError::Locked
            ))
        ));

        assert_eq!(
            provider
                .load_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            provider
                .create_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(!directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn storage_key_creation_failure_does_not_publish_identity() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();

        let provider = Arc::new(ScriptedKeyProvider::new(
            ScriptedLoad::Missing,
            ScriptedCreate::Locked,
        ));

        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();
        let result = store.create_new(&identity);

        assert!(matches!(
            result,
            Err(SecureStoreError::StorageKeyProvider(
                StorageKeyProviderError::Locked
            ))
        ));

        assert_eq!(
            provider
                .load_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            provider
                .create_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(!directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn storage_key_creation_race_reloads_existing_key() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();

        let provider = Arc::new(ScriptedKeyProvider::new(
            ScriptedLoad::Missing,
            ScriptedCreate::AlreadyExistsRace,
        ));

        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        store.create_new(&identity).unwrap();

        assert_eq!(
            provider
                .load_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(
            provider
                .create_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let restored = store.load(&mapping).unwrap();
        assert_eq!(restored.statement(), identity.statement());
        assert!(directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn creates_and_reloads_identity() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let restored = store.load(&mapping).unwrap();

        assert_eq!(restored.node_id(), identity.node_id());
        assert_eq!(
            restored.key_pair().public_key(),
            identity.key_pair().public_key()
        );
        assert_eq!(restored.key_pair().key_id(), identity.key_pair().key_id());
        assert_eq!(restored.statement(), identity.statement());

        let metadata = fs::metadata(directory.path().join(IDENTITY_FILE)).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn load_active_empty_store_does_not_create_storage_key() {
        let directory = TestDirectory::new();
        let (mapping, _) = fixture();
        let provider = Arc::new(TestKeyProvider::default());
        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        let result = store.load_active(&mapping);

        assert!(matches!(
            result,
            Err(SecureStoreError::Io(ref error))
                if error.kind() == std::io::ErrorKind::NotFound
        ));
        assert!(provider.key.lock().unwrap().is_none());
        assert!(!directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn load_active_returns_v1_identity() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();

        let active = store.load_active(&mapping).unwrap();
        assert!(active.as_v2().is_none(), "V1 must not expose a V2 identity");

        match active {
            ActiveIdentity::V1(active) => {
                assert_eq!(active.statement(), identity.statement());
            }
            ActiveIdentity::V2(_) => panic!("V1-only store must return V1"),
        }
    }

    #[test]
    fn migrate_to_v2_activates_v2_and_preserves_v1_history() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let original_v1_statement = identity.statement().clone();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();

        store
            .migrate_to_v2(&mapping, 1_800_000_700_000)
            .expect("V1 to V2 migration must complete");

        match store.load_active(&mapping).unwrap() {
            ActiveIdentity::V2(active) => {
                assert!(active.statement().verify().is_ok());
            }
            ActiveIdentity::V1(_) => {
                panic!("successful migration must activate V2");
            }
        }

        let historical_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("historical V1 record must remain available");

        assert_eq!(historical_v1.statement(), &original_v1_statement);
        assert!(store.artifact_exists(ACTIVE_IDENTITY_FILE).unwrap());
        assert!(store.artifact_exists(IDENTITY_V2_FILE).unwrap());
        assert!(!store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap());

        store
            .validate_active_v2_identity(&mapping)
            .expect("activated V2 identity must validate");
    }

    #[test]
    fn migrate_to_v2_is_idempotent_after_activation() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();

        store
            .migrate_to_v2(&mapping, 1_800_000_700_000)
            .expect("initial migration must complete");

        let original_v2_record = store
            .read_encrypted_artifact(IDENTITY_V2_FILE, StoragePurpose::IdentityV2)
            .unwrap();
        let original_active_marker = store
            .read_encrypted_artifact(
                ACTIVE_IDENTITY_FILE,
                StoragePurpose::ActiveIdentityMarker,
            )
            .unwrap();

        store
            .migrate_to_v2(&mapping, 1_800_000_900_000)
            .expect("repeated migration must validate existing V2 identity");

        let repeated_v2_record = store
            .read_encrypted_artifact(IDENTITY_V2_FILE, StoragePurpose::IdentityV2)
            .unwrap();
        let repeated_active_marker = store
            .read_encrypted_artifact(
                ACTIVE_IDENTITY_FILE,
                StoragePurpose::ActiveIdentityMarker,
            )
            .unwrap();

        assert_eq!(repeated_v2_record.as_slice(), original_v2_record.as_slice());
        assert_eq!(
            repeated_active_marker.as_slice(),
            original_active_marker.as_slice()
        );
        assert!(!store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap());

        store
            .validate_active_v2_identity(&mapping)
            .expect("the original active V2 identity must remain valid");
    }

    #[test]
    fn load_active_recovers_pending_migration() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        let active = store.load_active(&mapping).unwrap();

        match active {
            ActiveIdentity::V2(v2) => {
                assert!(v2.statement().verify().is_ok());
            }
            ActiveIdentity::V1(_) => {
                panic!("pending V2 migration must recover to V2");
            }
        }

        assert!(
            !store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "successful recovery must clean up the migration journal"
        );
        store
            .validate_active_v2_identity(&mapping)
            .expect("recovered V2 identity must validate");
    }

    #[test]
    fn load_active_returns_validated_v2_identity() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, false);

        let active = store.load_active(&mapping).unwrap();
        let v2 = active.as_v2().expect("active V2 identity must be accessible");

        store
            .validate_active_v2_identity(&mapping)
            .expect("active V2 identity must validate");
        assert!(v2.statement().verify().is_ok(), "active V2 statement must verify");

        match active {
            ActiveIdentity::V2(_) => {}
            ActiveIdentity::V1(_) => {
                panic!("active V2 marker must never return V1");
            }
        }
    }

    #[test]
    fn load_active_cleans_up_completed_v2_migration_journal() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, true);

        assert!(store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap());

        match store.load_active(&mapping).unwrap() {
            ActiveIdentity::V2(_) => {}
            ActiveIdentity::V1(_) => {
                panic!("active V2 marker must never return V1");
            }
        }

        assert!(
            !store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap(),
            "load_active must clean up the validated migration journal"
        );
        store
            .validate_active_v2_identity(&mapping)
            .expect("active V2 identity must remain valid after cleanup");
    }

    #[test]
    fn load_active_rejects_corrupt_migration_journal_without_fallback() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        store.remove_migration_journal().unwrap();
        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                b"corrupt migration journal",
            )
            .unwrap();

        assert!(matches!(
            store.load_active(&mapping),
            Err(SecureStoreError::InvalidMigrationJournal)
        ));

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("original V1 identity must remain readable");

        assert_eq!(stored_v1.statement(), identity.statement());
        assert!(!store.artifact_exists(ACTIVE_IDENTITY_FILE).unwrap());
        assert!(store.artifact_exists(MIGRATION_JOURNAL_FILE).unwrap());
    }

    #[test]
    fn load_active_rejects_corrupt_v2_record_without_v1_fallback() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, false);

        let path = directory.path().join(IDENTITY_V2_FILE);
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        file.seek(SeekFrom::Start(20)).unwrap();
        let mut byte = [0u8; 1];
        std::io::Read::read_exact(&mut file, &mut byte).unwrap();
        byte[0] ^= 1;
        file.seek(SeekFrom::Start(20)).unwrap();
        std::io::Write::write_all(&mut file, &byte).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            store.load_active(&mapping),
            Err(SecureStoreError::EncryptedStorage(
                EncryptedStorageError::AuthenticationFailed
            ))
        ));

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("historical V1 identity must remain readable");

        assert_eq!(stored_v1.statement(), identity.statement());
        assert!(store.artifact_exists(ACTIVE_IDENTITY_FILE).unwrap());
    }

    #[test]
    fn load_active_rejects_corrupt_active_marker_without_v1_fallback() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store = SecureIdentityStore::open(
            directory.path(),
            Arc::new(TestKeyProvider::default()),
        )
        .unwrap();

        store.create_new(&identity).unwrap();
        install_test_active_v2_identity(&store, &mapping, false);

        let path = directory.path().join(ACTIVE_IDENTITY_FILE);
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        file.seek(SeekFrom::Start(20)).unwrap();
        let mut byte = [0u8; 1];
        std::io::Read::read_exact(&mut file, &mut byte).unwrap();
        byte[0] ^= 1;
        file.seek(SeekFrom::Start(20)).unwrap();
        std::io::Write::write_all(&mut file, &byte).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            store.load_active(&mapping),
            Err(SecureStoreError::EncryptedStorage(
                EncryptedStorageError::AuthenticationFailed
            ))
        ));

        let stored_v1 = store
            .load_identity_without_recovery(&mapping)
            .expect("historical V1 identity must remain readable");

        assert_eq!(stored_v1.statement(), identity.statement());
        assert!(store.artifact_exists(IDENTITY_V2_FILE).unwrap());
    }

    #[test]
    fn missing_identity_is_not_treated_as_corruption_or_regenerated() {
        let directory = TestDirectory::new();
        let (mapping, _) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        let result = store.load(&mapping);

        assert!(matches!(
            result,
            Err(SecureStoreError::Io(ref error))
                if error.kind() == std::io::ErrorKind::NotFound
        ));

        assert!(!directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn opening_store_does_not_create_storage_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(TestKeyProvider::default());

        let _store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        assert!(provider.key.lock().unwrap().is_none());
    }

    #[test]
    fn explicit_identity_creation_initializes_storage_key() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let provider = Arc::new(TestKeyProvider::default());
        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        assert!(provider.key.lock().unwrap().is_none());

        store.create_new(&identity).unwrap();

        assert!(provider.key.lock().unwrap().is_some());
        assert!(directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn loading_existing_identity_with_missing_key_fails_closed() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let provider = Arc::new(TestKeyProvider::default());
        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        store.create_new(&identity).unwrap();
        provider.remove_key();

        let result = store.load(&mapping);

        assert!(matches!(
            result,
            Err(SecureStoreError::StorageKeyProvider(
                StorageKeyProviderError::NotFound
            ))
        ));
        assert!(provider.key.lock().unwrap().is_none());
    }

    #[test]
    fn explicit_creation_reuses_orphaned_storage_key() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let provider = Arc::new(TestKeyProvider::default());

        // Simulate a key created before a crash interrupted identity creation.
        let orphaned_key = provider.create_key().unwrap();
        drop(orphaned_key);

        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        store.create_new(&identity).unwrap();

        let restored = store.load(&mapping).unwrap();

        assert_eq!(restored.statement(), identity.statement());
        assert!(provider.key.lock().unwrap().is_some());
    }

    #[test]
    fn existing_identity_with_missing_key_is_never_given_replacement_key() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let provider = Arc::new(TestKeyProvider::default());
        let store = SecureIdentityStore::open(directory.path(), provider.clone()).unwrap();

        store.create_new(&identity).unwrap();
        provider.remove_key();

        let result = store.create_new(&identity);

        assert!(matches!(result, Err(SecureStoreError::AlreadyExists)));
        assert!(provider.key.lock().unwrap().is_none());
        assert!(directory.path().join(IDENTITY_FILE).exists());
    }

    #[test]
    fn refuses_to_overwrite_existing_identity() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        assert!(matches!(
            store.create_new(&identity),
            Err(SecureStoreError::AlreadyExists)
        ));
    }

    #[test]
    fn rejects_directory_with_unsafe_permissions() {
        let directory = TestDirectory::new();

        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();

        assert!(matches!(
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default())),
            Err(SecureStoreError::UnsafeDirectory)
        ));
    }

    #[test]
    fn rejects_symlink_identity_file() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let target = directory.path().join("external-record");
        fs::copy(directory.path().join(IDENTITY_FILE), &target).unwrap();

        fs::remove_file(directory.path().join(IDENTITY_FILE)).unwrap();
        symlink(&target, directory.path().join(IDENTITY_FILE)).unwrap();

        assert!(store.load(&CountryMapping::embedded().unwrap()).is_err());
    }

    #[test]
    fn rejects_hard_linked_identity_file() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        fs::hard_link(
            directory.path().join(IDENTITY_FILE),
            directory.path().join("second-link"),
        )
        .unwrap();

        assert!(matches!(
            store.load(&CountryMapping::embedded().unwrap()),
            Err(SecureStoreError::UnsafeFile)
        ));
    }

    #[test]
    fn rejects_corrupted_identity_record() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let path = directory.path().join(IDENTITY_FILE);
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();

        file.seek(SeekFrom::Start(20)).unwrap();
        let mut byte = [0u8; 1];
        std::io::Read::read_exact(&mut file, &mut byte).unwrap();
        byte[0] ^= 1;
        file.seek(SeekFrom::Start(20)).unwrap();
        std::io::Write::write_all(&mut file, &byte).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            store.load(&CountryMapping::embedded().unwrap()),
            Err(SecureStoreError::EncryptedStorage(
                EncryptedStorageError::AuthenticationFailed
            ))
        ));
    }

    #[test]
    fn loads_validated_encrypted_migration_journal() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let v1_statement = store
            .load_identity_without_recovery(&mapping)
            .unwrap()
            .statement()
            .clone();

        let migration = identity.migrate_to_v2(1_800_000_700_000).unwrap();
        let v2_record = migration.identity().to_record_bytes();

        let journal_bytes = MigrationJournal::encode(
            &v1_statement,
            migration.identity().statement(),
            migration.proof(),
            &v2_record,
        )
        .unwrap();

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                &journal_bytes,
            )
            .unwrap();

        let loaded = store.load_validated_migration_journal(&mapping).unwrap();

        assert_eq!(loaded.v1_statement().to_bytes(), v1_statement.to_bytes());
        assert_eq!(
            loaded.v2_statement().to_bytes(),
            migration.identity().statement().to_bytes()
        );
        assert_eq!(loaded.v2_record(), v2_record.as_slice());
    }

    #[test]
    fn missing_migration_journal_returns_not_found() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        assert!(matches!(
            store.load_validated_migration_journal(&mapping),
            Err(SecureStoreError::Io(error))
                if error.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn rejects_malformed_encrypted_migration_journal() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                b"invalid migration journal",
            )
            .unwrap();

        assert!(matches!(
            store.load_validated_migration_journal(&mapping),
            Err(SecureStoreError::InvalidMigrationJournal)
        ));
    }

    #[test]
    fn rejects_migration_journal_for_different_v1_identity() {
        let directory = TestDirectory::new();
        let (mapping, stored_identity) = fixture();
        let (_, different_identity) = fixture();

        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&stored_identity).unwrap();

        let different_v1_statement = different_identity.statement().clone();
        let migration = different_identity.migrate_to_v2(1_800_000_800_000).unwrap();
        let v2_record = migration.identity().to_record_bytes();

        let journal_bytes = MigrationJournal::encode(
            &different_v1_statement,
            migration.identity().statement(),
            migration.proof(),
            &v2_record,
        )
        .unwrap();

        store
            .publish_encrypted_artifact(
                MIGRATION_JOURNAL_FILE,
                StoragePurpose::IdentityMigrationJournal,
                &journal_bytes,
            )
            .unwrap();

        assert!(matches!(
            store.load_validated_migration_journal(&mapping),
            Err(SecureStoreError::MigrationIdentityMismatch)
        ));
    }

    #[test]
    fn load_refuses_to_bypass_pending_v1_to_v2_migration() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        assert!(matches!(
            store.load(&mapping),
            Err(SecureStoreError::PendingMigration)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
        assert_eq!(unchanged.statement(), identity.statement());
        assert!(directory.path().join(MIGRATION_JOURNAL_FILE).exists());
    }

    #[test]
    fn create_new_refuses_to_overwrite_during_pending_migration() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let (_, another_identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();
        install_test_migration_journal(&store, &mapping);

        assert!(matches!(
            store.create_new(&another_identity),
            Err(SecureStoreError::PendingMigration)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
        assert_eq!(unchanged.statement(), identity.statement());
        assert!(directory.path().join(MIGRATION_JOURNAL_FILE).exists());
    }

    #[test]
    fn transition_identity_refuses_to_run_during_pending_migration() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_640_000,
            )
            .unwrap();

        install_test_migration_journal(&store, &mapping);

        assert!(matches!(
            store.transition_identity(&identity, &prepared, &mapping),
            Err(SecureStoreError::PendingMigration)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
        assert_eq!(unchanged.statement(), identity.statement());
        assert!(directory.path().join(MIGRATION_JOURNAL_FILE).exists());
        assert!(!directory.path().join(JOURNAL_FILE).exists());
    }


    #[test]
    fn load_refuses_to_bypass_active_v2_identity() {
        for leave_journal in [false, true] {
            let directory = TestDirectory::new();
            let (mapping, identity) = fixture();
            let store =
                SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                    .unwrap();

            store.create_new(&identity).unwrap();
            install_test_active_v2_identity(&store, &mapping, leave_journal);

            assert!(matches!(
                store.load(&mapping),
                Err(SecureStoreError::V2IdentityActive)
            ));

            let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
            assert_eq!(unchanged.statement(), identity.statement());
            assert_eq!(
                directory.path().join(MIGRATION_JOURNAL_FILE).exists(),
                leave_journal
            );
        }
    }

    #[test]
    fn create_new_refuses_to_overwrite_active_v2_identity() {
        for leave_journal in [false, true] {
            let directory = TestDirectory::new();
            let (mapping, identity) = fixture();
            let (_, another_identity) = fixture();
            let store =
                SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                    .unwrap();

            store.create_new(&identity).unwrap();
            install_test_active_v2_identity(&store, &mapping, leave_journal);

            assert!(matches!(
                store.create_new(&another_identity),
                Err(SecureStoreError::V2IdentityActive)
            ));

            let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
            assert_eq!(unchanged.statement(), identity.statement());
            assert_eq!(
                directory.path().join(MIGRATION_JOURNAL_FILE).exists(),
                leave_journal
            );
        }
    }

    #[test]
    fn transition_identity_refuses_to_run_with_active_v2_identity() {
        for leave_journal in [false, true] {
            let directory = TestDirectory::new();
            let (mapping, identity) = fixture();
            let store =
                SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                    .unwrap();

            store.create_new(&identity).unwrap();

            let country = CountryCode::parse("UG").unwrap();
            let prepared = identity
                .prepare_transition(
                    Continent::Africa,
                    Some(country),
                    &mapping,
                    1_800_000_640_000,
                )
                .unwrap();

            install_test_active_v2_identity(&store, &mapping, leave_journal);

            assert!(matches!(
                store.transition_identity(&identity, &prepared, &mapping),
                Err(SecureStoreError::V2IdentityActive)
            ));

            let unchanged = store.load_identity_without_recovery(&mapping).unwrap();
            assert_eq!(unchanged.statement(), identity.statement());
            assert_eq!(
                directory.path().join(MIGRATION_JOURNAL_FILE).exists(),
                leave_journal
            );
            assert!(!directory.path().join(JOURNAL_FILE).exists());
        }
    }

    fn install_test_journal(
        store: &SecureIdentityStore,
        previous: &IdentityStatement,
        next: &PersistentIdentity,
        transition: &IdentityTransition,
    ) {
        let journal_bytes =
            encode_journal(previous, next, transition).expect("encode test journal");
        let key = store.load_storage_key().expect("load test storage key");
        let encrypted_journal =
            encrypt_storage(&key, StoragePurpose::TransitionJournal, &journal_bytes)
                .expect("encrypt test journal");

        let temporary_name = SecureIdentityStore::random_temporary_name("test-journal")
            .expect("generate journal temporary name");

        store
            .write_temporary_to(
                &temporary_name,
                JOURNAL_FILE,
                RenameFlags::NOREPLACE,
                &encrypted_journal,
            )
            .expect("publish test journal");
    }

    #[test]
    fn completes_identity_transition_and_reloads_new_identity() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_600_000,
            )
            .unwrap();

        let expected = identity.materialize_transition(&prepared).unwrap();

        store
            .transition_identity(&identity, &prepared, &mapping)
            .unwrap();

        let restored = store.load(&mapping).unwrap();

        assert_eq!(restored.node_id(), expected.node_id());
        assert_eq!(restored.statement(), expected.statement());
        assert_eq!(
            restored.key_pair().public_key(),
            expected.key_pair().public_key()
        );
        assert!(!directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn recovers_transition_when_old_identity_is_still_stored() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_610_000,
            )
            .unwrap();

        let expected = identity.materialize_transition(&prepared).unwrap();

        install_test_journal(
            &store,
            identity.statement(),
            &expected,
            prepared.transition(),
        );

        let restored = store.load(&mapping).unwrap();

        assert_eq!(restored.statement(), expected.statement());
        assert_eq!(restored.node_id(), expected.node_id());
        assert!(!directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn recovers_transition_when_new_identity_is_already_stored() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_620_000,
            )
            .unwrap();

        let expected = identity.materialize_transition(&prepared).unwrap();

        install_test_journal(
            &store,
            identity.statement(),
            &expected,
            prepared.transition(),
        );

        let mut record = expected.to_record_bytes();
        store.replace_identity_record(&record).unwrap();
        record.zeroize();

        let restored = store.load(&mapping).unwrap();

        assert_eq!(restored.statement(), expected.statement());
        assert_eq!(restored.node_id(), expected.node_id());
        assert!(!directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn rejects_corrupt_journal_without_changing_identity() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let temporary_name = SecureIdentityStore::random_temporary_name("test-journal").unwrap();

        store
            .write_temporary_to(
                &temporary_name,
                JOURNAL_FILE,
                RenameFlags::NOREPLACE,
                b"broken",
            )
            .unwrap();

        assert!(matches!(
            store.load(&mapping),
            Err(SecureStoreError::InvalidJournal)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();

        assert_eq!(unchanged.statement(), identity.statement());
        assert!(directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn rejects_recovery_when_current_identity_matches_neither_journal_state() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_630_000,
            )
            .unwrap();

        let expected = identity.materialize_transition(&prepared).unwrap();

        install_test_journal(
            &store,
            identity.statement(),
            &expected,
            prepared.transition(),
        );

        let (_, unrelated_identity) = fixture();
        let mut unrelated_record = unrelated_identity.to_record_bytes();

        store.replace_identity_record(&unrelated_record).unwrap();
        unrelated_record.zeroize();

        assert!(matches!(
            store.load(&mapping),
            Err(SecureStoreError::IdentityMismatch)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();

        assert_eq!(unchanged.statement(), unrelated_identity.statement());
        assert!(directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn refuses_create_new_while_transition_journal_exists() {
        let directory = TestDirectory::new();
        let (mapping, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        let country = CountryCode::parse("UG").unwrap();
        let prepared = identity
            .prepare_transition(
                Continent::Africa,
                Some(country),
                &mapping,
                1_800_000_640_000,
            )
            .unwrap();

        let expected = identity.materialize_transition(&prepared).unwrap();

        install_test_journal(
            &store,
            identity.statement(),
            &expected,
            prepared.transition(),
        );

        let (_, another_identity) = fixture();

        assert!(matches!(
            store.create_new(&another_identity),
            Err(SecureStoreError::PendingTransition)
        ));

        let unchanged = store.load_identity_without_recovery(&mapping).unwrap();

        assert_eq!(unchanged.statement(), identity.statement());
        assert!(directory.path().join(JOURNAL_FILE).exists());
    }

    #[test]
    fn rejects_identity_file_with_wrong_permissions() {
        let directory = TestDirectory::new();
        let (_, identity) = fixture();
        let store =
            SecureIdentityStore::open(directory.path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        store.create_new(&identity).unwrap();

        fs::set_permissions(
            directory.path().join(IDENTITY_FILE),
            fs::Permissions::from_mode(0o640),
        )
        .unwrap();

        assert!(matches!(
            store.load(&CountryMapping::embedded().unwrap()),
            Err(SecureStoreError::UnsafeFile)
        ));
    }
}

#[cfg(test)]
mod path_security_tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).unwrap();

            let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
            random.zeroize();

            let path = std::env::temp_dir().join(format!("byngonet-path-test-{suffix}"));

            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();

            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn child_process_opens_store_after_lock_release() {
        let Ok(store_path) = std::env::var("BYNGONET_LOCK_TEST_STORE") else {
            return;
        };
        let attempted = std::env::var("BYNGONET_LOCK_TEST_ATTEMPTED").unwrap();
        let acquired = std::env::var("BYNGONET_LOCK_TEST_ACQUIRED").unwrap();

        fs::write(&attempted, b"attempted").unwrap();

        let store =
            SecureIdentityStore::open(store_path, Arc::new(TestKeyProvider::default())).unwrap();

        fs::write(&acquired, b"acquired").unwrap();
        drop(store);
    }

    #[test]
    fn separate_process_waits_for_exclusive_store_lock() {
        use std::process::Command;
        use std::thread;
        use std::time::{Duration, Instant};

        let directory = TestDirectory::new();
        let first =
            SecureIdentityStore::open(directory.0.as_path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        let attempted = directory.0.join("child-attempted");
        let acquired = directory.0.join("child-acquired");

        let executable = std::env::current_exe().unwrap();
        let mut child = Command::new(executable)
            .arg("--exact")
            .arg("secure_store::path_security_tests::child_process_opens_store_after_lock_release")
            .arg("--nocapture")
            .env("BYNGONET_LOCK_TEST_STORE", &directory.0)
            .env("BYNGONET_LOCK_TEST_ATTEMPTED", &attempted)
            .env("BYNGONET_LOCK_TEST_ACQUIRED", &acquired)
            .spawn()
            .expect("launch child test process");

        let startup_deadline = Instant::now() + Duration::from_secs(5);

        while !attempted.exists() && Instant::now() < startup_deadline {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("child test exited before attempting lock: {status}");
            }
            thread::sleep(Duration::from_millis(10));
        }

        if !attempted.exists() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child process did not reach the lock attempt");
        }

        let observation_deadline = Instant::now() + Duration::from_millis(200);

        while !acquired.exists() && Instant::now() < observation_deadline {
            thread::sleep(Duration::from_millis(10));
        }

        let acquired_while_locked = acquired.exists();

        // Release the parent process's lock so the child can continue.
        drop(first);

        let output = child
            .wait_with_output()
            .expect("wait for child test process");

        assert!(
            output.status.success(),
            "child test failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !acquired_while_locked,
            "child process acquired the lock while the parent held it"
        );
        assert!(
            acquired.exists(),
            "child process did not acquire the lock after release"
        );
    }

    #[test]
    fn second_store_handle_waits_for_exclusive_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = TestDirectory::new();

        let first =
            SecureIdentityStore::open(directory.0.as_path(), Arc::new(TestKeyProvider::default()))
                .unwrap();

        let second_path = directory.0.as_path().to_path_buf();
        let (started_tx, started_rx) = mpsc::channel();
        let (opened_tx, opened_rx) = mpsc::channel();

        let second_thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();

            let second =
                SecureIdentityStore::open(&second_path, Arc::new(TestKeyProvider::default()));

            opened_tx.send(second.is_ok()).unwrap();
            drop(second);
        });

        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second thread did not start");

        let early_result = opened_rx.recv_timeout(Duration::from_millis(150));

        // Releasing the first handle must allow the second handle to acquire
        // the same directory's exclusive lock.
        drop(first);

        let opened = opened_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("second handle remained blocked after lock release");

        second_thread.join().expect("second thread panicked");

        assert!(
            matches!(early_result, Err(mpsc::RecvTimeoutError::Timeout)),
            "second handle acquired the exclusive lock while the first held it"
        );
        assert!(opened, "second handle failed to open the store");
    }

    #[test]
    fn rejects_symlinked_storage_directory() {
        let parent = TestDirectory::new();
        let real_directory = parent.0.join("real");
        let linked_directory = parent.0.join("linked");

        fs::create_dir(&real_directory).unwrap();
        fs::set_permissions(&real_directory, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&real_directory, &linked_directory).unwrap();

        assert!(
            SecureIdentityStore::open(&linked_directory, Arc::new(TestKeyProvider::default()))
                .is_err()
        );
    }

    #[test]
    fn rejects_symlinked_lock_file() {
        let directory = TestDirectory::new();
        let external_file = directory.0.join("external-lock-target");

        fs::write(&external_file, b"not a lock").unwrap();
        fs::set_permissions(&external_file, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&external_file, directory.0.join(LOCK_FILE)).unwrap();

        assert!(
            SecureIdentityStore::open(&directory.0, Arc::new(TestKeyProvider::default())).is_err()
        );
    }

    #[test]
    fn rejects_hard_linked_lock_file() {
        let directory = TestDirectory::new();
        let lock_path = directory.0.join(LOCK_FILE);
        let second_link = directory.0.join("second-lock-link");

        fs::write(&lock_path, b"").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&lock_path, &second_link).unwrap();

        assert!(matches!(
            SecureIdentityStore::open(&directory.0, Arc::new(TestKeyProvider::default())),
            Err(SecureStoreError::UnsafeFile)
        ));
    }

    #[test]
    fn rejects_storage_directory_with_sticky_bit() {
        let directory = TestDirectory::new();

        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o1700)).unwrap();

        assert!(matches!(
            SecureIdentityStore::open(&directory.0, Arc::new(TestKeyProvider::default())),
            Err(SecureStoreError::UnsafeDirectory)
        ));
    }

    #[test]
    fn rejects_lock_file_with_setuid_bit() {
        let directory = TestDirectory::new();
        let lock_path = directory.0.join(LOCK_FILE);

        fs::write(&lock_path, b"").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o4600)).unwrap();

        assert_eq!(
            fs::metadata(&lock_path).unwrap().permissions().mode() & 0o7777,
            0o4600,
            "test filesystem did not preserve the setuid bit"
        );

        assert!(matches!(
            SecureIdentityStore::open(&directory.0, Arc::new(TestKeyProvider::default())),
            Err(SecureStoreError::UnsafeFile)
        ));
    }
}
