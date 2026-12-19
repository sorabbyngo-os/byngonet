//! Encrypted, independently locked persistence for explicitly paired peers.
//!
//! The caller must provide a dedicated StorageKeyProvider configured for a
//! peer-trust-specific protected key slot. Never reuse the device signing key
//! or another store's storage-key slot.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    CWD, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags,
    flock, fstat, fsync, openat, openat2, renameat_with, unlinkat,
};
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::encrypted_storage::{
    EncryptedStorageError, StoragePurpose, decrypt, encrypt,
};
use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;
use crate::peer_trust_record_v2::{
    PEER_TRUST_RECORD_V2_LENGTH, PeerTrustRecordV2,
    PeerTrustRecordV2Error, PeerTrustStateV2,
};
use crate::storage_key::{
    STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError,
};

const LOCK_FILE: &str = ".peer-trust.lock";
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const ENVELOPE_HEADER_LENGTH: usize = 40;
const ENVELOPE_TAG_LENGTH: usize = 16;
const ENVELOPE_LENGTH: usize =
    ENVELOPE_HEADER_LENGTH + PEER_TRUST_RECORD_V2_LENGTH + ENVELOPE_TAG_LENGTH;

fn read_envelope<R: Read>(reader: R) -> Result<Vec<u8>, PeerTrustStoreError> {
    let mut bytes = Vec::with_capacity(ENVELOPE_LENGTH + 1);

    reader
        .take((ENVELOPE_LENGTH + 1) as u64)
        .read_to_end(&mut bytes)?;

    if bytes.len() != ENVELOPE_LENGTH {
        return Err(PeerTrustStoreError::InvalidRecordLength);
    }

    Ok(bytes)
}

#[derive(Debug)]
pub enum PeerTrustStoreError {
    Io(std::io::Error),
    UnsafeDirectory,
    UnsafeLockFile,
    UnsafeRecordFile,
    RecordNotFound,
    InvalidRecordLength,
    PublishedDurabilityUnconfirmed(std::io::Error),
    StorageKeyProvider(StorageKeyProviderError),
    EncryptedStorage(EncryptedStorageError),
    PeerTrustRecord(PeerTrustRecordV2Error),
    InvalidIdentityStatement,
    PeerAlreadyPaired,
    IdentityBindingMismatch,
}

impl std::fmt::Display for PeerTrustStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "peer-trust storage I/O error: {error}"),
            Self::UnsafeDirectory => write!(f, "peer-trust directory is unsafe"),
            Self::UnsafeLockFile => write!(f, "peer-trust lock file is unsafe"),
            Self::UnsafeRecordFile => write!(f, "peer-trust record file is unsafe"),
            Self::RecordNotFound => write!(f, "peer-trust record was not found"),
            Self::InvalidRecordLength => write!(f, "peer-trust record has an invalid length"),
            Self::PublishedDurabilityUnconfirmed(error) => write!(
                f,
                "peer-trust record was published, but directory durability \
                 could not be confirmed: {error}"
            ),
            Self::StorageKeyProvider(error) => {
                write!(f, "peer-trust storage-key operation failed: {error}")
            }
            Self::EncryptedStorage(error) => {
                write!(f, "peer-trust encryption failed: {error}")
            }
            Self::PeerTrustRecord(error) => {
                write!(f, "peer-trust record validation failed: {error}")
            }
            Self::InvalidIdentityStatement => {
                write!(f, "peer identity statement is invalid")
            }
            Self::PeerAlreadyPaired => {
                write!(f, "peer already has a different paired identity")
            }
            Self::IdentityBindingMismatch => {
                write!(f, "peer identity does not match the stored record")
            }
        }
    }
}

impl std::error::Error for PeerTrustStoreError {}

impl From<std::io::Error> for PeerTrustStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustix::io::Errno> for PeerTrustStoreError {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(value))
    }
}

impl From<StorageKeyProviderError> for PeerTrustStoreError {
    fn from(value: StorageKeyProviderError) -> Self {
        Self::StorageKeyProvider(value)
    }
}

impl From<EncryptedStorageError> for PeerTrustStoreError {
    fn from(value: EncryptedStorageError) -> Self {
        Self::EncryptedStorage(value)
    }
}

impl From<PeerTrustRecordV2Error> for PeerTrustStoreError {
    fn from(value: PeerTrustRecordV2Error) -> Self {
        Self::PeerTrustRecord(value)
    }
}

/// Persistent peer-trust records protected by a dedicated storage key.
///
/// An exclusive directory lock is held for the lifetime of this handle.
/// `approve` is the explicit authorization boundary; network activity alone
/// never creates a trusted peer.
pub struct PeerTrustStoreV2 {
    directory: File,
    _lock: File,
    _path: PathBuf,
    key_provider: Arc<dyn StorageKeyProvider>,
}

impl PeerTrustStoreV2 {
    /// Open an existing owner-controlled directory.
    ///
    /// Opening creates or validates only the lock file. It does not load or
    /// create a storage key or peer record.
    ///
    /// The supplied provider must use a dedicated peer-trust key slot.
    pub fn open(
        path: impl AsRef<Path>,
        key_provider: Arc<dyn StorageKeyProvider>,
    ) -> Result<Self, PeerTrustStoreError> {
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
        Self::validate_lock_file(&lock)?;

        flock(lock.as_fd(), FlockOperation::LockExclusive)?;

        Ok(Self {
            directory,
            _lock: lock,
            _path: path.to_path_buf(),
            key_provider,
        })
    }

    /// Load one peer record. Missing records do not cause key creation.
    pub fn load(
        &self,
        node_id: &NodeIdV2,
    ) -> Result<Option<PeerTrustRecordV2>, PeerTrustStoreError> {
        let name = Self::record_name(node_id);

        let file = match openat(
            self.directory.as_fd(),
            name.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };

        Self::validate_record_file(&file)?;

        let stat = fstat(file.as_fd())?;
        if stat.st_size < 0 || stat.st_size as usize != ENVELOPE_LENGTH {
            return Err(PeerTrustStoreError::InvalidRecordLength);
        }

        let envelope = read_envelope(file)?;
        let key = self.key_provider.load_key()?;

        let plaintext = decrypt(
            &key,
            StoragePurpose::PeerTrustRecord,
            &envelope,
        )?;

        if plaintext.len() != PEER_TRUST_RECORD_V2_LENGTH {
            return Err(PeerTrustStoreError::InvalidRecordLength);
        }

        let record = PeerTrustRecordV2::from_bytes(&plaintext)?;

        if record.node_id() != node_id {
            return Err(PeerTrustStoreError::IdentityBindingMismatch);
        }

        Ok(Some(record))
    }

    /// Persist an explicitly approved, cryptographically verified identity.
    ///
    /// Repeated approval of the same active identity is idempotent. A
    /// different identity cannot silently replace a paired record. A revoked
    /// record can be replaced only by this explicit approval operation.
    pub fn approve(
        &self,
        statement: &IdentityStatementV2,
        approved_at_unix_ms: u64,
    ) -> Result<(), PeerTrustStoreError> {
        statement
            .verify()
            .map_err(|_| PeerTrustStoreError::InvalidIdentityStatement)?;

        let node_id = statement.node_id();
        let existing = self.load(node_id)?;

        let replace = match existing.as_ref() {
            Some(record) if record.state() == PeerTrustStateV2::Paired => {
                if Self::same_identity(record, statement) {
                    return Ok(());
                }

                return Err(PeerTrustStoreError::PeerAlreadyPaired);
            }
            Some(_) => true,
            None => false,
        };

        let record = PeerTrustRecordV2::paired(statement, approved_at_unix_ms)?;
        let key = self.load_or_create_storage_key()?;
        self.persist_with_key(&record, replace, &key)
    }

    /// Revoke a paired peer while retaining its approval evidence.
    ///
    /// Repeated revocation is idempotent and preserves the original
    /// revocation timestamp.
    pub fn revoke(
        &self,
        node_id: &NodeIdV2,
        revoked_at_unix_ms: u64,
    ) -> Result<(), PeerTrustStoreError> {
        let existing = self
            .load(node_id)?
            .ok_or(PeerTrustStoreError::RecordNotFound)?;

        if existing.state() == PeerTrustStateV2::Revoked {
            return Ok(());
        }

        let revoked = existing.revoked(revoked_at_unix_ms)?;
        let key = self.key_provider.load_key()?;
        self.persist_with_key(&revoked, true, &key)
    }

    /// Retrieve the verified approval statement for an actively paired peer.
    ///
    /// Unknown and revoked peers are not returned. The stored statement is
    /// re-verified and checked against the record's stable identity binding.
    pub fn load_paired_statement(
        &self,
        node_id: &NodeIdV2,
    ) -> Result<Option<IdentityStatementV2>, PeerTrustStoreError> {
        let Some(record) = self.load(node_id)? else {
            return Ok(None);
        };

        if record.state() != PeerTrustStateV2::Paired {
            return Ok(None);
        }

        let statement = record.approval_statement();

        statement
            .verify()
            .map_err(|_| PeerTrustStoreError::InvalidIdentityStatement)?;

        if !Self::same_identity(&record, statement) {
            return Err(PeerTrustStoreError::IdentityBindingMismatch);
        }

        Ok(Some(statement.clone()))
    }

    /// Check whether a verified identity matches an actively paired peer.
    ///
    /// The comparison uses the stable identity binding, not the complete
    /// signed statement bytes. Refreshed statements for the same identity
    /// therefore do not require another pairing approval.
    pub fn is_authorized(
        &self,
        statement: &IdentityStatementV2,
    ) -> Result<bool, PeerTrustStoreError> {
        statement
            .verify()
            .map_err(|_| PeerTrustStoreError::InvalidIdentityStatement)?;

        let Some(record) = self.load(statement.node_id())? else {
            return Ok(false);
        };

        Ok(
            record.state() == PeerTrustStateV2::Paired
                && Self::same_identity(&record, statement),
        )
    }

    fn same_identity(
        record: &PeerTrustRecordV2,
        statement: &IdentityStatementV2,
    ) -> bool {
        record.node_id() == statement.node_id()
            && record.key_id() == statement.key_id()
            && record.public_key() == statement.public_key()
            && record.algorithm() == statement.algorithm()
    }

    fn record_name(node_id: &NodeIdV2) -> String {
        format!("peer-{}.record", node_id.to_canonical_string())
    }

    fn validate_directory(file: &File) -> Result<(), PeerTrustStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_dir()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != DIRECTORY_MODE
        {
            return Err(PeerTrustStoreError::UnsafeDirectory);
        }

        Ok(())
    }

    fn validate_lock_file(file: &File) -> Result<(), PeerTrustStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != FILE_MODE
            || stat.st_nlink != 1
        {
            return Err(PeerTrustStoreError::UnsafeLockFile);
        }

        Ok(())
    }

    fn validate_record_file(file: &File) -> Result<(), PeerTrustStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != FILE_MODE
            || stat.st_nlink != 1
        {
            return Err(PeerTrustStoreError::UnsafeRecordFile);
        }

        Ok(())
    }

    fn load_or_create_storage_key(
        &self,
    ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, PeerTrustStoreError> {
        match self.key_provider.load_key() {
            Ok(key) => Ok(key),
            Err(StorageKeyProviderError::NotFound) => {
                match self.key_provider.create_key() {
                    Ok(key) => Ok(key),
                    Err(StorageKeyProviderError::AlreadyExists) => {
                        self.key_provider.load_key().map_err(Into::into)
                    }
                    Err(error) => Err(error.into()),
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn random_temporary_name() -> Result<String, PeerTrustStoreError> {
        let mut random = [0u8; 16];

        if let Err(error) = getrandom::fill(&mut random) {
            random.fill(0);
            return Err(PeerTrustStoreError::Io(std::io::Error::other(
                error.to_string(),
            )));
        }

        let suffix: String = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();

        random.fill(0);

        Ok(format!(".peer-trust.tmp-{suffix}"))
    }

    fn persist_with_key(
        &self,
        record: &PeerTrustRecordV2,
        replace: bool,
        key: &[u8; STORAGE_KEY_LENGTH],
    ) -> Result<(), PeerTrustStoreError> {
        let plaintext = record.to_bytes();

        let envelope = encrypt(
            &key,
            StoragePurpose::PeerTrustRecord,
            &plaintext,
        )?;

        if envelope.len() != ENVELOPE_LENGTH {
            return Err(PeerTrustStoreError::InvalidRecordLength);
        }

        let target_name = Self::record_name(record.node_id());

        if replace {
            self.validate_existing_target(&target_name)?;
        }

        let temporary_name = Self::random_temporary_name()?;

        self.write_temporary(
            &temporary_name,
            &target_name,
            envelope.as_slice(),
            replace,
        )
    }

    fn validate_existing_target(
        &self,
        target_name: &str,
    ) -> Result<(), PeerTrustStoreError> {
        let file = openat(
            self.directory.as_fd(),
            target_name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;

        let file = File::from(file);
        Self::validate_record_file(&file)?;

        let stat = fstat(file.as_fd())?;
        if stat.st_size < 0 || stat.st_size as usize != ENVELOPE_LENGTH {
            return Err(PeerTrustStoreError::InvalidRecordLength);
        }

        Ok(())
    }

    fn write_temporary(
        &self,
        temporary_name: &str,
        target_name: &str,
        bytes: &[u8],
        replace: bool,
    ) -> Result<(), PeerTrustStoreError> {
        let fd = openat(
            self.directory.as_fd(),
            temporary_name,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(FILE_MODE),
        )?;

        let file = File::from(fd);

        let result = (|| -> Result<(), PeerTrustStoreError> {
            Self::validate_record_file(&file)?;

            let mut writer = &file;
            writer.write_all(bytes)?;
            file.sync_all()?;

            let flags = if replace {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            };

            renameat_with(
                self.directory.as_fd(),
                temporary_name,
                self.directory.as_fd(),
                target_name,
                flags,
            )
            .map_err(|error| {
                if error == rustix::io::Errno::EXIST {
                    PeerTrustStoreError::PeerAlreadyPaired
                } else {
                    PeerTrustStoreError::from(error)
                }
            })?;

            fsync(self.directory.as_fd()).map_err(|error| {
                PeerTrustStoreError::PublishedDurabilityUnconfirmed(
                    std::io::Error::from(error),
                )
            })?;

            Ok(())
        })();

        if result.is_err() {
            let _ = unlinkat(
                self.directory.as_fd(),
                temporary_name,
                rustix::fs::AtFlags::empty(),
            );
        }

        result
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptography::DeviceKeyPair;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MemoryProvider {
        key: Mutex<Option<[u8; STORAGE_KEY_LENGTH]>>,
        load_calls: AtomicUsize,
        create_calls: AtomicUsize,
    }

    impl MemoryProvider {
        fn new() -> Self {
            Self {
                key: Mutex::new(None),
                load_calls: AtomicUsize::new(0),
                create_calls: AtomicUsize::new(0),
            }
        }
    }

    impl StorageKeyProvider for MemoryProvider {
        fn load_key(
            &self,
        ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.load_calls.fetch_add(1, Ordering::SeqCst);

            self.key
                .lock()
                .unwrap()
                .as_ref()
                .copied()
                .map(Zeroizing::new)
                .ok_or(StorageKeyProviderError::NotFound)
        }

        fn create_key(
            &self,
        ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.create_calls.fetch_add(1, Ordering::SeqCst);

            let mut guard = self.key.lock().unwrap();

            if guard.is_some() {
                return Err(StorageKeyProviderError::AlreadyExists);
            }

            let key = [0xA5; STORAGE_KEY_LENGTH];
            *guard = Some(key);
            Ok(Zeroizing::new(key))
        }
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("generate test directory suffix");

            let suffix: String = random.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            random.fill(0);

            let path = std::env::temp_dir()
                .join(format!("byngonet-peer-trust-test-{suffix}"));

            fs::create_dir(&path).expect("create test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(DIRECTORY_MODE))
                .expect("set directory permissions");

            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(
                &self.0,
                fs::Permissions::from_mode(DIRECTORY_MODE),
            );
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture_statement(
        node: NodeIdV2,
        seed: [u8; 32],
        issued_at: u64,
    ) -> IdentityStatementV2 {
        let keypair = DeviceKeyPair::from_seed(&seed);
        IdentityStatementV2::create(node, &keypair, issued_at)
            .expect("create identity statement")
    }

    fn fixture_node() -> NodeIdV2 {
        NodeIdV2::from_bytes([0x31; 32]).unwrap()
    }

    fn open_store(
        directory: &TestDirectory,
        provider: Arc<dyn StorageKeyProvider>,
    ) -> PeerTrustStoreV2 {
        PeerTrustStoreV2::open(directory.path(), provider)
            .expect("open peer-trust store")
    }

    #[test]
    fn opening_store_does_not_access_or_create_storage_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());

        let store = open_store(&directory, provider.clone());

        assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
        assert!(directory.path().join(LOCK_FILE).is_file());

        drop(store);
    }

    #[test]
    fn missing_record_does_not_create_storage_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());

        assert!(store.load(&fixture_node()).unwrap().is_none());
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn load_paired_statement_returns_verified_approval_evidence() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, Arc::new(MemoryProvider::new()));
        let node = fixture_node();
        let statement = fixture_statement(node, [0x42; 32], 1_800_000_000_000);

        assert!(store.load_paired_statement(&node).unwrap().is_none());

        store.approve(&statement, 1_800_000_100_000).unwrap();

        let loaded = store.load_paired_statement(&node).unwrap().unwrap();
        assert_eq!(loaded, statement);
        assert!(loaded.verify().is_ok());
    }

    #[test]
    fn load_paired_statement_rejects_revoked_peer() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, Arc::new(MemoryProvider::new()));
        let node = fixture_node();
        let statement = fixture_statement(node, [0x42; 32], 1_800_000_000_000);

        store.approve(&statement, 1_800_000_100_000).unwrap();
        store.revoke(&node, 1_800_000_200_000).unwrap();

        assert!(store.load_paired_statement(&node).unwrap().is_none());
    }

    #[test]
    fn explicit_approval_persists_and_authorizes_peer() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());

        let statement = fixture_statement(
            fixture_node(),
            [0x42; 32],
            1_800_000_000_000,
        );

        assert!(!store.is_authorized(&statement).unwrap());

        store.approve(&statement, 1_800_000_100_000).unwrap();

        assert!(store.is_authorized(&statement).unwrap());

        let record = store.load(statement.node_id()).unwrap().unwrap();
        assert_eq!(record.state(), PeerTrustStateV2::Paired);
        assert_eq!(record.approved_at_unix_ms(), 1_800_000_100_000);
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);

        let filename = directory.path().join(
            PeerTrustStoreV2::record_name(statement.node_id())
        );
        let metadata = fs::metadata(filename).unwrap();

        assert_eq!(metadata.permissions().mode() & 0o7777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);
    }

    #[test]
    fn approval_of_same_identity_is_idempotent() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());
        let node = fixture_node();

        let first = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        let refreshed = fixture_statement(node, [0x42; 32], 1_800_000_200_000);

        store.approve(&first, 1_800_000_100_000).unwrap();

        let before = store.load(&node).unwrap().unwrap();

        store.approve(&refreshed, 1_800_000_300_000).unwrap();

        let after = store.load(&node).unwrap().unwrap();

        assert_eq!(before, after);
        assert_eq!(after.approved_at_unix_ms(), 1_800_000_100_000);
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn different_key_cannot_replace_active_paired_identity() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());
        let node = fixture_node();

        let first = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        let second = fixture_statement(node, [0x43; 32], 1_800_000_000_000);

        store.approve(&first, 1_800_000_100_000).unwrap();
        let before = store.load(&node).unwrap().unwrap();

        assert!(matches!(
            store.approve(&second, 1_800_000_200_000),
            Err(PeerTrustStoreError::PeerAlreadyPaired)
        ));

        assert_eq!(store.load(&node).unwrap().unwrap(), before);
        assert!(!store.is_authorized(&second).unwrap());
    }

    #[test]
    fn revocation_preserves_evidence_and_removes_authorization() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider);
        let node = fixture_node();

        let statement = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        store.approve(&statement, 1_800_000_100_000).unwrap();

        let before = store.load(&node).unwrap().unwrap();

        store.revoke(&node, 1_800_000_200_000).unwrap();

        let after = store.load(&node).unwrap().unwrap();

        assert_eq!(after.state(), PeerTrustStateV2::Revoked);
        assert_eq!(after.approved_at_unix_ms(), before.approved_at_unix_ms());
        assert_eq!(after.approval_statement(), before.approval_statement());
        assert_eq!(after.revoked_at_unix_ms(), 1_800_000_200_000);
        assert!(!store.is_authorized(&statement).unwrap());
    }

    #[test]
    fn repeated_revocation_preserves_original_timestamp() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, Arc::new(MemoryProvider::new()));
        let node = fixture_node();

        let statement = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        store.approve(&statement, 1_800_000_100_000).unwrap();

        store.revoke(&node, 1_800_000_200_000).unwrap();
        store.revoke(&node, 1_800_000_300_000).unwrap();

        let record = store.load(&node).unwrap().unwrap();
        assert_eq!(record.revoked_at_unix_ms(), 1_800_000_200_000);
    }

    #[test]
    fn explicit_approval_can_repair_revoked_peer_with_new_key() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, Arc::new(MemoryProvider::new()));
        let node = fixture_node();

        let first = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        let replacement = fixture_statement(node, [0x43; 32], 1_800_000_300_000);

        store.approve(&first, 1_800_000_100_000).unwrap();
        store.revoke(&node, 1_800_000_200_000).unwrap();

        assert!(!store.is_authorized(&first).unwrap());

        store.approve(&replacement, 1_800_000_400_000).unwrap();

        assert!(store.is_authorized(&replacement).unwrap());
        assert!(!store.is_authorized(&first).unwrap());

        let record = store.load(&node).unwrap().unwrap();
        assert_eq!(record.state(), PeerTrustStateV2::Paired);
        assert_eq!(record.approval_statement(), &replacement);
        assert_eq!(record.approved_at_unix_ms(), 1_800_000_400_000);
    }

    #[test]
    fn revoke_unknown_peer_does_not_create_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());

        assert!(matches!(
            store.revoke(&fixture_node(), 1_800_000_200_000),
            Err(PeerTrustStoreError::RecordNotFound)
        ));

        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn revoke_never_creates_a_missing_storage_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let store = open_store(&directory, provider.clone());
        let node = fixture_node();

        let statement = fixture_statement(node, [0x42; 32], 1_800_000_000_000);
        store.approve(&statement, 1_800_000_100_000).unwrap();

        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);

        // Simulate loss of the dedicated storage key.
        *provider.key.lock().unwrap() = None;

        assert!(store.revoke(&node, 1_800_000_200_000).is_err());

        // Revocation must not silently generate a replacement key.
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);
    }
}
