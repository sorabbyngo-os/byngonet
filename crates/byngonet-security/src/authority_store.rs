use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    CWD, FileType, FlockOperation, Mode, OFlags, RenameFlags, ResolveFlags, flock, fstat, fsync,
    openat, openat2, renameat_with, unlinkat,
};
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::authority_record::{AUTHORITY_RECORD_LENGTH, AuthorityRecord, AuthorityRecordError};
use crate::encrypted_storage::{EncryptedStorageError, StoragePurpose, decrypt, encrypt};
use crate::owner_authority::{
    AuthorityGenesis, AuthorityKeyPair, OwnerAuthorityError, RecoveryKeyPair,
};
use crate::storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};

const LOCK_FILE: &str = ".authority.lock";
const AUTHORITY_FILE: &str = "authority.record";
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const ENVELOPE_HEADER_LENGTH: usize = 40;
const ENVELOPE_TAG_LENGTH: usize = 16;
const AUTHORITY_ENVELOPE_LENGTH: usize =
    ENVELOPE_HEADER_LENGTH + AUTHORITY_RECORD_LENGTH + ENVELOPE_TAG_LENGTH;

fn read_authority_envelope<R: Read>(reader: R) -> Result<Vec<u8>, AuthorityStoreError> {
    let mut envelope = Vec::with_capacity(AUTHORITY_ENVELOPE_LENGTH + 1);

    reader
        .take((AUTHORITY_ENVELOPE_LENGTH + 1) as u64)
        .read_to_end(&mut envelope)?;

    if envelope.len() != AUTHORITY_ENVELOPE_LENGTH {
        return Err(AuthorityStoreError::InvalidRecordLength);
    }

    Ok(envelope)
}

#[derive(Debug)]
pub enum AuthorityStoreError {
    Io(std::io::Error),
    UnsafeDirectory,
    UnsafeLockFile,
    UnsafeRecordFile,
    RecordNotFound,
    AlreadyExists,
    InvalidRecordLength,
    PublishedDurabilityUnconfirmed(std::io::Error),
    StorageKeyProvider(StorageKeyProviderError),
    EncryptedStorage(EncryptedStorageError),
    AuthorityRecord(AuthorityRecordError),
    OwnerAuthority(OwnerAuthorityError),
}

impl std::fmt::Display for AuthorityStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "authority storage I/O error: {error}"),
            Self::UnsafeDirectory => write!(f, "authority storage directory is unsafe"),
            Self::UnsafeLockFile => write!(f, "authority storage lock file is unsafe"),
            Self::UnsafeRecordFile => write!(f, "authority record file is unsafe"),
            Self::RecordNotFound => write!(f, "owner authority record was not found"),
            Self::AlreadyExists => write!(f, "owner authority has already been established"),
            Self::InvalidRecordLength => write!(f, "authority record file has an invalid length"),
            Self::PublishedDurabilityUnconfirmed(error) => write!(
                f,
                "authority record was published, but directory durability could not be confirmed: {error}"
            ),
            Self::StorageKeyProvider(error) => {
                write!(f, "authority storage key operation failed: {error}")
            }
            Self::EncryptedStorage(error) => {
                write!(f, "authority record encryption failed: {error}")
            }
            Self::AuthorityRecord(error) => {
                write!(f, "authority record validation failed: {error}")
            }
            Self::OwnerAuthority(error) => {
                write!(f, "owner authority cryptographic operation failed: {error}")
            }
        }
    }
}

impl std::error::Error for AuthorityStoreError {}

impl From<std::io::Error> for AuthorityStoreError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rustix::io::Errno> for AuthorityStoreError {
    fn from(value: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(value))
    }
}

impl From<StorageKeyProviderError> for AuthorityStoreError {
    fn from(value: StorageKeyProviderError) -> Self {
        Self::StorageKeyProvider(value)
    }
}

impl From<EncryptedStorageError> for AuthorityStoreError {
    fn from(value: EncryptedStorageError) -> Self {
        Self::EncryptedStorage(value)
    }
}

impl From<AuthorityRecordError> for AuthorityStoreError {
    fn from(value: AuthorityRecordError) -> Self {
        Self::AuthorityRecord(value)
    }
}

impl From<OwnerAuthorityError> for AuthorityStoreError {
    fn from(value: OwnerAuthorityError) -> Self {
        Self::OwnerAuthority(value)
    }
}

/// An independently locked directory for owner-authority persistence.
///
/// Opening this store creates or validates only the lock file. It does not
/// load, create, or replace a storage key or authority record.
pub struct AuthorityStore {
    directory: File,
    _lock: File,
    _path: PathBuf,
    key_provider: Arc<dyn StorageKeyProvider>,
}

impl AuthorityStore {
    /// Open an existing owner-controlled directory without following
    /// symlinks in any path component.
    ///
    /// The directory must be owned by the effective UID and have mode 0700.
    /// An exclusive lock is held for the lifetime of this handle.
    pub fn open(
        path: impl AsRef<Path>,
        key_provider: Arc<dyn StorageKeyProvider>,
    ) -> Result<Self, AuthorityStoreError> {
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

    /// Explicitly establish the owner authority for this store.
    ///
    /// The timestamp is supplied by the caller in Unix milliseconds.
    /// The returned recovery credential is independent of the authority
    /// credential and is never written to the authority record.
    ///
    /// If a storage key already exists without an authority record, that
    /// key is reused. Existing keys are never replaced.
    pub fn establish(
        &self,
        created_at_unix_ms: u64,
    ) -> Result<(AuthorityGenesis, RecoveryKeyPair), AuthorityStoreError> {
        self.ensure_record_absent()?;

        let storage_key = self.load_or_create_storage_key()?;

        let authority = AuthorityKeyPair::generate()?;
        let recovery = RecoveryKeyPair::generate()?;

        let genesis = AuthorityGenesis::create(&authority, &recovery, created_at_unix_ms);

        let record = AuthorityRecord::new(genesis.clone(), authority)?;
        let plaintext = record.to_bytes()?;

        let envelope = encrypt(&*storage_key, StoragePurpose::AuthorityRecord, &plaintext)?;

        if envelope.len() != AUTHORITY_ENVELOPE_LENGTH {
            return Err(AuthorityStoreError::InvalidRecordLength);
        }

        let temporary_name = Self::random_temporary_name()?;

        self.write_temporary_to(&temporary_name, AUTHORITY_FILE, envelope.as_slice())?;

        Ok((genesis, recovery))
    }

    /// Load and authenticate an existing owner authority.
    ///
    /// This operation never creates a storage key or authority record.
    /// The returned record keeps the authority signing credential in
    /// protected in-memory form.
    pub fn load(&self) -> Result<AuthorityRecord, AuthorityStoreError> {
        let file = match openat(
            self.directory.as_fd(),
            AUTHORITY_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => {
                return Err(AuthorityStoreError::RecordNotFound);
            }
            Err(error) => return Err(error.into()),
        };

        Self::validate_record_file(&file)?;

        let stat = fstat(file.as_fd())?;
        if stat.st_size < 0 || stat.st_size as usize != AUTHORITY_ENVELOPE_LENGTH {
            return Err(AuthorityStoreError::InvalidRecordLength);
        }

        let envelope = read_authority_envelope(file)?;

        let storage_key = self.key_provider.load_key()?;

        let plaintext = decrypt(&*storage_key, StoragePurpose::AuthorityRecord, &envelope)?;

        if plaintext.len() != AUTHORITY_RECORD_LENGTH {
            return Err(AuthorityStoreError::InvalidRecordLength);
        }

        AuthorityRecord::from_bytes(&plaintext).map_err(Into::into)
    }

    fn validate_directory(file: &File) -> Result<(), AuthorityStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_dir()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != DIRECTORY_MODE
        {
            return Err(AuthorityStoreError::UnsafeDirectory);
        }

        Ok(())
    }

    fn validate_lock_file(file: &File) -> Result<(), AuthorityStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != FILE_MODE
            || stat.st_nlink != 1
        {
            return Err(AuthorityStoreError::UnsafeLockFile);
        }

        Ok(())
    }

    fn validate_record_file(file: &File) -> Result<(), AuthorityStoreError> {
        let stat = fstat(file.as_fd())?;
        let mode = stat.st_mode as u32;

        if !FileType::from_raw_mode(stat.st_mode).is_file()
            || stat.st_uid != geteuid().as_raw()
            || (mode & 0o7777) != FILE_MODE
            || stat.st_nlink != 1
        {
            return Err(AuthorityStoreError::UnsafeRecordFile);
        }

        Ok(())
    }

    fn ensure_record_absent(&self) -> Result<(), AuthorityStoreError> {
        match openat(
            self.directory.as_fd(),
            AUTHORITY_FILE,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        ) {
            Ok(fd) => {
                let file = File::from(fd);
                Self::validate_record_file(&file)?;
                Err(AuthorityStoreError::AlreadyExists)
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn load_or_create_storage_key(
        &self,
    ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, AuthorityStoreError> {
        match self.key_provider.load_key() {
            Ok(key) => Ok(key),
            Err(StorageKeyProviderError::NotFound) => match self.key_provider.create_key() {
                Ok(key) => Ok(key),
                Err(StorageKeyProviderError::AlreadyExists) => {
                    self.key_provider.load_key().map_err(Into::into)
                }
                Err(error) => Err(error.into()),
            },
            Err(error) => Err(error.into()),
        }
    }

    fn random_temporary_name() -> Result<String, AuthorityStoreError> {
        let mut random = [0u8; 16];

        if let Err(error) = getrandom::fill(&mut random) {
            random.fill(0);
            return Err(AuthorityStoreError::Io(std::io::Error::other(
                error.to_string(),
            )));
        }

        let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        random.fill(0);

        Ok(format!(".authority.tmp-{suffix}"))
    }

    fn write_temporary_to(
        &self,
        temporary_name: &str,
        target_name: &str,
        bytes: &[u8],
    ) -> Result<(), AuthorityStoreError> {
        self.write_temporary_to_with_directory_sync(
            temporary_name,
            target_name,
            bytes,
            |directory| fsync(directory.as_fd()),
        )
    }

    fn write_temporary_to_with_directory_sync(
        &self,
        temporary_name: &str,
        target_name: &str,
        bytes: &[u8],
        sync_directory: impl FnOnce(&File) -> Result<(), rustix::io::Errno>,
    ) -> Result<(), AuthorityStoreError> {
        let fd = openat(
            self.directory.as_fd(),
            temporary_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::from_bits_truncate(FILE_MODE),
        )?;

        let file = File::from(fd);

        let write_result = (|| -> Result<(), AuthorityStoreError> {
            Self::validate_record_file(&file)?;

            let mut writer = &file;
            writer.write_all(bytes)?;
            file.sync_all()?;

            renameat_with(
                self.directory.as_fd(),
                temporary_name,
                self.directory.as_fd(),
                target_name,
                RenameFlags::NOREPLACE,
            )
            .map_err(|error| {
                if error == rustix::io::Errno::EXIST {
                    AuthorityStoreError::AlreadyExists
                } else {
                    AuthorityStoreError::from(error)
                }
            })?;

            sync_directory(&self.directory).map_err(|error| {
                AuthorityStoreError::PublishedDurabilityUnconfirmed(std::io::Error::from(error))
            })?;

            Ok(())
        })();

        if write_result.is_err() {
            let _ = unlinkat(
                self.directory.as_fd(),
                temporary_name,
                rustix::fs::AtFlags::empty(),
            );
        }

        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::fs::hard_link;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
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

        fn with_key(key: [u8; STORAGE_KEY_LENGTH]) -> Self {
            Self {
                key: Mutex::new(Some(key)),
                load_calls: AtomicUsize::new(0),
                create_calls: AtomicUsize::new(0),
            }
        }
    }

    impl StorageKeyProvider for MemoryProvider {
        fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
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

    fn provider() -> Arc<MemoryProvider> {
        Arc::new(MemoryProvider::new())
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("generate test directory suffix");

            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            random.fill(0);

            let path = std::env::temp_dir().join(format!("byngonet-authority-test-{suffix}"));

            fs::create_dir(&path).expect("create test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(DIRECTORY_MODE))
                .expect("set test directory permissions");

            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(DIRECTORY_MODE));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn open_store(
        directory: &TestDirectory,
        provider: Arc<dyn StorageKeyProvider>,
    ) -> AuthorityStore {
        AuthorityStore::open(directory.path(), provider).expect("open authority store")
    }

    #[test]
    fn bounded_reader_rejects_short_input() {
        let input = vec![0u8; AUTHORITY_ENVELOPE_LENGTH - 1];

        assert!(matches!(
            read_authority_envelope(std::io::Cursor::new(input)),
            Err(AuthorityStoreError::InvalidRecordLength)
        ));
    }

    #[test]
    fn bounded_reader_rejects_input_longer_than_envelope() {
        assert!(matches!(
            read_authority_envelope(std::io::repeat(0)),
            Err(AuthorityStoreError::InvalidRecordLength)
        ));
    }

    #[test]
    fn second_store_handle_waits_for_exclusive_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let directory = TestDirectory::new();
        let first = open_store(&directory, provider());

        let second_path = directory.path().to_path_buf();
        let (started_tx, started_rx) = mpsc::channel();
        let (opened_tx, opened_rx) = mpsc::channel();

        let second_thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();

            let second = AuthorityStore::open(&second_path, provider());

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
        assert!(opened, "second handle failed to open the authority store");
    }

    #[test]
    fn opening_store_creates_only_lock_file_and_does_not_call_provider() {
        let directory = TestDirectory::new();
        let provider = provider();

        let store = AuthorityStore::open(directory.path(), provider.clone()).unwrap();

        assert_eq!(provider.load_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
        assert!(directory.path().join(LOCK_FILE).is_file());
        assert!(!directory.path().join(AUTHORITY_FILE).exists());

        drop(store);
    }

    #[test]
    fn reports_published_record_when_directory_sync_fails() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, provider());
        let temporary_name = ".authority.tmp-durability-test";
        let target_name = AUTHORITY_FILE;
        let bytes = b"published authority record";

        let result = store.write_temporary_to_with_directory_sync(
            temporary_name,
            target_name,
            bytes,
            |_| Err(rustix::io::Errno::IO),
        );

        assert!(matches!(
            result,
            Err(AuthorityStoreError::PublishedDurabilityUnconfirmed(_))
        ));

        let published = directory.path().join(target_name);
        assert_eq!(fs::read(&published).unwrap(), bytes);
        assert!(!directory.path().join(temporary_name).exists());

        let entries: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();

        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|name| name == LOCK_FILE));
        assert!(entries.iter().any(|name| name == AUTHORITY_FILE));
    }

    #[test]
    fn establishes_and_loads_authority() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider.clone());

        let (genesis, recovery) = store.establish(1_800_000_000_000).unwrap();

        assert_eq!(genesis.recovery_public_key(), recovery.public_key());
        assert_ne!(genesis.authority_public_key(), recovery.public_key());

        let metadata = fs::metadata(directory.path().join(AUTHORITY_FILE)).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);

        let persisted = fs::read(directory.path().join(AUTHORITY_FILE)).unwrap();
        assert!(
            !persisted
                .windows(b"SORABBYNGO-BYNGONET-OWNER-AUTHORITY-RECORD-V1".len())
                .any(|window| window == b"SORABBYNGO-BYNGONET-OWNER-AUTHORITY-RECORD-V1")
        );

        let loaded = store.load().unwrap();

        assert_eq!(loaded.genesis().authority_id(), genesis.authority_id());
        assert_eq!(
            loaded.genesis().recovery_public_key(),
            recovery.public_key()
        );

        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn load_does_not_create_missing_storage_key() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider.clone());

        assert!(matches!(
            store.load(),
            Err(AuthorityStoreError::RecordNotFound)
        ));

        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn establish_refuses_to_replace_existing_record() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider.clone());

        store.establish(1_800_000_000_000).unwrap();

        let before = fs::read(directory.path().join(AUTHORITY_FILE)).unwrap();

        assert!(matches!(
            store.establish(1_800_000_000_001),
            Err(AuthorityStoreError::AlreadyExists)
        ));

        let after = fs::read(directory.path().join(AUTHORITY_FILE)).unwrap();

        assert_eq!(before, after);
        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn reuses_orphaned_storage_key() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::with_key([0x6C; STORAGE_KEY_LENGTH]));
        let store = open_store(&directory, provider.clone());

        store.establish(1_800_000_000_000).unwrap();

        assert_eq!(provider.create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(provider.load_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rejects_directory_with_unsafe_permissions() {
        let directory = TestDirectory::new();

        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();

        assert!(matches!(
            AuthorityStore::open(directory.path(), provider()),
            Err(AuthorityStoreError::UnsafeDirectory)
        ));
    }

    #[test]
    fn rejects_symlinked_storage_directory() {
        let parent = TestDirectory::new();
        let real = parent.path().join("real");
        let linked = parent.path().join("linked");

        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
        symlink(&real, &linked).unwrap();

        assert!(AuthorityStore::open(&linked, provider()).is_err());
    }

    #[test]
    fn rejects_symlinked_lock_file() {
        let directory = TestDirectory::new();
        let external = directory.path().join("external-lock-target");

        fs::write(&external, b"not a lock").unwrap();
        fs::set_permissions(&external, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        symlink(&external, directory.path().join(LOCK_FILE)).unwrap();

        assert!(AuthorityStore::open(directory.path(), provider()).is_err());
    }

    #[test]
    fn rejects_hard_linked_lock_file() {
        let directory = TestDirectory::new();
        let lock = directory.path().join(LOCK_FILE);
        let second_link = directory.path().join("second-lock-link");

        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        hard_link(&lock, &second_link).unwrap();

        assert!(matches!(
            AuthorityStore::open(directory.path(), provider()),
            Err(AuthorityStoreError::UnsafeLockFile)
        ));
    }

    #[test]
    fn rejects_symlinked_authority_record() {
        let directory = TestDirectory::new();
        let store = open_store(&directory, provider());
        let external = directory.path().join("external-record");

        fs::write(&external, b"not an authority record").unwrap();
        fs::set_permissions(&external, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        symlink(&external, directory.path().join(AUTHORITY_FILE)).unwrap();

        assert!(matches!(store.load(), Err(AuthorityStoreError::Io(_))));
    }

    #[test]
    fn rejects_hard_linked_authority_record() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider);

        store.establish(1_800_000_000_000).unwrap();

        let record = directory.path().join(AUTHORITY_FILE);
        let second_link = directory.path().join("second-record-link");
        hard_link(&record, &second_link).unwrap();

        assert!(matches!(
            store.load(),
            Err(AuthorityStoreError::UnsafeRecordFile)
        ));
    }

    #[test]
    fn rejects_corrupted_authority_record() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider);

        store.establish(1_800_000_000_000).unwrap();

        let record = directory.path().join(AUTHORITY_FILE);
        let mut bytes = fs::read(&record).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x80;
        fs::write(&record, &bytes).unwrap();

        assert!(matches!(
            store.load(),
            Err(AuthorityStoreError::EncryptedStorage(
                EncryptedStorageError::AuthenticationFailed
            ))
        ));
    }

    #[test]
    fn rejects_oversized_authority_record() {
        let directory = TestDirectory::new();
        let provider = provider();
        let store = open_store(&directory, provider);

        store.establish(1_800_000_000_000).unwrap();

        let record = directory.path().join(AUTHORITY_FILE);
        let mut bytes = fs::read(&record).unwrap();
        bytes.push(0);
        fs::write(&record, &bytes).unwrap();

        assert!(matches!(
            store.load(),
            Err(AuthorityStoreError::InvalidRecordLength)
        ));
    }

    #[test]
    fn rejects_wrong_storage_key() {
        let directory = TestDirectory::new();
        let first_provider = provider();
        let first_store = open_store(&directory, first_provider);

        first_store.establish(1_800_000_000_000).unwrap();
        drop(first_store);

        let wrong_provider = Arc::new(MemoryProvider::with_key([0x3D; STORAGE_KEY_LENGTH]));
        let second_store = open_store(&directory, wrong_provider);

        assert!(matches!(
            second_store.load(),
            Err(AuthorityStoreError::EncryptedStorage(
                EncryptedStorageError::AuthenticationFailed
            ))
        ));
    }
}
