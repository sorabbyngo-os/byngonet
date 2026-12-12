use std::fs::File;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    CWD, FileType, FlockOperation, Mode, OFlags, ResolveFlags, flock, fstat, openat, openat2,
};
use rustix::process::geteuid;

use crate::storage_key::StorageKeyProvider;

const LOCK_FILE: &str = ".authority.lock";
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

#[derive(Debug)]
pub enum AuthorityStoreError {
    Io(std::io::Error),
    UnsafeDirectory,
    UnsafeLockFile,
}

impl std::fmt::Display for AuthorityStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "authority storage I/O error: {error}"),
            Self::UnsafeDirectory => {
                write!(f, "authority storage directory is unsafe")
            }
            Self::UnsafeLockFile => {
                write!(f, "authority storage lock file is unsafe")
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

/// An independently locked directory for owner-authority persistence.
///
/// Opening this store does not create, load, or replace any storage key,
/// authority record, or recovery key.
pub struct AuthorityStore {
    _directory: File,
    _lock: File,
    _path: PathBuf,
    _key_provider: Arc<dyn StorageKeyProvider>,
}

impl AuthorityStore {
    /// Open an existing owner-controlled directory without following
    /// symlinks in any path component.
    ///
    /// The directory must be owned by the effective UID and have mode 0700.
    /// The exclusive lock is held for the lifetime of this handle.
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
            _directory: directory,
            _lock: lock,
            _path: path.to_path_buf(),
            _key_provider: key_provider,
        })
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_key::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use zeroize::Zeroizing;

    #[derive(Default)]
    struct CountingProvider {
        calls: AtomicUsize,
    }

    impl StorageKeyProvider for CountingProvider {
        fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(StorageKeyProviderError::NotFound)
        }

        fn create_key(
            &self,
        ) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(StorageKeyProviderError::NotFound)
        }
    }

    fn test_provider() -> Arc<CountingProvider> {
        Arc::new(CountingProvider::default())
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("generate test directory suffix");

            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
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

    #[test]
    fn opens_existing_directory_and_creates_only_lock_file() {
        let directory = TestDirectory::new();

        let provider = test_provider();
        let store =
            AuthorityStore::open(directory.path(), provider.clone()).expect("open authority store");

        assert_eq!(provider.calls.load(Ordering::SeqCst), 0);

        assert!(directory.path().join(LOCK_FILE).is_file());
        assert!(!directory.path().join("authority.record").exists());
        assert!(!directory.path().join("authority.transition").exists());

        let metadata = fs::metadata(directory.path().join(LOCK_FILE)).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);

        drop(store);
    }

    #[test]
    fn rejects_directory_with_unsafe_permissions() {
        let directory = TestDirectory::new();

        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();

        assert!(matches!(
            AuthorityStore::open(directory.path(), test_provider()),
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

        assert!(AuthorityStore::open(&linked, test_provider()).is_err());
    }

    #[test]
    fn rejects_symlinked_lock_file() {
        let directory = TestDirectory::new();
        let external = directory.path().join("external-lock-target");

        fs::write(&external, b"not a lock").unwrap();
        fs::set_permissions(&external, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        symlink(&external, directory.path().join(LOCK_FILE)).unwrap();

        assert!(AuthorityStore::open(directory.path(), test_provider()).is_err());
    }

    #[test]
    fn rejects_hard_linked_lock_file() {
        let directory = TestDirectory::new();
        let lock = directory.path().join(LOCK_FILE);
        let second_link = directory.path().join("second-lock-link");

        fs::write(&lock, b"").unwrap();
        fs::set_permissions(&lock, fs::Permissions::from_mode(FILE_MODE)).unwrap();
        fs::hard_link(&lock, &second_link).unwrap();

        assert!(matches!(
            AuthorityStore::open(directory.path(), test_provider()),
            Err(AuthorityStoreError::UnsafeLockFile)
        ));
    }

    #[test]
    fn opening_store_does_not_create_authority_records() {
        let directory = TestDirectory::new();

        let store = AuthorityStore::open(directory.path(), test_provider()).unwrap();

        let entries: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();

        assert_eq!(entries.len(), 1);
        assert!(entries.iter().any(|name| name == LOCK_FILE));

        drop(store);
    }
}
