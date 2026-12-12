//! Safe persistence for passphrase-protected recovery backup artifacts.
//!
//! This module is crate-private. It writes an already-encrypted backup;
//! it does not create, decrypt, or export recovery credentials.

use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::Path;

use rustix::fs::{
    CWD, FileType, Mode, OFlags, RenameFlags, ResolveFlags, fstat, fsync, openat, openat2,
    renameat_with, unlinkat,
};
use rustix::process::geteuid;
use zeroize::Zeroizing;

use crate::recovery_backup::BACKUP_LENGTH;

const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

#[derive(Debug)]
pub(crate) enum RecoveryBackupFileError {
    Io(std::io::Error),
    UnsafeDirectory,
    UnsafeFile,
    InvalidFileName,
    InvalidBackupLength,
    AlreadyExists,
    PublishedDurabilityUnconfirmed(std::io::Error),
}

impl std::fmt::Display for RecoveryBackupFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "recovery backup file I/O error: {error}"),
            Self::UnsafeDirectory => write!(f, "recovery backup directory is unsafe"),
            Self::UnsafeFile => write!(f, "recovery backup temporary file is unsafe"),
            Self::InvalidFileName => write!(f, "recovery backup filename is invalid"),
            Self::InvalidBackupLength => write!(f, "recovery backup has an invalid length"),
            Self::AlreadyExists => write!(f, "recovery backup destination already exists"),
            Self::PublishedDurabilityUnconfirmed(error) => write!(
                f,
                "recovery backup was published, but directory durability could not be confirmed: {error}"
            ),
        }
    }
}

impl std::error::Error for RecoveryBackupFileError {}

impl From<std::io::Error> for RecoveryBackupFileError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<rustix::io::Errno> for RecoveryBackupFileError {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(std::io::Error::from(error))
    }
}

/// Write an already-encrypted backup into an owner-controlled directory.
///
/// The directory path is opened without following symlinks. The destination
/// must be a single filename. Publication is atomic and never replaces an
/// existing destination.
pub(crate) fn write_backup_file(
    directory_path: impl AsRef<Path>,
    file_name: &str,
    backup: &Zeroizing<Vec<u8>>,
) -> Result<(), RecoveryBackupFileError> {
    validate_file_name(file_name)?;

    if backup.len() != BACKUP_LENGTH {
        return Err(RecoveryBackupFileError::InvalidBackupLength);
    }

    let directory_fd = openat2(
        CWD,
        directory_path.as_ref(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    )?;

    let directory = File::from(directory_fd);
    validate_directory(&directory)?;

    let temporary_name = random_temporary_name()?;
    write_temporary_to(&directory, &temporary_name, file_name, backup.as_slice())
}

fn validate_file_name(file_name: &str) -> Result<(), RecoveryBackupFileError> {
    if file_name.is_empty()
        || file_name.len() > 255
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\0')
    {
        return Err(RecoveryBackupFileError::InvalidFileName);
    }

    Ok(())
}

fn validate_directory(directory: &File) -> Result<(), RecoveryBackupFileError> {
    let stat = fstat(directory.as_fd())?;
    let mode = stat.st_mode as u32;

    if !FileType::from_raw_mode(stat.st_mode).is_dir()
        || stat.st_uid != geteuid().as_raw()
        || (mode & 0o7777) != DIRECTORY_MODE
    {
        return Err(RecoveryBackupFileError::UnsafeDirectory);
    }

    Ok(())
}

fn validate_temporary_file(file: &File) -> Result<(), RecoveryBackupFileError> {
    let stat = fstat(file.as_fd())?;
    let mode = stat.st_mode as u32;

    if !FileType::from_raw_mode(stat.st_mode).is_file()
        || stat.st_uid != geteuid().as_raw()
        || (mode & 0o7777) != FILE_MODE
        || stat.st_nlink != 1
    {
        return Err(RecoveryBackupFileError::UnsafeFile);
    }

    Ok(())
}

fn random_temporary_name() -> Result<String, RecoveryBackupFileError> {
    let mut random = [0u8; 16];

    if let Err(error) = getrandom::fill(&mut random) {
        random.fill(0);
        return Err(RecoveryBackupFileError::Io(std::io::Error::other(
            error.to_string(),
        )));
    }

    let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    random.fill(0);

    Ok(format!(".byngonet-recovery-tmp-{suffix}"))
}

fn write_temporary_to(
    directory: &File,
    temporary_name: &str,
    target_name: &str,
    bytes: &[u8],
) -> Result<(), RecoveryBackupFileError> {
    write_temporary_to_with_directory_sync(
        directory,
        temporary_name,
        target_name,
        bytes,
        |directory| fsync(directory.as_fd()),
    )
}

fn write_temporary_to_with_directory_sync(
    directory: &File,
    temporary_name: &str,
    target_name: &str,
    bytes: &[u8],
    sync_directory: impl FnOnce(&File) -> Result<(), rustix::io::Errno>,
) -> Result<(), RecoveryBackupFileError> {
    let fd = openat(
        directory.as_fd(),
        temporary_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_bits_truncate(FILE_MODE),
    )?;

    let file = File::from(fd);

    let write_result = (|| -> Result<(), RecoveryBackupFileError> {
        validate_temporary_file(&file)?;

        let mut writer = &file;
        writer.write_all(bytes)?;
        file.sync_all()?;

        renameat_with(
            directory.as_fd(),
            temporary_name,
            directory.as_fd(),
            target_name,
            RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                RecoveryBackupFileError::AlreadyExists
            } else {
                RecoveryBackupFileError::from(error)
            }
        })?;

        sync_directory(directory).map_err(|error| {
            RecoveryBackupFileError::PublishedDurabilityUnconfirmed(std::io::Error::from(error))
        })?;

        Ok(())
    })();

    if write_result.is_err() {
        let _ = unlinkat(
            directory.as_fd(),
            temporary_name,
            rustix::fs::AtFlags::empty(),
        );
    }

    write_result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0u8; 12];
            getrandom::fill(&mut random).expect("test randomness");

            let suffix: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
            random.fill(0);

            let path = std::env::temp_dir().join(format!("byngonet-recovery-test-{suffix}"));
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

    fn test_backup() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(vec![0x5A; BACKUP_LENGTH])
    }

    #[test]
    fn writes_private_backup_file() {
        let directory = TestDirectory::new();
        let backup = test_backup();

        write_backup_file(directory.path(), "owner-recovery.byngrec", &backup).unwrap();

        let path = directory.path().join("owner-recovery.byngrec");
        assert_eq!(fs::read(&path).unwrap(), backup.as_slice());

        let metadata = fs::metadata(path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, FILE_MODE);
        assert_eq!(metadata.nlink(), 1);

        let entries: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "owner-recovery.byngrec");
    }

    #[test]
    fn reports_published_file_when_directory_sync_fails() {
        let directory = TestDirectory::new();
        let backup = test_backup();

        let result = write_temporary_to_with_directory_sync(
            &File::open(directory.path()).unwrap(),
            ".byngonet-recovery-test-temp",
            "published.byngrec",
            backup.as_slice(),
            |_| Err(rustix::io::Errno::IO),
        );

        assert!(matches!(
            result,
            Err(RecoveryBackupFileError::PublishedDurabilityUnconfirmed(_))
        ));

        let published = directory.path().join("published.byngrec");
        assert_eq!(fs::read(&published).unwrap(), backup.as_slice());

        let entries: Vec<_> = fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "published.byngrec");
    }

    #[test]
    fn refuses_to_overwrite_existing_backup() {
        let directory = TestDirectory::new();
        let target = directory.path().join("existing.byngrec");
        fs::write(&target, b"original").unwrap();

        let backup = test_backup();
        assert!(matches!(
            write_backup_file(directory.path(), "existing.byngrec", &backup),
            Err(RecoveryBackupFileError::AlreadyExists)
        ));

        assert_eq!(fs::read(target).unwrap(), b"original");
    }

    #[test]
    fn rejects_path_like_filenames() {
        let directory = TestDirectory::new();
        let backup = test_backup();

        for name in ["", ".", "..", "../backup", "nested/backup", "bad\0name"] {
            assert!(matches!(
                write_backup_file(directory.path(), name, &backup),
                Err(RecoveryBackupFileError::InvalidFileName)
            ));
        }
    }

    #[test]
    fn rejects_invalid_backup_length() {
        let directory = TestDirectory::new();
        let backup = Zeroizing::new(vec![0x5A; BACKUP_LENGTH - 1]);

        assert!(matches!(
            write_backup_file(directory.path(), "backup.byngrec", &backup),
            Err(RecoveryBackupFileError::InvalidBackupLength)
        ));
    }

    #[test]
    fn rejects_directory_with_unsafe_permissions() {
        let directory = TestDirectory::new();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o750)).unwrap();

        assert!(matches!(
            write_backup_file(directory.path(), "backup.byngrec", &test_backup()),
            Err(RecoveryBackupFileError::UnsafeDirectory)
        ));
    }

    #[test]
    fn rejects_symlinked_directory() {
        let parent = TestDirectory::new();
        let real = parent.path().join("real");
        let linked = parent.path().join("linked");

        fs::create_dir(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(DIRECTORY_MODE)).unwrap();
        symlink(&real, &linked).unwrap();

        assert!(write_backup_file(&linked, "backup.byngrec", &test_backup()).is_err());
    }
}
