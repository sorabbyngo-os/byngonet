//! Safe staging and publication of incoming Byngonet files.
//!
//! Peer-provided filenames are treated only as destination basenames.
//! Temporary files are generated from transfer IDs and created exclusively.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::transfer::{MAX_TRANSFER_BYTES, TransferDirection, TransferId, TransferSpec};

#[derive(Debug)]
pub struct TransferFileStore {
    root: PathBuf,
}

impl TransferFileStore {
    /// Open a storage directory controlled by the local application.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;

        let metadata = fs::symlink_metadata(root)?;
        if !metadata.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transfer storage root must be a real directory",
            ));
        }

        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Create an exclusively owned staging file for an incoming transfer.
    pub fn begin_receive(&self, spec: TransferSpec, filename: &str) -> io::Result<IncomingFile> {
        spec.validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        if spec.direction != TransferDirection::Receive {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "file staging requires a receiving transfer",
            ));
        }

        validate_filename(filename)?;

        if spec.total_bytes > MAX_TRANSFER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transfer exceeds storage size limit",
            ));
        }

        let staging_path = self.root.join(staging_filename(spec.id));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging_path)?;

        Ok(IncomingFile {
            file: Some(file),
            staging_path,
            destination_path: self.root.join(filename),
            total_bytes: spec.total_bytes,
            chunk_size: spec.chunk_size,
            transferred_bytes: 0,
            next_chunk_index: 0,
            published: false,
        })
    }
}

/// An incoming file remains private in staging until publish succeeds.
#[derive(Debug)]
pub struct IncomingFile {
    file: Option<File>,
    staging_path: PathBuf,
    destination_path: PathBuf,
    total_bytes: u64,
    chunk_size: u32,
    transferred_bytes: u64,
    next_chunk_index: u64,
    published: bool,
}

impl IncomingFile {
    pub fn transferred_bytes(&self) -> u64 {
        self.transferred_bytes
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn write_chunk(&mut self, index: u64, data: &[u8]) -> io::Result<()> {
        if self.published || self.file.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incoming file is no longer writable",
            ));
        }

        if index != self.next_chunk_index {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected transfer chunk index",
            ));
        }

        if self.transferred_bytes >= self.total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "transfer already contains all declared bytes",
            ));
        }

        let remaining = self.total_bytes - self.transferred_bytes;
        let expected = remaining.min(u64::from(self.chunk_size)) as usize;

        if data.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "chunk length does not match transfer specification",
            ));
        }

        let file = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "staging file is closed"))?;

        file.write_all(data)?;

        self.transferred_bytes += data.len() as u64;
        self.next_chunk_index += 1;

        Ok(())
    }

    /// Atomically publish without replacing an existing destination.
    pub fn publish(mut self) -> io::Result<PathBuf> {
        if self.transferred_bytes != self.total_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot publish an incomplete transfer",
            ));
        }

        let file = self
            .file
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "staging file is closed"))?;

        file.sync_all()?;
        drop(file);

        // A hard link creates the destination atomically and fails if it
        // already exists. Unlike rename, it does not overwrite another file.
        fs::hard_link(&self.staging_path, &self.destination_path)?;

        // Make the directory entry durable before removing the staging name.
        File::open(&self.staging_path.parent().unwrap_or(Path::new(".")))?.sync_all()?;

        fs::remove_file(&self.staging_path)?;
        self.published = true;

        Ok(self.destination_path.clone())
    }
}

impl Drop for IncomingFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.staging_path);
        }
    }
}

fn validate_filename(filename: &str) -> io::Result<()> {
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.len() > 255
        || !filename
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination filename contains invalid characters",
        ));
    }

    Ok(())
}

fn staging_filename(id: TransferId) -> String {
    let mut name = String::from(".byngonet-");
    for byte in id.0 {
        use std::fmt::Write as _;
        let _ = write!(name, "{byte:02x}");
    }
    name.push_str(".part");
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_directory() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "byngonet-transfer-storage-{}-{nonce}",
            std::process::id()
        ))
    }

    fn spec(id: u8, total_bytes: u64) -> TransferSpec {
        TransferSpec {
            id: TransferId([id; 16]),
            direction: TransferDirection::Receive,
            total_bytes,
            chunk_size: 4,
        }
    }

    #[test]
    fn receives_and_publishes_file() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        let mut incoming = store.begin_receive(spec(1, 7), "document.bin").unwrap();
        incoming.write_chunk(0, b"abcd").unwrap();
        incoming.write_chunk(1, b"efg").unwrap();

        let destination = incoming.publish().unwrap();
        assert_eq!(fs::read(destination).unwrap(), b"abcdefg");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_incomplete_publication() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        let incoming = store.begin_receive(spec(2, 8), "incomplete.bin").unwrap();
        assert!(incoming.publish().is_err());
        assert!(!root.join("incomplete.bin").exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_out_of_order_chunks() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        let mut incoming = store.begin_receive(spec(3, 8), "ordered.bin").unwrap();
        assert!(incoming.write_chunk(1, b"abcd").is_err());
        assert_eq!(incoming.transferred_bytes(), 0);

        drop(incoming);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refuses_to_overwrite_existing_destination() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        fs::write(root.join("existing.bin"), b"original").unwrap();

        let mut incoming = store.begin_receive(spec(4, 4), "existing.bin").unwrap();
        incoming.write_chunk(0, b"evil").unwrap();

        assert!(incoming.publish().is_err());
        assert_eq!(fs::read(root.join("existing.bin")).unwrap(), b"original");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_path_traversal_and_invalid_names() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        for name in ["../escape", "/absolute", ".", "..", "bad/name", "bad name"] {
            assert!(store.begin_receive(spec(5, 0), name).is_err());
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn removes_abandoned_staging_file() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        let incoming = store.begin_receive(spec(6, 4), "abandoned.bin").unwrap();
        let staging = incoming.staging_path.clone();
        assert!(staging.exists());

        drop(incoming);

        assert!(!staging.exists());
        assert!(!root.join("abandoned.bin").exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_sending_transfer() {
        let root = temporary_directory();
        let store = TransferFileStore::new(&root).unwrap();

        let mut sending = spec(7, 4);
        sending.direction = TransferDirection::Send;

        assert!(store.begin_receive(sending, "outgoing.bin").is_err());

        fs::remove_dir_all(root).unwrap();
    }
}
