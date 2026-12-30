//! Linux Unix Domain Socket transport.
//!
//! Socket permissions and kernel peer credentials establish a local
//! transport boundary. They do not replace service-side authorization.

use crate::ipc::framing::{self, FrameError};
use crate::ipc::protocol::{IpcEnvelope, IpcProtocolError};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// Kernel-reported identity of the process at the other end of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// Errors encountered while exchanging typed IPC messages.
#[derive(Debug)]
pub enum IpcConnectionError {
    Frame(FrameError),
    Protocol(IpcProtocolError),
}

impl std::fmt::Display for IpcConnectionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Frame(error) => write!(formatter, "IPC framing error: {error}"),
            Self::Protocol(error) => write!(formatter, "IPC protocol error: {error}"),
        }
    }
}

impl std::error::Error for IpcConnectionError {}

impl From<FrameError> for IpcConnectionError {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl From<IpcProtocolError> for IpcConnectionError {
    fn from(error: IpcProtocolError) -> Self {
        Self::Protocol(error)
    }
}

/// A connected local IPC stream with its kernel-reported peer identity.
#[derive(Debug)]
pub struct IpcConnection {
    stream: UnixStream,
    peer: PeerCredentials,
}

impl IpcConnection {
    fn new(stream: UnixStream) -> io::Result<Self> {
        let peer = peer_credentials(&stream)?;
        Ok(Self { stream, peer })
    }

    /// Returns the credentials reported by the Linux kernel.
    ///
    /// These values are identity information, not an authorization decision.
    pub fn peer_credentials(&self) -> PeerCredentials {
        self.peer
    }

    /// Reads one bounded IPC frame.
    pub fn read_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        framing::read_frame(&mut self.stream)
    }

    /// Writes one bounded IPC frame.
    pub fn write_frame(&mut self, payload: &[u8]) -> Result<(), FrameError> {
        framing::write_frame(&mut self.stream, payload)
    }

    /// Reads and validates one versioned Protobuf IPC message.
    pub fn read_message(&mut self) -> Result<Option<IpcEnvelope>, IpcConnectionError> {
        let Some(frame) = self.read_frame()? else {
            return Ok(None);
        };

        Ok(Some(IpcEnvelope::decode(&frame)?))
    }

    /// Encodes and writes one validated versioned Protobuf IPC message.
    pub fn write_message(&mut self, message: &IpcEnvelope) -> Result<(), IpcConnectionError> {
        let encoded = message.encode()?;
        self.write_frame(&encoded)?;
        Ok(())
    }
}

/// A bound local IPC listener.
#[derive(Debug)]
pub struct IpcListener {
    listener: UnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl IpcListener {
    /// Binds a socket inside a directory owned by the current user with
    /// no group or other permission bits.
    ///
    /// The socket itself is changed to mode 0600 immediately after binding.
    /// A private parent directory prevents other users from reaching the
    /// socket during setup.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        validate_private_parent(&path)?;

        let listener = UnixListener::bind(&path)?;

        if let Err(error) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        {
            drop(listener);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }

        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => metadata,
            Ok(_) => {
                drop(listener);
                let _ = std::fs::remove_file(&path);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bound IPC path is not a socket",
                ));
            }
            Err(error) => {
                drop(listener);
                return Err(error);
            }
        };

        Ok(Self {
            listener,
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    /// Configures whether accepting connections blocks.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.listener.set_nonblocking(nonblocking)
    }

    /// Accepts a connection and obtains its kernel-reported peer credentials.
    pub fn accept(&self) -> io::Result<IpcConnection> {
        let (stream, _) = self.listener.accept()?;
        IpcConnection::new(stream)
    }

    /// Returns the socket filesystem path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the bound socket's local address.
    pub fn local_addr(&self) -> io::Result<std::os::unix::net::SocketAddr> {
        self.listener.local_addr()
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        // Do not unlink a path that another process may have replaced.
        if let Ok(metadata) = std::fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Connects to a local IPC socket and obtains the server's peer credentials.
pub fn connect(path: impl AsRef<Path>) -> io::Result<IpcConnection> {
    let stream = UnixStream::connect(path)?;
    IpcConnection::new(stream)
}

/// Retrieves Linux SO_PEERCRED values from a connected Unix stream.
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let credentials = rustix::net::sockopt::socket_peercred(stream).map_err(io::Error::from)?;

    Ok(PeerCredentials {
        pid: credentials.pid.as_raw_pid(),
        uid: credentials.uid.as_raw(),
        gid: credentials.gid.as_raw(),
    })
}

fn validate_private_parent(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let metadata = std::fs::metadata(parent)?;

    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "IPC socket parent is not a directory",
        ));
    }

    let effective_uid = rustix::process::geteuid().as_raw();

    if metadata.uid() != effective_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPC socket parent is not owned by the effective user",
        ));
    }

    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "IPC socket parent must have no group or other permissions",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("byngonet-ipc-{}-{id}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("ipc.sock")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn binds_socket_with_restrictive_permissions() {
        let directory = TestDirectory::new();
        let path = directory.socket();
        let listener = IpcListener::bind(&path).unwrap();

        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(listener.path(), path);
    }

    #[test]
    fn rejects_parent_directory_with_other_permissions() {
        let path =
            std::env::temp_dir().join(format!("byngonet-ipc-insecure-{}", std::process::id()));

        std::fs::create_dir_all(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let result = IpcListener::bind(path.join("ipc.sock"));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);

        let _ = std::fs::remove_dir(&path);
    }

    #[test]
    fn obtains_kernel_peer_credentials() {
        let directory = TestDirectory::new();
        let listener = IpcListener::bind(directory.socket()).unwrap();

        let client_path = listener.path().to_path_buf();
        let client = std::thread::spawn(move || connect(client_path).unwrap());

        let server_connection = listener.accept().unwrap();
        let client_connection = client.join().unwrap();

        let server_peer = server_connection.peer_credentials();
        let client_peer = client_connection.peer_credentials();

        // Both endpoints are in this test process.
        assert_eq!(server_peer.pid, std::process::id() as i32);
        assert_eq!(client_peer.pid, std::process::id() as i32);

        // Both endpoints belong to the same effective user and group.
        assert_eq!(server_peer.uid, client_peer.uid);
        assert_eq!(server_peer.gid, client_peer.gid);
    }

    #[test]
    fn exchanges_bounded_frames_over_socket() {
        let directory = TestDirectory::new();
        let listener = IpcListener::bind(directory.socket()).unwrap();

        let client_path = listener.path().to_path_buf();
        let client = std::thread::spawn(move || {
            let mut connection = connect(client_path).unwrap();
            connection.write_frame(b"byngonet-ipc-test").unwrap();
        });

        let mut server_connection = listener.accept().unwrap();
        let received = server_connection.read_frame().unwrap();

        client.join().unwrap();
        assert_eq!(received.as_deref(), Some(b"byngonet-ipc-test".as_slice()));
    }

    #[test]
    fn exchanges_typed_messages_over_socket() {
        use crate::ipc::protocol::{IpcEnvelope, IpcMessageType};

        let directory = TestDirectory::new();
        let listener = IpcListener::bind(directory.socket()).unwrap();
        let client_path = listener.path().to_path_buf();

        let client = std::thread::spawn(move || {
            let mut connection = connect(client_path).unwrap();
            let message = IpcEnvelope::new(
                IpcMessageType::Request,
                [0x42; 16],
                b"typed ipc request".to_vec(),
            );
            connection.write_message(&message).unwrap();
        });

        let mut server = listener.accept().unwrap();
        let received = server.read_message().unwrap().unwrap();

        client.join().unwrap();

        assert_eq!(received.kind().unwrap(), IpcMessageType::Request);
        assert_eq!(received.request_id, vec![0x42; 16]);
        assert_eq!(received.payload, b"typed ipc request");
    }

    #[test]
    fn removes_only_its_own_socket_on_drop() {
        let directory = TestDirectory::new();
        let path = directory.socket();

        {
            let _listener = IpcListener::bind(&path).unwrap();
            assert!(path.exists());
        }

        assert!(!path.exists());
    }
}
