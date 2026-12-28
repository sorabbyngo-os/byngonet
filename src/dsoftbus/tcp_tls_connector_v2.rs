//! TLS 1.3 TCP connector for explicitly discovered IPv4/IPv6 candidates.
//!
//! TLS verifies the configured trust chain and endpoint IP SAN. Byngonet V2
//! remains responsible for peer identity, pairing, and authorization.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE;

use super::candidate_registry_v2::{CandidateRegistry, CandidateRegistryError};
use super::connector_v2::{CandidateConnector, ConnectedTransport, ConnectorError, TransportError};
use super::discovery_backend_v2::{BackendCandidateHandle, DiscoveryBackend};
use super::discovery_v2::CandidateBackendId;
use super::explicit_address_backend_v2::ExplicitAddressBackendV2;

const ALPN_PROTOCOL: &[u8] = b"byngonet/2";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TcpTlsConnectorConfigError {
    EmptyRootStore,
    InvalidTlsConfiguration,
}

impl std::fmt::Display for TcpTlsConnectorConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyRootStore => f.write_str("TLS trusted root store is empty"),
            Self::InvalidTlsConfiguration => f.write_str("TLS client configuration failed"),
        }
    }
}

impl std::error::Error for TcpTlsConnectorConfigError {}

/// Connects candidates belonging to one explicit-address backend.
pub struct TcpTlsConnectorV2 {
    backend_id: CandidateBackendId,
    registry: CandidateRegistry<SocketAddr>,
    config: Arc<ClientConfig>,
}

impl TcpTlsConnectorV2 {
    pub fn new(
        backend: &ExplicitAddressBackendV2,
        roots: RootCertStore,
    ) -> Result<Self, TcpTlsConnectorConfigError> {
        if roots.is_empty() {
            return Err(TcpTlsConnectorConfigError::EmptyRootStore);
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| TcpTlsConnectorConfigError::InvalidTlsConfiguration)?
            .with_root_certificates(roots)
            .with_no_client_auth();

        config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

        Ok(Self {
            backend_id: backend.backend_id(),
            registry: backend.connector_registry(),
            config: Arc::new(config),
        })
    }

    fn connect_address(
        &self,
        address: SocketAddr,
        deadline: Instant,
    ) -> Result<Box<dyn ConnectedTransport>, ConnectorError> {
        let timeout = remaining(deadline)?;

        let mut socket = TcpStream::connect_timeout(&address, timeout).map_err(map_connect_io)?;
        socket
            .set_nodelay(true)
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        let server_name: ServerName<'static> = ServerName::from(address.ip());
        let mut connection = ClientConnection::new(Arc::clone(&self.config), server_name)
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        while connection.is_handshaking() {
            if connection.wants_write() {
                flush_tls_connect(&mut connection, &mut socket, deadline)?;
            }

            if connection.is_handshaking() && connection.wants_read() {
                read_tls_connect(&mut connection, &mut socket, deadline)?;
            }

            if !connection.wants_write() && !connection.wants_read() && connection.is_handshaking()
            {
                return Err(ConnectorError::ConnectionFailed);
            }
        }

        if connection.alpn_protocol() != Some(ALPN_PROTOCOL) {
            return Err(ConnectorError::ConnectionFailed);
        }

        Ok(Box::new(TcpTlsTransport {
            connection,
            socket,
            closed: false,
        }))
    }
}

impl CandidateConnector for TcpTlsConnectorV2 {
    fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    fn connect(
        &mut self,
        handle: BackendCandidateHandle,
        deadline: Instant,
    ) -> Result<Box<dyn ConnectedTransport>, ConnectorError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(ConnectorError::DeadlineExpired);
        }

        let lease = self
            .registry
            .resolve(handle, now)
            .map_err(map_registry_error)?;

        let effective_deadline = deadline.min(lease.expires_at());

        lease
            .with_endpoint(Instant::now(), |address| {
                self.connect_address(*address, effective_deadline)
            })
            .map_err(map_registry_error)?
    }
}

struct TcpTlsTransport {
    connection: ClientConnection,
    socket: TcpStream,
    closed: bool,
}

impl TcpTlsTransport {
    fn prepare_io(&mut self, deadline: Instant) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }

        let timeout = remaining_transport(deadline)?;
        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(map_transport_io)?;
        self.socket
            .set_write_timeout(Some(timeout))
            .map_err(map_transport_io)
    }

    fn flush_tls(&mut self, deadline: Instant) -> Result<(), TransportError> {
        while self.connection.wants_write() {
            self.prepare_io(deadline)?;
            match self.connection.write_tls(&mut self.socket) {
                Ok(0) => return Err(TransportError::Closed),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_transport_io(error)),
            }
        }

        loop {
            self.prepare_io(deadline)?;
            match self.socket.flush() {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_transport_io(error)),
            }
        }
    }

    fn write_all_deadline(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), TransportError> {
        self.prepare_io(deadline)?;
        self.connection
            .writer()
            .write_all(bytes)
            .map_err(map_transport_io)?;
        self.flush_tls(deadline)
    }

    /// Returns false only after TLS close_notify at a frame boundary.
    fn read_exact_deadline(
        &mut self,
        mut buffer: &mut [u8],
        deadline: Instant,
        allow_clean_eof: bool,
    ) -> Result<bool, TransportError> {
        let mut received = 0;

        while !buffer.is_empty() {
            self.prepare_io(deadline)?;

            match self.connection.reader().read(buffer) {
                Ok(0) if received == 0 && allow_clean_eof => return Ok(false),
                Ok(0) => return Err(TransportError::InvalidMessageBoundary),
                Ok(count) => {
                    received += count;
                    buffer = &mut buffer[count..];
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(map_transport_io(error)),
            }

            if self.connection.wants_write() {
                self.flush_tls(deadline)?;
            }

            loop {
                self.prepare_io(deadline)?;
                match self.connection.read_tls(&mut self.socket) {
                    Ok(0) => return Err(TransportError::InvalidMessageBoundary),
                    Ok(_) => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(map_transport_io(error)),
                }
            }

            self.connection
                .process_new_packets()
                .map_err(|_| TransportError::ProtocolFailure)?;
        }

        Ok(true)
    }

    fn close_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.socket.shutdown(Shutdown::Both);
        }
    }
}

impl ConnectedTransport for TcpTlsTransport {
    fn send_message(&mut self, message: &[u8], deadline: Instant) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }

        if message.is_empty() {
            return Err(TransportError::InvalidMessageBoundary);
        }

        if message.len() > MAX_SECURITY_MESSAGE_V2_SIZE {
            return Err(TransportError::MessageTooLarge);
        }

        let mut frame = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE + 2];
        frame[..2].copy_from_slice(&(message.len() as u16).to_be_bytes());
        frame[2..2 + message.len()].copy_from_slice(message);

        let result = self.write_all_deadline(&frame[..2 + message.len()], deadline);

        if result.is_err() {
            self.close_inner();
        }

        result
    }

    fn receive_message(
        &mut self,
        buffer: &mut [u8; MAX_SECURITY_MESSAGE_V2_SIZE],
        deadline: Instant,
    ) -> Result<usize, TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }

        let result = (|| {
            let mut header = [0_u8; 2];

            if !self.read_exact_deadline(&mut header, deadline, true)? {
                return Err(TransportError::Closed);
            }

            let length = usize::from(u16::from_be_bytes(header));

            if length == 0 {
                return Err(TransportError::InvalidMessageBoundary);
            }

            if length > buffer.len() {
                return Err(TransportError::MessageTooLarge);
            }

            self.read_exact_deadline(&mut buffer[..length], deadline, false)?;
            Ok(length)
        })();

        if result.is_err() {
            self.close_inner();
        }

        result
    }

    fn close(&mut self) -> Result<(), TransportError> {
        self.close_inner();
        Ok(())
    }
}

fn flush_tls_connect(
    connection: &mut ClientConnection,
    socket: &mut TcpStream,
    deadline: Instant,
) -> Result<(), ConnectorError> {
    while connection.wants_write() {
        let timeout = remaining(deadline)?;
        socket
            .set_write_timeout(Some(timeout))
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        match connection.write_tls(socket) {
            Ok(0) => return Err(ConnectorError::ConnectionFailed),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_connect_io(error)),
        }
    }

    loop {
        let timeout = remaining(deadline)?;
        socket
            .set_write_timeout(Some(timeout))
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        match socket.flush() {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_connect_io(error)),
        }
    }
}

fn read_tls_connect(
    connection: &mut ClientConnection,
    socket: &mut TcpStream,
    deadline: Instant,
) -> Result<(), ConnectorError> {
    loop {
        let timeout = remaining(deadline)?;
        socket
            .set_read_timeout(Some(timeout))
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        match connection.read_tls(socket) {
            Ok(0) => return Err(ConnectorError::ConnectionFailed),
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(map_connect_io(error)),
        }
    }

    connection
        .process_new_packets()
        .map_err(|_| ConnectorError::ConnectionFailed)?;
    Ok(())
}

fn remaining(deadline: Instant) -> Result<std::time::Duration, ConnectorError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(ConnectorError::DeadlineExpired)
}

fn remaining_transport(deadline: Instant) -> Result<std::time::Duration, TransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(TransportError::Timeout)
}

fn map_registry_error(error: CandidateRegistryError) -> ConnectorError {
    match error {
        CandidateRegistryError::ResourceLimit => ConnectorError::ResourceLimit,
        _ => ConnectorError::BackendUnavailable,
    }
}

fn map_connect_io(error: io::Error) -> ConnectorError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ConnectorError::DeadlineExpired,
        _ => ConnectorError::ConnectionFailed,
    }
}

fn map_transport_io(error: io::Error) -> TransportError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TransportError::Timeout,
        io::ErrorKind::UnexpectedEof => TransportError::InvalidMessageBoundary,
        io::ErrorKind::InvalidData => TransportError::ProtocolFailure,
        _ => TransportError::IoFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::StreamOwned;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::ServerConnection;
    use std::io::{Cursor, Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    fn transport_with_server_frame(
        frame: Vec<u8>,
    ) -> (Box<dyn ConnectedTransport>, std::thread::JoinHandle<()>) {
        transport_with_server_frame_with_shutdown(frame, true)
    }

    fn transport_with_server_frame_without_close_notify(
        frame: Vec<u8>,
    ) -> (Box<dyn ConnectedTransport>, std::thread::JoinHandle<()>) {
        transport_with_server_frame_with_shutdown(frame, false)
    }

    fn transport_with_server_frame_with_shutdown(
        frame: Vec<u8>,
        send_close_notify: bool,
    ) -> (Box<dyn ConnectedTransport>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

        let server_config = Arc::new(server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config).unwrap();
            let mut tls = StreamOwned::new(connection, socket);
            let _ = tls.write_all(&frame);

            if send_close_notify {
                tls.conn.send_close_notify();
                let _ = tls.flush();
            } else {
                let _ = tls.sock.shutdown(std::net::Shutdown::Both);
            }
        });

        let backend_id = CandidateBackendId::new(0x76);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );
            backend.poll(started_at, &mut sink).unwrap();
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let transport = connector
            .connect(events[0].handle(), Instant::now() + Duration::from_secs(5))
            .unwrap();

        backend.stop().unwrap();
        (transport, server)
    }

    fn transport_with_truncated_tls_record(
        frame: Vec<u8>,
    ) -> (Box<dyn ConnectedTransport>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

        let server_config = Arc::new(server_config);
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let mut connection = ServerConnection::new(server_config).unwrap();

            while connection.is_handshaking() {
                connection.complete_io(&mut socket).unwrap();
            }

            connection.writer().write_all(&frame).unwrap();

            let mut encrypted = Cursor::new(Vec::new());
            while connection.wants_write() {
                connection.write_tls(&mut encrypted).unwrap();
            }

            let record = encrypted.into_inner();
            assert!(record.len() > 7);

            socket.write_all(&record[..7]).unwrap();
            let _ = socket.shutdown(Shutdown::Both);
        });

        let backend_id = CandidateBackendId::new(0x77);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );
            backend.poll(started_at, &mut sink).unwrap();
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let transport = connector
            .connect(events[0].handle(), Instant::now() + Duration::from_secs(5))
            .unwrap();

        backend.stop().unwrap();
        (transport, server)
    }

    #[test]
    fn rejects_truncated_encrypted_tls_record_and_closes_transport() {
        let (mut transport, server) = transport_with_truncated_tls_record(vec![0, 1, 0xaa]);

        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let deadline = Instant::now() + Duration::from_secs(5);

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::InvalidMessageBoundary)
        ));

        assert!(matches!(
            transport.receive_message(&mut received, Instant::now() + Duration::from_secs(5)),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn rejects_abrupt_tcp_eof_at_frame_boundary_and_closes_transport() {
        let (mut transport, server) =
            transport_with_server_frame_without_close_notify(vec![0, 1, 0xaa]);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let deadline = Instant::now() + Duration::from_secs(5);

        assert_eq!(
            transport.receive_message(&mut received, deadline).unwrap(),
            1
        );
        assert_eq!(received[0], 0xaa);

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::InvalidMessageBoundary)
        ));
        assert!(matches!(
            transport.receive_message(&mut received, Instant::now() + Duration::from_secs(5)),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn local_close_is_idempotent_and_rejects_future_io() {
        let (mut transport, server) = transport_with_server_frame(vec![0, 1, 0xaa]);

        transport.close().unwrap();
        transport.close().unwrap();

        assert!(matches!(
            transport.send_message(b"x", Instant::now() + Duration::from_secs(5)),
            Err(TransportError::Closed)
        ));

        assert!(matches!(
            transport.receive_message(
                &mut [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE],
                Instant::now() + Duration::from_secs(5)
            ),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn expired_send_deadline_times_out_and_closes_transport() {
        let (mut transport, server) = transport_with_server_frame(vec![0, 1, 0xaa]);
        let expired_deadline = Instant::now() - Duration::from_millis(1);

        assert!(matches!(
            transport.send_message(b"x", expired_deadline),
            Err(TransportError::Timeout)
        ));

        assert!(matches!(
            transport.receive_message(
                &mut [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE],
                Instant::now() + Duration::from_secs(5)
            ),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn expired_receive_deadline_times_out_and_closes_transport() {
        let (mut transport, server) = transport_with_server_frame(vec![0, 1, 0xaa]);
        let expired_deadline = Instant::now() - Duration::from_millis(1);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];

        assert!(matches!(
            transport.receive_message(&mut received, expired_deadline),
            Err(TransportError::Timeout)
        ));

        assert!(matches!(
            transport.receive_message(&mut received, Instant::now() + Duration::from_secs(5)),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn rejects_zero_length_tls_frame_and_closes_transport() {
        let (mut transport, server) = transport_with_server_frame(vec![0, 0]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::InvalidMessageBoundary)
        ));
        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn rejects_truncated_tls_frame_header_and_closes_transport() {
        let (mut transport, server) = transport_with_server_frame(vec![0]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::InvalidMessageBoundary)
        ));
        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn rejects_truncated_tls_frame_payload_and_closes_transport() {
        let (mut transport, server) = transport_with_server_frame(vec![0, 4, 0xaa, 0xbb]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::InvalidMessageBoundary)
        ));
        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn rejects_oversized_tls_frame_and_closes_transport() {
        let oversized_length = (MAX_SECURITY_MESSAGE_V2_SIZE as u16 + 1).to_be_bytes();
        let (mut transport, server) = transport_with_server_frame(oversized_length.to_vec());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];

        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::MessageTooLarge)
        ));
        assert!(matches!(
            transport.receive_message(&mut received, deadline),
            Err(TransportError::Closed)
        ));

        server.join().unwrap();
    }

    #[test]
    fn loopback_tls13_connector_round_trips_one_framed_message() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();

        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        let server_config = Arc::new(server_config);

        let server_config_for_thread = Arc::clone(&server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config_for_thread).unwrap();
            let mut tls = StreamOwned::new(connection, socket);

            let mut header = [0_u8; 2];
            tls.read_exact(&mut header).unwrap();

            let length = usize::from(u16::from_be_bytes(header));
            assert!(length > 0 && length <= MAX_SECURITY_MESSAGE_V2_SIZE);

            let mut message = vec![0_u8; length];
            tls.read_exact(&mut message).unwrap();

            assert_eq!(
                tls.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.conn.alpn_protocol(), Some(ALPN_PROTOCOL));

            tls.write_all(&header).unwrap();
            tls.write_all(&message).unwrap();
            tls.flush().unwrap();
        });

        let backend_id = CandidateBackendId::new(0x71);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );

            backend.poll(started_at, &mut sink).unwrap();
        }

        let handle = events[0].handle();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);

        let mut transport = connector.connect(handle, deadline).unwrap();

        let message = b"byngonet-v2-loopback-test";
        transport.send_message(message, deadline).unwrap();

        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let length = transport.receive_message(&mut received, deadline).unwrap();

        assert_eq!(&received[..length], message);

        transport.close().unwrap();
        backend.stop().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn coordinator_connects_explicit_candidate_through_tls_connector() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();

        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        let server_config = Arc::new(server_config);

        let server_config_for_thread = Arc::clone(&server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config_for_thread).unwrap();
            let mut tls = StreamOwned::new(connection, socket);

            let mut header = [0_u8; 2];
            tls.read_exact(&mut header).unwrap();
            let length = usize::from(u16::from_be_bytes(header));
            assert!(length > 0 && length <= MAX_SECURITY_MESSAGE_V2_SIZE);

            let mut message = vec![0_u8; length];
            tls.read_exact(&mut message).unwrap();

            assert_eq!(
                tls.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.conn.alpn_protocol(), Some(ALPN_PROTOCOL));

            tls.write_all(&header).unwrap();
            tls.write_all(&message).unwrap();
            tls.flush().unwrap();
        });

        let backend_id = CandidateBackendId::new(0x73);
        let backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();

        let limits = super::super::discovery_v2::DiscoveryLimits::new(
            Duration::from_secs(60),
            Duration::from_secs(10),
            8,
        )
        .unwrap();

        let session_config =
            super::super::discovery_backend_v2::DiscoverySessionConfig::new(16).unwrap();

        let mut coordinator =
            super::super::discovery_coordinator_v2::DiscoveryCoordinator::new_with_connection_limit(
                limits,
                session_config,
                1,
                1,
            )
            .unwrap();

        coordinator.register_backend(backend).unwrap();
        coordinator.register_connector(connector).unwrap();

        let started_at = Instant::now();
        coordinator.start(started_at).unwrap();

        let poll_at = Instant::now();
        assert_eq!(coordinator.poll(poll_at).unwrap(), 1);

        let candidates = coordinator.candidate_ids();
        assert_eq!(candidates.len(), 1);

        let connect_at = Instant::now();
        let deadline = Instant::now() + Duration::from_secs(5);
        let connection_id = coordinator
            .connect_candidate(candidates[0], connect_at, deadline)
            .unwrap();

        assert_eq!(coordinator.connection_count(), 1);

        let message = b"coordinator-tls-integration";
        coordinator
            .send_message(connection_id, message, deadline)
            .unwrap();

        let mut received = [0_u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let length = coordinator
            .receive_message(connection_id, &mut received, deadline)
            .unwrap();

        assert_eq!(&received[..length], message);

        coordinator.close_connection(connection_id).unwrap();
        assert_eq!(coordinator.connection_count(), 0);

        coordinator.stop().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn rejects_tls_certificate_signed_by_untrusted_ca() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = CertificateDer::from(
            include_bytes!("../../tests/fixtures/tls-untrusted/server-cert.der").to_vec(),
        );
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-untrusted/server-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

        let server_config = Arc::new(server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config).unwrap();
            let mut tls = StreamOwned::new(connection, socket);
            let mut byte = [0_u8; 1];
            let _ = tls.read(&mut byte);
        });

        let backend_id = CandidateBackendId::new(0x74);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );
            backend.poll(started_at, &mut sink).unwrap();
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let result = connector.connect(events[0].handle(), Instant::now() + Duration::from_secs(5));

        assert!(matches!(result, Err(ConnectorError::ConnectionFailed)));

        backend.stop().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn rejects_tls_connection_without_matching_alpn() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![b"byngonet/other".to_vec()];

        let server_config = Arc::new(server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config).unwrap();
            let mut tls = StreamOwned::new(connection, socket);
            let mut byte = [0_u8; 1];
            let _ = tls.read(&mut byte);
        });

        let backend_id = CandidateBackendId::new(0x75);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );
            backend.poll(started_at, &mut sink).unwrap();
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let result = connector.connect(events[0].handle(), Instant::now() + Duration::from_secs(5));

        assert!(matches!(result, Err(ConnectorError::ConnectionFailed)));

        backend.stop().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn rejects_tls_certificate_with_mismatched_ip_san() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = CertificateDer::from(
            include_bytes!("../../tests/fixtures/tls-test-wrong-san-cert.der").to_vec(),
        );
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-wrong-san-key.der").to_vec(),
        ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];

        let server_config = Arc::new(server_config);
        let server = thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();

            let connection = ServerConnection::new(server_config).unwrap();
            let mut tls = StreamOwned::new(connection, socket);
            let mut byte = [0_u8; 1];
            let _ = tls.read(&mut byte);
        });

        let backend_id = CandidateBackendId::new(0x72);
        let mut backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

        let started_at = Instant::now();
        let context = super::super::discovery_backend_v2::DiscoveryBackendContext::new(
            started_at,
            Duration::from_secs(10),
            1,
        );

        backend
            .start(
                super::super::discovery_backend_v2::DiscoverySessionConfig::new(1).unwrap(),
                context,
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last_observed = None;
        {
            let mut sink = super::super::discovery_backend_v2::DiscoveryEventSink::new(
                backend_id,
                started_at,
                started_at,
                1,
                &mut events,
                &mut last_observed,
            );
            backend.poll(started_at, &mut sink).unwrap();
        }

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let mut connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();
        let result = connector.connect(events[0].handle(), Instant::now() + Duration::from_secs(5));

        assert!(matches!(result, Err(ConnectorError::ConnectionFailed)));

        backend.stop().unwrap();
        server.join().unwrap();
    }
}
