//! Inbound TCP/TLS 1.3 listener for Byngonet V2.
//!
//! TLS establishes an encrypted transport only. Peer authentication,
//! pairing, and authorization remain the responsibility of
//! SecureConnectionManager.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Instant;

use byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE;
use rustls::{ServerConfig, ServerConnection};

use super::connector_v2::{ConnectedTransport, ConnectorError, TransportError};

const ALPN_PROTOCOL: &[u8] = b"byngonet/2";

/// Nonblocking inbound TCP listener with bounded acceptance.
///
/// Each call to `accept_one` accepts at most one socket. The accepted
/// socket performs its TLS handshake before being returned.
pub struct TcpTlsListenerV2 {
    listener: TcpListener,
    server_config: Arc<ServerConfig>,
}

impl TcpTlsListenerV2 {
    /// Bind an explicitly configured address.
    ///
    /// The caller supplies the TLS server configuration and is responsible
    /// for loading and protecting its certificate and private key.
    pub fn bind(
        address: SocketAddr,
        server_config: Arc<ServerConfig>,
    ) -> Result<Self, ConnectorError> {
        if !server_config
            .alpn_protocols
            .iter()
            .any(|protocol| protocol.as_slice() == ALPN_PROTOCOL)
        {
            return Err(ConnectorError::ConnectionFailed);
        }

        let listener =
            TcpListener::bind(address).map_err(|_| ConnectorError::BackendUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| ConnectorError::BackendUnavailable)?;

        Ok(Self {
            listener,
            server_config,
        })
    }

    /// Return the actual bound address, including an assigned port when
    /// the listener was bound to port zero.
    pub fn local_addr(&self) -> Result<SocketAddr, ConnectorError> {
        self.listener
            .local_addr()
            .map_err(|_| ConnectorError::BackendUnavailable)
    }

    /// Accept at most one connection.
    ///
    /// Returns `Ok(None)` when no connection is waiting. A returned
    /// transport has completed TLS negotiation but is not yet an
    /// authenticated or authorized Byngonet peer.
    pub fn accept_one(
        &self,
        deadline: Instant,
    ) -> Result<Option<Box<dyn ConnectedTransport>>, ConnectorError> {
        if Instant::now() >= deadline {
            return Err(ConnectorError::DeadlineExpired);
        }

        let (socket, _) = match self.listener.accept() {
            Ok(accepted) => accepted,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => return Ok(None),
            Err(_) => return Err(ConnectorError::ConnectionFailed),
        };

        socket
            .set_nodelay(true)
            .map_err(|_| ConnectorError::ConnectionFailed)?;

        let mut transport = TcpTlsServerTransport {
            connection: ServerConnection::new(Arc::clone(&self.server_config))
                .map_err(|_| ConnectorError::ConnectionFailed)?,
            socket,
            closed: false,
        };

        transport.complete_handshake(deadline)?;

        if transport.connection.alpn_protocol() != Some(ALPN_PROTOCOL) {
            transport.close_inner();
            return Err(ConnectorError::ConnectionFailed);
        }

        Ok(Some(Box::new(transport)))
    }
}

struct TcpTlsServerTransport {
    connection: ServerConnection,
    socket: TcpStream,
    closed: bool,
}

impl TcpTlsServerTransport {
    fn prepare_io(&mut self, deadline: Instant) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::Closed);
        }

        let timeout = remaining(deadline)?;
        self.socket
            .set_read_timeout(Some(timeout))
            .map_err(map_io)?;
        self.socket.set_write_timeout(Some(timeout)).map_err(map_io)
    }

    fn complete_handshake(&mut self, deadline: Instant) -> Result<(), ConnectorError> {
        while self.connection.is_handshaking() {
            if self.connection.wants_write() {
                self.prepare_io(deadline).map_err(map_handshake_error)?;

                match self.connection.write_tls(&mut self.socket) {
                    Ok(0) => {
                        return Err(ConnectorError::ConnectionFailed);
                    }
                    Ok(_) => continue,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        return Err(map_handshake_io(error));
                    }
                }
            }

            self.prepare_io(deadline).map_err(map_handshake_error)?;

            match self.connection.read_tls(&mut self.socket) {
                Ok(0) => return Err(ConnectorError::ConnectionFailed),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    return Err(map_handshake_io(error));
                }
            }

            self.connection
                .process_new_packets()
                .map_err(|error| ConnectorError::ConnectionFailed)?;
        }

        while self.connection.wants_write() {
            self.prepare_io(deadline).map_err(map_handshake_error)?;
            match self.connection.write_tls(&mut self.socket) {
                Ok(0) => return Err(ConnectorError::ConnectionFailed),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_handshake_io(error)),
            }
        }

        Ok(())
    }

    fn flush_tls(&mut self, deadline: Instant) -> Result<(), TransportError> {
        while self.connection.wants_write() {
            self.prepare_io(deadline)?;
            match self.connection.write_tls(&mut self.socket) {
                Ok(0) => return Err(TransportError::Closed),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_io(error)),
            }
        }

        self.prepare_io(deadline)?;
        self.socket.flush().map_err(map_io)
    }

    fn write_all_deadline(
        &mut self,
        bytes: &[u8],
        deadline: Instant,
    ) -> Result<(), TransportError> {
        self.prepare_io(deadline)?;
        self.connection.writer().write_all(bytes).map_err(map_io)?;
        self.flush_tls(deadline)
    }

    fn read_exact_deadline(
        &mut self,
        mut buffer: &mut [u8],
        deadline: Instant,
    ) -> Result<(), TransportError> {
        while !buffer.is_empty() {
            self.prepare_io(deadline)?;

            match self.connection.reader().read(buffer) {
                Ok(0) => return Err(TransportError::Closed),
                Ok(count) => {
                    buffer = &mut buffer[count..];
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(map_io(error)),
            }

            if self.connection.wants_write() {
                self.flush_tls(deadline)?;
            }

            self.prepare_io(deadline)?;
            match self.connection.read_tls(&mut self.socket) {
                Ok(0) => return Err(TransportError::Closed),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(map_io(error)),
            }

            self.connection
                .process_new_packets()
                .map_err(|_| TransportError::ProtocolFailure)?;
        }

        Ok(())
    }

    fn close_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.socket.shutdown(Shutdown::Both);
        }
    }
}

impl ConnectedTransport for TcpTlsServerTransport {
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

        let length = u16::try_from(message.len()).map_err(|_| TransportError::MessageTooLarge)?;
        let mut frame = Vec::with_capacity(2 + message.len());
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(message);

        if let Err(error) = self.write_all_deadline(&frame, deadline) {
            self.close_inner();
            return Err(error);
        }

        Ok(())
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
            let mut header = [0u8; 2];
            self.read_exact_deadline(&mut header, deadline)?;

            let length = usize::from(u16::from_be_bytes(header));
            if length == 0 {
                return Err(TransportError::InvalidMessageBoundary);
            }
            if length > buffer.len() {
                return Err(TransportError::MessageTooLarge);
            }

            self.read_exact_deadline(&mut buffer[..length], deadline)?;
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

fn remaining(deadline: Instant) -> Result<std::time::Duration, TransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(TransportError::Timeout)
}

fn map_io(error: io::Error) -> TransportError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => TransportError::Timeout,
        io::ErrorKind::UnexpectedEof => TransportError::InvalidMessageBoundary,
        io::ErrorKind::InvalidData => TransportError::ProtocolFailure,
        _ => TransportError::IoFailure,
    }
}

fn map_handshake_error(error: TransportError) -> ConnectorError {
    match error {
        TransportError::Timeout => ConnectorError::DeadlineExpired,
        _ => ConnectorError::ConnectionFailed,
    }
}

fn map_handshake_io(error: io::Error) -> ConnectorError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ConnectorError::DeadlineExpired,
        _ => ConnectorError::ConnectionFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
    use std::net::TcpStream;
    use std::thread;
    use std::time::Duration;

    fn server_config(alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
        ));

        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        config.alpn_protocols = alpn;
        Arc::new(config)
    }

    fn client_config() -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
        Arc::new(config)
    }

    #[test]
    fn returns_none_when_no_inbound_connection_is_waiting() {
        let listener = TcpTlsListenerV2::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_config(vec![ALPN_PROTOCOL.to_vec()]),
        )
        .unwrap();

        assert!(
            listener
                .accept_one(Instant::now() + Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_server_configuration_without_required_alpn() {
        let result = TcpTlsListenerV2::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_config(vec![b"byngonet/other".to_vec()]),
        );

        assert!(matches!(result, Err(ConnectorError::ConnectionFailed)));
    }

    #[test]
    fn rejects_expired_accept_deadline_before_accepting() {
        let listener = TcpTlsListenerV2::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_config(vec![ALPN_PROTOCOL.to_vec()]),
        )
        .unwrap();

        assert!(matches!(
            listener.accept_one(Instant::now()),
            Err(ConnectorError::DeadlineExpired)
        ));
    }

    #[test]
    fn times_out_inbound_peer_that_does_not_start_tls() {
        let listener = TcpTlsListenerV2::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_config(vec![ALPN_PROTOCOL.to_vec()]),
        )
        .unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();

        let result = listener.accept_one(Instant::now() + Duration::from_millis(150));
        assert!(matches!(result, Err(ConnectorError::DeadlineExpired)));
    }

    #[test]
    fn negotiates_tls13_and_exchanges_framed_messages() {
        let listener = TcpTlsListenerV2::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_config(vec![ALPN_PROTOCOL.to_vec()]),
        )
        .unwrap();
        let address = listener.local_addr().unwrap();
        let config = client_config();

        let client = thread::spawn(move || {
            let socket = TcpStream::connect(address).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let server_name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
            let connection = ClientConnection::new(config, server_name).unwrap();
            let mut tls = StreamOwned::new(connection, socket);

            tls.write_all(&[0, 5, b'h', b'e', b'l', b'l', b'o'])
                .unwrap();
            tls.flush().unwrap();

            let mut response = [0u8; 7];
            tls.read_exact(&mut response).unwrap();
            assert_eq!(&response, &[0, 5, b'w', b'o', b'r', b'l', b'd']);
            assert_eq!(
                tls.conn.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.conn.alpn_protocol(), Some(ALPN_PROTOCOL));
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut transport = loop {
            match listener.accept_one(deadline).unwrap() {
                Some(transport) => break transport,
                None if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(2));
                }
                None => panic!("client connection was not accepted before deadline"),
            }
        };

        let mut request = [0u8; MAX_SECURITY_MESSAGE_V2_SIZE];
        let length = transport
            .receive_message(&mut request, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(&request[..length], b"hello");

        transport
            .send_message(b"world", Instant::now() + Duration::from_secs(5))
            .unwrap();
        transport.close().unwrap();
        client.join().unwrap();
    }
}
