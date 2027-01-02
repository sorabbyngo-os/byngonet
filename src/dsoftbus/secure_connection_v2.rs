//! Ownership and lifecycle management for authenticated V2 connections.
//!
//! This layer owns the discovery coordinator and each connection's security
//! session. It borrows the bootstrap-owned local identity and peer trust store.
//! Raw transports and the coordinator are never exposed to callers.
//!
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::Instant;

use byngonet_security::{
    NodeIdV2, PeerTrustStoreError, PeerTrustStoreV2, PersistentIdentityV2,
    application_wire_v2::{
        ApplicationWireCodecError, MAX_APPLICATION_PLAINTEXT_V2_SIZE,
        decode_application_message_v2, encode_application_message_v2,
    },
    handshake_v2::HandshakeHelloV2,
    security_session_v2::SecurityMessageV2,
    wire_v2::{WireCodecError, decode_security_message_v2, encode_security_message_v2},
};

use super::security_session_v2::{
    SecuritySessionErrorV2, SecuritySessionStateV2, SecuritySessionV2,
};

use super::connector_v2::{CandidateConnector, ConnectedTransport, ConnectionId};
use super::discovery_backend_v2::DiscoveryBackend;
use super::discovery_coordinator_v2::{CoordinatorError, CoordinatorState, DiscoveryCoordinator};
use super::discovery_v2::CandidateId;

/// Public lifecycle view of a connection managed by this component.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedConnectionStateV2 {
    Handshake,
    SessionNegotiation,
    KeyConfirmation,
    Active,
    Failed,
    Quarantined,
}

/// Errors returned by the secure connection manager.
#[derive(Debug)]
pub enum SecureConnectionManagerError {
    Coordinator(CoordinatorError),
    InboundTransportRejected(RejectedInboundTransport),
    PeerTrustStore(PeerTrustStoreError),
    SecuritySession(SecuritySessionErrorV2),
    WireCodec(WireCodecError),
    ApplicationWireCodec(ApplicationWireCodecError),
    ApplicationMessageTooLarge { length: usize, maximum: usize },
    ConnectionNotActive(ConnectionId),
    PeerNotPaired(NodeIdV2),
    InvalidInboundHandshakeMessage,
    ConnectionNotManaged(ConnectionId),
    ConnectionQuarantined(ConnectionId),
    ConnectionNotQuarantined(ConnectionId),
}

impl fmt::Display for SecureConnectionManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coordinator(error) => write!(f, "discovery coordinator error: {error}"),
            Self::InboundTransportRejected(rejection) => {
                write!(f, "inbound transport rejected: {:?}", rejection.error)
            }
            Self::PeerTrustStore(error) => write!(f, "peer trust store error: {error}"),
            Self::SecuritySession(error) => write!(f, "security session error: {error}"),
            Self::WireCodec(error) => write!(f, "security wire codec error: {error}"),
            Self::ApplicationWireCodec(error) => {
                write!(f, "application wire codec error: {error}")
            }
            Self::ApplicationMessageTooLarge { length, maximum } => {
                write!(
                    f,
                    "application plaintext length {length} exceeds maximum {maximum}"
                )
            }
            Self::ConnectionNotActive(id) => {
                write!(f, "connection {id:?} is not active for application data")
            }
            Self::PeerNotPaired(node_id) => {
                write!(f, "peer {node_id:?} has no active approved pairing")
            }
            Self::InvalidInboundHandshakeMessage => {
                write!(f, "first inbound security message is not a handshake hello")
            }
            Self::ConnectionNotManaged(id) => {
                write!(f, "connection {id:?} is not managed by this manager")
            }
            Self::ConnectionQuarantined(id) => {
                write!(
                    f,
                    "connection {id:?} is quarantined and cannot continue its handshake"
                )
            }
            Self::ConnectionNotQuarantined(id) => {
                write!(
                    f,
                    "connection {id:?} is not awaiting quarantined close retry"
                )
            }
        }
    }
}

impl From<CoordinatorError> for SecureConnectionManagerError {
    fn from(error: CoordinatorError) -> Self {
        Self::Coordinator(error)
    }
}

impl From<PeerTrustStoreError> for SecureConnectionManagerError {
    fn from(error: PeerTrustStoreError) -> Self {
        Self::PeerTrustStore(error)
    }
}

impl From<SecuritySessionErrorV2> for SecureConnectionManagerError {
    fn from(error: SecuritySessionErrorV2) -> Self {
        Self::SecuritySession(error)
    }
}

struct ManagedConnection<'a> {
    session: SecuritySessionV2<'a>,
    quarantined: bool,
}

/// A rejected inbound transport returned to its caller when registration
/// fails, preserving ownership so the caller can close or otherwise handle it.
pub struct RejectedInboundTransport {
    pub error: CoordinatorError,
    transport: Box<dyn ConnectedTransport>,
}

impl RejectedInboundTransport {
    /// Recover the transport and its registration error.
    pub fn into_parts(self) -> (CoordinatorError, Box<dyn ConnectedTransport>) {
        (self.error, self.transport)
    }
}

impl fmt::Debug for RejectedInboundTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RejectedInboundTransport")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// Owns discovery coordination and the security sessions for established
/// transports while borrowing bootstrap-owned identity and trust state.
pub struct SecureConnectionManager<'a> {
    identity: &'a PersistentIdentityV2,
    trust_store: &'a PeerTrustStoreV2,
    coordinator: DiscoveryCoordinator,
    connections: HashMap<ConnectionId, ManagedConnection<'a>>,
    quarantined_inbound: HashSet<ConnectionId>,
    cleanup_failures: HashMap<ConnectionId, CoordinatorError>,
}

impl From<WireCodecError> for SecureConnectionManagerError {
    fn from(error: WireCodecError) -> Self {
        Self::WireCodec(error)
    }
}

impl From<ApplicationWireCodecError> for SecureConnectionManagerError {
    fn from(error: ApplicationWireCodecError) -> Self {
        Self::ApplicationWireCodec(error)
    }
}

impl<'a> SecureConnectionManager<'a> {
    /// Construct a manager around an already-configured coordinator.
    ///
    /// The identity and trust store remain owned by the bootstrap layer.
    pub fn new(
        identity: &'a PersistentIdentityV2,
        trust_store: &'a PeerTrustStoreV2,
        coordinator: DiscoveryCoordinator,
    ) -> Self {
        Self {
            identity,
            trust_store,
            coordinator,
            connections: HashMap::new(),
            quarantined_inbound: HashSet::new(),
            cleanup_failures: HashMap::new(),
        }
    }

    /// Current discovery lifecycle state.
    pub fn discovery_state(&self) -> CoordinatorState {
        self.coordinator.state()
    }

    /// Number of transports retained by the manager, including cleanup-only
    /// inbound transports that could not be closed.
    pub fn connection_count(&self) -> usize {
        self.connections.len() + self.quarantined_inbound.len()
    }

    /// Current transport-close failures for connections still retained.
    ///
    /// Each retained connection has at most one current cleanup failure.
    /// Successful close or retry removes its entry.
    pub fn cleanup_failures(&self) -> Vec<(ConnectionId, CoordinatorError)> {
        let mut failures: Vec<_> = self
            .cleanup_failures
            .iter()
            .map(|(id, error)| (*id, *error))
            .collect();
        failures.sort_by_key(|(id, _)| id.as_u64());
        failures
    }

    /// IDs of candidates currently retained by the discovery coordinator.
    ///
    /// Call `poll` first when current-time expiry processing is required.
    /// Candidate handles, endpoints, and raw transports remain private.
    pub fn candidate_ids(&self) -> Vec<super::discovery_v2::CandidateId> {
        self.coordinator.candidate_ids()
    }

    /// Register a discovery backend before discovery starts.
    pub fn register_backend<B>(&mut self, backend: B) -> Result<(), SecureConnectionManagerError>
    where
        B: DiscoveryBackend + 'static,
    {
        self.coordinator.register_backend(backend)?;
        Ok(())
    }

    /// Register a connector for an already-registered backend.
    pub fn register_connector<C>(
        &mut self,
        connector: C,
    ) -> Result<(), SecureConnectionManagerError>
    where
        C: CandidateConnector + 'static,
    {
        self.coordinator.register_connector(connector)?;
        Ok(())
    }

    /// Start explicit discovery.
    pub fn start(&mut self, now: Instant) -> Result<(), SecureConnectionManagerError> {
        self.coordinator.start(now)?;
        Ok(())
    }

    /// Poll registered discovery backends.
    pub fn poll(&mut self, now: Instant) -> Result<usize, SecureConnectionManagerError> {
        Ok(self.coordinator.poll(now)?)
    }

    /// Stop discovery without closing established connections.
    pub fn stop(&mut self) -> Result<(), SecureConnectionManagerError> {
        self.coordinator.stop()?;
        Ok(())
    }

    /// Accept an inbound transport only after verifying its first security message
    /// is a handshake hello from an already-approved peer.
    ///
    /// Registration transfers transport ownership to the coordinator. If any
    /// subsequent step fails, the manager closes the transport; a failed close
    /// leaves a cleanup-only quarantined connection for retry.
    pub fn accept_inbound_transport(
        &mut self,
        transport: Box<dyn ConnectedTransport>,
        deadline: Instant,
    ) -> Result<ConnectionId, SecureConnectionManagerError> {
        if deadline <= Instant::now() {
            return Err(SecureConnectionManagerError::InboundTransportRejected(
                RejectedInboundTransport {
                    error: CoordinatorError::InvalidConnectionDeadline,
                    transport,
                },
            ));
        }

        let connection_id = match self.coordinator.register_accepted_transport(transport) {
            Ok(id) => id,
            Err((error, transport)) => {
                return Err(SecureConnectionManagerError::InboundTransportRejected(
                    RejectedInboundTransport { error, transport },
                ));
            }
        };

        let result = (|| {
            let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];
            let length = self
                .coordinator
                .receive_message(connection_id, &mut buffer, deadline)?;
            let message = decode_security_message_v2(&buffer[..length])?;

            let hello: HandshakeHelloV2 = match message {
                SecurityMessageV2::HandshakeHello(hello) => hello,
                _ => return Err(SecureConnectionManagerError::InvalidInboundHandshakeMessage),
            };

            let peer_id = *hello.initiator.node_id();
            if !self.trust_store.is_authorized(&hello.initiator)? {
                return Err(SecureConnectionManagerError::PeerNotPaired(peer_id));
            }

            let session = SecuritySessionV2::accept_hello(self.identity, hello)?;
            self.connections.insert(
                connection_id,
                ManagedConnection {
                    session,
                    quarantined: false,
                },
            );
            Ok(())
        })();

        if let Err(error) = result {
            match self.coordinator.close_connection(connection_id) {
                Ok(()) => {
                    self.cleanup_failures.remove(&connection_id);
                }
                Err(close_error) => {
                    self.quarantined_inbound.insert(connection_id);
                    self.cleanup_failures.insert(connection_id, close_error);
                }
            }
            return Err(error);
        }

        Ok(connection_id)
    }

    /// Establish a transport only for a peer with a currently approved pairing.
    ///
    /// The security session is created before connecting. If trust lookup or
    /// session construction fails, no transport is opened.
    pub fn connect_paired_candidate(
        &mut self,
        candidate_id: CandidateId,
        peer_id: &NodeIdV2,
        now: Instant,
        deadline: Instant,
    ) -> Result<ConnectionId, SecureConnectionManagerError> {
        let approved_statement = self
            .trust_store
            .load_paired_statement(peer_id)?
            .ok_or_else(|| SecureConnectionManagerError::PeerNotPaired(*peer_id))?;

        let session = SecuritySessionV2::start_initiator(self.identity, approved_statement)?;

        let connection_id = self
            .coordinator
            .connect_candidate(candidate_id, now, deadline)?;

        self.connections.insert(
            connection_id,
            ManagedConnection {
                session,
                quarantined: false,
            },
        );

        Ok(connection_id)
    }

    /// Advance one outbound connection's authenticated V2 handshake.
    pub fn drive_handshake_step(
        &mut self,
        connection_id: ConnectionId,
        deadline: Instant,
    ) -> Result<SecuritySessionStateV2, SecureConnectionManagerError> {
        if self.quarantined_inbound.contains(&connection_id)
            || self
                .connections
                .get(&connection_id)
                .is_some_and(|managed| managed.quarantined)
        {
            return Err(SecureConnectionManagerError::ConnectionQuarantined(
                connection_id,
            ));
        }

        let result = (|| {
            loop {
                let outbound = self
                    .connections
                    .get_mut(&connection_id)
                    .ok_or(SecureConnectionManagerError::ConnectionNotManaged(
                        connection_id,
                    ))?
                    .session
                    .take_outbound()?;

                let Some(outbound) = outbound else { break };
                let (token, message) = outbound.into_parts();

                let encoded = match encode_security_message_v2(&message) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        if let Some(c) = self.connections.get_mut(&connection_id) {
                            let _ = c.session.fail_outbound_submission(token);
                        }
                        return Err(SecureConnectionManagerError::WireCodec(error));
                    }
                };

                if let Err(error) = self
                    .coordinator
                    .send_message(connection_id, &encoded, deadline)
                {
                    if let Some(c) = self.connections.get_mut(&connection_id) {
                        let _ = c.session.fail_outbound_submission(token);
                    }
                    return Err(error.into());
                }

                self.connections
                    .get_mut(&connection_id)
                    .ok_or(SecureConnectionManagerError::ConnectionNotManaged(
                        connection_id,
                    ))?
                    .session
                    .confirm_outbound_submission(token)?;
            }

            let state = self
                .connections
                .get(&connection_id)
                .ok_or(SecureConnectionManagerError::ConnectionNotManaged(
                    connection_id,
                ))?
                .session
                .state();

            if state == SecuritySessionStateV2::Active {
                return Ok(state);
            }

            let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];
            let length = self
                .coordinator
                .receive_message(connection_id, &mut buffer, deadline)?;
            let message = decode_security_message_v2(&buffer[..length])?;

            let managed = self.connections.get_mut(&connection_id).ok_or(
                SecureConnectionManagerError::ConnectionNotManaged(connection_id),
            )?;
            managed.session.accept_message(message)?;
            Ok(managed.session.state())
        })();

        if result.is_err() {
            let should_close = if let Some(managed) = self.connections.get_mut(&connection_id) {
                managed.quarantined = true;
                managed.session.close();
                true
            } else {
                false
            };

            if should_close {
                match self.coordinator.close_connection(connection_id) {
                    Ok(()) => {
                        self.connections.remove(&connection_id);
                        self.cleanup_failures.remove(&connection_id);
                    }
                    Err(error) => {
                        self.cleanup_failures.insert(connection_id, error);
                    }
                }
            }
        }

        result
    }

    /// Send one authenticated application message over an active connection.
    ///
    /// Oversized plaintext is rejected before encryption. Once encryption has
    /// been attempted, any error quarantines the connection because the
    /// application send sequence must never be reused.
    pub fn send_application_message(
        &mut self,
        connection_id: ConnectionId,
        message_type: u16,
        plaintext: &[u8],
        deadline: Instant,
    ) -> Result<(), SecureConnectionManagerError> {
        self.ensure_application_connection_active(connection_id)?;

        if plaintext.len() > MAX_APPLICATION_PLAINTEXT_V2_SIZE {
            return Err(SecureConnectionManagerError::ApplicationMessageTooLarge {
                length: plaintext.len(),
                maximum: MAX_APPLICATION_PLAINTEXT_V2_SIZE,
            });
        }

        let result = (|| {
            let message = self
                .connections
                .get_mut(&connection_id)
                .ok_or(SecureConnectionManagerError::ConnectionNotManaged(
                    connection_id,
                ))?
                .session
                .encrypt_application_message(message_type, plaintext)?;

            let encoded = encode_application_message_v2(&message)?;
            self.coordinator
                .send_message(connection_id, &encoded, deadline)?;

            Ok(())
        })();

        if result.is_err() {
            self.quarantine_and_close(connection_id);
        }

        result
    }

    /// Receive and authenticate one application message from an active connection.
    ///
    /// Transport, decoding, and authentication failures quarantine the
    /// connection. A failed transport close remains available for retry.
    pub fn receive_application_message(
        &mut self,
        connection_id: ConnectionId,
        deadline: Instant,
    ) -> Result<(u16, Vec<u8>), SecureConnectionManagerError> {
        self.ensure_application_connection_active(connection_id)?;

        let result = (|| {
            let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];

            let length = self
                .coordinator
                .receive_message(connection_id, &mut buffer, deadline)?;

            let message = decode_application_message_v2(&buffer[..length])?;

            let managed = self.connections.get_mut(&connection_id).ok_or(
                SecureConnectionManagerError::ConnectionNotManaged(connection_id),
            )?;

            Ok(managed.session.decrypt_application_message(&message)?)
        })();

        if result.is_err() {
            self.quarantine_and_close(connection_id);
        }

        result
    }

    fn ensure_application_connection_active(
        &self,
        connection_id: ConnectionId,
    ) -> Result<(), SecureConnectionManagerError> {
        let managed = self.connections.get(&connection_id).ok_or(
            SecureConnectionManagerError::ConnectionNotManaged(connection_id),
        )?;

        if managed.quarantined {
            return Err(SecureConnectionManagerError::ConnectionQuarantined(
                connection_id,
            ));
        }

        if managed.session.state() != SecuritySessionStateV2::Active {
            return Err(SecureConnectionManagerError::ConnectionNotActive(
                connection_id,
            ));
        }

        Ok(())
    }

    fn quarantine_and_close(&mut self, connection_id: ConnectionId) {
        let should_close = if let Some(managed) = self.connections.get_mut(&connection_id) {
            managed.quarantined = true;
            managed.session.close();
            true
        } else {
            false
        };

        if should_close {
            match self.coordinator.close_connection(connection_id) {
                Ok(()) => {
                    self.connections.remove(&connection_id);
                    self.cleanup_failures.remove(&connection_id);
                }
                Err(error) => {
                    self.cleanup_failures.insert(connection_id, error);
                }
            }
        }
    }

    /// Return the authenticated peer identity of an active connection.
    pub fn peer_node_id(&self, connection_id: ConnectionId) -> Option<NodeIdV2> {
        let managed = self.connections.get(&connection_id)?;
        if managed.quarantined || managed.session.state() != SecuritySessionStateV2::Active {
            return None;
        }
        managed.session.peer_node_id()
    }

    /// Return the public lifecycle state of a managed connection.
    pub fn connection_state(
        &self,
        connection_id: ConnectionId,
    ) -> Option<ManagedConnectionStateV2> {
        let Some(managed) = self.connections.get(&connection_id) else {
            return self
                .quarantined_inbound
                .contains(&connection_id)
                .then_some(ManagedConnectionStateV2::Quarantined);
        };

        if managed.quarantined {
            return Some(ManagedConnectionStateV2::Quarantined);
        }

        Some(match managed.session.state() {
            SecuritySessionStateV2::Handshake => ManagedConnectionStateV2::Handshake,
            SecuritySessionStateV2::SessionNegotiation => {
                ManagedConnectionStateV2::SessionNegotiation
            }
            SecuritySessionStateV2::KeyConfirmation => ManagedConnectionStateV2::KeyConfirmation,
            SecuritySessionStateV2::Active => ManagedConnectionStateV2::Active,
            SecuritySessionStateV2::Failed => ManagedConnectionStateV2::Failed,
            SecuritySessionStateV2::Closed => ManagedConnectionStateV2::Quarantined,
        })
    }

    /// Return the underlying security-session state without exposing the
    /// session or any key material.
    pub fn security_session_state(
        &self,
        connection_id: ConnectionId,
    ) -> Option<SecuritySessionStateV2> {
        self.connections
            .get(&connection_id)
            .map(|managed| managed.session.state())
    }

    /// Close a managed session and its transport.
    ///
    /// If transport close fails, the record remains quarantined so that the
    /// close operation can be retried. The security session is never reactivated.
    pub fn close_connection(
        &mut self,
        connection_id: ConnectionId,
    ) -> Result<(), SecureConnectionManagerError> {
        let managed = self.connections.get_mut(&connection_id).ok_or(
            SecureConnectionManagerError::ConnectionNotManaged(connection_id),
        )?;

        managed.session.close();

        match self.coordinator.close_connection(connection_id) {
            Ok(()) => {
                self.connections.remove(&connection_id);
                self.cleanup_failures.remove(&connection_id);
                Ok(())
            }
            Err(error) => {
                managed.quarantined = true;
                self.cleanup_failures.insert(connection_id, error);
                Err(SecureConnectionManagerError::Coordinator(error))
            }
        }
    }

    /// Attempt to close every managed and cleanup-only inbound transport.
    ///
    /// Successful closes are removed. Failed closes remain tracked and
    /// quarantined so callers can retry them with `retry_quarantined_close`.
    /// Every retained connection is attempted even when an earlier close fails.
    pub fn shutdown_connections(&mut self) -> Result<(), Vec<(ConnectionId, CoordinatorError)>> {
        let managed_ids: Vec<ConnectionId> = self.connections.keys().copied().collect();
        let inbound_ids: Vec<ConnectionId> = self.quarantined_inbound.iter().copied().collect();

        let mut failures = Vec::new();

        for connection_id in managed_ids {
            if let Some(managed) = self.connections.get_mut(&connection_id) {
                managed.session.close();
            }

            match self.coordinator.close_connection(connection_id) {
                Ok(()) => {
                    self.connections.remove(&connection_id);
                    self.cleanup_failures.remove(&connection_id);
                }
                Err(error) => {
                    if let Some(managed) = self.connections.get_mut(&connection_id) {
                        managed.quarantined = true;
                    }
                    self.cleanup_failures.insert(connection_id, error);
                    failures.push((connection_id, error));
                }
            }
        }

        for connection_id in inbound_ids {
            match self.coordinator.close_connection(connection_id) {
                Ok(()) => {
                    self.quarantined_inbound.remove(&connection_id);
                    self.cleanup_failures.remove(&connection_id);
                }
                Err(error) => {
                    self.cleanup_failures.insert(connection_id, error);
                    failures.push((connection_id, error));
                }
            }
        }

        if failures.is_empty() {
            Ok(())
        } else {
            Err(failures)
        }
    }

    /// Retry closing a transport whose earlier close attempt failed.
    pub fn retry_quarantined_close(
        &mut self,
        connection_id: ConnectionId,
    ) -> Result<(), SecureConnectionManagerError> {
        if self.quarantined_inbound.contains(&connection_id) {
            self.coordinator.close_connection(connection_id)?;
            self.quarantined_inbound.remove(&connection_id);
            self.cleanup_failures.remove(&connection_id);
            return Ok(());
        }

        let managed = self.connections.get(&connection_id).ok_or(
            SecureConnectionManagerError::ConnectionNotManaged(connection_id),
        )?;

        if !managed.quarantined {
            return Err(SecureConnectionManagerError::ConnectionNotQuarantined(
                connection_id,
            ));
        }

        self.coordinator.close_connection(connection_id)?;
        self.connections.remove(&connection_id);
        self.cleanup_failures.remove(&connection_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};

    use super::super::explicit_address_backend_v2::ExplicitAddressBackendV2;
    use super::super::tcp_tls_connector_v2::TcpTlsConnectorV2;

    struct TlsServerTransport {
        tls: rustls::StreamOwned<rustls::ServerConnection, TcpStream>,
        closed: bool,
    }

    impl TlsServerTransport {
        fn timeout_error(error: std::io::Error) -> TransportError {
            match error.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    TransportError::Timeout
                }
                std::io::ErrorKind::UnexpectedEof => TransportError::InvalidMessageBoundary,
                _ => TransportError::IoFailure,
            }
        }

        fn set_read_deadline(&self, deadline: Instant) -> Result<(), TransportError> {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(TransportError::Timeout)?;

            self.tls
                .sock
                .set_read_timeout(Some(remaining))
                .map_err(|_| TransportError::IoFailure)
        }

        fn set_write_deadline(&self, deadline: Instant) -> Result<(), TransportError> {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(TransportError::Timeout)?;

            self.tls
                .sock
                .set_write_timeout(Some(remaining))
                .map_err(|_| TransportError::IoFailure)
        }
    }

    impl ConnectedTransport for TlsServerTransport {
        fn send_message(
            &mut self,
            message: &[u8],
            deadline: Instant,
        ) -> Result<(), TransportError> {
            if self.closed {
                return Err(TransportError::Closed);
            }
            if message.is_empty() {
                return Err(TransportError::InvalidMessageBoundary);
            }
            if message.len() > byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE {
                return Err(TransportError::MessageTooLarge);
            }

            let result = (|| {
                self.set_write_deadline(deadline)?;

                let mut frame = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE + 2];
                frame[..2].copy_from_slice(&(message.len() as u16).to_be_bytes());
                frame[2..2 + message.len()].copy_from_slice(message);

                self.tls
                    .write_all(&frame[..2 + message.len()])
                    .map_err(Self::timeout_error)?;
                self.tls.flush().map_err(Self::timeout_error)?;

                Ok(())
            })();

            if result.is_err() {
                let _ = self.close();
            }

            result
        }

        fn receive_message(
            &mut self,
            buffer: &mut [u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE],
            deadline: Instant,
        ) -> Result<usize, TransportError> {
            if self.closed {
                return Err(TransportError::Closed);
            }

            let result = (|| {
                self.set_read_deadline(deadline)?;

                let mut header = [0u8; 2];
                self.tls
                    .read_exact(&mut header)
                    .map_err(Self::timeout_error)?;

                let length = usize::from(u16::from_be_bytes(header));
                if length == 0 {
                    return Err(TransportError::InvalidMessageBoundary);
                }
                if length > buffer.len() {
                    return Err(TransportError::MessageTooLarge);
                }

                self.set_read_deadline(deadline)?;
                self.tls
                    .read_exact(&mut buffer[..length])
                    .map_err(Self::timeout_error)?;

                if self.tls.conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3)
                    || self.tls.conn.alpn_protocol() != Some(b"byngonet/2".as_slice())
                {
                    return Err(TransportError::ProtocolFailure);
                }

                Ok(length)
            })();

            if result.is_err() {
                let _ = self.close();
            }

            result
        }

        fn close(&mut self) -> Result<(), TransportError> {
            if !self.closed {
                self.tls
                    .sock
                    .shutdown(Shutdown::Both)
                    .map_err(|_| TransportError::IoFailure)?;
                self.closed = true;
            }
            Ok(())
        }
    }

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use byngonet_security::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};
    use zeroize::Zeroizing;

    use super::super::discovery_backend_v2::{
        BackendCandidateHandle, BackendError, BackendEvent, DiscoveryBackend,
        DiscoverySessionConfig,
    };
    use super::super::discovery_v2::{CandidateBackendId, DiscoveryLimits};

    struct MemoryProvider {
        key: Mutex<Option<[u8; STORAGE_KEY_LENGTH]>>,
    }

    impl MemoryProvider {
        fn new() -> Self {
            Self {
                key: Mutex::new(None),
            }
        }
    }

    impl StorageKeyProvider for MemoryProvider {
        fn load_key(&self) -> Result<Zeroizing<[u8; STORAGE_KEY_LENGTH]>, StorageKeyProviderError> {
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
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock should be after Unix epoch")
                .as_nanos();

            let path = std::env::temp_dir().join(format!(
                "byngonet-manager-test-{}-{nonce}",
                std::process::id()
            ));

            fs::create_dir(&path).expect("create isolated test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
                .expect("restrict test directory permissions");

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

    struct OneShotBackend {
        emitted: bool,
    }

    impl DiscoveryBackend for OneShotBackend {
        fn backend_id(&self) -> CandidateBackendId {
            CandidateBackendId::new(7)
        }

        fn start(
            &mut self,
            _config: DiscoverySessionConfig,
            _context: crate::dsoftbus::discovery_backend_v2::DiscoveryBackendContext,
        ) -> Result<(), BackendError> {
            Ok(())
        }

        fn poll(
            &mut self,
            now: Instant,
            sink: &mut super::super::discovery_backend_v2::DiscoveryEventSink<'_>,
        ) -> Result<(), BackendError> {
            if !self.emitted {
                let _ = sink.emit(BackendEvent::CandidateObserved {
                    handle: BackendCandidateHandle::new(self.backend_id(), 700),
                    observed_at: now,
                });
                self.emitted = true;
            }

            Ok(())
        }

        fn stop(&mut self) -> Result<(), BackendError> {
            Ok(())
        }
    }

    use std::cell::Cell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    use super::super::connector_v2::{ConnectorError, TransportError};

    #[derive(Clone, Default)]
    struct InboundTransportControl {
        send_failures: Rc<Cell<usize>>,
        receive_failures: Rc<Cell<usize>>,
        receive_calls: Rc<Cell<usize>>,
        close_failures: Rc<Cell<usize>>,
        close_calls: Rc<Cell<usize>>,
    }

    struct InboundTransportProbe {
        inbound: VecDeque<Vec<u8>>,
        control: InboundTransportControl,
    }

    impl InboundTransportProbe {
        fn new(message: Vec<u8>, control: InboundTransportControl) -> Self {
            Self {
                inbound: VecDeque::from([message]),
                control,
            }
        }
    }

    impl ConnectedTransport for InboundTransportProbe {
        fn send_message(
            &mut self,
            _message: &[u8],
            _deadline: Instant,
        ) -> Result<(), TransportError> {
            let remaining = self.control.send_failures.get();
            if remaining > 0 {
                self.control.send_failures.set(remaining - 1);
                return Err(TransportError::IoFailure);
            }

            Ok(())
        }

        fn receive_message(
            &mut self,
            buffer: &mut [u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE],
            _deadline: Instant,
        ) -> Result<usize, TransportError> {
            self.control
                .receive_calls
                .set(self.control.receive_calls.get() + 1);
            let remaining = self.control.receive_failures.get();
            if remaining > 0 {
                self.control.receive_failures.set(remaining - 1);
                return Err(TransportError::IoFailure);
            }

            let message = self.inbound.pop_front().ok_or(TransportError::Closed)?;
            if message.len() > buffer.len() {
                return Err(TransportError::MessageTooLarge);
            }
            buffer[..message.len()].copy_from_slice(&message);
            Ok(message.len())
        }

        fn close(&mut self) -> Result<(), TransportError> {
            self.control
                .close_calls
                .set(self.control.close_calls.get() + 1);
            let remaining = self.control.close_failures.get();
            if remaining > 0 {
                self.control.close_failures.set(remaining - 1);
                Err(TransportError::IoFailure)
            } else {
                Ok(())
            }
        }
    }

    struct ManagerConnectorProbe {
        backend_id: CandidateBackendId,
        calls: Rc<Cell<usize>>,
        fail_connect: Rc<Cell<bool>>,
        control: InboundTransportControl,
    }

    impl super::super::connector_v2::CandidateConnector for ManagerConnectorProbe {
        fn backend_id(&self) -> CandidateBackendId {
            self.backend_id
        }

        fn connect(
            &mut self,
            _handle: BackendCandidateHandle,
            _deadline: Instant,
        ) -> Result<Box<dyn super::super::connector_v2::ConnectedTransport>, ConnectorError>
        {
            self.calls.set(self.calls.get() + 1);
            if self.fail_connect.get() {
                return Err(ConnectorError::ConnectionFailed);
            }

            Ok(Box::new(InboundTransportProbe::new(
                Vec::new(),
                self.control.clone(),
            )))
        }
    }

    struct DuplexTransportProbe {
        inbound: mpsc::Receiver<Vec<u8>>,
        outbound: mpsc::Sender<Vec<u8>>,
        control: InboundTransportControl,
    }

    impl ConnectedTransport for DuplexTransportProbe {
        fn send_message(
            &mut self,
            message: &[u8],
            _deadline: Instant,
        ) -> Result<(), TransportError> {
            let remaining = self.control.send_failures.get();
            if remaining > 0 {
                self.control.send_failures.set(remaining - 1);
                return Err(TransportError::IoFailure);
            }

            self.outbound
                .send(message.to_vec())
                .map_err(|_| TransportError::Closed)
        }

        fn receive_message(
            &mut self,
            buffer: &mut [u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE],
            _deadline: Instant,
        ) -> Result<usize, TransportError> {
            self.control
                .receive_calls
                .set(self.control.receive_calls.get() + 1);

            let remaining = self.control.receive_failures.get();
            if remaining > 0 {
                self.control.receive_failures.set(remaining - 1);
                return Err(TransportError::IoFailure);
            }

            let message = self
                .inbound
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| TransportError::IoFailure)?;

            if message.len() > buffer.len() {
                return Err(TransportError::MessageTooLarge);
            }

            buffer[..message.len()].copy_from_slice(&message);
            Ok(message.len())
        }

        fn close(&mut self) -> Result<(), TransportError> {
            self.control
                .close_calls
                .set(self.control.close_calls.get() + 1);

            let remaining = self.control.close_failures.get();
            if remaining > 0 {
                self.control.close_failures.set(remaining - 1);
                Err(TransportError::IoFailure)
            } else {
                Ok(())
            }
        }
    }

    fn encoded_initiator_hello(
        peer_identity: &PersistentIdentityV2,
        local_identity: &PersistentIdentityV2,
    ) -> Vec<u8> {
        let mut session =
            byngonet_security::security_session_v2::SecuritySessionV2::start_initiator(
                peer_identity,
                local_identity.statement().clone(),
            )
            .expect("create initiator session");

        let outbound = session
            .take_outbound()
            .expect("read initiator outbound state")
            .expect("initiator should queue hello");
        let (_token, message) = outbound.into_parts();

        assert!(
            matches!(&message, SecurityMessageV2::HandshakeHello(_)),
            "initiator should produce HandshakeHello first"
        );

        encode_security_message_v2(&message).expect("encode initiator hello")
    }

    fn encoded_handshake_response(
        peer_identity: &PersistentIdentityV2,
        local_identity: &PersistentIdentityV2,
    ) -> Vec<u8> {
        let hello_bytes = encoded_initiator_hello(peer_identity, local_identity);
        let hello_message =
            decode_security_message_v2(&hello_bytes).expect("decode generated hello");

        let SecurityMessageV2::HandshakeHello(hello) = hello_message else {
            panic!("generated message should be HandshakeHello");
        };

        let mut responder =
            byngonet_security::security_session_v2::SecuritySessionV2::accept_hello(
                local_identity,
                hello,
            )
            .expect("accept generated hello");

        let outbound = responder
            .take_outbound()
            .expect("read responder outbound state")
            .expect("responder should queue handshake response");
        let (_token, message) = outbound.into_parts();

        assert!(
            matches!(&message, SecurityMessageV2::HandshakeResponse(_)),
            "responder should produce HandshakeResponse"
        );

        encode_security_message_v2(&message).expect("encode handshake response")
    }

    fn inbound_test_coordinator() -> DiscoveryCoordinator {
        DiscoveryCoordinator::new(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8)
                .expect("valid discovery limits"),
            DiscoverySessionConfig::new(16).expect("valid session configuration"),
            1,
        )
        .expect("create discovery coordinator")
    }

    #[test]
    fn rejects_unpaired_outbound_peer_without_connecting_candidate() {
        let directory = TestDirectory::new();
        let trust =
            PeerTrustStoreV2::open(directory.path(), Arc::new(MemoryProvider::new())).unwrap();

        let local = PersistentIdentityV2::generate(1_800_000_000_200).unwrap();
        let peer = PersistentIdentityV2::generate(1_800_000_000_201).unwrap();
        let calls = Rc::new(Cell::new(0));

        let connector = ManagerConnectorProbe {
            backend_id: CandidateBackendId::new(7),
            calls: Rc::clone(&calls),
            fail_connect: Rc::new(Cell::new(false)),
            control: InboundTransportControl::default(),
        };

        let mut manager = SecureConnectionManager::new(&local, &trust, inbound_test_coordinator());
        manager
            .register_backend(OneShotBackend { emitted: false })
            .unwrap();
        manager.register_connector(connector).unwrap();

        let now = Instant::now();
        manager.start(now).unwrap();
        manager.poll(now).unwrap();
        let candidates = manager.candidate_ids();
        assert_eq!(candidates.len(), 1);

        let result = manager.connect_paired_candidate(
            candidates[0],
            peer.statement().node_id(),
            Instant::now(),
            Instant::now() + Duration::from_secs(5),
        );

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::PeerNotPaired(id))
                if id == *peer.statement().node_id()
        ));
        assert_eq!(calls.get(), 0);
        assert_eq!(manager.connection_count(), 0);
    }

    #[test]
    fn outbound_connector_failure_leaves_no_managed_connection_and_retry_succeeds() {
        let directory = TestDirectory::new();
        let trust =
            PeerTrustStoreV2::open(directory.path(), Arc::new(MemoryProvider::new())).unwrap();

        let local = PersistentIdentityV2::generate(1_800_000_000_210).unwrap();
        let peer = PersistentIdentityV2::generate(1_800_000_000_211).unwrap();
        trust.approve(peer.statement(), 1_800_000_000_212).unwrap();

        let calls = Rc::new(Cell::new(0));
        let fail_connect = Rc::new(Cell::new(true));

        let connector = ManagerConnectorProbe {
            backend_id: CandidateBackendId::new(7),
            calls: Rc::clone(&calls),
            fail_connect: Rc::clone(&fail_connect),
            control: InboundTransportControl::default(),
        };

        let mut manager = SecureConnectionManager::new(&local, &trust, inbound_test_coordinator());
        manager
            .register_backend(OneShotBackend { emitted: false })
            .unwrap();
        manager.register_connector(connector).unwrap();

        let now = Instant::now();
        manager.start(now).unwrap();
        manager.poll(now).unwrap();
        let candidates = manager.candidate_ids();
        assert_eq!(candidates.len(), 1);

        let first = manager.connect_paired_candidate(
            candidates[0],
            peer.statement().node_id(),
            Instant::now(),
            Instant::now() + Duration::from_secs(5),
        );

        assert!(matches!(
            first,
            Err(SecureConnectionManagerError::Coordinator(
                CoordinatorError::ConnectorFailed {
                    backend_id,
                    error: ConnectorError::ConnectionFailed,
                }
            )) if backend_id == CandidateBackendId::new(7)
        ));
        assert_eq!(calls.get(), 1);
        assert_eq!(manager.connection_count(), 0);

        fail_connect.set(false);
        let connection_id = manager
            .connect_paired_candidate(
                candidates[0],
                peer.statement().node_id(),
                Instant::now(),
                Instant::now() + Duration::from_secs(5),
            )
            .expect("retry should establish the transport");

        assert_eq!(connection_id.as_u64(), 1);
        assert_eq!(calls.get(), 2);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(connection_id),
            Some(ManagedConnectionStateV2::Handshake)
        );

        manager.close_connection(connection_id).unwrap();
        assert_eq!(manager.connection_count(), 0);
    }

    #[test]
    fn completes_paired_v2_handshake_over_tcp_tls_connector() {
        let initiator_directory = TestDirectory::new();
        let responder_directory = TestDirectory::new();

        let initiator_trust =
            PeerTrustStoreV2::open(initiator_directory.path(), Arc::new(MemoryProvider::new()))
                .unwrap();

        let responder_trust =
            PeerTrustStoreV2::open(responder_directory.path(), Arc::new(MemoryProvider::new()))
                .unwrap();

        let initiator_identity = PersistentIdentityV2::generate(1_800_000_000_100).unwrap();
        let responder_identity = PersistentIdentityV2::generate(1_800_000_000_101).unwrap();

        initiator_trust
            .approve(responder_identity.statement(), 1_800_000_000_102)
            .unwrap();
        responder_trust
            .approve(initiator_identity.statement(), 1_800_000_000_103)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate = rustls::pki_types::CertificateDer::from(
            include_bytes!("../../tests/fixtures/tls-test-cert.der").to_vec(),
        );
        let private_key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../tests/fixtures/tls-test-key.der").to_vec(),
            ));

        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        server_config.alpn_protocols = vec![b"byngonet/2".to_vec()];
        let server_config = Arc::new(server_config);

        std::thread::scope(|scope| {
            let server = scope.spawn(|| {
                let (socket, _) = listener.accept().unwrap();
                socket.set_nodelay(true).unwrap();

                let tls = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(Arc::clone(&server_config)).unwrap(),
                    socket,
                );

                let transport = TlsServerTransport { tls, closed: false };

                let mut manager = SecureConnectionManager::new(
                    &responder_identity,
                    &responder_trust,
                    inbound_test_coordinator(),
                );

                let connection_id = manager
                    .accept_inbound_transport(
                        Box::new(transport),
                        Instant::now() + Duration::from_secs(15),
                    )
                    .expect("accept TLS transport and authenticated V2 hello");

                let mut state = SecuritySessionStateV2::Handshake;
                for _ in 0..8 {
                    state = manager
                        .drive_handshake_step(
                            connection_id,
                            Instant::now() + Duration::from_secs(15),
                        )
                        .expect("advance responder V2 handshake");

                    if state == SecuritySessionStateV2::Active {
                        break;
                    }
                }

                assert_eq!(state, SecuritySessionStateV2::Active);
                assert_eq!(
                    manager.connection_state(connection_id),
                    Some(ManagedConnectionStateV2::Active)
                );

                let (message_type, plaintext) = manager
                    .receive_application_message(
                        connection_id,
                        Instant::now() + Duration::from_secs(15),
                    )
                    .expect("receive authenticated initiator application message");

                assert_eq!(message_type, 0x1001);
                assert_eq!(plaintext, b"hello over authenticated TLS and V2");

                manager
                    .send_application_message(
                        connection_id,
                        0x2002,
                        b"authenticated responder reply",
                        Instant::now() + Duration::from_secs(15),
                    )
                    .expect("send authenticated responder reply");

                manager.close_connection(connection_id).unwrap();
                state
            });

            let backend_id = CandidateBackendId::new(0x84);
            let backend = ExplicitAddressBackendV2::new(backend_id, vec![address]).unwrap();

            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(
                    include_bytes!("../../tests/fixtures/tls-test-ca.der").to_vec(),
                ))
                .unwrap();

            let connector = TcpTlsConnectorV2::new(&backend, roots).unwrap();

            let coordinator = DiscoveryCoordinator::new_with_connection_limit(
                DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
                DiscoverySessionConfig::new(16).unwrap(),
                1,
                1,
            )
            .unwrap();

            let mut manager =
                SecureConnectionManager::new(&initiator_identity, &initiator_trust, coordinator);

            manager.register_backend(backend).unwrap();
            manager.register_connector(connector).unwrap();

            let now = Instant::now();
            manager.start(now).unwrap();
            manager.poll(now).unwrap();

            let candidates = manager.candidate_ids();
            assert_eq!(candidates.len(), 1);

            let connection_id = manager
                .connect_paired_candidate(
                    candidates[0],
                    responder_identity.statement().node_id(),
                    Instant::now(),
                    Instant::now() + Duration::from_secs(15),
                )
                .expect("connect paired candidate using TLS 1.3");

            let mut state = SecuritySessionStateV2::Handshake;
            for _ in 0..8 {
                state = manager
                    .drive_handshake_step(connection_id, Instant::now() + Duration::from_secs(15))
                    .expect("advance initiator V2 handshake");

                if state == SecuritySessionStateV2::Active {
                    break;
                }
            }

            assert_eq!(state, SecuritySessionStateV2::Active);
            assert_eq!(
                manager.connection_state(connection_id),
                Some(ManagedConnectionStateV2::Active)
            );

            manager
                .send_application_message(
                    connection_id,
                    0x1001,
                    b"hello over authenticated TLS and V2",
                    Instant::now() + Duration::from_secs(15),
                )
                .expect("send authenticated initiator application message");

            let (message_type, plaintext) = manager
                .receive_application_message(
                    connection_id,
                    Instant::now() + Duration::from_secs(15),
                )
                .expect("receive authenticated responder application reply");

            assert_eq!(message_type, 0x2002);
            assert_eq!(plaintext, b"authenticated responder reply");

            manager.close_connection(connection_id).unwrap();

            assert_eq!(
                server.join().expect("TLS responder thread should complete"),
                SecuritySessionStateV2::Active
            );
        });
    }

    #[test]
    fn manager_candidate_ids_track_retention_and_expiry() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider)
            .expect("open isolated peer-trust store");
        let identity =
            PersistentIdentityV2::generate(1_800_000_000_000).expect("generate test identity");

        let coordinator = DiscoveryCoordinator::new(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8)
                .expect("valid discovery limits"),
            DiscoverySessionConfig::new(16).expect("valid session configuration"),
            1,
        )
        .expect("create discovery coordinator");

        let mut manager = SecureConnectionManager::new(&identity, &trust_store, coordinator);

        manager
            .register_backend(OneShotBackend { emitted: false })
            .expect("register one-shot discovery backend");

        let now = Instant::now();
        manager.start(now).expect("start discovery");
        manager.poll(now).expect("poll discovery");

        let retained = manager.candidate_ids();
        assert_eq!(
            retained.len(),
            1,
            "manager should expose the retained candidate ID"
        );
        let retained_id = retained[0];

        let after_ttl = now + Duration::from_secs(11);
        manager.poll(after_ttl).expect("poll after candidate TTL");

        assert!(
            manager.candidate_ids().is_empty(),
            "manager should no longer expose an expired candidate"
        );

        // Candidate IDs are identifiers only; no candidate handle or
        // transport is exposed through this accessor.
        assert!(retained_id.as_u64() > 0);
    }

    #[test]
    fn completes_inbound_handshake_and_exchanges_application_messages() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let responder_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let initiator_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(initiator_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let mut initiator = SecuritySessionV2::start_initiator(
            &initiator_identity,
            responder_identity.statement().clone(),
        )
        .unwrap();

        let hello_outbound = initiator
            .take_outbound()
            .unwrap()
            .expect("initiator should queue hello");
        let (hello_token, hello) = hello_outbound.into_parts();

        assert!(matches!(hello, SecurityMessageV2::HandshakeHello(_)));

        let encoded_hello = encode_security_message_v2(&hello).unwrap();
        initiator.confirm_outbound_submission(hello_token).unwrap();

        let (to_responder_tx, to_responder_rx) = mpsc::channel::<Vec<u8>>();
        let (to_initiator_tx, to_initiator_rx) = mpsc::channel::<Vec<u8>>();

        to_responder_tx.send(encoded_hello).unwrap();

        let transport_control = InboundTransportControl::default();
        let transport = DuplexTransportProbe {
            inbound: to_responder_rx,
            outbound: to_initiator_tx,
            control: transport_control.clone(),
        };

        let mut manager = SecureConnectionManager::new(
            &responder_identity,
            &trust_store,
            inbound_test_coordinator(),
        );

        let connection_id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        assert_eq!(
            manager.security_session_state(connection_id),
            Some(SecuritySessionStateV2::Handshake)
        );

        let peer = std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let mut initiator = initiator;

                while let Ok(encoded) = to_initiator_rx.recv() {
                    let message = decode_security_message_v2(&encoded).unwrap();
                    initiator.accept_message(message).unwrap();

                    while let Some(outbound) = initiator.take_outbound().unwrap() {
                        let (token, message) = outbound.into_parts();
                        let encoded = encode_security_message_v2(&message).unwrap();

                        to_responder_tx.send(encoded).unwrap();
                        initiator.confirm_outbound_submission(token).unwrap();
                    }

                    if initiator.state() == SecuritySessionStateV2::Active {
                        break;
                    }
                }

                assert_eq!(initiator.state(), SecuritySessionStateV2::Active);

                // Receive and authenticate the manager's application message.
                let encoded_application = to_initiator_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("manager should send an application record");

                let application_message =
                    byngonet_security::application_wire_v2::decode_application_message_v2(
                        &encoded_application,
                    )
                    .expect("decode manager application record");

                let received = initiator
                    .decrypt_application_message(&application_message)
                    .expect("authenticate and decrypt manager application message");

                // Send an authenticated application reply.
                let reply = initiator
                    .encrypt_application_message(0x2002, b"reply from initiator")
                    .expect("encrypt initiator application reply");

                let encoded_reply =
                    byngonet_security::application_wire_v2::encode_application_message_v2(&reply)
                        .expect("encode initiator application reply");

                to_responder_tx
                    .send(encoded_reply)
                    .expect("send initiator application reply");

                (initiator.state(), received)
            });

            let mut responder_state = SecuritySessionStateV2::Handshake;

            for _ in 0..6 {
                responder_state = manager
                    .drive_handshake_step(connection_id, Instant::now() + Duration::from_secs(5))
                    .unwrap();

                if responder_state == SecuritySessionStateV2::Active {
                    break;
                }
            }

            assert_eq!(responder_state, SecuritySessionStateV2::Active);

            let oversized = vec![
                0u8;
                byngonet_security::application_wire_v2::MAX_APPLICATION_PLAINTEXT_V2_SIZE
                    + 1
            ];

            let oversized_result = manager.send_application_message(
                connection_id,
                0x1001,
                &oversized,
                Instant::now() + Duration::from_secs(5),
            );

            assert!(matches!(
                oversized_result,
                Err(SecureConnectionManagerError::ApplicationMessageTooLarge { .. })
            ));
            assert_eq!(
                manager.connection_state(connection_id),
                Some(ManagedConnectionStateV2::Active),
                "oversized payload must not quarantine an active connection"
            );

            // Send through the public manager API after both sessions activate.
            manager
                .send_application_message(
                    connection_id,
                    0x1001,
                    b"hello from responder",
                    Instant::now() + Duration::from_secs(5),
                )
                .expect("manager should send application message");

            peer.join().expect("initiator peer thread should complete")
        });

        assert_eq!(peer.0, SecuritySessionStateV2::Active);
        assert_eq!(peer.1.0, 0x1001);
        assert_eq!(peer.1.1, b"hello from responder");

        let reply = manager
            .receive_application_message(connection_id, Instant::now() + Duration::from_secs(5))
            .expect("manager should receive authenticated application reply");

        assert_eq!(reply.0, 0x2002);
        assert_eq!(reply.1, b"reply from initiator");

        assert_eq!(
            manager.security_session_state(connection_id),
            Some(SecuritySessionStateV2::Active)
        );
        assert_eq!(
            manager.connection_state(connection_id),
            Some(ManagedConnectionStateV2::Active)
        );

        // A transport send failure after encryption must quarantine the session.
        // A failed close must retain it until the explicit retry succeeds.
        transport_control.send_failures.set(1);
        transport_control.close_failures.set(1);

        let send_result = manager.send_application_message(
            connection_id,
            0x3003,
            b"trigger transport failure",
            Instant::now() + Duration::from_secs(5),
        );

        assert!(send_result.is_err());
        assert_eq!(
            manager.connection_state(connection_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.security_session_state(connection_id),
            Some(SecuritySessionStateV2::Closed)
        );
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(transport_control.close_calls.get(), 1);

        manager.retry_quarantined_close(connection_id).unwrap();

        assert_eq!(transport_control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(connection_id), None);
    }

    #[test]
    fn rejects_expired_inbound_deadline_without_registering_transport() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let expired_deadline = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .expect("one second subtraction should be representable");

        let error = manager
            .accept_inbound_transport(Box::new(transport), expired_deadline)
            .expect_err("expired inbound deadline should be rejected");

        let (coordinator_error, transport) = match error {
            SecureConnectionManagerError::InboundTransportRejected(rejection) => {
                rejection.into_parts()
            }
            other => panic!("unexpected error for expired deadline: {other:?}"),
        };

        assert!(matches!(
            coordinator_error,
            CoordinatorError::InvalidConnectionDeadline
        ));
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(control.close_calls.get(), 0);

        // The returned transport remains usable and its first message is intact.
        let id = manager
            .accept_inbound_transport(transport, Instant::now() + Duration::from_secs(5))
            .expect("returned transport should be accepted with a valid deadline");

        assert_eq!(id, ConnectionId::new(1));
        assert_eq!(manager.connection_count(), 1);

        manager.close_connection(id).unwrap();
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(control.close_calls.get(), 1);
    }

    #[test]
    fn rejects_inbound_transport_at_capacity_and_returns_it_usable() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let first_control = InboundTransportControl::default();
        let first_transport = InboundTransportProbe::new(message.clone(), first_control.clone());
        let second_control = InboundTransportControl::default();
        let second_transport = InboundTransportProbe::new(message.clone(), second_control.clone());

        let coordinator = DiscoveryCoordinator::new_with_connection_limit(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            1,
            1,
        )
        .unwrap();
        let mut manager = SecureConnectionManager::new(&local_identity, &trust_store, coordinator);

        let first_id = manager
            .accept_inbound_transport(
                Box::new(first_transport),
                Instant::now() + Duration::from_secs(5),
            )
            .expect("first inbound transport should be accepted");

        let error = manager
            .accept_inbound_transport(
                Box::new(second_transport),
                Instant::now() + Duration::from_secs(5),
            )
            .expect_err("second inbound transport should be rejected at capacity");

        let (coordinator_error, mut returned_transport) = match error {
            SecureConnectionManagerError::InboundTransportRejected(rejection) => {
                rejection.into_parts()
            }
            other => panic!("unexpected inbound capacity error: {other:?}"),
        };

        assert!(matches!(
            coordinator_error,
            CoordinatorError::ConnectionLimitReached
        ));
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(first_id),
            Some(ManagedConnectionStateV2::Handshake)
        );
        assert!(manager.security_session_state(first_id).is_some());
        assert_eq!(first_control.close_calls.get(), 0);
        assert_eq!(second_control.close_calls.get(), 0);

        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];
        let length = returned_transport
            .receive_message(&mut buffer, Instant::now() + Duration::from_secs(5))
            .expect("rejected transport should remain usable");

        assert_eq!(&buffer[..length], message.as_slice());
        assert_eq!(second_control.receive_calls.get(), 1);

        returned_transport.close().unwrap();
        assert_eq!(second_control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);

        manager.close_connection(first_id).unwrap();
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(first_control.close_calls.get(), 1);
    }

    #[test]
    fn accepts_inbound_hello_from_approved_peer() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let transport = InboundTransportProbe::new(message, InboundTransportControl::default());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(id),
            Some(ManagedConnectionStateV2::Handshake)
        );
        assert!(manager.security_session_state(id).is_some());
    }

    #[test]
    fn rejects_inbound_hello_from_unpaired_peer() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let result = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5));

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::PeerNotPaired(_))
        ));
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 0);
    }

    #[test]
    fn rejects_non_hello_as_first_inbound_message() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        let message = encoded_handshake_response(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let result = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5));

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::InvalidInboundHandshakeMessage)
        ));
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 0);
    }

    #[test]
    fn retains_inbound_transport_after_initial_receive_and_close_failure() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        control.receive_failures.set(1);
        control.close_failures.set(1);

        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let result = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5));

        let retained_id = ConnectionId::new(1);

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::Coordinator(
                CoordinatorError::ConnectionReceiveFailed {
                    connection_id,
                    error: TransportError::IoFailure,
                }
            )) if connection_id == retained_id
        ));
        assert_eq!(control.receive_calls.get(), 1);
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.cleanup_failures(),
            vec![(
                retained_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id: retained_id,
                    error: TransportError::IoFailure,
                },
            )]
        );
        assert_eq!(
            manager.connection_state(retained_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(manager.security_session_state(retained_id), None);

        let retry =
            manager.drive_handshake_step(retained_id, Instant::now() + Duration::from_secs(5));
        assert!(matches!(
            retry,
            Err(SecureConnectionManagerError::ConnectionQuarantined(id))
                if id == retained_id
        ));
        assert_eq!(control.receive_calls.get(), 1);

        manager.retry_quarantined_close(retained_id).unwrap();

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert!(manager.cleanup_failures().is_empty());
        assert_eq!(manager.connection_state(retained_id), None);
    }

    #[test]
    fn shutdown_closes_cleanup_only_inbound_connection() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        control.receive_failures.set(1);
        control.close_failures.set(1);

        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let result = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5));

        let retained_id = ConnectionId::new(1);

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::Coordinator(
                CoordinatorError::ConnectionReceiveFailed {
                    connection_id,
                    error: TransportError::IoFailure,
                }
            )) if connection_id == retained_id
        ));
        assert_eq!(control.receive_calls.get(), 1);
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(retained_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(manager.security_session_state(retained_id), None);

        manager
            .shutdown_connections()
            .expect("shutdown should close the retained cleanup-only transport");

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(retained_id), None);
        assert_eq!(manager.security_session_state(retained_id), None);
        assert!(manager.cleanup_failures().is_empty());
    }

    #[test]
    fn retains_failed_inbound_close_for_retry() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        control.close_failures.set(1);
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let result = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5));

        assert!(matches!(
            result,
            Err(SecureConnectionManagerError::PeerNotPaired(_))
        ));

        let retained_id = ConnectionId::new(1);
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(retained_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(manager.security_session_state(retained_id), None);
        assert_eq!(control.receive_calls.get(), 1);

        let retry =
            manager.drive_handshake_step(retained_id, Instant::now() + Duration::from_secs(5));
        assert!(matches!(
            retry,
            Err(SecureConnectionManagerError::ConnectionQuarantined(id))
                if id == retained_id
        ));
        assert_eq!(control.receive_calls.get(), 1);

        assert_eq!(
            manager.cleanup_failures(),
            vec![(
                retained_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id: retained_id,
                    error: TransportError::IoFailure,
                },
            )]
        );

        control.close_failures.set(1);

        let retry_error = manager
            .retry_quarantined_close(retained_id)
            .expect_err("a failed retry must preserve inbound quarantine");

        assert!(matches!(
            retry_error,
            SecureConnectionManagerError::Coordinator(
                CoordinatorError::ConnectionCloseFailed {
                    connection_id,
                    error: TransportError::IoFailure,
                }
            ) if connection_id == retained_id
        ));

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(retained_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.cleanup_failures(),
            vec![(
                retained_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id: retained_id,
                    error: TransportError::IoFailure,
                },
            )]
        );

        manager
            .retry_quarantined_close(retained_id)
            .expect("a later successful retry should clear the failure");

        assert_eq!(control.close_calls.get(), 3);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(retained_id), None);
        assert!(manager.cleanup_failures().is_empty());
    }

    #[test]
    fn quarantines_managed_connection_after_handshake_send_failure() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        control.send_failures.set(1);
        control.close_failures.set(1);

        let result = manager.drive_handshake_step(id, Instant::now() + Duration::from_secs(5));

        assert!(result.is_err());
        assert_eq!(
            manager.connection_state(id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.security_session_state(id),
            Some(SecuritySessionStateV2::Closed)
        );
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(control.close_calls.get(), 1);

        manager.retry_quarantined_close(id).unwrap();

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(id), None);
    }

    #[test]
    fn quarantines_managed_connection_after_handshake_receive_failure() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        control.receive_failures.set(1);

        let result = manager.drive_handshake_step(id, Instant::now() + Duration::from_secs(5));

        assert!(result.is_err());
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(control.receive_calls.get(), 2);
        assert_eq!(manager.connection_state(id), None);
        assert_eq!(manager.security_session_state(id), None);
    }

    #[test]
    fn shutdown_attempts_all_connections_and_retains_failed_close_for_retry() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let first_peer = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();
        let second_peer = PersistentIdentityV2::generate(1_800_000_000_002).unwrap();

        trust_store
            .approve(first_peer.statement(), 1_800_000_000_003)
            .unwrap();
        trust_store
            .approve(second_peer.statement(), 1_800_000_000_004)
            .unwrap();

        let first_control = InboundTransportControl::default();
        let second_control = InboundTransportControl::default();
        let first_message = encoded_initiator_hello(&first_peer, &local_identity);
        let second_message = encoded_initiator_hello(&second_peer, &local_identity);

        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let first_id = manager
            .accept_inbound_transport(
                Box::new(InboundTransportProbe::new(
                    first_message,
                    first_control.clone(),
                )),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();

        let second_id = manager
            .accept_inbound_transport(
                Box::new(InboundTransportProbe::new(
                    second_message,
                    second_control.clone(),
                )),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();

        first_control.close_failures.set(1);

        let failures = manager
            .shutdown_connections()
            .expect_err("one failed close should be reported");

        assert_eq!(
            failures,
            vec![(
                first_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id: first_id,
                    error: TransportError::IoFailure,
                },
            )]
        );
        assert_eq!(manager.cleanup_failures(), failures);

        assert_eq!(first_control.close_calls.get(), 1);
        assert_eq!(second_control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(first_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(manager.connection_state(second_id), None);

        first_control.close_failures.set(1);

        let retry_error = manager
            .retry_quarantined_close(first_id)
            .expect_err("a failed retry must preserve quarantine and diagnostics");

        assert!(matches!(
            retry_error,
            SecureConnectionManagerError::Coordinator(
                CoordinatorError::ConnectionCloseFailed {
                    connection_id,
                    error: TransportError::IoFailure,
                }
            ) if connection_id == first_id
        ));
        assert_eq!(first_control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(first_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.cleanup_failures(),
            vec![(
                first_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id: first_id,
                    error: TransportError::IoFailure,
                }
            )]
        );

        manager
            .retry_quarantined_close(first_id)
            .expect("a later successful retry should clear the failure");

        assert_eq!(first_control.close_calls.get(), 3);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(first_id), None);
        assert!(manager.cleanup_failures().is_empty());
    }

    #[test]
    fn retries_failed_close_of_managed_connection() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let local_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let peer_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(peer_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let message = encoded_initiator_hello(&peer_identity, &local_identity);
        let control = InboundTransportControl::default();
        let transport = InboundTransportProbe::new(message, control.clone());
        let mut manager =
            SecureConnectionManager::new(&local_identity, &trust_store, inbound_test_coordinator());

        let id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        control.close_failures.set(1);

        assert!(manager.close_connection(id).is_err());

        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(
            manager.connection_state(id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.security_session_state(id),
            Some(SecuritySessionStateV2::Closed)
        );

        manager.retry_quarantined_close(id).unwrap();

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert_eq!(manager.connection_state(id), None);
        assert_eq!(manager.security_session_state(id), None);
    }

    #[test]
    fn quarantines_active_connection_after_application_receive_failure() {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = PeerTrustStoreV2::open(directory.path(), provider).unwrap();
        let responder_identity = PersistentIdentityV2::generate(1_800_000_000_000).unwrap();
        let initiator_identity = PersistentIdentityV2::generate(1_800_000_000_001).unwrap();

        trust_store
            .approve(initiator_identity.statement(), 1_800_000_000_002)
            .unwrap();

        let mut initiator = SecuritySessionV2::start_initiator(
            &initiator_identity,
            responder_identity.statement().clone(),
        )
        .unwrap();

        let hello_outbound = initiator
            .take_outbound()
            .unwrap()
            .expect("initiator should queue hello");
        let (hello_token, hello) = hello_outbound.into_parts();
        let encoded_hello = encode_security_message_v2(&hello).unwrap();
        initiator.confirm_outbound_submission(hello_token).unwrap();

        let (to_responder_tx, to_responder_rx) = mpsc::channel::<Vec<u8>>();
        let (to_initiator_tx, to_initiator_rx) = mpsc::channel::<Vec<u8>>();
        to_responder_tx.send(encoded_hello).unwrap();

        let control = InboundTransportControl::default();
        let transport = DuplexTransportProbe {
            inbound: to_responder_rx,
            outbound: to_initiator_tx,
            control: control.clone(),
        };

        let mut manager = SecureConnectionManager::new(
            &responder_identity,
            &trust_store,
            inbound_test_coordinator(),
        );

        let connection_id = manager
            .accept_inbound_transport(Box::new(transport), Instant::now() + Duration::from_secs(5))
            .unwrap();

        let peer_state = std::thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let mut initiator = initiator;

                while let Ok(encoded) = to_initiator_rx.recv() {
                    let message = decode_security_message_v2(&encoded).unwrap();
                    initiator.accept_message(message).unwrap();

                    while let Some(outbound) = initiator.take_outbound().unwrap() {
                        let (token, message) = outbound.into_parts();
                        let encoded = encode_security_message_v2(&message).unwrap();

                        to_responder_tx.send(encoded).unwrap();
                        initiator.confirm_outbound_submission(token).unwrap();
                    }

                    if initiator.state() == SecuritySessionStateV2::Active {
                        break;
                    }
                }

                initiator.state()
            });

            let mut state = SecuritySessionStateV2::Handshake;

            for _ in 0..6 {
                state = manager
                    .drive_handshake_step(connection_id, Instant::now() + Duration::from_secs(5))
                    .unwrap();

                if state == SecuritySessionStateV2::Active {
                    break;
                }
            }

            assert_eq!(state, SecuritySessionStateV2::Active);
            peer.join().expect("initiator peer thread should complete")
        });

        assert_eq!(peer_state, SecuritySessionStateV2::Active);
        assert_eq!(
            manager.connection_state(connection_id),
            Some(ManagedConnectionStateV2::Active)
        );

        let receive_calls_before_failure = control.receive_calls.get();
        control.receive_failures.set(1);
        control.close_failures.set(1);

        let result = manager
            .receive_application_message(connection_id, Instant::now() + Duration::from_secs(5));

        assert!(result.is_err());
        assert_eq!(
            control.receive_calls.get(),
            receive_calls_before_failure + 1
        );
        assert_eq!(
            manager.connection_state(connection_id),
            Some(ManagedConnectionStateV2::Quarantined)
        );
        assert_eq!(
            manager.security_session_state(connection_id),
            Some(SecuritySessionStateV2::Closed)
        );
        assert_eq!(manager.connection_count(), 1);
        assert_eq!(control.close_calls.get(), 1);
        assert_eq!(
            manager.cleanup_failures(),
            vec![(
                connection_id,
                CoordinatorError::ConnectionCloseFailed {
                    connection_id,
                    error: TransportError::IoFailure,
                },
            )]
        );

        manager.retry_quarantined_close(connection_id).unwrap();

        assert_eq!(control.close_calls.get(), 2);
        assert_eq!(manager.connection_count(), 0);
        assert!(manager.cleanup_failures().is_empty());
        assert_eq!(manager.connection_state(connection_id), None);
        assert_eq!(manager.security_session_state(connection_id), None);
    }
}
