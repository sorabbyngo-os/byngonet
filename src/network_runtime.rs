//! Byngonet network process runtime.
//!
//! Composes explicit-address discovery, TLS transport, and the V2 secure
//! connection manager. Identity and peer trust are supplied by the security
//! layer; this module never provisions credentials or approves peers.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use rustls::RootCertStore;

use byngonet_security::{NodeIdV2, PersistentIdentityV2};

use crate::dsoftbus::ManagedConnectionStateV2;
use crate::dsoftbus::SecuritySessionStateV2;
use crate::dsoftbus::connector_v2::ConnectionId;
use crate::dsoftbus::discovery_backend_v2::{BackendError, DiscoverySessionConfig};
use crate::dsoftbus::discovery_coordinator_v2::{CoordinatorError, DiscoveryCoordinator};
use crate::dsoftbus::discovery_v2::{
    CandidateBackendId, CandidateId, DiscoveryError, DiscoveryLimits,
};
use crate::dsoftbus::explicit_address_backend_v2::ExplicitAddressBackendV2;
use crate::dsoftbus::secure_connection_v2::{
    SecureConnectionManager, SecureConnectionManagerError,
};
use crate::dsoftbus::tcp_tls_connector_v2::{TcpTlsConnectorConfigError, TcpTlsConnectorV2};
use byngonet_security::PeerTrustStoreV2;

/// Resource and timing configuration for one network runtime.
pub struct NetworkRuntimeConfig {
    pub backend_id: CandidateBackendId,
    pub addresses: Vec<SocketAddr>,
    pub tls_roots: RootCertStore,
    pub session_duration: Duration,
    pub candidate_ttl: Duration,
    pub max_candidates: usize,
    pub max_events_per_poll: usize,
    pub max_connections: usize,
}

impl NetworkRuntimeConfig {
    /// Conservative initial configuration for explicit-address networking.
    pub fn new(addresses: Vec<SocketAddr>, tls_roots: RootCertStore) -> Self {
        Self {
            backend_id: CandidateBackendId::new(0x4259_4E47),
            addresses,
            tls_roots,
            session_duration: Duration::from_secs(60),
            candidate_ttl: Duration::from_secs(10),
            max_candidates: 256,
            max_events_per_poll: 16,
            max_connections: 8,
        }
    }
}

/// Errors while constructing or operating the network runtime.
#[derive(Debug)]
pub enum NetworkRuntimeError {
    InvalidDiscoveryLimits(DiscoveryError),
    InvalidBackendConfiguration(BackendError),
    InvalidTlsConfiguration(TcpTlsConnectorConfigError),
    InvalidCoordinatorConfiguration(CoordinatorError),
    Manager(SecureConnectionManagerError),
}

impl std::fmt::Display for NetworkRuntimeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDiscoveryLimits(error) => {
                write!(f, "invalid network discovery limits: {error}")
            }
            Self::InvalidBackendConfiguration(error) => {
                write!(f, "invalid network backend configuration: {error}")
            }
            Self::InvalidTlsConfiguration(error) => {
                write!(f, "invalid network TLS configuration: {error}")
            }
            Self::InvalidCoordinatorConfiguration(error) => {
                write!(f, "invalid network coordinator configuration: {error}")
            }
            Self::Manager(error) => write!(f, "network connection manager error: {error}"),
        }
    }
}

impl std::error::Error for NetworkRuntimeError {}

/// Owns the network manager while borrowing the security-owned identity
/// and peer trust store for the runtime's entire lifetime.
pub struct NetworkRuntime<'a> {
    manager: SecureConnectionManager<'a>,
}

impl<'a> NetworkRuntime<'a> {
    /// Construct a runtime using an existing V2 identity and trust store.
    ///
    /// This function does not create keys, identities, trust records,
    /// directories, or TLS trust roots.
    pub fn new(
        identity: &'a PersistentIdentityV2,
        trust_store: &'a PeerTrustStoreV2,
        config: NetworkRuntimeConfig,
    ) -> Result<Self, NetworkRuntimeError> {
        let limits = DiscoveryLimits::new(
            config.session_duration,
            config.candidate_ttl,
            config.max_candidates,
        )
        .map_err(NetworkRuntimeError::InvalidDiscoveryLimits)?;

        let session_config = DiscoverySessionConfig::new(config.max_events_per_poll)
            .map_err(NetworkRuntimeError::InvalidBackendConfiguration)?;

        let backend = ExplicitAddressBackendV2::new(config.backend_id, config.addresses)
            .map_err(NetworkRuntimeError::InvalidBackendConfiguration)?;

        // The connector takes a shared registry view before the backend
        // is moved into the connection manager.
        let connector = TcpTlsConnectorV2::new(&backend, config.tls_roots)
            .map_err(NetworkRuntimeError::InvalidTlsConfiguration)?;

        let coordinator = DiscoveryCoordinator::new_with_connection_limit(
            limits,
            session_config,
            1,
            config.max_connections,
        )
        .map_err(NetworkRuntimeError::InvalidCoordinatorConfiguration)?;

        let mut manager = SecureConnectionManager::new(identity, trust_store, coordinator);

        manager
            .register_backend(backend)
            .map_err(NetworkRuntimeError::Manager)?;

        manager
            .register_connector(connector)
            .map_err(NetworkRuntimeError::Manager)?;

        Ok(Self { manager })
    }

    /// Start explicit-address discovery.
    pub fn start(&mut self, now: Instant) -> Result<(), NetworkRuntimeError> {
        self.manager
            .start(now)
            .map_err(NetworkRuntimeError::Manager)
    }

    /// Poll discovery and return the number of newly accepted candidates.
    pub fn poll(&mut self, now: Instant) -> Result<usize, NetworkRuntimeError> {
        self.manager.poll(now).map_err(NetworkRuntimeError::Manager)
    }

    /// Connect to a discovered candidate only when its peer identity is
    /// already present in the V2 trust store.
    pub fn connect_paired_candidate(
        &mut self,
        candidate_id: CandidateId,
        peer_id: NodeIdV2,
        now: Instant,
        deadline: Instant,
    ) -> Result<ConnectionId, NetworkRuntimeError> {
        self.manager
            .connect_paired_candidate(candidate_id, &peer_id, now, deadline)
            .map_err(NetworkRuntimeError::Manager)
    }

    /// Stop the discovery session.
    pub fn stop(&mut self) -> Result<(), NetworkRuntimeError> {
        self.manager.stop().map_err(NetworkRuntimeError::Manager)
    }

    /// Advance one authenticated V2 handshake step.
    pub fn drive_handshake_step(
        &mut self,
        connection_id: ConnectionId,
        deadline: Instant,
    ) -> Result<SecuritySessionStateV2, NetworkRuntimeError> {
        self.manager
            .drive_handshake_step(connection_id, deadline)
            .map_err(NetworkRuntimeError::Manager)
    }

    /// Send an encrypted application message over an active connection.
    pub fn send_application_message(
        &mut self,
        connection_id: ConnectionId,
        message_type: u16,
        plaintext: &[u8],
        deadline: Instant,
    ) -> Result<(), NetworkRuntimeError> {
        self.manager
            .send_application_message(connection_id, message_type, plaintext, deadline)
            .map_err(NetworkRuntimeError::Manager)
    }

    /// Receive and authenticate an encrypted application message.
    pub fn receive_application_message(
        &mut self,
        connection_id: ConnectionId,
        deadline: Instant,
    ) -> Result<(u16, Vec<u8>), NetworkRuntimeError> {
        self.manager
            .receive_application_message(connection_id, deadline)
            .map_err(NetworkRuntimeError::Manager)
    }

    /// Inspect the managed lifecycle state of a connection.
    pub fn connection_state(
        &self,
        connection_id: ConnectionId,
    ) -> Option<ManagedConnectionStateV2> {
        self.manager.connection_state(connection_id)
    }

    /// Close all managed connections, retaining cleanup failures for reporting.
    pub fn shutdown_connections(&mut self) -> Result<(), Vec<(ConnectionId, CoordinatorError)>> {
        self.manager.shutdown_connections()
    }

    pub fn connection_count(&self) -> usize {
        self.manager.connection_count()
    }

    pub fn candidate_ids(&self) -> Vec<CandidateId> {
        self.manager.candidate_ids()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_address() -> SocketAddr {
        "127.0.0.1:4242".parse().unwrap()
    }

    #[test]
    fn rejects_zero_discovery_session_duration() {
        let mut config = NetworkRuntimeConfig::new(vec![valid_address()], RootCertStore::empty());
        config.session_duration = Duration::ZERO;

        let error = DiscoveryLimits::new(
            config.session_duration,
            config.candidate_ttl,
            config.max_candidates,
        )
        .unwrap_err();

        assert_eq!(error, DiscoveryError::InvalidLimits);
    }

    #[test]
    fn rejects_empty_explicit_address_configuration() {
        let config = NetworkRuntimeConfig::new(Vec::new(), RootCertStore::empty());

        let error = match ExplicitAddressBackendV2::new(config.backend_id, config.addresses) {
            Err(error) => error,
            Ok(_) => panic!("empty address configuration must be rejected"),
        };

        assert_eq!(error, BackendError::InvalidConfiguration);
    }

    #[test]
    fn rejects_zero_events_per_poll() {
        let error = DiscoverySessionConfig::new(0).unwrap_err();

        assert_eq!(error, BackendError::InvalidConfiguration);
    }

    #[test]
    fn rejects_empty_tls_root_store() {
        let backend =
            ExplicitAddressBackendV2::new(CandidateBackendId::new(7), vec![valid_address()])
                .unwrap();

        let error = TcpTlsConnectorV2::new(&backend, RootCertStore::empty())
            .err()
            .expect("empty TLS root store must be rejected");

        assert_eq!(error, TcpTlsConnectorConfigError::EmptyRootStore);
    }
}
