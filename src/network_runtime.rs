//! Byngonet network process runtime.
//!
//! Composes explicit-address discovery, TLS transport, and the V2 secure
//! connection manager. Identity and peer trust are supplied by the security
//! layer; this module never provisions credentials or approves peers.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{RootCertStore, ServerConfig};

use byngonet_security::{NodeIdV2, PersistentIdentityV2};

use crate::dsoftbus::ManagedConnectionStateV2;
use crate::dsoftbus::SecuritySessionStateV2;
use crate::dsoftbus::connector_v2::{ConnectionId, ConnectorError};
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
use crate::dsoftbus::tcp_tls_listener_v2::TcpTlsListenerV2;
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
    InboundListener(ConnectorError),
    InboundListenerAlreadyBound,
    InboundListenerNotBound,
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
            Self::InboundListener(error) => write!(f, "inbound listener error: {error}"),
            Self::InboundListenerAlreadyBound => f.write_str("inbound listener is already bound"),
            Self::InboundListenerNotBound => f.write_str("inbound listener is not bound"),
        }
    }
}

impl std::error::Error for NetworkRuntimeError {}

/// Owns the network manager while borrowing the security-owned identity
/// and peer trust store for the runtime's entire lifetime.
pub struct NetworkRuntime<'a> {
    manager: SecureConnectionManager<'a>,
    inbound_listener: Option<TcpTlsListenerV2>,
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

        Ok(Self {
            manager,
            inbound_listener: None,
        })
    }

    /// Bind the single inbound TLS listener.
    ///
    /// The caller supplies the server certificate and private key through
    /// the TLS configuration. Binding does not authenticate or authorize peers.
    pub fn bind_inbound(
        &mut self,
        address: SocketAddr,
        server_config: Arc<ServerConfig>,
    ) -> Result<SocketAddr, NetworkRuntimeError> {
        if self.inbound_listener.is_some() {
            return Err(NetworkRuntimeError::InboundListenerAlreadyBound);
        }

        let listener = TcpTlsListenerV2::bind(address, server_config)
            .map_err(NetworkRuntimeError::InboundListener)?;
        let local_address = listener
            .local_addr()
            .map_err(NetworkRuntimeError::InboundListener)?;

        self.inbound_listener = Some(listener);
        Ok(local_address)
    }

    /// Return the address of the bound inbound listener.
    pub fn inbound_local_addr(&self) -> Result<SocketAddr, NetworkRuntimeError> {
        self.inbound_listener
            .as_ref()
            .ok_or(NetworkRuntimeError::InboundListenerNotBound)?
            .local_addr()
            .map_err(NetworkRuntimeError::InboundListener)
    }

    /// Accept at most one inbound TLS connection and pass it through
    /// the existing V2 identity and peer-authorization checks.
    ///
    /// `Ok(None)` means no socket was waiting. A returned connection ID
    /// represents a transport whose first V2 handshake message came from
    /// an already-authorized peer.
    pub fn accept_inbound(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<ConnectionId>, NetworkRuntimeError> {
        let transport = self
            .inbound_listener
            .as_ref()
            .ok_or(NetworkRuntimeError::InboundListenerNotBound)?
            .accept_one(deadline)
            .map_err(NetworkRuntimeError::InboundListener)?;

        let Some(transport) = transport else {
            return Ok(None);
        };

        self.manager
            .accept_inbound_transport(transport, deadline)
            .map(Some)
            .map_err(NetworkRuntimeError::Manager)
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

    /// Return the authenticated peer identity of an active connection.
    pub fn peer_node_id(&self, connection_id: ConnectionId) -> Option<NodeIdV2> {
        self.manager.peer_node_id(connection_id)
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
    use byngonet_security::{STORAGE_KEY_LENGTH, StorageKeyProvider, StorageKeyProviderError};
    use rustls::ServerConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};
    use zeroize::Zeroizing;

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
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "byngonet-network-runtime-test-{}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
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

    fn valid_address() -> SocketAddr {
        "127.0.0.1:4242".parse().unwrap()
    }

    fn test_server_config() -> Arc<ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let certificate =
            CertificateDer::from(include_bytes!("../tests/fixtures/tls-test-cert.der").to_vec());
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/tls-test-key.der").to_vec(),
        ));
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], private_key)
            .unwrap();
        config.alpn_protocols = vec![b"byngonet/2".to_vec()];
        Arc::new(config)
    }

    fn test_runtime() -> (NetworkRuntime<'static>, TestDirectory) {
        let directory = TestDirectory::new();
        let provider = Arc::new(MemoryProvider::new());
        let trust_store = Box::leak(Box::new(
            PeerTrustStoreV2::open(directory.path(), provider).unwrap(),
        ));
        let identity = Box::leak(Box::new(
            PersistentIdentityV2::generate(1_800_000_000_000).unwrap(),
        ));
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../tests/fixtures/tls-test-ca.der").to_vec(),
            ))
            .unwrap();

        let runtime = NetworkRuntime::new(
            identity,
            trust_store,
            NetworkRuntimeConfig::new(vec![valid_address()], roots),
        )
        .unwrap();

        Ok::<_, ()>((runtime, directory)).unwrap()
    }

    #[test]
    fn inbound_listener_reports_not_bound_before_binding() {
        let (runtime, _directory) = test_runtime();
        assert!(matches!(
            runtime.inbound_local_addr(),
            Err(NetworkRuntimeError::InboundListenerNotBound)
        ));
    }

    #[test]
    fn binds_inbound_listener_and_reports_assigned_address() {
        let (mut runtime, _directory) = test_runtime();
        let address = runtime
            .bind_inbound("127.0.0.1:0".parse().unwrap(), test_server_config())
            .unwrap();

        assert_ne!(address.port(), 0);
        assert_eq!(runtime.inbound_local_addr().unwrap(), address);
    }

    #[test]
    fn rejects_a_second_inbound_listener_binding() {
        let (mut runtime, _directory) = test_runtime();
        runtime
            .bind_inbound("127.0.0.1:0".parse().unwrap(), test_server_config())
            .unwrap();

        let result = runtime.bind_inbound("127.0.0.1:0".parse().unwrap(), test_server_config());

        assert!(matches!(
            result,
            Err(NetworkRuntimeError::InboundListenerAlreadyBound)
        ));
    }

    #[test]
    fn inbound_accept_returns_none_when_no_connection_is_waiting() {
        let (mut runtime, _directory) = test_runtime();
        runtime
            .bind_inbound("127.0.0.1:0".parse().unwrap(), test_server_config())
            .unwrap();

        assert!(
            runtime
                .accept_inbound(Instant::now() + Duration::from_secs(1))
                .unwrap()
                .is_none()
        );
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
