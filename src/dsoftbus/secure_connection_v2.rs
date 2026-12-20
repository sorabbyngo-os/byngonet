//! Ownership and lifecycle management for authenticated V2 connections.
//!
//! This layer owns the discovery coordinator and each connection's security
//! session. It borrows the bootstrap-owned local identity and peer trust store.
//! Raw transports and the coordinator are never exposed to callers.
//!
//! Handshake message exchange is intentionally implemented in the next step.

use std::collections::HashMap;
use std::fmt;
use std::time::Instant;

use byngonet_security::{
    NodeIdV2, PeerTrustStoreError, PeerTrustStoreV2, PersistentIdentityV2,
    wire_v2::{WireCodecError, decode_security_message_v2, encode_security_message_v2},
};

use super::security_session_v2::{
    SecuritySessionErrorV2, SecuritySessionStateV2, SecuritySessionV2,
};

use super::connector_v2::{CandidateConnector, ConnectionId};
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
    PeerTrustStore(PeerTrustStoreError),
    SecuritySession(SecuritySessionErrorV2),
    WireCodec(WireCodecError),
    PeerNotPaired(NodeIdV2),
    ConnectionNotManaged(ConnectionId),
    ConnectionNotQuarantined(ConnectionId),
}

impl fmt::Display for SecureConnectionManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coordinator(error) => write!(f, "discovery coordinator error: {error}"),
            Self::PeerTrustStore(error) => write!(f, "peer trust store error: {error}"),
            Self::SecuritySession(error) => write!(f, "security session error: {error}"),
            Self::WireCodec(error) => write!(f, "security wire codec error: {error}"),
            Self::PeerNotPaired(node_id) => {
                write!(f, "peer {node_id:?} has no active approved pairing")
            }
            Self::ConnectionNotManaged(id) => {
                write!(f, "connection {id:?} is not managed by this manager")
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

/// Owns discovery coordination and the security sessions for established
/// transports while borrowing bootstrap-owned identity and trust state.
pub struct SecureConnectionManager<'a> {
    identity: &'a PersistentIdentityV2,
    trust_store: &'a PeerTrustStoreV2,
    coordinator: DiscoveryCoordinator,
    connections: HashMap<ConnectionId, ManagedConnection<'a>>,
}

impl From<WireCodecError> for SecureConnectionManagerError {
    fn from(error: WireCodecError) -> Self {
        Self::WireCodec(error)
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
        }
    }

    /// Current discovery lifecycle state.
    pub fn discovery_state(&self) -> CoordinatorState {
        self.coordinator.state()
    }

    /// Number of transports retained by the manager.
    pub fn connection_count(&self) -> usize {
        self.connections.len()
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

                if let Err(error) =
                    self.coordinator
                        .send_security_message(connection_id, &encoded, deadline)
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
            let length =
                self.coordinator
                    .receive_security_message(connection_id, &mut buffer, deadline)?;
            let message = decode_security_message_v2(&buffer[..length])?;

            let managed = self.connections.get_mut(&connection_id).ok_or(
                SecureConnectionManagerError::ConnectionNotManaged(connection_id),
            )?;
            managed.session.accept_message(message)?;
            Ok(managed.session.state())
        })();

        if result.is_err() {
            if let Some(managed) = self.connections.get_mut(&connection_id) {
                managed.quarantined = true;
                managed.session.close();
            }
        }

        result
    }

    /// Return the public lifecycle state of a managed connection.
    pub fn connection_state(
        &self,
        connection_id: ConnectionId,
    ) -> Option<ManagedConnectionStateV2> {
        let managed = self.connections.get(&connection_id)?;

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
                Ok(())
            }
            Err(error) => {
                managed.quarantined = true;
                Err(SecureConnectionManagerError::Coordinator(error))
            }
        }
    }

    /// Retry closing a transport whose earlier close attempt failed.
    pub fn retry_quarantined_close(
        &mut self,
        connection_id: ConnectionId,
    ) -> Result<(), SecureConnectionManagerError> {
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
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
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

        fn start(&mut self, _config: DiscoverySessionConfig) -> Result<(), BackendError> {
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
}
