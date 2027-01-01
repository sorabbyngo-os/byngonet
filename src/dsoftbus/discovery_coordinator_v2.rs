//! Explicit lifecycle and bounded backend registration for V2 discovery.
//!
//! This module coordinates explicit discovery lifecycle, bounded backend
//! polling, candidate tracking, rollback, and fault recovery.
//! Connection establishment and peer authentication remain separate.

use std::fmt;
use std::time::Instant;

use super::connector_v2::{
    CandidateConnector, ConnectedTransport, ConnectionId, ConnectorError, TransportError,
};
use super::discovery_backend_v2::{
    BackendCandidateHandle, BackendError, BackendEvent, DiscoveryBackend, DiscoveryBackendContext,
    DiscoveryEventSink, DiscoverySessionConfig,
};
use super::discovery_v2::{
    CandidateBackendId, CandidateId, CandidateSourceId, DiscoveryController, DiscoveryError,
    DiscoveryLimits, DiscoveryState,
};

/// Maximum number of registered discovery backends is fixed at construction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinatorState {
    Stopped,
    Active,
    Expired,
    Faulted,
}

/// Errors returned by the discovery coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoordinatorError {
    InvalidConfiguration,
    InvalidState,
    BackendLimitReached,
    DuplicateBackend(CandidateBackendId),
    ConnectorBackendNotRegistered(CandidateBackendId),
    DuplicateConnector(CandidateBackendId),
    CandidateUnavailable(CandidateId),
    ConnectorNotRegistered(CandidateBackendId),
    ConnectionLimitReached,
    ConnectionIdExhausted,
    InvalidConnectionDeadline,
    ConnectorFailed {
        backend_id: CandidateBackendId,
        error: ConnectorError,
    },
    ConnectionNotFound(ConnectionId),
    ConnectionCloseFailed {
        connection_id: ConnectionId,
        error: TransportError,
    },
    ConnectionSendFailed {
        connection_id: ConnectionId,
        error: TransportError,
    },
    ConnectionReceiveFailed {
        connection_id: ConnectionId,
        error: TransportError,
    },
    InvalidOutboundMessageLength {
        connection_id: ConnectionId,
        length: usize,
    },
    InvalidReceivedMessageLength {
        connection_id: ConnectionId,
        length: usize,
    },
    Controller(DiscoveryError),
    BackendStartFailed {
        backend_id: CandidateBackendId,
        error: BackendError,
        cleanup_failures: usize,
    },
    CleanupFailed {
        failures: usize,
    },
    BackendPollFailed {
        backend_id: CandidateBackendId,
        error: BackendError,
        cleanup_failures: usize,
    },
    InvalidBackendEvents {
        backend_id: CandidateBackendId,
        cleanup_failures: usize,
    },
    PollControllerFailed {
        error: DiscoveryError,
        cleanup_failures: usize,
    },
}

impl fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                f.write_str("discovery coordinator configuration is invalid")
            }
            Self::InvalidState => {
                f.write_str("operation is invalid in the coordinator's current state")
            }
            Self::BackendLimitReached => {
                f.write_str("maximum registered discovery backend count reached")
            }
            Self::DuplicateBackend(id) => {
                write!(f, "discovery backend ID {id:?} is already registered")
            }
            Self::ConnectorBackendNotRegistered(id) => {
                write!(f, "connector backend {id:?} is not registered")
            }
            Self::DuplicateConnector(id) => {
                write!(f, "connector for backend {id:?} is already registered")
            }
            Self::CandidateUnavailable(id) => {
                write!(f, "discovery candidate {id:?} is unavailable or expired")
            }
            Self::ConnectorNotRegistered(id) => {
                write!(f, "no connector is registered for backend {id:?}")
            }
            Self::ConnectionLimitReached => {
                f.write_str("maximum established connection count reached")
            }
            Self::ConnectionIdExhausted => f.write_str("connection identifier space exhausted"),
            Self::InvalidConnectionDeadline => {
                f.write_str("connection deadline is expired or not later than the reference time")
            }
            Self::ConnectorFailed { backend_id, error } => {
                write!(f, "connector for backend {backend_id:?} failed: {error}")
            }
            Self::ConnectionNotFound(id) => {
                write!(f, "connection {id:?} was not found")
            }
            Self::ConnectionCloseFailed {
                connection_id,
                error,
            } => {
                write!(f, "connection {connection_id:?} close failed: {error}")
            }
            Self::ConnectionSendFailed {
                connection_id,
                error,
            } => {
                write!(f, "connection {connection_id:?} send failed: {error}")
            }
            Self::ConnectionReceiveFailed {
                connection_id,
                error,
            } => {
                write!(f, "connection {connection_id:?} receive failed: {error}")
            }
            Self::InvalidOutboundMessageLength {
                connection_id,
                length,
            } => {
                write!(
                    f,
                    "connection {connection_id:?} rejected outbound message length {length}"
                )
            }
            Self::InvalidReceivedMessageLength {
                connection_id,
                length,
            } => {
                write!(
                    f,
                    "connection {connection_id:?} returned invalid message length {length}"
                )
            }
            Self::Controller(error) => write!(f, "discovery controller error: {error}"),
            Self::BackendStartFailed {
                backend_id,
                error,
                cleanup_failures,
            } => write!(
                f,
                "discovery backend {backend_id:?} failed to start: {error}; \
                 cleanup failures: {cleanup_failures}"
            ),
            Self::CleanupFailed { failures } => write!(
                f,
                "discovery shutdown or rollback had {failures} failure(s)"
            ),
            Self::BackendPollFailed {
                backend_id,
                error,
                cleanup_failures,
            } => write!(
                f,
                "discovery backend {backend_id:?} poll failed: {error}; \\
                 cleanup failures: {cleanup_failures}"
            ),
            Self::InvalidBackendEvents {
                backend_id,
                cleanup_failures,
            } => write!(
                f,
                "discovery backend {backend_id:?} emitted invalid events; \\
                 cleanup failures: {cleanup_failures}"
            ),
            Self::PollControllerFailed {
                error,
                cleanup_failures,
            } => write!(
                f,
                "discovery controller rejected a backend observation: {error}; \\
                 cleanup failures: {cleanup_failures}"
            ),
        }
    }
}

impl std::error::Error for CoordinatorError {}

impl From<DiscoveryError> for CoordinatorError {
    fn from(value: DiscoveryError) -> Self {
        Self::Controller(value)
    }
}

struct BackendEntry {
    backend: Box<dyn DiscoveryBackend>,
    started: bool,
    last_observed_at: Option<Instant>,
}

#[derive(Clone, Copy)]
struct CandidateHandleMapping {
    candidate_id: CandidateId,
    backend_id: CandidateBackendId,
    handle: BackendCandidateHandle,
}

struct ConnectorEntry {
    connector: Box<dyn CandidateConnector>,
}

struct ConnectionEntry {
    id: ConnectionId,
    transport: Box<dyn ConnectedTransport>,
}

/// Coordinates a bounded set of explicitly controlled discovery backends.
///
/// Backends are registered before startup. Duplicate IDs are rejected.
/// Startup is transactional: if a backend fails to start, the coordinator
/// attempts to stop that backend and roll back previously started backends.
/// A backend is considered stopped only after its `stop` method succeeds.
///
/// Connection establishment is separate from authentication, pairing, and
/// remote capability authorization.
/// Default maximum number of simultaneous established transports.
pub const DEFAULT_MAX_CONNECTIONS: usize = 8;

pub struct DiscoveryCoordinator {
    controller: DiscoveryController,
    limits: DiscoveryLimits,
    session_config: DiscoverySessionConfig,
    max_backends: usize,
    max_connections: usize,
    backends: Vec<BackendEntry>,
    connectors: Vec<ConnectorEntry>,
    candidate_handles: Vec<CandidateHandleMapping>,
    connections: Vec<ConnectionEntry>,
    next_connection_id: Option<u64>,
    session_started_at: Option<Instant>,
    faulted_after_expiry: bool,
    state: CoordinatorState,
}

impl DiscoveryCoordinator {
    pub fn new(
        limits: DiscoveryLimits,
        session_config: DiscoverySessionConfig,
        max_backends: usize,
    ) -> Result<Self, CoordinatorError> {
        Self::new_with_connection_limit(
            limits,
            session_config,
            max_backends,
            DEFAULT_MAX_CONNECTIONS,
        )
    }

    /// Construct a coordinator with an explicit simultaneous connection cap.
    pub fn new_with_connection_limit(
        limits: DiscoveryLimits,
        session_config: DiscoverySessionConfig,
        max_backends: usize,
        max_connections: usize,
    ) -> Result<Self, CoordinatorError> {
        if max_backends == 0 || max_connections == 0 {
            return Err(CoordinatorError::InvalidConfiguration);
        }

        Ok(Self {
            controller: DiscoveryController::new(),
            limits,
            session_config,
            max_backends,
            max_connections,
            backends: Vec::new(),
            connectors: Vec::new(),
            candidate_handles: Vec::new(),
            connections: Vec::new(),
            next_connection_id: Some(1),
            session_started_at: None,
            faulted_after_expiry: false,
            state: CoordinatorState::Stopped,
        })
    }

    pub const fn state(&self) -> CoordinatorState {
        self.state
    }

    pub fn registered_backend_count(&self) -> usize {
        self.backends.len()
    }

    /// Register a backend before starting a discovery session.
    ///
    /// Backend IDs must be unique within this coordinator. Registration is
    /// rejected while active or faulted; existing backends are never replaced.
    pub fn register_backend<B>(&mut self, backend: B) -> Result<(), CoordinatorError>
    where
        B: DiscoveryBackend + 'static,
    {
        if self.state != CoordinatorState::Stopped {
            return Err(CoordinatorError::InvalidState);
        }

        let backend_id = backend.backend_id();

        if self
            .backends
            .iter()
            .any(|entry| entry.backend.backend_id() == backend_id)
        {
            return Err(CoordinatorError::DuplicateBackend(backend_id));
        }

        if self.backends.len() >= self.max_backends {
            return Err(CoordinatorError::BackendLimitReached);
        }

        self.backends.push(BackendEntry {
            backend: Box::new(backend),
            started: false,
            last_observed_at: None,
        });

        Ok(())
    }

    /// Number of registered candidate connectors.
    pub fn registered_connector_count(&self) -> usize {
        self.connectors.len()
    }

    /// Register exactly one connector for an already registered backend.
    ///
    /// Connectors are configuration and persist across discovery sessions.
    /// Registration is permitted only while the coordinator is stopped.
    pub fn register_connector<C>(&mut self, connector: C) -> Result<(), CoordinatorError>
    where
        C: CandidateConnector + 'static,
    {
        if self.state != CoordinatorState::Stopped {
            return Err(CoordinatorError::InvalidState);
        }

        let backend_id = connector.backend_id();

        if !self
            .backends
            .iter()
            .any(|entry| entry.backend.backend_id() == backend_id)
        {
            return Err(CoordinatorError::ConnectorBackendNotRegistered(backend_id));
        }

        if self
            .connectors
            .iter()
            .any(|entry| entry.connector.backend_id() == backend_id)
        {
            return Err(CoordinatorError::DuplicateConnector(backend_id));
        }

        self.connectors.push(ConnectorEntry {
            connector: Box::new(connector),
        });

        Ok(())
    }

    /// Start the controller and then each registered backend.
    ///
    /// If startup fails, the failing backend is also asked to stop because
    /// its implementation may have partially initialized before returning
    /// an error. Previously started backends are rolled back in reverse order.
    pub fn start(&mut self, now: std::time::Instant) -> Result<(), CoordinatorError> {
        if self.state != CoordinatorState::Stopped && self.state != CoordinatorState::Expired {
            return Err(CoordinatorError::InvalidState);
        }

        if self.backends.iter().any(|entry| entry.started) {
            self.state = CoordinatorState::Faulted;
            return Err(CoordinatorError::InvalidState);
        }

        self.controller.start(now, self.limits)?;
        self.session_started_at = Some(now);
        self.faulted_after_expiry = false;
        self.candidate_handles.clear();

        for entry in &mut self.backends {
            entry.last_observed_at = None;
        }

        let backend_context = DiscoveryBackendContext::new(
            now,
            self.limits.candidate_ttl(),
            self.limits.max_candidates(),
        );

        for index in 0..self.backends.len() {
            let backend_id = self.backends[index].backend.backend_id();

            if let Err(error) = self.backends[index]
                .backend
                .start(self.session_config, backend_context)
            {
                let mut cleanup_failures = 0;

                // A failed start may still have partially activated resources.
                match self.backends[index].backend.stop() {
                    Ok(()) => self.backends[index].started = false,
                    Err(_) => {
                        self.backends[index].started = true;
                        cleanup_failures += 1;
                    }
                }

                // Roll back successfully started backends in reverse order.
                for rollback_index in (0..index).rev() {
                    if self.backends[rollback_index].started {
                        match self.backends[rollback_index].backend.stop() {
                            Ok(()) => {
                                self.backends[rollback_index].started = false;
                            }
                            Err(_) => cleanup_failures += 1,
                        }
                    }
                }

                if self.controller.state() == DiscoveryState::Active
                    && self.controller.stop().is_err()
                {
                    cleanup_failures += 1;
                }

                self.candidate_handles.clear();
                self.session_started_at = None;
                self.faulted_after_expiry = false;

                self.state = if cleanup_failures == 0 {
                    CoordinatorState::Stopped
                } else {
                    CoordinatorState::Faulted
                };

                return Err(CoordinatorError::BackendStartFailed {
                    backend_id,
                    error,
                    cleanup_failures,
                });
            }

            self.backends[index].started = true;
        }

        self.state = CoordinatorState::Active;
        Ok(())
    }

    /// Poll every started backend once using bounded, caller-driven work.
    ///
    /// Backend timestamps are validated independently by the event sink.
    /// Candidate lifetimes use the coordinator's single monotonic `now`
    /// value so observations from different backends cannot move the
    /// controller clock backwards.
    ///
    /// A backend's events are applied only after its entire poll succeeds.
    /// Any backend or controller failure faults the session and triggers
    /// reverse-order cleanup.
    pub fn poll(&mut self, now: Instant) -> Result<usize, CoordinatorError> {
        if self.state != CoordinatorState::Active {
            return Err(CoordinatorError::InvalidState);
        }

        let session_started_at = self
            .session_started_at
            .ok_or(CoordinatorError::InvalidState)?;

        // Expire candidates and perform session cleanup before polling.
        if self.refresh_expiry(now)? {
            return Ok(0);
        }

        let mut accepted = 0usize;

        for index in 0..self.backends.len() {
            if !self.backends[index].started {
                continue;
            }

            let backend_id = self.backends[index].backend.backend_id();
            let mut events =
                Vec::<BackendEvent>::with_capacity(self.session_config.max_events_per_poll());

            let (poll_result, rejected) = {
                let entry = &mut self.backends[index];
                let mut sink = DiscoveryEventSink::new(
                    backend_id,
                    session_started_at,
                    now,
                    self.session_config.max_events_per_poll(),
                    &mut events,
                    &mut entry.last_observed_at,
                );

                let poll_result = entry.backend.poll(now, &mut sink);
                let rejected = sink.was_rejected();
                (poll_result, rejected)
            };

            if let Err(error) = poll_result {
                let cleanup_failures = self.fault_and_cleanup();
                return Err(CoordinatorError::BackendPollFailed {
                    backend_id,
                    error,
                    cleanup_failures,
                });
            }

            if rejected {
                let cleanup_failures = self.fault_and_cleanup();
                return Err(CoordinatorError::InvalidBackendEvents {
                    backend_id,
                    cleanup_failures,
                });
            }

            // Apply only a fully successful and validated backend batch.
            for event in events {
                let handle = event.handle();
                let source = CandidateSourceId::new(backend_id, handle.value());

                let candidate_id = match self.controller.observe(source, now) {
                    Ok(id) => id,
                    Err(error) => {
                        let cleanup_failures = self.fault_and_cleanup();
                        return Err(CoordinatorError::PollControllerFailed {
                            error,
                            cleanup_failures,
                        });
                    }
                };

                if let Some(mapping) = self
                    .candidate_handles
                    .iter_mut()
                    .find(|mapping| mapping.candidate_id == candidate_id)
                {
                    mapping.backend_id = backend_id;
                    mapping.handle = handle;
                } else {
                    self.candidate_handles.push(CandidateHandleMapping {
                        candidate_id,
                        backend_id,
                        handle,
                    });
                }

                accepted += 1;
            }
        }

        self.prune_candidate_handles();
        Ok(accepted)
    }

    /// Number of established transports currently retained by the coordinator.
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }

    /// Establish an unauthenticated transport to a currently valid candidate.
    ///
    /// Candidate validity is checked at the caller-supplied `now`, even if
    /// discovery polling has not recently run. Session expiry uses the same
    /// cleanup path as `poll`. Established transports survive discovery expiry.
    pub fn connect_candidate(
        &mut self,
        candidate_id: CandidateId,
        now: Instant,
        deadline: Instant,
    ) -> Result<ConnectionId, CoordinatorError> {
        if self.state != CoordinatorState::Active {
            return Err(CoordinatorError::InvalidState);
        }

        if deadline <= Instant::now() {
            return Err(CoordinatorError::InvalidConnectionDeadline);
        }

        if self.refresh_expiry(now)? {
            return Err(CoordinatorError::CandidateUnavailable(candidate_id));
        }

        let candidate_is_valid = self
            .controller
            .candidates()
            .any(|candidate| candidate.id() == candidate_id && candidate.expires_at() > now);

        if !candidate_is_valid {
            self.prune_candidate_handles();
            return Err(CoordinatorError::CandidateUnavailable(candidate_id));
        }

        let mapping = self
            .candidate_handles
            .iter()
            .find(|mapping| mapping.candidate_id == candidate_id)
            .copied()
            .ok_or(CoordinatorError::CandidateUnavailable(candidate_id))?;

        let connector_index = self
            .connectors
            .iter()
            .position(|entry| entry.connector.backend_id() == mapping.backend_id)
            .ok_or(CoordinatorError::ConnectorNotRegistered(mapping.backend_id))?;

        if self.connections.len() >= self.max_connections {
            return Err(CoordinatorError::ConnectionLimitReached);
        }

        if deadline <= now {
            return Err(CoordinatorError::InvalidConnectionDeadline);
        }

        let id_value = self
            .next_connection_id
            .ok_or(CoordinatorError::ConnectionIdExhausted)?;

        if deadline <= Instant::now() {
            return Err(CoordinatorError::InvalidConnectionDeadline);
        }

        let transport = self.connectors[connector_index]
            .connector
            .connect(mapping.handle, deadline)
            .map_err(|error| CoordinatorError::ConnectorFailed {
                backend_id: mapping.backend_id,
                error,
            })?;

        let id = ConnectionId::new(id_value);
        self.next_connection_id = id_value.checked_add(1);
        self.connections.push(ConnectionEntry { id, transport });

        Ok(id)
    }

    /// Register an already accepted inbound transport.
    ///
    /// Inbound acceptance is independent of discovery lifecycle, but a
    /// faulted coordinator cannot accept new transports. On failure, ownership
    /// of the transport is returned to the caller for cleanup.
    pub(crate) fn register_accepted_transport(
        &mut self,
        transport: Box<dyn ConnectedTransport>,
    ) -> Result<ConnectionId, (CoordinatorError, Box<dyn ConnectedTransport>)> {
        if self.state == CoordinatorState::Faulted {
            return Err((CoordinatorError::InvalidState, transport));
        }

        if self.connections.len() >= self.max_connections {
            return Err((CoordinatorError::ConnectionLimitReached, transport));
        }

        let id_value = match self.next_connection_id {
            Some(value) => value,
            None => return Err((CoordinatorError::ConnectionIdExhausted, transport)),
        };

        let id = ConnectionId::new(id_value);
        self.next_connection_id = id_value.checked_add(1);
        self.connections.push(ConnectionEntry { id, transport });

        Ok(id)
    }

    /// Submit one complete encoded V2 security message through a private transport.
    ///
    /// A successful result confirms local transport submission only.
    pub(crate) fn send_message(
        &mut self,
        connection_id: ConnectionId,
        message: &[u8],
        deadline: Instant,
    ) -> Result<(), CoordinatorError> {
        const MAX_SIZE: usize = byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE;

        if message.is_empty() || message.len() > MAX_SIZE {
            return Err(CoordinatorError::InvalidOutboundMessageLength {
                connection_id,
                length: message.len(),
            });
        }

        let entry = self
            .connections
            .iter_mut()
            .find(|entry| entry.id == connection_id)
            .ok_or(CoordinatorError::ConnectionNotFound(connection_id))?;

        if deadline <= Instant::now() {
            return Err(CoordinatorError::InvalidConnectionDeadline);
        }

        entry
            .transport
            .send_message(message, deadline)
            .map_err(|error| CoordinatorError::ConnectionSendFailed {
                connection_id,
                error,
            })
    }

    /// Receive exactly one complete encoded V2 security message.
    ///
    /// Zero-length and oversized results are rejected. The transport remains
    /// tracked after I/O errors so the secure manager can close or quarantine it.
    pub(crate) fn receive_message(
        &mut self,
        connection_id: ConnectionId,
        buffer: &mut [u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE],
        deadline: Instant,
    ) -> Result<usize, CoordinatorError> {
        let entry = self
            .connections
            .iter_mut()
            .find(|entry| entry.id == connection_id)
            .ok_or(CoordinatorError::ConnectionNotFound(connection_id))?;

        if deadline <= Instant::now() {
            return Err(CoordinatorError::InvalidConnectionDeadline);
        }

        let length = entry
            .transport
            .receive_message(buffer, deadline)
            .map_err(|error| CoordinatorError::ConnectionReceiveFailed {
                connection_id,
                error,
            })?;

        if length == 0 || length > buffer.len() {
            return Err(CoordinatorError::InvalidReceivedMessageLength {
                connection_id,
                length,
            });
        }

        Ok(length)
    }

    /// Explicitly close an established transport.
    ///
    /// A failed close leaves the connection tracked so the caller can retry.
    /// Closing a transport does not change discovery or peer-trust state.
    pub fn close_connection(
        &mut self,
        connection_id: ConnectionId,
    ) -> Result<(), CoordinatorError> {
        let index = self
            .connections
            .iter()
            .position(|entry| entry.id == connection_id)
            .ok_or(CoordinatorError::ConnectionNotFound(connection_id))?;

        if let Err(error) = self.connections[index].transport.close() {
            return Err(CoordinatorError::ConnectionCloseFailed {
                connection_id,
                error,
            });
        }

        self.connections.remove(index);
        Ok(())
    }

    /// Number of currently retained private candidate-to-backend mappings.
    ///
    /// This exposes only a count, never candidate handles or endpoints.
    pub fn candidate_handle_count(&self) -> usize {
        self.candidate_handles.len()
    }

    /// IDs of candidates currently retained by the discovery controller.
    ///
    /// Call `poll` first when current-time expiry processing is required.
    /// This exposes no backend handles, endpoints, or transport objects.
    pub fn candidate_ids(&self) -> Vec<super::discovery_v2::CandidateId> {
        self.controller
            .candidates()
            .map(|candidate| candidate.id())
            .collect()
    }

    fn prune_candidate_handles(&mut self) {
        self.candidate_handles.retain(|mapping| {
            self.controller
                .candidates()
                .any(|candidate| candidate.id() == mapping.candidate_id)
        });
    }

    /// Refresh candidate/session expiry and perform terminal session cleanup.
    ///
    /// Returns true when the discovery session has expired. Existing
    /// established connections are deliberately independent of this lifecycle.
    fn refresh_expiry(&mut self, now: Instant) -> Result<bool, CoordinatorError> {
        if let Err(error) = self.controller.expire(now) {
            let cleanup_failures = self.fault_and_cleanup();
            return Err(CoordinatorError::PollControllerFailed {
                error,
                cleanup_failures,
            });
        }

        self.prune_candidate_handles();

        if self.controller.state() != DiscoveryState::Expired {
            return Ok(false);
        }

        self.candidate_handles.clear();
        let failures = self.stop_started_backends();

        self.faulted_after_expiry = failures != 0;
        self.state = if failures == 0 {
            CoordinatorState::Expired
        } else {
            CoordinatorState::Faulted
        };

        if failures != 0 {
            return Err(CoordinatorError::CleanupFailed { failures });
        }

        Ok(true)
    }

    /// Stop started backends in reverse registration order.
    /// Failed stops remain marked as started for a later explicit retry.
    fn stop_started_backends(&mut self) -> usize {
        let mut failures = 0;

        for index in (0..self.backends.len()).rev() {
            if self.backends[index].started {
                match self.backends[index].backend.stop() {
                    Ok(()) => self.backends[index].started = false,
                    Err(_) => failures += 1,
                }
            }
        }

        failures
    }

    /// Fault the current session, discard temporary candidate state, and
    /// attempt cleanup. The coordinator remains Faulted even if cleanup
    /// succeeds; the caller must explicitly call stop() to acknowledge and
    /// leave the faulted state.
    fn fault_and_cleanup(&mut self) -> usize {
        self.candidate_handles.clear();

        if self.controller.state() == DiscoveryState::Active {
            let _ = self.controller.stop();
        }

        let failures = self.stop_started_backends();
        self.session_started_at = None;
        self.faulted_after_expiry = false;
        self.state = CoordinatorState::Faulted;
        failures
    }

    /// Stop active discovery or retry cleanup after a previous failure.
    ///
    /// Failed backend stops remain marked as started. The coordinator enters
    /// Faulted and refuses new sessions until a later stop attempt succeeds.
    pub fn stop(&mut self) -> Result<(), CoordinatorError> {
        if self.state != CoordinatorState::Active && self.state != CoordinatorState::Faulted {
            return Err(CoordinatorError::InvalidState);
        }

        self.candidate_handles.clear();

        let mut failures = 0;

        if self.controller.state() == DiscoveryState::Active && self.controller.stop().is_err() {
            failures += 1;
        }

        failures += self.stop_started_backends();
        self.session_started_at = None;

        self.state = if failures == 0 {
            if self.faulted_after_expiry {
                CoordinatorState::Expired
            } else {
                CoordinatorState::Stopped
            }
        } else {
            CoordinatorState::Faulted
        };

        if failures == 0 {
            self.faulted_after_expiry = false;
        }

        if failures == 0 {
            Ok(())
        } else {
            Err(CoordinatorError::CleanupFailed { failures })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    #[derive(Clone)]
    struct BackendProbe {
        id: CandidateBackendId,
        raw_id: u32,
        events: Rc<RefCell<Vec<(u32, &'static str)>>>,
        fail_start: Rc<Cell<bool>>,
        fail_poll: Rc<Cell<bool>>,
        emit_enabled: Rc<Cell<bool>>,
        emit_future_timestamp: Rc<Cell<bool>>,
        handle_value: Rc<Cell<u128>>,
        fail_stop: Rc<Cell<bool>>,
        received_context: Rc<RefCell<Option<DiscoveryBackendContext>>>,
    }

    impl BackendProbe {
        fn new(id: u32, events: Rc<RefCell<Vec<(u32, &'static str)>>>) -> Self {
            Self {
                id: CandidateBackendId::new(id),
                raw_id: id,
                events,
                fail_start: Rc::new(Cell::new(false)),
                fail_poll: Rc::new(Cell::new(false)),
                emit_enabled: Rc::new(Cell::new(false)),
                emit_future_timestamp: Rc::new(Cell::new(false)),
                handle_value: Rc::new(Cell::new(100)),
                fail_stop: Rc::new(Cell::new(false)),
                received_context: Rc::new(RefCell::new(None)),
            }
        }

        fn with_start_failure(self) -> Self {
            self.fail_start.set(true);
            self
        }

        fn with_poll_failure(self) -> Self {
            self.fail_poll.set(true);
            self
        }

        fn with_observation(self, handle_value: u128) -> Self {
            self.emit_enabled.set(true);
            self.handle_value.set(handle_value);
            self
        }

        fn with_future_timestamp(self) -> Self {
            self.emit_enabled.set(true);
            self.emit_future_timestamp.set(true);
            self
        }

        fn with_stop_control(mut self, control: Rc<Cell<bool>>) -> Self {
            self.fail_stop = control;
            self
        }
    }

    impl DiscoveryBackend for BackendProbe {
        fn backend_id(&self) -> CandidateBackendId {
            self.id
        }

        fn start(
            &mut self,
            _config: DiscoverySessionConfig,
            context: DiscoveryBackendContext,
        ) -> Result<(), BackendError> {
            *self.received_context.borrow_mut() = Some(context);
            self.events.borrow_mut().push((self.raw_id, "start"));
            if self.fail_start.get() {
                Err(BackendError::BackendFailure)
            } else {
                Ok(())
            }
        }

        fn poll(
            &mut self,
            now: Instant,
            sink: &mut super::super::discovery_backend_v2::DiscoveryEventSink<'_>,
        ) -> Result<(), BackendError> {
            if self.emit_enabled.get() {
                let observed_at = if self.emit_future_timestamp.get() {
                    now.checked_add(Duration::from_secs(1)).unwrap()
                } else {
                    now
                };

                // Deliberately ignore the sink result. The coordinator must
                // still detect rejected events through the sink rejection flag.
                let _ = sink.emit(BackendEvent::CandidateObserved {
                    handle: BackendCandidateHandle::new(self.id, self.handle_value.get()),
                    observed_at,
                });
            }

            if self.fail_poll.get() {
                Err(BackendError::BackendFailure)
            } else {
                Ok(())
            }
        }

        fn stop(&mut self) -> Result<(), BackendError> {
            self.events.borrow_mut().push((self.raw_id, "stop"));
            if self.fail_stop.get() {
                Err(BackendError::BackendFailure)
            } else {
                Ok(())
            }
        }
    }

    #[derive(Clone)]
    struct ConnectorProbe {
        id: CandidateBackendId,
        observed_handles: Rc<RefCell<Vec<u128>>>,
        fail_connect: Rc<Cell<bool>>,
        close_failures: Rc<Cell<usize>>,
        close_calls: Rc<Cell<usize>>,
        control: TransportProbeControl,
    }

    #[derive(Clone, Default)]
    struct TransportProbeControl {
        sent_messages: Rc<RefCell<Vec<Vec<u8>>>>,
        send_error: Rc<Cell<Option<TransportError>>>,
        received_message: Rc<RefCell<Vec<u8>>>,
        reported_receive_length: Rc<Cell<Option<usize>>>,
        receive_error: Rc<Cell<Option<TransportError>>>,
        receive_calls: Rc<Cell<usize>>,
    }

    struct TransportProbe {
        close_failures: Rc<Cell<usize>>,
        close_calls: Rc<Cell<usize>>,
        control: TransportProbeControl,
    }

    impl ConnectedTransport for TransportProbe {
        fn send_message(
            &mut self,
            message: &[u8],
            _deadline: Instant,
        ) -> Result<(), TransportError> {
            self.control
                .sent_messages
                .borrow_mut()
                .push(message.to_vec());
            match self.control.send_error.get() {
                Some(error) => Err(error),
                None => Ok(()),
            }
        }

        fn receive_message(
            &mut self,
            buffer: &mut [u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE],
            _deadline: Instant,
        ) -> Result<usize, TransportError> {
            self.control
                .receive_calls
                .set(self.control.receive_calls.get() + 1);

            if let Some(error) = self.control.receive_error.get() {
                return Err(error);
            }

            let message = self.control.received_message.borrow();
            let copied = message.len().min(buffer.len());
            buffer[..copied].copy_from_slice(&message[..copied]);

            Ok(self
                .control
                .reported_receive_length
                .get()
                .unwrap_or(message.len()))
        }

        fn close(&mut self) -> Result<(), TransportError> {
            self.close_calls.set(self.close_calls.get() + 1);

            let remaining = self.close_failures.get();
            if remaining > 0 {
                self.close_failures.set(remaining - 1);
                Err(TransportError::IoFailure)
            } else {
                Ok(())
            }
        }
    }

    impl CandidateConnector for ConnectorProbe {
        fn backend_id(&self) -> CandidateBackendId {
            self.id
        }

        fn connect(
            &mut self,
            handle: BackendCandidateHandle,
            _deadline: Instant,
        ) -> Result<Box<dyn ConnectedTransport>, ConnectorError> {
            self.observed_handles.borrow_mut().push(handle.value());

            if self.fail_connect.get() {
                return Err(ConnectorError::ConnectionFailed);
            }

            Ok(Box::new(TransportProbe {
                close_failures: self.close_failures.clone(),
                close_calls: self.close_calls.clone(),
                control: self.control.clone(),
            }))
        }
    }

    type CoordinatorWithCandidate = (
        DiscoveryCoordinator,
        Instant,
        CandidateId,
        Rc<RefCell<Vec<u128>>>,
        Rc<Cell<bool>>,
        Rc<Cell<usize>>,
        Rc<Cell<usize>>,
    );

    fn coordinator_with_candidate(
        max_connections: usize,
        handle_value: u128,
    ) -> CoordinatorWithCandidate {
        let mut coordinator = DiscoveryCoordinator::new_with_connection_limit(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            1,
            max_connections,
        )
        .unwrap();

        let events = Rc::new(RefCell::new(Vec::new()));
        coordinator
            .register_backend(BackendProbe::new(1, events).with_observation(handle_value))
            .unwrap();

        let observed_handles = Rc::new(RefCell::new(Vec::new()));
        let fail_connect = Rc::new(Cell::new(false));
        let close_failures = Rc::new(Cell::new(0));
        let close_calls = Rc::new(Cell::new(0));

        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: observed_handles.clone(),
                fail_connect: fail_connect.clone(),
                close_failures: close_failures.clone(),
                close_calls: close_calls.clone(),
                control: TransportProbeControl::default(),
            })
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();
        coordinator.poll(now).unwrap();

        let candidate_id = coordinator
            .controller
            .candidates()
            .next()
            .expect("backend observation should create a candidate")
            .id();

        (
            coordinator,
            now,
            candidate_id,
            observed_handles,
            fail_connect,
            close_failures,
            close_calls,
        )
    }

    fn coordinator_with_controlled_transport(
        handle_value: u128,
    ) -> (
        DiscoveryCoordinator,
        Instant,
        CandidateId,
        TransportProbeControl,
    ) {
        let mut coordinator = DiscoveryCoordinator::new_with_connection_limit(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            1,
            2,
        )
        .unwrap();

        let events = Rc::new(RefCell::new(Vec::new()));
        coordinator
            .register_backend(BackendProbe::new(1, events).with_observation(handle_value))
            .unwrap();

        let control = TransportProbeControl::default();

        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: Rc::new(RefCell::new(Vec::new())),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: control.clone(),
            })
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();
        coordinator.poll(now).unwrap();

        let candidate = coordinator
            .controller
            .candidates()
            .next()
            .expect("backend observation should create a candidate")
            .id();

        (coordinator, now, candidate, control)
    }

    fn accepted_transport() -> (Box<dyn ConnectedTransport>, Rc<Cell<usize>>) {
        let close_calls = Rc::new(Cell::new(0));
        let transport = Box::new(TransportProbe {
            close_failures: Rc::new(Cell::new(0)),
            close_calls: close_calls.clone(),
            control: TransportProbeControl::default(),
        });
        (transport, close_calls)
    }

    fn coordinator(max_backends: usize) -> DiscoveryCoordinator {
        DiscoveryCoordinator::new(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            max_backends,
        )
        .unwrap()
    }

    #[test]
    fn accepted_transport_registers_while_discovery_is_stopped() {
        let mut coordinator = coordinator(1);
        let (transport, _) = accepted_transport();
        let connection = match coordinator.register_accepted_transport(transport) {
            Ok(id) => id,
            Err((error, _)) => panic!("unexpected registration error: {error:?}"),
        };

        assert_eq!(connection.as_u64(), 1);
        assert_eq!(coordinator.connection_count(), 1);
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
    }

    #[test]
    fn accepted_transport_obeys_shared_connection_limit() {
        let (mut coordinator, now, candidate, _, _, _, _) = coordinator_with_candidate(1, 610);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        let (transport, close_calls) = accepted_transport();
        let (error, mut returned) = coordinator
            .register_accepted_transport(transport)
            .unwrap_err();

        assert_eq!(error, CoordinatorError::ConnectionLimitReached);
        assert_eq!(coordinator.connection_count(), 1);
        returned.close().unwrap();
        assert_eq!(close_calls.get(), 1);
    }

    #[test]
    fn accepted_transport_uses_shared_connection_id_allocator() {
        let mut coordinator = coordinator(2);
        let (first, _) = accepted_transport();
        let first_id = match coordinator.register_accepted_transport(first) {
            Ok(id) => id,
            Err((error, _)) => panic!("unexpected registration error: {error:?}"),
        };
        let (second, _) = accepted_transport();
        let second_id = match coordinator.register_accepted_transport(second) {
            Ok(id) => id,
            Err((error, _)) => panic!("unexpected registration error: {error:?}"),
        };

        assert_eq!(first_id.as_u64(), 1);
        assert_eq!(second_id.as_u64(), 2);
    }

    #[test]
    fn accepted_transport_rejects_faulted_coordinator_and_returns_transport() {
        let mut coordinator = coordinator(1);
        coordinator.state = CoordinatorState::Faulted;
        let (transport, close_calls) = accepted_transport();

        let (error, mut returned) = coordinator
            .register_accepted_transport(transport)
            .unwrap_err();

        assert_eq!(error, CoordinatorError::InvalidState);
        assert_eq!(coordinator.connection_count(), 0);
        returned.close().unwrap();
        assert_eq!(close_calls.get(), 1);
    }

    #[test]
    fn configuration_rejects_zero_backend_limit() {
        let result = DiscoveryCoordinator::new(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            0,
        );

        assert!(matches!(
            result,
            Err(CoordinatorError::InvalidConfiguration)
        ));
    }

    #[test]
    fn registration_rejects_duplicate_backend_ids() {
        let mut coordinator = coordinator(3);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();

        assert_eq!(
            coordinator.register_backend(BackendProbe::new(1, events)),
            Err(CoordinatorError::DuplicateBackend(CandidateBackendId::new(
                1
            )))
        );

        assert_eq!(coordinator.registered_backend_count(), 1);
    }

    #[test]
    fn registration_enforces_backend_limit() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();

        assert_eq!(
            coordinator.register_backend(BackendProbe::new(2, events)),
            Err(CoordinatorError::BackendLimitReached)
        );

        assert_eq!(coordinator.registered_backend_count(), 1);
    }

    #[test]
    fn registration_is_rejected_while_active() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();

        coordinator.start(Instant::now()).unwrap();

        assert_eq!(
            coordinator.register_backend(BackendProbe::new(2, events)),
            Err(CoordinatorError::InvalidState)
        );

        coordinator.stop().unwrap();
    }

    #[test]
    fn start_passes_authoritative_context_to_backend() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let backend = BackendProbe::new(1, events);
        let received_context = backend.received_context.clone();

        coordinator.register_backend(backend).unwrap();

        let started_at = Instant::now();
        coordinator.start(started_at).unwrap();

        let context = received_context
            .borrow()
            .as_ref()
            .copied()
            .expect("backend should receive discovery context");

        assert_eq!(context.session_started_at(), started_at);
        assert_eq!(context.candidate_ttl(), Duration::from_secs(10));
        assert_eq!(context.max_candidates(), 8);

        coordinator.stop().unwrap();
    }

    #[test]
    fn start_and_stop_follow_explicit_lifecycle() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();
        coordinator
            .register_backend(BackendProbe::new(2, events.clone()))
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.state(), CoordinatorState::Active);
        assert_eq!(*events.borrow(), vec![(1, "start"), (2, "start")]);

        coordinator.stop().unwrap();

        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(
            *events.borrow(),
            vec![(1, "start"), (2, "start"), (2, "stop"), (1, "stop")]
        );
    }

    #[test]
    fn backend_receives_discovery_session_context() {
        let limits =
            DiscoveryLimits::new(Duration::from_secs(23), Duration::from_secs(7), 5).unwrap();
        let mut coordinator =
            DiscoveryCoordinator::new(limits, DiscoverySessionConfig::new(16).unwrap(), 1).unwrap();
        let events = Rc::new(RefCell::new(Vec::new()));
        let backend = BackendProbe::new(1, events);
        let received_context = backend.received_context.clone();
        coordinator.register_backend(backend).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        let context = received_context.borrow();
        let context = context.as_ref().expect("backend should receive context");
        assert_eq!(context.session_started_at(), now);
        assert_eq!(context.candidate_ttl(), Duration::from_secs(7));
        assert_eq!(context.max_candidates(), 5);
    }

    #[test]
    fn failed_start_rolls_back_in_reverse_order() {
        let mut coordinator = coordinator(3);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();
        coordinator
            .register_backend(BackendProbe::new(2, events.clone()))
            .unwrap();
        coordinator
            .register_backend(BackendProbe::new(3, events.clone()).with_start_failure())
            .unwrap();

        let result = coordinator.start(Instant::now());

        assert_eq!(
            result,
            Err(CoordinatorError::BackendStartFailed {
                backend_id: CandidateBackendId::new(3),
                error: BackendError::BackendFailure,
                cleanup_failures: 0,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(
            *events.borrow(),
            vec![
                (1, "start"),
                (2, "start"),
                (3, "start"),
                (3, "stop"),
                (2, "stop"),
                (1, "stop"),
            ]
        );
    }

    #[test]
    fn failed_start_cleanup_failure_is_retained_for_retry() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));
        let rollback_stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone())
                    .with_stop_control(rollback_stop_control.clone()),
            )
            .unwrap();
        coordinator
            .register_backend(BackendProbe::new(2, events.clone()).with_start_failure())
            .unwrap();

        assert_eq!(
            coordinator.start(Instant::now()),
            Err(CoordinatorError::BackendStartFailed {
                backend_id: CandidateBackendId::new(2),
                error: BackendError::BackendFailure,
                cleanup_failures: 1,
            })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(
            *events.borrow(),
            vec![(1, "start"), (2, "start"), (2, "stop"), (1, "stop"),]
        );

        assert_eq!(
            coordinator.start(Instant::now()),
            Err(CoordinatorError::InvalidState)
        );

        rollback_stop_control.set(false);
        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(
            *events.borrow(),
            vec![
                (1, "start"),
                (2, "start"),
                (2, "stop"),
                (1, "stop"),
                (1, "stop"),
            ]
        );
    }

    #[test]
    fn registered_connector_remains_usable_after_startup_rollback() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));
        let stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone())
                    .with_observation(321)
                    .with_stop_control(stop_control.clone()),
            )
            .unwrap();

        let failing_backend = BackendProbe::new(2, events.clone()).with_start_failure();
        let start_control = failing_backend.fail_start.clone();
        coordinator.register_backend(failing_backend).unwrap();

        let observed_handles = Rc::new(RefCell::new(Vec::new()));
        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: observed_handles.clone(),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: TransportProbeControl::default(),
            })
            .unwrap();

        assert_eq!(
            coordinator.start(Instant::now()),
            Err(CoordinatorError::BackendStartFailed {
                backend_id: CandidateBackendId::new(2),
                error: BackendError::BackendFailure,
                cleanup_failures: 1,
            })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.registered_backend_count(), 2);
        assert_eq!(coordinator.registered_connector_count(), 1);

        stop_control.set(false);
        start_control.set(false);
        coordinator.stop().unwrap();
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);

        let now = Instant::now();
        coordinator.start(now).unwrap();
        assert_eq!(coordinator.poll(now).unwrap(), 1);

        let candidate = coordinator
            .candidate_ids()
            .into_iter()
            .next()
            .expect("recovered session should discover backend 1 candidate");
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();

        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(connection.as_u64(), 1);
        assert_eq!(&*observed_handles.borrow(), &[321]);
        assert_eq!(coordinator.connection_count(), 1);
        assert_eq!(coordinator.state(), CoordinatorState::Active);
    }

    #[test]
    fn stale_candidate_id_is_rejected_after_startup_rollback_and_recovery() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));
        let stop_control = Rc::new(Cell::new(false));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone())
                    .with_observation(654)
                    .with_stop_control(stop_control.clone()),
            )
            .unwrap();

        let backend_two = BackendProbe::new(2, events.clone());
        let start_control = backend_two.fail_start.clone();
        coordinator.register_backend(backend_two).unwrap();

        let observed_handles = Rc::new(RefCell::new(Vec::new()));
        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: observed_handles.clone(),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: TransportProbeControl::default(),
            })
            .unwrap();

        let first_now = Instant::now();
        coordinator.start(first_now).unwrap();
        assert_eq!(coordinator.poll(first_now).unwrap(), 1);

        let stale_candidate = coordinator
            .candidate_ids()
            .into_iter()
            .next()
            .expect("first session should discover a candidate");

        coordinator.stop().unwrap();

        start_control.set(true);
        stop_control.set(true);

        assert_eq!(
            coordinator.start(Instant::now()),
            Err(CoordinatorError::BackendStartFailed {
                backend_id: CandidateBackendId::new(2),
                error: BackendError::BackendFailure,
                cleanup_failures: 1,
            })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);

        start_control.set(false);
        stop_control.set(false);
        coordinator.stop().unwrap();
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);

        let recovered_now = Instant::now();
        coordinator.start(recovered_now).unwrap();
        assert_eq!(coordinator.poll(recovered_now).unwrap(), 1);

        let new_candidate = coordinator
            .candidate_ids()
            .into_iter()
            .next()
            .expect("recovered session should discover a new candidate");

        assert_ne!(stale_candidate, new_candidate);

        let deadline = recovered_now.checked_add(Duration::from_secs(5)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(stale_candidate, recovered_now, deadline),
            Err(CoordinatorError::CandidateUnavailable(stale_candidate))
        );

        let connection = coordinator
            .connect_candidate(new_candidate, recovered_now, deadline)
            .unwrap();

        assert_eq!(connection.as_u64(), 1);
        assert_eq!(&*observed_handles.borrow(), &[654]);
        assert_eq!(coordinator.connection_count(), 1);
        assert_eq!(coordinator.state(), CoordinatorState::Active);
    }

    #[test]
    fn successful_poll_tracks_candidate_mapping() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events).with_observation(55))
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);
        assert_eq!(coordinator.state(), CoordinatorState::Active);

        coordinator.stop().unwrap();
        assert_eq!(coordinator.candidate_handle_count(), 0);
    }

    #[test]
    fn candidate_ids_tracks_retained_candidates_and_expiry() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        let probe = BackendProbe::new(1, events).with_observation(77);
        let emit_control = probe.emit_enabled.clone();
        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);

        let candidate_ids = coordinator.candidate_ids();
        assert_eq!(candidate_ids.len(), 1);
        assert_eq!(
            candidate_ids[0].as_u64(),
            coordinator.candidate_ids()[0].as_u64()
        );

        emit_control.set(false);
        let after_ttl = now + Duration::from_secs(10);

        assert_eq!(coordinator.poll(after_ttl).unwrap(), 0);
        assert!(coordinator.candidate_ids().is_empty());

        coordinator.stop().unwrap();
    }

    #[test]
    fn repeated_observation_updates_existing_candidate_mapping() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events).with_observation(77))
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);

        let later = now + Duration::from_secs(1);
        assert_eq!(coordinator.poll(later).unwrap(), 1);

        // The return value counts accepted observations; the mapping remains
        // one entry because the backend source handle is unchanged.
        assert_eq!(coordinator.candidate_handle_count(), 1);

        coordinator.stop().unwrap();
    }

    #[test]
    fn candidate_expiry_removes_private_handle_mapping() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        let probe = BackendProbe::new(1, events).with_observation(88);
        let emit_control = probe.emit_enabled.clone();
        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);

        emit_control.set(false);
        let after_ttl = now + Duration::from_secs(10);

        assert_eq!(coordinator.poll(after_ttl).unwrap(), 0);
        assert_eq!(coordinator.candidate_handle_count(), 0);
        assert_eq!(coordinator.state(), CoordinatorState::Active);

        coordinator.stop().unwrap();
    }

    #[test]
    fn rejected_backend_event_faults_session_even_if_backend_ignores_error() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events).with_future_timestamp())
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(
            coordinator.poll(now),
            Err(CoordinatorError::InvalidBackendEvents {
                backend_id: CandidateBackendId::new(1),
                cleanup_failures: 0,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
    }

    #[test]
    fn rejected_backend_event_invalidates_previously_retained_candidates() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let probe = BackendProbe::new(1, events).with_observation(99);
        let future_timestamp = probe.emit_future_timestamp.clone();
        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);
        let candidate = coordinator.candidate_ids()[0];

        future_timestamp.set(true);
        let later = now + Duration::from_secs(1);

        assert_eq!(
            coordinator.poll(later),
            Err(CoordinatorError::InvalidBackendEvents {
                backend_id: CandidateBackendId::new(1),
                cleanup_failures: 0,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
        assert!(coordinator.candidate_ids().is_empty());
        assert_eq!(
            coordinator.connect_candidate(candidate, later, later + Duration::from_secs(5),),
            Err(CoordinatorError::InvalidState)
        );
    }

    #[test]
    fn rejected_backend_event_cleanup_failure_is_retained_for_retry() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let future_timestamp = Rc::new(Cell::new(false));
        let fail_stop = Rc::new(Cell::new(true));

        let probe = BackendProbe::new(1, events.clone())
            .with_observation(99)
            .with_stop_control(fail_stop.clone());

        let probe = BackendProbe {
            emit_future_timestamp: future_timestamp.clone(),
            ..probe
        };

        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();
        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);

        future_timestamp.set(true);
        let later = now + Duration::from_secs(1);

        assert_eq!(
            coordinator.poll(later),
            Err(CoordinatorError::InvalidBackendEvents {
                backend_id: CandidateBackendId::new(1),
                cleanup_failures: 1,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
        assert!(coordinator.candidate_ids().is_empty());
        assert_eq!(
            coordinator.start(later),
            Err(CoordinatorError::InvalidState)
        );

        fail_stop.set(false);
        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);

        let stop_attempts = events
            .borrow()
            .iter()
            .filter(|(_, event)| *event == "stop")
            .count();
        assert_eq!(stop_attempts, 2);
    }

    #[test]
    fn backend_poll_failure_cleanup_failure_is_retained_for_retry() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let fail_stop = Rc::new(Cell::new(true));

        let probe = BackendProbe::new(1, events.clone())
            .with_observation(99)
            .with_stop_control(fail_stop.clone());
        let fail_poll = probe.fail_poll.clone();

        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();
        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);

        fail_poll.set(true);
        let later = now + Duration::from_secs(1);

        assert_eq!(
            coordinator.poll(later),
            Err(CoordinatorError::BackendPollFailed {
                backend_id: CandidateBackendId::new(1),
                error: BackendError::BackendFailure,
                cleanup_failures: 1,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
        assert!(coordinator.candidate_ids().is_empty());
        assert_eq!(
            coordinator.start(later),
            Err(CoordinatorError::InvalidState)
        );

        fail_stop.set(false);
        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);

        let stop_attempts = events
            .borrow()
            .iter()
            .filter(|(_, event)| *event == "stop")
            .count();
        assert_eq!(stop_attempts, 2);
    }

    #[test]
    fn backend_poll_failure_discards_its_event_batch() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(
                BackendProbe::new(1, events)
                    .with_observation(99)
                    .with_poll_failure(),
            )
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(
            coordinator.poll(now),
            Err(CoordinatorError::BackendPollFailed {
                backend_id: CandidateBackendId::new(1),
                error: BackendError::BackendFailure,
                cleanup_failures: 0,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
    }

    #[test]
    fn backend_poll_failure_invalidates_previously_retained_candidates() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let probe = BackendProbe::new(1, events).with_observation(99);
        let fail_poll = probe.fail_poll.clone();
        coordinator.register_backend(probe).unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now).unwrap(), 1);
        assert_eq!(coordinator.candidate_handle_count(), 1);
        let candidate = coordinator.candidate_ids()[0];

        fail_poll.set(true);
        let later = now + Duration::from_secs(1);

        assert_eq!(
            coordinator.poll(later),
            Err(CoordinatorError::BackendPollFailed {
                backend_id: CandidateBackendId::new(1),
                error: BackendError::BackendFailure,
                cleanup_failures: 0,
            })
        );

        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(coordinator.candidate_handle_count(), 0);
        assert!(coordinator.candidate_ids().is_empty());
        assert_eq!(
            coordinator.connect_candidate(candidate, later, later + Duration::from_secs(5),),
            Err(CoordinatorError::InvalidState)
        );
    }

    #[test]
    fn session_expiry_stops_backends_and_enters_expired_state() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));

        coordinator
            .register_backend(BackendProbe::new(1, events.clone()))
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(coordinator.poll(now + Duration::from_secs(60)).unwrap(), 0);
        assert_eq!(coordinator.state(), CoordinatorState::Expired);
        assert_eq!(*events.borrow(), vec![(1, "start"), (1, "stop")]);

        assert_eq!(coordinator.stop(), Err(CoordinatorError::InvalidState));
    }

    #[test]
    fn expiry_cleanup_can_be_retried_without_losing_expired_state() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone()).with_stop_control(stop_control.clone()),
            )
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();

        assert_eq!(
            coordinator.poll(now + Duration::from_secs(60)),
            Err(CoordinatorError::CleanupFailed { failures: 1 })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);

        // Simulate the backend becoming stoppable before explicit retry.
        stop_control.set(false);

        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Expired);
        assert_eq!(
            *events.borrow(),
            vec![(1, "start"), (1, "stop"), (1, "stop")]
        );
    }

    #[test]
    fn failed_cleanup_leaves_coordinator_faulted_until_retry_succeeds() {
        let mut coordinator = coordinator(1);
        let events = Rc::new(RefCell::new(Vec::new()));
        let stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(BackendProbe::new(1, events).with_stop_control(stop_control.clone()))
            .unwrap();

        coordinator.start(Instant::now()).unwrap();

        assert_eq!(
            coordinator.stop(),
            Err(CoordinatorError::CleanupFailed { failures: 1 })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);

        assert_eq!(
            coordinator.start(Instant::now()),
            Err(CoordinatorError::InvalidState)
        );

        stop_control.set(false);
        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
    }

    #[test]
    fn registration_resumes_after_cleanup_recovery_without_replacing_existing_configuration() {
        let mut coordinator = coordinator(2);
        let events = Rc::new(RefCell::new(Vec::new()));
        let stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone()).with_stop_control(stop_control.clone()),
            )
            .unwrap();

        let first_connector = ConnectorProbe {
            id: CandidateBackendId::new(1),
            observed_handles: Rc::new(RefCell::new(Vec::new())),
            fail_connect: Rc::new(Cell::new(false)),
            close_failures: Rc::new(Cell::new(0)),
            close_calls: Rc::new(Cell::new(0)),
            control: TransportProbeControl::default(),
        };
        coordinator.register_connector(first_connector).unwrap();

        coordinator.start(Instant::now()).unwrap();

        assert_eq!(
            coordinator.stop(),
            Err(CoordinatorError::CleanupFailed { failures: 1 })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);

        stop_control.set(false);
        coordinator.stop().unwrap();
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);

        coordinator
            .register_backend(BackendProbe::new(2, events.clone()))
            .unwrap();

        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(2),
                observed_handles: Rc::new(RefCell::new(Vec::new())),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: TransportProbeControl::default(),
            })
            .unwrap();

        assert_eq!(coordinator.registered_backend_count(), 2);
        assert_eq!(coordinator.registered_connector_count(), 2);

        assert_eq!(
            coordinator.register_backend(BackendProbe::new(1, events.clone())),
            Err(CoordinatorError::DuplicateBackend(CandidateBackendId::new(
                1
            )))
        );
        assert_eq!(
            coordinator.register_backend(BackendProbe::new(2, events)),
            Err(CoordinatorError::DuplicateBackend(CandidateBackendId::new(
                2
            )))
        );
        assert_eq!(
            coordinator.register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: Rc::new(RefCell::new(Vec::new())),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: TransportProbeControl::default(),
            }),
            Err(CoordinatorError::DuplicateConnector(
                CandidateBackendId::new(1)
            ))
        );
    }

    #[test]
    fn multiple_backend_stop_failures_are_retried_independently() {
        let mut coordinator = coordinator(3);
        let events = Rc::new(RefCell::new(Vec::new()));
        let first_stop_control = Rc::new(Cell::new(true));
        let second_stop_control = Rc::new(Cell::new(true));

        coordinator
            .register_backend(
                BackendProbe::new(1, events.clone()).with_stop_control(first_stop_control.clone()),
            )
            .unwrap();
        coordinator
            .register_backend(
                BackendProbe::new(2, events.clone()).with_stop_control(second_stop_control.clone()),
            )
            .unwrap();
        coordinator
            .register_backend(BackendProbe::new(3, events.clone()))
            .unwrap();

        coordinator.start(Instant::now()).unwrap();

        assert_eq!(
            coordinator.stop(),
            Err(CoordinatorError::CleanupFailed { failures: 2 })
        );
        assert_eq!(coordinator.state(), CoordinatorState::Faulted);
        assert_eq!(
            *events.borrow(),
            vec![
                (1, "start"),
                (2, "start"),
                (3, "start"),
                (3, "stop"),
                (2, "stop"),
                (1, "stop"),
            ]
        );

        first_stop_control.set(false);
        second_stop_control.set(false);

        assert_eq!(coordinator.stop(), Ok(()));
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(
            *events.borrow(),
            vec![
                (1, "start"),
                (2, "start"),
                (3, "start"),
                (3, "stop"),
                (2, "stop"),
                (1, "stop"),
                (2, "stop"),
                (1, "stop"),
            ]
        );
    }

    #[test]
    fn security_transport_send_forwards_exact_message() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(700);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        let message = [0x02, 0x01, 0xAA, 0xBB];
        coordinator
            .send_message(connection, &message, deadline)
            .unwrap();

        assert_eq!(&*control.sent_messages.borrow(), &[message.to_vec()]);
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_rejects_expired_send_before_transport_io() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(614);
        let connection_deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, connection_deadline)
            .unwrap();
        let expired_deadline = now.checked_sub(Duration::from_secs(1)).unwrap();

        assert_eq!(
            coordinator.send_message(connection, &[0x02, 0x01], expired_deadline),
            Err(CoordinatorError::InvalidConnectionDeadline)
        );

        assert!(control.sent_messages.borrow().is_empty());
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_rejects_invalid_outbound_lengths_before_send() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(701);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(
            coordinator.send_message(connection, &[], deadline),
            Err(CoordinatorError::InvalidOutboundMessageLength {
                connection_id: connection,
                length: 0,
            })
        );

        let oversized = vec![0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE + 1];
        assert_eq!(
            coordinator.send_message(connection, &oversized, deadline),
            Err(CoordinatorError::InvalidOutboundMessageLength {
                connection_id: connection,
                length: oversized.len(),
            })
        );

        assert!(control.sent_messages.borrow().is_empty());
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_receives_one_complete_message() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(702);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        *control.received_message.borrow_mut() = vec![0x02, 0x05, 0x10, 0x20];

        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];
        let length = coordinator
            .receive_message(connection, &mut buffer, deadline)
            .unwrap();

        assert_eq!(length, 4);
        assert_eq!(&buffer[..length], &[0x02, 0x05, 0x10, 0x20]);
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_rejects_expired_receive_before_transport_io() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(615);
        let connection_deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, connection_deadline)
            .unwrap();
        let expired_deadline = now.checked_sub(Duration::from_secs(1)).unwrap();

        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];

        assert_eq!(
            coordinator.receive_message(connection, &mut buffer, expired_deadline),
            Err(CoordinatorError::InvalidConnectionDeadline)
        );

        assert_eq!(control.receive_calls.get(), 0);
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_maps_io_failures_and_retains_connection() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(703);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        control.send_error.set(Some(TransportError::IoFailure));
        assert_eq!(
            coordinator.send_message(connection, &[0x02, 0x01], deadline),
            Err(CoordinatorError::ConnectionSendFailed {
                connection_id: connection,
                error: TransportError::IoFailure,
            })
        );

        control.receive_error.set(Some(TransportError::Timeout));
        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];
        assert_eq!(
            coordinator.receive_message(connection, &mut buffer, deadline),
            Err(CoordinatorError::ConnectionReceiveFailed {
                connection_id: connection,
                error: TransportError::Timeout,
            })
        );

        assert_eq!(coordinator.connection_count(), 1);
        coordinator.close_connection(connection).unwrap();
        assert_eq!(coordinator.connection_count(), 0);
    }

    #[test]
    fn security_transport_rejects_zero_and_oversized_receive_lengths() {
        let (mut coordinator, now, candidate, control) = coordinator_with_controlled_transport(704);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();
        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];

        control.reported_receive_length.set(Some(0));
        assert_eq!(
            coordinator.receive_message(connection, &mut buffer, deadline),
            Err(CoordinatorError::InvalidReceivedMessageLength {
                connection_id: connection,
                length: 0,
            })
        );

        let invalid_length = buffer.len() + 1;
        control.reported_receive_length.set(Some(invalid_length));
        assert_eq!(
            coordinator.receive_message(connection, &mut buffer, deadline),
            Err(CoordinatorError::InvalidReceivedMessageLength {
                connection_id: connection,
                length: invalid_length,
            })
        );

        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn security_transport_rejects_unknown_connection() {
        let (mut coordinator, now, candidate, _) = coordinator_with_controlled_transport(705);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();
        coordinator.close_connection(connection).unwrap();

        let mut buffer = [0u8; byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE];

        assert_eq!(
            coordinator.send_message(connection, &[0x02, 0x01], deadline),
            Err(CoordinatorError::ConnectionNotFound(connection))
        );
        assert_eq!(
            coordinator.receive_message(connection, &mut buffer, deadline),
            Err(CoordinatorError::ConnectionNotFound(connection))
        );
    }

    #[test]
    fn connection_forwards_candidate_handle_and_survives_discovery_stop() {
        let (mut coordinator, now, candidate, handles, _, _, _) =
            coordinator_with_candidate(2, 0x1234);

        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(connection.as_u64(), 1);
        assert_eq!(&*handles.borrow(), &[0x1234]);
        assert_eq!(coordinator.connection_count(), 1);

        coordinator.stop().unwrap();

        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn registered_connector_is_reused_after_discovery_restart() {
        let mut coordinator = DiscoveryCoordinator::new_with_connection_limit(
            DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 8).unwrap(),
            DiscoverySessionConfig::new(16).unwrap(),
            1,
            2,
        )
        .unwrap();

        let events = Rc::new(RefCell::new(Vec::new()));
        let backend = BackendProbe::new(1, events).with_observation(100);
        let handle_control = backend.handle_value.clone();
        coordinator.register_backend(backend).unwrap();

        let observed_handles = Rc::new(RefCell::new(Vec::new()));
        coordinator
            .register_connector(ConnectorProbe {
                id: CandidateBackendId::new(1),
                observed_handles: observed_handles.clone(),
                fail_connect: Rc::new(Cell::new(false)),
                close_failures: Rc::new(Cell::new(0)),
                close_calls: Rc::new(Cell::new(0)),
                control: TransportProbeControl::default(),
            })
            .unwrap();

        let now = Instant::now();
        coordinator.start(now).unwrap();
        coordinator.poll(now).unwrap();

        let first_candidate = coordinator
            .candidate_ids()
            .into_iter()
            .next()
            .expect("first session should discover a candidate");
        let first_deadline = now.checked_add(Duration::from_secs(5)).unwrap();

        let first_connection = coordinator
            .connect_candidate(first_candidate, now, first_deadline)
            .unwrap();

        assert_eq!(first_connection.as_u64(), 1);
        assert_eq!(&*observed_handles.borrow(), &[100]);

        coordinator.stop().unwrap();
        assert_eq!(coordinator.state(), CoordinatorState::Stopped);
        assert_eq!(coordinator.connection_count(), 1);

        let second_session_start = now.checked_add(Duration::from_secs(1)).unwrap();
        handle_control.set(200);

        coordinator.start(second_session_start).unwrap();
        coordinator.poll(second_session_start).unwrap();

        let second_candidate = coordinator
            .candidate_ids()
            .into_iter()
            .next()
            .expect("restarted session should discover a fresh candidate");

        assert_ne!(first_candidate, second_candidate);

        let second_deadline = second_session_start
            .checked_add(Duration::from_secs(5))
            .unwrap();
        let second_connection = coordinator
            .connect_candidate(second_candidate, second_session_start, second_deadline)
            .unwrap();

        assert_eq!(second_connection.as_u64(), 2);
        assert_eq!(&*observed_handles.borrow(), &[100, 200]);
        assert_eq!(coordinator.connection_count(), 2);
        assert_eq!(coordinator.state(), CoordinatorState::Active);
    }

    #[test]
    fn connector_failure_does_not_consume_connection_id() {
        let (mut coordinator, now, candidate, _, fail_connect, _, _) =
            coordinator_with_candidate(2, 200);

        fail_connect.set(true);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, now, deadline),
            Err(CoordinatorError::ConnectorFailed {
                backend_id: CandidateBackendId::new(1),
                error: ConnectorError::ConnectionFailed,
            })
        );

        fail_connect.set(false);
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(connection.as_u64(), 1);
    }

    #[test]
    fn expired_candidate_is_rejected_without_expiring_session() {
        let (mut coordinator, now, candidate, _, _, _, _) = coordinator_with_candidate(2, 300);

        let later = now.checked_add(Duration::from_secs(11)).unwrap();
        let deadline = later.checked_add(Duration::from_secs(5)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, later, deadline),
            Err(CoordinatorError::CandidateUnavailable(candidate))
        );

        assert_eq!(coordinator.state(), CoordinatorState::Active);
        assert_eq!(coordinator.connection_count(), 0);
        assert_eq!(coordinator.candidate_handle_count(), 0);
    }

    #[test]
    fn session_expiry_rejects_connection_and_enters_expired_state() {
        let (mut coordinator, now, candidate, _, _, _, _) = coordinator_with_candidate(2, 400);

        let later = now.checked_add(Duration::from_secs(61)).unwrap();
        let deadline = later.checked_add(Duration::from_secs(5)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, later, deadline),
            Err(CoordinatorError::CandidateUnavailable(candidate))
        );

        assert_eq!(coordinator.state(), CoordinatorState::Expired);
        assert_eq!(coordinator.connection_count(), 0);
    }

    #[test]
    fn connection_limit_and_close_retry_are_enforced() {
        let (mut coordinator, now, candidate, _, _, close_failures, close_calls) =
            coordinator_with_candidate(1, 500);

        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, now, deadline),
            Err(CoordinatorError::ConnectionLimitReached)
        );

        close_failures.set(1);

        assert_eq!(
            coordinator.close_connection(connection),
            Err(CoordinatorError::ConnectionCloseFailed {
                connection_id: connection,
                error: TransportError::IoFailure,
            })
        );

        assert_eq!(coordinator.connection_count(), 1);
        assert_eq!(close_calls.get(), 1);

        coordinator.close_connection(connection).unwrap();

        assert_eq!(coordinator.connection_count(), 0);
        assert_eq!(close_calls.get(), 2);
    }

    #[test]
    fn connector_registration_rejects_unregistered_backend() {
        let mut coordinator = coordinator(2);
        let id = CandidateBackendId::new(9);

        let result = coordinator.register_connector(ConnectorProbe {
            id,
            observed_handles: Rc::new(RefCell::new(Vec::new())),
            fail_connect: Rc::new(Cell::new(false)),
            close_failures: Rc::new(Cell::new(0)),
            close_calls: Rc::new(Cell::new(0)),
            control: TransportProbeControl::default(),
        });

        assert_eq!(
            result,
            Err(CoordinatorError::ConnectorBackendNotRegistered(id))
        );
    }

    #[test]
    fn connector_registration_rejects_duplicate_connector() {
        let (mut coordinator, _, _, _, _, _, _) = coordinator_with_candidate(2, 601);
        coordinator.stop().unwrap();

        let id = CandidateBackendId::new(1);
        let result = coordinator.register_connector(ConnectorProbe {
            id,
            observed_handles: Rc::new(RefCell::new(Vec::new())),
            fail_connect: Rc::new(Cell::new(false)),
            close_failures: Rc::new(Cell::new(0)),
            close_calls: Rc::new(Cell::new(0)),
            control: TransportProbeControl::default(),
        });

        assert_eq!(result, Err(CoordinatorError::DuplicateConnector(id)));
    }

    #[test]
    fn connector_registration_is_rejected_while_active() {
        let (mut coordinator, _, _, _, _, _, _) = coordinator_with_candidate(2, 602);
        let id = CandidateBackendId::new(2);

        let result = coordinator.register_connector(ConnectorProbe {
            id,
            observed_handles: Rc::new(RefCell::new(Vec::new())),
            fail_connect: Rc::new(Cell::new(false)),
            close_failures: Rc::new(Cell::new(0)),
            close_calls: Rc::new(Cell::new(0)),
            control: TransportProbeControl::default(),
        });

        assert_eq!(result, Err(CoordinatorError::InvalidState));
    }

    #[test]
    fn invalid_connection_deadline_does_not_invoke_connector() {
        let (mut coordinator, now, candidate, handles, _, _, _) =
            coordinator_with_candidate(2, 603);

        assert_eq!(
            coordinator.connect_candidate(candidate, now, now),
            Err(CoordinatorError::InvalidConnectionDeadline)
        );

        assert!(handles.borrow().is_empty());
        assert_eq!(coordinator.connection_count(), 0);
    }

    #[test]
    fn expired_connection_deadline_does_not_invoke_connector() {
        let (mut coordinator, now, candidate, handles, _, _, _) =
            coordinator_with_candidate(2, 613);

        let validation_time = now.checked_sub(Duration::from_secs(2)).unwrap();
        let expired_deadline = now.checked_sub(Duration::from_secs(1)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, validation_time, expired_deadline),
            Err(CoordinatorError::InvalidConnectionDeadline)
        );

        assert!(handles.borrow().is_empty());
        assert_eq!(coordinator.connection_count(), 0);
    }

    #[test]
    fn connection_id_exhaustion_never_wraps_or_reuses_ids() {
        let (mut coordinator, now, candidate, _, _, _, _) = coordinator_with_candidate(3, 604);

        coordinator.next_connection_id = Some(u64::MAX);
        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();

        let last_connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        assert_eq!(last_connection.as_u64(), u64::MAX);
        assert_eq!(coordinator.next_connection_id, None);

        assert_eq!(
            coordinator.connect_candidate(candidate, now, deadline),
            Err(CoordinatorError::ConnectionIdExhausted)
        );

        assert_eq!(coordinator.connection_count(), 1);
    }

    #[test]
    fn established_connection_survives_discovery_session_expiry() {
        let (mut coordinator, now, candidate, _, _, _, close_calls) =
            coordinator_with_candidate(2, 605);

        let deadline = now.checked_add(Duration::from_secs(5)).unwrap();
        let connection = coordinator
            .connect_candidate(candidate, now, deadline)
            .unwrap();

        let after_expiry = now.checked_add(Duration::from_secs(61)).unwrap();
        let later_deadline = after_expiry.checked_add(Duration::from_secs(5)).unwrap();

        assert_eq!(
            coordinator.connect_candidate(candidate, after_expiry, later_deadline),
            Err(CoordinatorError::CandidateUnavailable(candidate))
        );

        assert_eq!(coordinator.state(), CoordinatorState::Expired);
        assert_eq!(coordinator.connection_count(), 1);

        coordinator.close_connection(connection).unwrap();

        assert_eq!(coordinator.connection_count(), 0);
        assert_eq!(close_calls.get(), 1);
    }
}
