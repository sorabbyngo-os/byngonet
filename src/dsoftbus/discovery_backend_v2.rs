//! Backend contract for user-controlled V2 discovery.
//!
//! Backends report temporary candidate handles only. They own all endpoint
//! information and must not expose stable peer identities or capabilities
//! through discovery events.

use std::fmt;
use std::time::Instant;

use super::discovery_v2::CandidateBackendId;

/// Configuration supplied when a discovery session starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoverySessionConfig {
    max_events_per_poll: usize,
}

impl DiscoverySessionConfig {
    pub fn new(max_events_per_poll: usize) -> Result<Self, BackendError> {
        if max_events_per_poll == 0 {
            return Err(BackendError::InvalidConfiguration);
        }

        Ok(Self {
            max_events_per_poll,
        })
    }

    pub const fn max_events_per_poll(&self) -> usize {
        self.max_events_per_poll
    }
}

/// Opaque, temporary handle identifying a candidate inside one backend.
///
/// The value must be session-scoped and must never encode an endpoint,
/// persistent identity, public key, hostname, hardware identifier, or
/// capability. The backend privately resolves this handle when connecting.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct BackendCandidateHandle {
    backend_id: CandidateBackendId,
    value: u128,
}

impl BackendCandidateHandle {
    pub const fn new(backend_id: CandidateBackendId, value: u128) -> Self {
        Self { backend_id, value }
    }

    pub const fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    /// Opaque backend-local value. It must not contain endpoint or identity
    /// information and is meaningful only to its originating backend.
    pub const fn value(&self) -> u128 {
        self.value
    }
}

/// A discovery observation emitted by a backend.
///
/// No endpoint, address, identity statement, hardware description, or
/// capability claim is permitted in this event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendEvent {
    CandidateObserved {
        handle: BackendCandidateHandle,
        observed_at: Instant,
    },
}

impl BackendEvent {
    pub const fn handle(&self) -> BackendCandidateHandle {
        match self {
            Self::CandidateObserved { handle, .. } => *handle,
        }
    }

    pub const fn observed_at(&self) -> Instant {
        match self {
            Self::CandidateObserved { observed_at, .. } => *observed_at,
        }
    }
}

/// Errors returned by a discovery backend.
///
/// Error values deliberately avoid carrying endpoint data or remote identity
/// information into the coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendError {
    InvalidConfiguration,
    InvalidState,
    ResourceLimit,
    ClockMovedBackwards,
    BackendUnavailable,
    BackendFailure,
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("discovery backend configuration is invalid"),
            Self::InvalidState => {
                f.write_str("operation is invalid in the backend's current state")
            }
            Self::ResourceLimit => f.write_str("discovery backend resource limit was reached"),
            Self::ClockMovedBackwards => {
                f.write_str("caller-supplied monotonic time moved backwards")
            }
            Self::BackendUnavailable => f.write_str("discovery backend is unavailable"),
            Self::BackendFailure => f.write_str("discovery backend operation failed"),
        }
    }
}

impl std::error::Error for BackendError {}

/// Contract for an explicitly controlled discovery source.
///
/// Implementations must:
/// - Start only when explicitly requested.
/// - Stop all discovery activity when `stop` is called.
/// - Perform bounded work in each `poll`.
/// - Return no more than `max_events` observations per poll.
/// - Use only temporary, session-scoped candidate handles.
/// - Keep endpoint resolution and all endpoint data private.
/// - Never authenticate, pair, authorize, or register remote hardware.
/// - Never start hidden threads, tasks, or background discovery activity.
///
/// The coordinator is responsible for rejecting duplicate backend IDs and
/// validating event ownership and candidate lifetimes.
pub trait DiscoveryBackend {
    fn backend_id(&self) -> CandidateBackendId;

    fn start(&mut self, config: DiscoverySessionConfig) -> Result<(), BackendError>;

    fn poll(&mut self, now: Instant, max_events: usize) -> Result<Vec<BackendEvent>, BackendError>;

    fn stop(&mut self) -> Result<(), BackendError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_config_rejects_zero_poll_limit() {
        assert_eq!(
            DiscoverySessionConfig::new(0),
            Err(BackendError::InvalidConfiguration)
        );
    }

    #[test]
    fn session_config_preserves_poll_limit() {
        let config = DiscoverySessionConfig::new(16).unwrap();
        assert_eq!(config.max_events_per_poll(), 16);
    }

    #[test]
    fn candidate_handle_preserves_backend_namespace() {
        let backend_id = CandidateBackendId::new(7);
        let handle = BackendCandidateHandle::new(backend_id, 42);

        assert_eq!(handle.backend_id(), backend_id);
        assert_eq!(handle.value(), 42);
    }

    #[test]
    fn candidate_observation_contains_only_handle_and_time() {
        let backend_id = CandidateBackendId::new(3);
        let handle = BackendCandidateHandle::new(backend_id, 99);
        let now = Instant::now();

        let event = BackendEvent::CandidateObserved {
            handle,
            observed_at: now,
        };

        assert_eq!(event.handle(), handle);
        assert_eq!(event.observed_at(), now);
    }

    #[test]
    fn backend_errors_are_copyable_and_stable() {
        let error = BackendError::BackendUnavailable;
        assert_eq!(error, BackendError::BackendUnavailable);
        assert_eq!(error.to_string(), "discovery backend is unavailable");
    }
}
