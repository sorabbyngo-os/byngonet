//! Backend contract for user-controlled V2 discovery.
//!
//! Backends report temporary candidate handles only. They own all endpoint
//! information and must not expose stable peer identities or capabilities
//! through discovery events.

use std::fmt;
use std::time::{Duration, Instant};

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

/// Authoritative resource and timing limits for one discovery session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryBackendContext {
    session_started_at: Instant,
    candidate_ttl: Duration,
    max_candidates: usize,
}

impl DiscoveryBackendContext {
    pub(crate) const fn new(
        session_started_at: Instant,
        candidate_ttl: Duration,
        max_candidates: usize,
    ) -> Self {
        Self {
            session_started_at,
            candidate_ttl,
            max_candidates,
        }
    }

    pub const fn session_started_at(&self) -> Instant {
        self.session_started_at
    }
    pub const fn candidate_ttl(&self) -> Duration {
        self.candidate_ttl
    }
    pub const fn max_candidates(&self) -> usize {
        self.max_candidates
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
    session_generation: u64,
}

impl BackendCandidateHandle {
    /// Creates an unscoped handle for compatibility and isolated tests.
    /// Production registries must issue handles with `new_scoped`.
    pub const fn new(backend_id: CandidateBackendId, value: u128) -> Self {
        Self {
            backend_id,
            value,
            session_generation: 0,
        }
    }

    pub(crate) const fn new_scoped(
        backend_id: CandidateBackendId,
        value: u128,
        session_generation: u64,
    ) -> Self {
        Self {
            backend_id,
            value,
            session_generation,
        }
    }

    pub const fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    /// Opaque backend-local value. It must not contain endpoint or identity
    /// information and is meaningful only to its originating backend.
    pub const fn value(&self) -> u128 {
        self.value
    }

    pub(crate) const fn session_generation(&self) -> u64 {
        self.session_generation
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
    InvalidEvent,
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
            Self::InvalidEvent => {
                f.write_str("discovery backend emitted an invalid candidate observation")
            }
        }
    }
}

impl std::error::Error for BackendError {}

/// Bounded event sink owned by the discovery coordinator.
///
/// Backends submit observations through `emit`; they cannot return an
/// arbitrary-sized event vector. The sink validates backend ownership,
/// observation timestamps, and the configured per-poll event limit.
///
/// Backends must propagate errors returned by `emit`. The coordinator must
/// also check `was_rejected` after polling, so ignored emission errors cannot
/// cause rejected events to be accepted.
pub struct DiscoveryEventSink<'a> {
    expected_backend_id: CandidateBackendId,
    session_started_at: Instant,
    poll_time: Instant,
    max_events: usize,
    events: &'a mut Vec<BackendEvent>,
    last_observed_at: &'a mut Option<Instant>,
    rejected: bool,
}

impl<'a> DiscoveryEventSink<'a> {
    pub(crate) fn new(
        expected_backend_id: CandidateBackendId,
        session_started_at: Instant,
        poll_time: Instant,
        max_events: usize,
        events: &'a mut Vec<BackendEvent>,
        last_observed_at: &'a mut Option<Instant>,
    ) -> Self {
        Self {
            expected_backend_id,
            session_started_at,
            poll_time,
            max_events,
            events,
            last_observed_at,
            rejected: false,
        }
    }

    /// Submit one candidate observation.
    ///
    /// Rejected events are never added to the coordinator's event buffer.
    pub fn emit(&mut self, event: BackendEvent) -> Result<(), BackendError> {
        let handle = event.handle();
        let observed_at = event.observed_at();

        if self.events.len() >= self.max_events {
            self.rejected = true;
            return Err(BackendError::ResourceLimit);
        }

        if handle.backend_id() != self.expected_backend_id
            || observed_at < self.session_started_at
            || observed_at > self.poll_time
            || self.last_observed_at.is_some_and(|last| observed_at < last)
        {
            self.rejected = true;
            return Err(BackendError::InvalidEvent);
        }

        self.events.push(event);
        *self.last_observed_at = Some(observed_at);
        Ok(())
    }

    pub(crate) const fn was_rejected(&self) -> bool {
        self.rejected
    }
}

/// Contract for an explicitly controlled discovery source.
///
/// Implementations must:
/// - Start only when explicitly requested.
/// - Stop all discovery activity when `stop` is called.
/// - Perform bounded work in each `poll`.
/// - Submit observations only through the coordinator-owned event sink.
/// - Propagate errors returned by the event sink.
/// - Use only temporary, session-scoped candidate handles.
/// - Keep endpoint resolution and all endpoint data private.
/// - Never authenticate, pair, authorize, or register remote hardware.
/// - Never start hidden threads, tasks, or background discovery activity.
///
/// The session configuration establishes the authoritative event limit.
/// The coordinator rejects duplicate backend IDs and validates candidate
/// lifetimes. The event sink enforces event count, ownership, and timestamps.
pub trait DiscoveryBackend {
    fn backend_id(&self) -> CandidateBackendId;

    fn start(
        &mut self,
        config: DiscoverySessionConfig,
        context: DiscoveryBackendContext,
    ) -> Result<(), BackendError>;

    fn poll(
        &mut self,
        now: Instant,
        events: &mut DiscoveryEventSink<'_>,
    ) -> Result<(), BackendError>;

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
    fn event_sink_enforces_per_poll_event_limit() {
        let backend_id = CandidateBackendId::new(7);
        let now = Instant::now();
        let mut events = Vec::new();
        let mut last_observed_at = None;
        let mut sink =
            DiscoveryEventSink::new(backend_id, now, now, 1, &mut events, &mut last_observed_at);

        let first = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 1),
            observed_at: now,
        };
        let second = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 2),
            observed_at: now,
        };

        assert_eq!(sink.emit(first), Ok(()));
        assert_eq!(sink.emit(second), Err(BackendError::ResourceLimit));
        assert!(sink.was_rejected());
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn event_sink_rejects_wrong_backend_namespace() {
        let backend_id = CandidateBackendId::new(7);
        let other_backend_id = CandidateBackendId::new(8);
        let now = Instant::now();
        let mut events = Vec::new();
        let mut last_observed_at = None;
        let mut sink =
            DiscoveryEventSink::new(backend_id, now, now, 4, &mut events, &mut last_observed_at);

        let event = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(other_backend_id, 1),
            observed_at: now,
        };

        assert_eq!(sink.emit(event), Err(BackendError::InvalidEvent));
        assert!(sink.was_rejected());
        assert!(events.is_empty());
    }

    #[test]
    fn event_sink_rejects_timestamps_outside_poll_window() {
        let backend_id = CandidateBackendId::new(7);
        let session_start = Instant::now();
        let poll_time = session_start + std::time::Duration::from_secs(5);
        let mut events = Vec::new();
        let mut last_observed_at = None;
        let mut sink = DiscoveryEventSink::new(
            backend_id,
            session_start,
            poll_time,
            4,
            &mut events,
            &mut last_observed_at,
        );

        let before_session = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 1),
            observed_at: session_start - std::time::Duration::from_secs(1),
        };
        assert_eq!(sink.emit(before_session), Err(BackendError::InvalidEvent));

        let after_poll = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 2),
            observed_at: poll_time + std::time::Duration::from_secs(1),
        };
        assert_eq!(sink.emit(after_poll), Err(BackendError::InvalidEvent));
        assert!(sink.was_rejected());
        assert!(events.is_empty());
    }

    #[test]
    fn event_sink_rejects_backwards_observation_timestamps() {
        let backend_id = CandidateBackendId::new(7);
        let now = Instant::now();
        let later = now + std::time::Duration::from_secs(2);
        let mut events = Vec::new();
        let mut last_observed_at = None;
        let mut sink = DiscoveryEventSink::new(
            backend_id,
            now,
            later,
            4,
            &mut events,
            &mut last_observed_at,
        );

        let first = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 1),
            observed_at: later,
        };
        let backwards = BackendEvent::CandidateObserved {
            handle: BackendCandidateHandle::new(backend_id, 2),
            observed_at: now,
        };

        assert_eq!(sink.emit(first), Ok(()));
        assert_eq!(sink.emit(backwards), Err(BackendError::InvalidEvent));
        assert!(sink.was_rejected());
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn event_sink_accepts_equal_monotonic_timestamps() {
        let backend_id = CandidateBackendId::new(7);
        let now = Instant::now();
        let mut events = Vec::new();
        let mut last_observed_at = None;
        let mut sink =
            DiscoveryEventSink::new(backend_id, now, now, 2, &mut events, &mut last_observed_at);

        for value in 1..=2 {
            let event = BackendEvent::CandidateObserved {
                handle: BackendCandidateHandle::new(backend_id, value),
                observed_at: now,
            };
            assert_eq!(sink.emit(event), Ok(()));
        }

        assert!(!sink.was_rejected());
        assert_eq!(events.len(), 2);
    }

    #[test]
    fn backend_errors_are_copyable_and_stable() {
        let error = BackendError::BackendUnavailable;
        assert_eq!(error, BackendError::BackendUnavailable);
        assert_eq!(error.to_string(), "discovery backend is unavailable");
    }
}
