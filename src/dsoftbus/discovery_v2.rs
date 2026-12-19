//! Transport-independent, user-controlled V2 discovery lifecycle.
//!
//! This module records temporary candidate observations only. It does not
//! authenticate peers, exchange identity statements, establish trust, expose
//! endpoints, or perform network or radio operations.
//!
//! A future discovery backend supplies an opaque source handle for each
//! candidate observation. The handle is scoped to the active discovery
//! session and must not contain a network address or stable peer identity.
//!
//! Time is supplied by the caller so lifecycle behavior remains deterministic
//! and testable. No clock, thread, task, socket, or radio is used here.

use std::fmt;
use std::time::{Duration, Instant};

/// Namespace identifying one discovery backend.
///
/// Values must be unique among backends attached to the same controller.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CandidateBackendId(u32);

impl CandidateBackendId {
    pub const fn new(value: u32) -> Self {
        Self(value)
    }
}

/// Opaque backend-local handle used only to correlate observations.
///
/// The value must be temporary and session-scoped. It must not encode an
/// address, NodeId, public key, hostname, hardware identifier, or capability.
/// Correlation uses both the backend namespace and this temporary value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CandidateSourceId {
    backend: CandidateBackendId,
    value: u128,
}

impl CandidateSourceId {
    pub const fn new(backend: CandidateBackendId, value: u128) -> Self {
        Self { backend, value }
    }
}

/// Local candidate identifier assigned by this controller.
///
/// It is not a peer identity and is meaningful only within the controller
/// instance that created it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct CandidateId(u64);

impl CandidateId {
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Validated resource bounds for one explicit discovery session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryLimits {
    session_duration: Duration,
    candidate_ttl: Duration,
    max_candidates: usize,
}

impl DiscoveryLimits {
    pub fn new(
        session_duration: Duration,
        candidate_ttl: Duration,
        max_candidates: usize,
    ) -> Result<Self, DiscoveryError> {
        if session_duration.is_zero()
            || candidate_ttl.is_zero()
            || candidate_ttl > session_duration
            || max_candidates == 0
        {
            return Err(DiscoveryError::InvalidLimits);
        }

        Ok(Self {
            session_duration,
            candidate_ttl,
            max_candidates,
        })
    }

    pub const fn session_duration(&self) -> Duration {
        self.session_duration
    }

    pub const fn candidate_ttl(&self) -> Duration {
        self.candidate_ttl
    }

    pub const fn max_candidates(&self) -> usize {
        self.max_candidates
    }
}

/// Public lifecycle state. No peer or security state is represented here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryState {
    Stopped,
    Active,
    Expired,
}

/// Temporary, unauthenticated observation.
///
/// This record deliberately contains no remote identity, endpoint, address,
/// hardware description, resource claim, or capability information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DiscoveryCandidate {
    id: CandidateId,
    first_seen: Instant,
    last_seen: Instant,
    expires_at: Instant,
}

impl DiscoveryCandidate {
    pub const fn id(&self) -> CandidateId {
        self.id
    }

    pub const fn first_seen(&self) -> Instant {
        self.first_seen
    }

    pub const fn last_seen(&self) -> Instant {
        self.last_seen
    }

    pub const fn expires_at(&self) -> Instant {
        self.expires_at
    }
}

/// Errors from the local discovery lifecycle controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryError {
    InvalidLimits,
    InvalidState,
    SessionDeadlineOverflow,
    CandidateDeadlineOverflow,
    CandidateIdExhausted,
    CandidateLimitReached,
    SessionExpired,
    ClockMovedBackwards,
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => f.write_str("discovery limits are invalid"),
            Self::InvalidState => {
                f.write_str("operation is invalid in the current discovery state")
            }
            Self::SessionDeadlineOverflow => f.write_str("discovery session deadline overflowed"),
            Self::CandidateDeadlineOverflow => f.write_str("candidate expiry deadline overflowed"),
            Self::CandidateIdExhausted => {
                f.write_str("discovery candidate identifier space is exhausted")
            }
            Self::CandidateLimitReached => {
                f.write_str("discovery candidate limit has been reached")
            }
            Self::SessionExpired => f.write_str("discovery session has expired"),
            Self::ClockMovedBackwards => {
                f.write_str("caller-supplied monotonic time moved backwards")
            }
        }
    }
}

impl std::error::Error for DiscoveryError {}

#[derive(Clone, Copy, Debug)]
struct CandidateEntry {
    source: CandidateSourceId,
    candidate: DiscoveryCandidate,
}

/// Owns one explicitly started discovery session.
///
/// This controller performs no discovery itself. A future backend may call
/// `observe` after receiving a candidate signal. Pairing and authentication
/// remain separate operations owned by the security layer.
#[derive(Debug)]
pub struct DiscoveryController {
    state: DiscoveryState,
    limits: Option<DiscoveryLimits>,
    started_at: Option<Instant>,
    deadline: Option<Instant>,
    last_now: Option<Instant>,
    next_candidate_id: u64,
    candidates: Vec<CandidateEntry>,
}

impl Default for DiscoveryController {
    fn default() -> Self {
        Self::new()
    }
}

impl DiscoveryController {
    pub fn new() -> Self {
        Self {
            state: DiscoveryState::Stopped,
            limits: None,
            started_at: None,
            deadline: None,
            last_now: None,
            next_candidate_id: 1,
            candidates: Vec::new(),
        }
    }

    pub const fn state(&self) -> DiscoveryState {
        self.state
    }

    pub fn candidates(&self) -> impl Iterator<Item = &DiscoveryCandidate> {
        self.candidates.iter().map(|entry| &entry.candidate)
    }

    /// Explicitly begin a bounded discovery session.
    pub fn start(&mut self, now: Instant, limits: DiscoveryLimits) -> Result<(), DiscoveryError> {
        if self.state == DiscoveryState::Active {
            return Err(DiscoveryError::InvalidState);
        }

        self.check_time(now)?;

        let deadline = now
            .checked_add(limits.session_duration)
            .ok_or(DiscoveryError::SessionDeadlineOverflow)?;

        self.candidates.clear();
        self.started_at = Some(now);
        self.deadline = Some(deadline);
        self.limits = Some(limits);
        self.last_now = Some(now);
        self.state = DiscoveryState::Active;

        Ok(())
    }

    /// Record an observation from a future backend.
    ///
    /// Repeated observations with the same source handle update the existing
    /// candidate rather than creating duplicates. A new source handle creates
    /// a new temporary candidate, subject to the configured candidate bound.
    pub fn observe(
        &mut self,
        source: CandidateSourceId,
        now: Instant,
    ) -> Result<CandidateId, DiscoveryError> {
        self.require_active()?;
        self.check_time(now)?;

        let deadline = self.deadline.ok_or(DiscoveryError::InvalidState)?;
        if now >= deadline {
            self.last_now = Some(now);
            self.expire_session();
            return Err(DiscoveryError::SessionExpired);
        }

        let limits = self.limits.ok_or(DiscoveryError::InvalidState)?;
        let candidate_deadline = now
            .checked_add(limits.candidate_ttl)
            .ok_or(DiscoveryError::CandidateDeadlineOverflow)?;
        let expires_at = candidate_deadline.min(deadline);

        self.candidates
            .retain(|entry| entry.candidate.expires_at > now);

        if let Some(entry) = self
            .candidates
            .iter_mut()
            .find(|entry| entry.source == source)
        {
            entry.candidate.last_seen = now;
            entry.candidate.expires_at = expires_at;
            self.last_now = Some(now);
            return Ok(entry.candidate.id);
        }

        if self.candidates.len() >= limits.max_candidates {
            self.last_now = Some(now);
            return Err(DiscoveryError::CandidateLimitReached);
        }

        let id = CandidateId(self.next_candidate_id);
        self.next_candidate_id = self
            .next_candidate_id
            .checked_add(1)
            .ok_or(DiscoveryError::CandidateIdExhausted)?;

        self.candidates.push(CandidateEntry {
            source,
            candidate: DiscoveryCandidate {
                id,
                first_seen: now,
                last_seen: now,
                expires_at,
            },
        });
        self.last_now = Some(now);

        Ok(id)
    }

    /// Remove expired candidates and expire the session when its deadline
    /// has been reached. Returns the number of candidates removed.
    pub fn expire(&mut self, now: Instant) -> Result<usize, DiscoveryError> {
        self.require_active()?;
        self.check_time(now)?;

        let deadline = self.deadline.ok_or(DiscoveryError::InvalidState)?;
        if now >= deadline {
            let removed = self.candidates.len();
            self.expire_session();
            self.last_now = Some(now);
            return Ok(removed);
        }

        let before = self.candidates.len();
        self.candidates
            .retain(|entry| entry.candidate.expires_at > now);
        self.last_now = Some(now);

        Ok(before - self.candidates.len())
    }

    /// Explicitly stop discovery and discard all temporary candidates.
    pub fn stop(&mut self) -> Result<(), DiscoveryError> {
        self.require_active()?;
        self.candidates.clear();
        self.state = DiscoveryState::Stopped;
        self.limits = None;
        self.started_at = None;
        self.deadline = None;
        Ok(())
    }

    fn require_active(&self) -> Result<(), DiscoveryError> {
        if self.state == DiscoveryState::Active {
            Ok(())
        } else {
            Err(DiscoveryError::InvalidState)
        }
    }

    fn check_time(&self, now: Instant) -> Result<(), DiscoveryError> {
        if self.last_now.is_some_and(|last| now < last) {
            Err(DiscoveryError::ClockMovedBackwards)
        } else {
            Ok(())
        }
    }

    fn expire_session(&mut self) {
        self.candidates.clear();
        self.state = DiscoveryState::Expired;
        self.limits = None;
        self.started_at = None;
        self.deadline = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> DiscoveryLimits {
        DiscoveryLimits::new(Duration::from_secs(60), Duration::from_secs(10), 2).unwrap()
    }

    fn instant() -> Instant {
        Instant::now()
    }

    #[test]
    fn controller_starts_stopped_and_requires_explicit_start() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        assert_eq!(controller.state(), DiscoveryState::Stopped);
        assert_eq!(
            controller.observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now),
            Err(DiscoveryError::InvalidState)
        );

        controller.start(now, limits()).unwrap();
        assert_eq!(controller.state(), DiscoveryState::Active);
    }

    #[test]
    fn limits_reject_zero_and_inconsistent_values() {
        assert_eq!(
            DiscoveryLimits::new(Duration::ZERO, Duration::from_secs(1), 1),
            Err(DiscoveryError::InvalidLimits)
        );
        assert_eq!(
            DiscoveryLimits::new(Duration::from_secs(5), Duration::from_secs(6), 1),
            Err(DiscoveryError::InvalidLimits)
        );
        assert_eq!(
            DiscoveryLimits::new(Duration::from_secs(5), Duration::from_secs(1), 0),
            Err(DiscoveryError::InvalidLimits)
        );
    }

    #[test]
    fn repeated_source_observation_updates_one_candidate() {
        let mut controller = DiscoveryController::new();
        let now = instant();
        let source = CandidateSourceId::new(CandidateBackendId::new(1), 42);

        controller.start(now, limits()).unwrap();
        let first_id = controller.observe(source, now).unwrap();
        let second_id = controller
            .observe(source, now + Duration::from_secs(2))
            .unwrap();

        assert_eq!(first_id, second_id);
        let candidates: Vec<_> = controller.candidates().collect();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].first_seen(), now);
        assert_eq!(candidates[0].last_seen(), now + Duration::from_secs(2));
        assert_eq!(candidates[0].expires_at(), now + Duration::from_secs(12));
    }

    #[test]
    fn candidate_limit_is_enforced() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 2), now)
            .unwrap();

        assert_eq!(
            controller.observe(CandidateSourceId::new(CandidateBackendId::new(1), 3), now),
            Err(DiscoveryError::CandidateLimitReached)
        );
        assert_eq!(controller.candidates().count(), 2);
    }

    #[test]
    fn expired_candidates_are_removed_before_new_observation() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();

        let new_id = controller
            .observe(
                CandidateSourceId::new(CandidateBackendId::new(1), 2),
                now + Duration::from_secs(11),
            )
            .unwrap();

        assert_eq!(controller.candidates().count(), 1);
        assert_eq!(controller.candidates().next().unwrap().id(), new_id);
    }

    #[test]
    fn expire_removes_candidates_at_their_deadline() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();

        assert_eq!(controller.expire(now + Duration::from_secs(10)).unwrap(), 1);
        assert_eq!(controller.candidates().count(), 0);
        assert_eq!(controller.state(), DiscoveryState::Active);
    }

    #[test]
    fn session_deadline_expires_and_clears_candidates() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();

        assert_eq!(controller.expire(now + Duration::from_secs(60)).unwrap(), 1);
        assert_eq!(controller.state(), DiscoveryState::Expired);
        assert_eq!(controller.candidates().count(), 0);
        assert_eq!(
            controller.observe(
                CandidateSourceId::new(CandidateBackendId::new(1), 2),
                now + Duration::from_secs(61)
            ),
            Err(DiscoveryError::InvalidState)
        );
    }

    #[test]
    fn stop_discards_candidates_and_requires_restart() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();
        controller.stop().unwrap();

        assert_eq!(controller.state(), DiscoveryState::Stopped);
        assert_eq!(controller.candidates().count(), 0);
        assert_eq!(controller.stop(), Err(DiscoveryError::InvalidState));
    }

    #[test]
    fn backwards_time_is_rejected() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        assert_eq!(
            controller.observe(
                CandidateSourceId::new(CandidateBackendId::new(1), 1),
                now - Duration::from_secs(1)
            ),
            Err(DiscoveryError::ClockMovedBackwards)
        );
    }

    #[test]
    fn observe_session_expiry_preserves_monotonic_time_across_restart() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();

        assert_eq!(
            controller.observe(
                CandidateSourceId::new(CandidateBackendId::new(1), 1),
                now + Duration::from_secs(60)
            ),
            Err(DiscoveryError::SessionExpired)
        );
        assert_eq!(controller.state(), DiscoveryState::Expired);

        assert_eq!(
            controller.start(now + Duration::from_secs(59), limits()),
            Err(DiscoveryError::ClockMovedBackwards)
        );
    }

    #[test]
    fn identical_source_values_from_different_backends_remain_distinct() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();

        let first = controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 42), now)
            .unwrap();

        let second = controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(2), 42), now)
            .unwrap();

        assert_ne!(first, second);
        assert_eq!(controller.candidates().count(), 2);
    }

    #[test]
    fn candidate_ids_do_not_reset_when_session_restarts() {
        let mut controller = DiscoveryController::new();
        let now = instant();

        controller.start(now, limits()).unwrap();
        let first = controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), now)
            .unwrap();
        controller.stop().unwrap();

        let later = now + Duration::from_secs(1);
        controller.start(later, limits()).unwrap();
        let second = controller
            .observe(CandidateSourceId::new(CandidateBackendId::new(1), 1), later)
            .unwrap();

        assert_ne!(first, second);
    }
}
