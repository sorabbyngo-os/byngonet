//! Explicit, user-configured IPv4/IPv6 discovery backend.
//!
//! This backend performs no network I/O. It publishes opaque, temporary
//! handles for configured socket addresses; endpoint resolution remains
//! private to the backend registry and its connector.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use super::candidate_registry_v2::{CandidateRegistry, CandidateRegistryError};
use super::discovery_backend_v2::{
    BackendError, BackendEvent, DiscoveryBackend, DiscoveryBackendContext, DiscoveryEventSink,
    DiscoverySessionConfig,
};
use super::discovery_v2::CandidateBackendId;

const MAX_CONFIGURED_ADDRESSES: usize = 256;

#[derive(Clone, Copy)]
struct RegisteredCandidate {
    expires_at: Instant,
}

struct SessionState {
    context: DiscoveryBackendContext,
    config: DiscoverySessionConfig,
    candidates: Vec<Option<RegisteredCandidate>>,
    cursor: usize,
    last_poll: Option<Instant>,
}

/// Discovers only explicitly configured socket addresses.
///
/// The backend does not probe addresses, open sockets, authenticate peers,
/// or perform background work. A separate connector resolves the opaque
/// handles when the coordinator requests a connection.
pub struct ExplicitAddressBackendV2 {
    backend_id: CandidateBackendId,
    addresses: Vec<SocketAddr>,
    registry: CandidateRegistry<SocketAddr>,
    session: Option<SessionState>,
}

impl ExplicitAddressBackendV2 {
    pub fn new(
        backend_id: CandidateBackendId,
        addresses: Vec<SocketAddr>,
    ) -> Result<Self, BackendError> {
        if addresses.is_empty() || addresses.len() > MAX_CONFIGURED_ADDRESSES {
            return Err(BackendError::InvalidConfiguration);
        }

        let mut unique = HashSet::with_capacity(addresses.len());

        for address in &addresses {
            if address.port() == 0
                || address.ip().is_unspecified()
                || address.ip().is_multicast()
                || *address == SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), address.port())
                || !unique.insert(*address)
            {
                return Err(BackendError::InvalidConfiguration);
            }
        }

        Ok(Self {
            backend_id,
            addresses,
            registry: CandidateRegistry::new(backend_id),
            session: None,
        })
    }

    /// Returns a shared registry view for the matching connector adapter.
    pub(crate) fn connector_registry(&self) -> CandidateRegistry<SocketAddr> {
        self.registry.clone()
    }
}

impl DiscoveryBackend for ExplicitAddressBackendV2 {
    fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    fn start(
        &mut self,
        config: DiscoverySessionConfig,
        context: DiscoveryBackendContext,
    ) -> Result<(), BackendError> {
        if self.session.is_some() {
            return Err(BackendError::InvalidState);
        }

        if self.addresses.len() > context.max_candidates() {
            return Err(BackendError::ResourceLimit);
        }

        self.registry
            .begin_session(context)
            .map_err(map_registry_error)?;

        self.session = Some(SessionState {
            context,
            config,
            candidates: vec![None; self.addresses.len()],
            cursor: 0,
            last_poll: None,
        });

        Ok(())
    }

    fn poll(
        &mut self,
        now: Instant,
        events: &mut DiscoveryEventSink<'_>,
    ) -> Result<(), BackendError> {
        let session = self.session.as_mut().ok_or(BackendError::InvalidState)?;

        if now < session.context.session_started_at()
            || session.last_poll.is_some_and(|last| now < last)
        {
            return Err(BackendError::ClockMovedBackwards);
        }

        session.last_poll = Some(now);

        let count = self.addresses.len();
        let start = session.cursor;
        let mut inspected = 0usize;
        let mut emitted = 0usize;

        while inspected < count && emitted < session.config.max_events_per_poll() {
            let index = (start + inspected) % count;
            inspected += 1;

            if session.candidates[index].is_some_and(|candidate| now < candidate.expires_at) {
                continue;
            }

            let handle = self
                .registry
                .insert(self.addresses[index], now, now)
                .map_err(map_registry_error)?;

            let expires_at = match now.checked_add(session.context.candidate_ttl()) {
                Some(deadline) => deadline,
                None => {
                    self.registry.remove(handle).map_err(map_registry_error)?;
                    return Err(BackendError::BackendFailure);
                }
            };

            let event = BackendEvent::CandidateObserved {
                handle,
                observed_at: now,
            };

            if let Err(error) = events.emit(event) {
                self.registry.remove(handle).map_err(map_registry_error)?;
                return Err(error);
            }

            session.candidates[index] = Some(RegisteredCandidate { expires_at });
            emitted += 1;
        }

        session.cursor = (start + inspected) % count;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), BackendError> {
        if self.session.is_none() {
            return Err(BackendError::InvalidState);
        }

        self.registry.end_session().map_err(map_registry_error)?;
        self.session = None;
        Ok(())
    }
}

fn map_registry_error(error: CandidateRegistryError) -> BackendError {
    match error {
        CandidateRegistryError::InvalidState => BackendError::InvalidState,
        CandidateRegistryError::ResourceLimit => BackendError::ResourceLimit,
        CandidateRegistryError::ClockMovedBackwards => BackendError::ClockMovedBackwards,
        _ => BackendError::BackendFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn addresses() -> Vec<SocketAddr> {
        vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, 42000)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 42001)),
        ]
    }

    fn context(now: Instant, ttl: Duration, max: usize) -> DiscoveryBackendContext {
        DiscoveryBackendContext::new(now, ttl, max)
    }

    fn poll_backend(
        backend: &mut ExplicitAddressBackendV2,
        now: Instant,
        max_events: usize,
    ) -> Result<Vec<BackendEvent>, BackendError> {
        let mut events = Vec::new();
        let mut last_observed = None;
        let mut sink = DiscoveryEventSink::new(
            backend.backend_id(),
            now - Duration::from_secs(1),
            now,
            max_events,
            &mut events,
            &mut last_observed,
        );
        backend.poll(now, &mut sink)?;
        Ok(events)
    }

    #[test]
    fn accepts_ipv4_and_ipv6_addresses() {
        assert!(ExplicitAddressBackendV2::new(CandidateBackendId::new(1), addresses(),).is_ok());
    }

    #[test]
    fn rejects_empty_duplicate_and_invalid_addresses() {
        let id = CandidateBackendId::new(1);

        assert!(ExplicitAddressBackendV2::new(id, Vec::new()).is_err());

        let duplicate = SocketAddr::from((Ipv4Addr::LOCALHOST, 42000));
        assert!(ExplicitAddressBackendV2::new(id, vec![duplicate, duplicate],).is_err());

        assert!(
            ExplicitAddressBackendV2::new(
                id,
                vec![SocketAddr::from((Ipv4Addr::UNSPECIFIED, 42000))],
            )
            .is_err()
        );

        assert!(
            ExplicitAddressBackendV2::new(
                id,
                vec![SocketAddr::from((Ipv6Addr::UNSPECIFIED, 42000))],
            )
            .is_err()
        );

        assert!(
            ExplicitAddressBackendV2::new(id, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 0))],)
                .is_err()
        );
    }

    #[test]
    fn emits_opaque_candidates_and_does_not_repeat_before_expiry() {
        let now = Instant::now();
        let id = CandidateBackendId::new(7);
        let mut backend = ExplicitAddressBackendV2::new(id, addresses()).unwrap();

        backend
            .start(
                DiscoverySessionConfig::new(2).unwrap(),
                context(now, Duration::from_secs(10), 2),
            )
            .unwrap();

        let first = poll_backend(&mut backend, now, 2).unwrap();
        assert_eq!(first.len(), 2);

        let later = poll_backend(&mut backend, now + Duration::from_secs(1), 2).unwrap();
        assert!(later.is_empty());

        backend.stop().unwrap();
    }

    #[test]
    fn replaces_handles_at_expiry_and_revokes_old_handles() {
        let now = Instant::now();
        let id = CandidateBackendId::new(8);
        let mut backend = ExplicitAddressBackendV2::new(id, addresses()).unwrap();

        backend
            .start(
                DiscoverySessionConfig::new(2).unwrap(),
                context(now, Duration::from_secs(5), 2),
            )
            .unwrap();

        let first = poll_backend(&mut backend, now, 2).unwrap();
        let old_handle = first[0].handle();

        let refreshed = poll_backend(&mut backend, now + Duration::from_secs(5), 2).unwrap();

        assert_eq!(refreshed.len(), 2);
        assert_ne!(refreshed[0].handle(), old_handle);
        assert!(
            backend
                .registry
                .resolve(old_handle, now + Duration::from_secs(5),)
                .is_err()
        );

        backend.stop().unwrap();
    }

    #[test]
    fn stop_revokes_all_registered_handles() {
        let now = Instant::now();
        let id = CandidateBackendId::new(9);
        let mut backend = ExplicitAddressBackendV2::new(id, addresses()).unwrap();

        backend
            .start(
                DiscoverySessionConfig::new(2).unwrap(),
                context(now, Duration::from_secs(10), 2),
            )
            .unwrap();

        let events = poll_backend(&mut backend, now, 2).unwrap();
        let handle = events[0].handle();

        backend.stop().unwrap();

        assert!(backend.registry.resolve(handle, now).is_err());
    }
}
