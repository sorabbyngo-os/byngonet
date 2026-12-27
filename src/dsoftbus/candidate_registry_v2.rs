//! Backend-private storage for temporary discovery candidate endpoints.
//!
//! The coordinator receives only opaque handles. Endpoint values remain
//! inside this registry, shared by the backend and its connector adapter.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::discovery_backend_v2::{BackendCandidateHandle, DiscoveryBackendContext};
use super::discovery_v2::CandidateBackendId;

const HANDLE_GENERATION_ATTEMPTS: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CandidateRegistryError {
    InvalidState,
    InvalidContext,
    WrongBackend,
    InvalidObservation,
    ClockMovedBackwards,
    TimeOverflow,
    CandidateUnavailable,
    ResourceLimit,
    RandomnessUnavailable,
    HandleCollision,
    GenerationExhausted,
    LockPoisoned,
}

struct EndpointCell<E> {
    endpoint: Mutex<Option<E>>,
}

struct RegistryEntry<E> {
    cell: Arc<EndpointCell<E>>,
    expires_at: Instant,
}

struct RegistryState<E> {
    backend_id: CandidateBackendId,
    generation: u64,
    active: bool,
    context: Option<DiscoveryBackendContext>,
    last_now: Option<Instant>,
    entries: HashMap<BackendCandidateHandle, RegistryEntry<E>>,
}

pub(crate) struct CandidateRegistry<E> {
    state: Arc<Mutex<RegistryState<E>>>,
}

/// A revocable reference to one candidate in one discovery session.
///
/// Endpoint access is available only inside `with_endpoint`. Each lease
/// locks only its own endpoint cell, so unrelated candidates remain usable.
/// Removal and shutdown wait for active access to that candidate to finish.
pub(crate) struct EndpointLease<E> {
    cell: Arc<EndpointCell<E>>,
    expires_at: Instant,
    resolved_at: Instant,
}

impl<E> EndpointLease<E> {
    /// Returns the absolute expiry deadline for this candidate.
    pub(crate) const fn expires_at(&self) -> Instant {
        self.expires_at
    }

    pub(crate) fn with_endpoint<R>(
        &self,
        now: Instant,
        operation: impl FnOnce(&E) -> R,
    ) -> Result<R, CandidateRegistryError> {
        if now < self.resolved_at {
            return Err(CandidateRegistryError::ClockMovedBackwards);
        }

        let mut endpoint = self
            .cell
            .endpoint
            .lock()
            .map_err(|_| CandidateRegistryError::LockPoisoned)?;

        if now >= self.expires_at {
            *endpoint = None;
            return Err(CandidateRegistryError::CandidateUnavailable);
        }

        let endpoint = endpoint
            .as_ref()
            .ok_or(CandidateRegistryError::CandidateUnavailable)?;

        Ok(operation(endpoint))
    }
}

impl<E> Clone for CandidateRegistry<E> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<E> CandidateRegistry<E> {
    pub(crate) fn new(backend_id: CandidateBackendId) -> Self {
        Self {
            state: Arc::new(Mutex::new(RegistryState {
                backend_id,
                generation: 0,
                active: false,
                context: None,
                last_now: None,
                entries: HashMap::new(),
            })),
        }
    }

    pub(crate) fn begin_session(
        &self,
        context: DiscoveryBackendContext,
    ) -> Result<(), CandidateRegistryError> {
        if context.candidate_ttl().is_zero() || context.max_candidates() == 0 {
            return Err(CandidateRegistryError::InvalidContext);
        }

        let mut state = self.lock()?;
        let generation = state
            .generation
            .checked_add(1)
            .ok_or(CandidateRegistryError::GenerationExhausted)?;

        state.active = false;
        state.context = None;
        state.last_now = None;

        let handles: Vec<_> = state.entries.keys().copied().collect();

        for handle in handles {
            if let Some(entry) = state.entries.get(&handle) {
                Self::invalidate(&entry.cell)?;
            }
            state.entries.remove(&handle);
        }

        state.generation = generation;
        state.last_now = Some(context.session_started_at());
        state.context = Some(context);
        state.active = true;

        Ok(())
    }

    /// Inserts a backend-private endpoint and returns its opaque session handle.
    pub(crate) fn insert(
        &self,
        endpoint: E,
        observed_at: Instant,
        now: Instant,
    ) -> Result<BackendCandidateHandle, CandidateRegistryError> {
        let mut state = self.lock()?;
        Self::check_time(&mut state, now)?;

        if !state.active {
            return Err(CandidateRegistryError::InvalidState);
        }

        let context = state.context.ok_or(CandidateRegistryError::InvalidState)?;

        if observed_at < context.session_started_at() || observed_at > now {
            return Err(CandidateRegistryError::InvalidObservation);
        }

        let expires_at = observed_at
            .checked_add(context.candidate_ttl())
            .ok_or(CandidateRegistryError::TimeOverflow)?;

        Self::prune_expired(&mut state, now)?;

        if expires_at <= now {
            return Err(CandidateRegistryError::CandidateUnavailable);
        }

        if state.entries.len() >= context.max_candidates() {
            return Err(CandidateRegistryError::ResourceLimit);
        }

        let mut random = [0_u8; 16];

        for _ in 0..HANDLE_GENERATION_ATTEMPTS {
            getrandom::fill(&mut random)
                .map_err(|_| CandidateRegistryError::RandomnessUnavailable)?;

            let handle = BackendCandidateHandle::new_scoped(
                state.backend_id,
                u128::from_le_bytes(random),
                state.generation,
            );

            if !state.entries.contains_key(&handle) {
                state.entries.insert(
                    handle,
                    RegistryEntry {
                        cell: Arc::new(EndpointCell {
                            endpoint: Mutex::new(Some(endpoint)),
                        }),
                        expires_at,
                    },
                );
                return Ok(handle);
            }
        }

        Err(CandidateRegistryError::HandleCollision)
    }

    /// Resolves only a live handle from this backend's current session.
    pub(crate) fn resolve(
        &self,
        handle: BackendCandidateHandle,
        now: Instant,
    ) -> Result<EndpointLease<E>, CandidateRegistryError> {
        let mut state = self.lock()?;

        if handle.backend_id() != state.backend_id {
            return Err(CandidateRegistryError::WrongBackend);
        }

        if !state.active || handle.session_generation() != state.generation {
            return Err(CandidateRegistryError::CandidateUnavailable);
        }

        Self::check_time(&mut state, now)?;
        Self::prune_expired(&mut state, now)?;

        if !state.entries.contains_key(&handle) {
            return Err(CandidateRegistryError::CandidateUnavailable);
        }

        let entry = state
            .entries
            .get(&handle)
            .ok_or(CandidateRegistryError::CandidateUnavailable)?;

        Ok(EndpointLease {
            cell: Arc::clone(&entry.cell),
            expires_at: entry.expires_at,
            resolved_at: now,
        })
    }

    pub(crate) fn remove(
        &self,
        handle: BackendCandidateHandle,
    ) -> Result<bool, CandidateRegistryError> {
        let mut state = self.lock()?;

        if handle.backend_id() != state.backend_id {
            return Err(CandidateRegistryError::WrongBackend);
        }

        if !state.active || handle.session_generation() != state.generation {
            return Ok(false);
        }

        if let Some(entry) = state.entries.get(&handle) {
            Self::invalidate(&entry.cell)?;
            state.entries.remove(&handle);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Invalidates all handles even if the backend's own shutdown fails.
    pub(crate) fn end_session(&self) -> Result<(), CandidateRegistryError> {
        let mut state = self.lock()?;
        state.active = false;
        state.context = None;
        state.last_now = None;

        let handles: Vec<_> = state.entries.keys().copied().collect();

        for handle in handles {
            if let Some(entry) = state.entries.get(&handle) {
                Self::invalidate(&entry.cell)?;
            }
            state.entries.remove(&handle);
        }

        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, RegistryState<E>>, CandidateRegistryError> {
        self.state
            .lock()
            .map_err(|_| CandidateRegistryError::LockPoisoned)
    }

    fn check_time(
        state: &mut RegistryState<E>,
        now: Instant,
    ) -> Result<(), CandidateRegistryError> {
        if state.last_now.is_some_and(|last| now < last) {
            return Err(CandidateRegistryError::ClockMovedBackwards);
        }

        state.last_now = Some(now);
        Ok(())
    }

    fn invalidate(cell: &EndpointCell<E>) -> Result<(), CandidateRegistryError> {
        let mut endpoint = match cell.endpoint.lock() {
            Ok(endpoint) => endpoint,
            Err(poisoned) => {
                let endpoint = poisoned.into_inner();
                cell.endpoint.clear_poison();
                endpoint
            }
        };

        *endpoint = None;
        Ok(())
    }

    fn prune_expired(
        state: &mut RegistryState<E>,
        now: Instant,
    ) -> Result<(), CandidateRegistryError> {
        let expired: Vec<_> = state
            .entries
            .iter()
            .filter_map(|(handle, entry)| (entry.expires_at <= now).then_some(*handle))
            .collect();

        for handle in expired {
            if let Some(entry) = state.entries.get(&handle) {
                Self::invalidate(&entry.cell)?;
            }
            state.entries.remove(&handle);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn context(start: Instant, ttl: Duration, max: usize) -> DiscoveryBackendContext {
        DiscoveryBackendContext::new(start, ttl, max)
    }

    fn registry() -> CandidateRegistry<String> {
        CandidateRegistry::new(CandidateBackendId::new(7))
    }

    #[test]
    fn inserts_and_resolves_endpoint_without_exposing_it_in_handle() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("private endpoint".to_owned(), start, start)
            .unwrap();

        assert_eq!(handle.backend_id(), CandidateBackendId::new(7));
        let lease = registry.resolve(handle, start).unwrap();
        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.to_owned()),
            Ok("private endpoint".to_owned())
        );
    }

    #[test]
    fn lease_exposes_candidate_expiry_deadline() {
        let start = Instant::now();
        let ttl = Duration::from_secs(10);
        let registry = registry();
        registry.begin_session(context(start, ttl, 2)).unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        assert_eq!(lease.expires_at(), start + ttl);
    }

    #[test]
    fn cloned_registry_shares_endpoint_state() {
        let start = Instant::now();
        let registry = registry();
        let connector_view = registry.clone();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();

        let lease = connector_view.resolve(handle, start).unwrap();
        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.to_owned()),
            Ok("endpoint".to_owned())
        );
    }

    #[test]
    fn expires_candidate_at_ttl_boundary() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(5), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();

        assert!(matches!(
            registry.resolve(handle, start + Duration::from_secs(5)),
            Err(CandidateRegistryError::CandidateUnavailable)
        ));
    }

    #[test]
    fn enforces_candidate_capacity() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 1))
            .unwrap();

        registry.insert("first".to_owned(), start, start).unwrap();

        assert_eq!(
            registry.insert("second".to_owned(), start, start),
            Err(CandidateRegistryError::ResourceLimit)
        );
    }

    #[test]
    fn rejects_observations_outside_session_or_future() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        assert_eq!(
            registry.insert("old".to_owned(), start - Duration::from_secs(1), start),
            Err(CandidateRegistryError::InvalidObservation)
        );
        assert_eq!(
            registry.insert("future".to_owned(), start + Duration::from_secs(1), start),
            Err(CandidateRegistryError::InvalidObservation)
        );
    }

    #[test]
    fn rejects_clock_moving_backwards() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start + Duration::from_secs(2))
            .unwrap();

        assert!(matches!(
            registry.resolve(handle, start + Duration::from_secs(1)),
            Err(CandidateRegistryError::ClockMovedBackwards)
        ));
    }

    #[test]
    fn shutdown_invalidates_handles_and_clears_endpoints() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();
        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();

        registry.end_session().unwrap();

        assert!(matches!(
            registry.resolve(handle, start),
            Err(CandidateRegistryError::CandidateUnavailable)
        ));
        assert_eq!(
            registry.begin_session(context(start, Duration::from_secs(10), 2)),
            Ok(())
        );
        assert!(matches!(
            registry.resolve(handle, start),
            Err(CandidateRegistryError::CandidateUnavailable)
        ));
    }

    #[test]
    fn rejects_handles_from_another_backend() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let foreign = BackendCandidateHandle::new(CandidateBackendId::new(8), 42);

        assert!(matches!(
            registry.resolve(foreign, start),
            Err(CandidateRegistryError::WrongBackend)
        ));
    }

    #[test]
    fn rejected_foreign_handle_does_not_advance_registry_clock() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let valid = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let foreign = BackendCandidateHandle::new(CandidateBackendId::new(8), 42);

        assert!(matches!(
            registry.resolve(foreign, start + Duration::from_secs(2)),
            Err(CandidateRegistryError::WrongBackend)
        ));

        let lease = registry.resolve(valid, start).unwrap();
        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.to_owned()),
            Ok("endpoint".to_owned())
        );
    }

    #[test]
    fn starting_new_session_invalidates_previous_leases() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("old endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.to_owned()),
            Err(CandidateRegistryError::CandidateUnavailable)
        );
    }

    #[test]
    fn lease_is_invalidated_by_session_shutdown() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        registry.end_session().unwrap();

        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.len()),
            Err(CandidateRegistryError::CandidateUnavailable)
        );
    }

    #[test]
    fn lease_is_invalidated_by_candidate_removal() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        assert!(registry.remove(handle).unwrap());

        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.len()),
            Err(CandidateRegistryError::CandidateUnavailable)
        );
    }

    #[test]
    fn remove_invalidates_one_candidate() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();
        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();

        assert!(registry.remove(handle).unwrap());
        assert!(!registry.remove(handle).unwrap());
        assert!(matches!(
            registry.resolve(handle, start),
            Err(CandidateRegistryError::CandidateUnavailable)
        ));
    }

    #[test]
    fn cleanup_recovers_poisoned_endpoint_mutex() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = lease.with_endpoint(start, |_| {
                panic!("poison endpoint mutex");
            });
        }));
        assert!(result.is_err());

        assert!(registry.remove(handle).unwrap());
        assert_eq!(
            lease.with_endpoint(start, |endpoint| endpoint.len()),
            Err(CandidateRegistryError::CandidateUnavailable)
        );
    }

    #[test]
    fn existing_lease_expires_at_ttl_boundary() {
        let start = Instant::now();
        let ttl = Duration::from_secs(5);
        let registry = registry();
        registry.begin_session(context(start, ttl, 2)).unwrap();

        let handle = registry
            .insert("endpoint".to_owned(), start, start)
            .unwrap();
        let lease = registry.resolve(handle, start).unwrap();

        assert_eq!(
            lease.with_endpoint(start + ttl, |endpoint| endpoint.len()),
            Err(CandidateRegistryError::CandidateUnavailable)
        );
    }

    #[test]
    fn generation_rejects_same_value_from_previous_session() {
        let start = Instant::now();
        let registry = registry();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let stale = BackendCandidateHandle::new_scoped(CandidateBackendId::new(7), 123, 1);

        registry.end_session().unwrap();
        registry
            .begin_session(context(start, Duration::from_secs(10), 2))
            .unwrap();

        let current = BackendCandidateHandle::new_scoped(CandidateBackendId::new(7), 123, 2);

        assert_ne!(stale, current);
        assert!(matches!(
            registry.resolve(stale, start),
            Err(CandidateRegistryError::CandidateUnavailable)
        ));
    }
}
