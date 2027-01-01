use std::collections::HashMap;
use std::io;
use std::time::{Duration, Instant};

use byngonet_bluetooth::hci::{
    HciEvent, HciLeScanner, LeAdvertisingReport, MAX_HCI_EVENT_BYTES, MAX_LE_ADVERTISING_REPORTS,
};
use byngonet_bluetooth::l2cap::L2capAddress;

use super::candidate_registry_v2::{CandidateRegistry, CandidateRegistryError};
use super::discovery_backend_v2::{
    BackendCandidateHandle, BackendError, BackendEvent, DiscoveryBackend, DiscoveryBackendContext,
    DiscoveryEventSink, DiscoverySessionConfig,
};
use super::discovery_v2::CandidateBackendId;

const START_STOP_TIMEOUT: Duration = Duration::from_secs(5);
const EVT_LE_META_EVENT: u8 = 0x3e;
const LE_ADVERTISING_REPORT: u8 = 0x02;

trait LeScanner {
    fn try_poll_event<'a>(
        &self,
        buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
    ) -> io::Result<Option<HciEvent<'a>>>;
    fn stop(&mut self, deadline: Instant) -> io::Result<()>;
}

impl LeScanner for HciLeScanner {
    fn try_poll_event<'a>(
        &self,
        buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
    ) -> io::Result<Option<HciEvent<'a>>> {
        HciLeScanner::try_poll_event(self, buffer)
    }

    fn stop(&mut self, deadline: Instant) -> io::Result<()> {
        HciLeScanner::stop(self, deadline)
    }
}

type ScannerFactory = fn(u16, u16, u16, Instant) -> io::Result<Box<dyn LeScanner>>;

fn open_hci_scanner(
    device: u16,
    interval: u16,
    window: u16,
    deadline: Instant,
) -> io::Result<Box<dyn LeScanner>> {
    Ok(Box::new(HciLeScanner::start(
        device, interval, window, deadline,
    )?))
}

#[derive(Clone, Copy)]
struct OwnedReport {
    event_type: u8,
    address_type: u8,
    address: [u8; 6],
}

impl From<LeAdvertisingReport<'_>> for OwnedReport {
    fn from(report: LeAdvertisingReport<'_>) -> Self {
        Self {
            event_type: report.event_type,
            address_type: report.address_type,
            address: report.address,
        }
    }
}

#[derive(Clone, Copy)]
struct RegisteredCandidate {
    handle: BackendCandidateHandle,
    expires_at: Instant,
}

struct SessionState {
    context: DiscoveryBackendContext,
    config: DiscoverySessionConfig,
    last_poll: Option<Instant>,
}

/// Explicitly started Linux LE discovery. A configured L2CAP PSM is required:
/// advertisements do not establish a usable L2CAP connection endpoint.
pub struct BluetoothLeDiscoveryBackendV2 {
    backend_id: CandidateBackendId,
    device: u16,
    psm: u16,
    interval: u16,
    window: u16,
    scanner: Option<Box<dyn LeScanner>>,
    scanner_factory: ScannerFactory,
    buffer: [u8; MAX_HCI_EVENT_BYTES],
    registry: CandidateRegistry<L2capAddress>,
    candidates: HashMap<([u8; 6], u8), RegisteredCandidate>,
    session: Option<SessionState>,
}

impl BluetoothLeDiscoveryBackendV2 {
    pub fn new(
        backend_id: CandidateBackendId,
        device: u16,
        psm: u16,
        interval: u16,
        window: u16,
    ) -> Result<Self, BackendError> {
        if device >= byngonet_bluetooth::hci::MAX_HCI_ADAPTERS
            || !(0x0004..=0x4000).contains(&interval)
            || !(0x0004..=interval).contains(&window)
            || L2capAddress::new([1, 2, 3, 4, 5, 6], psm, 1).is_err()
        {
            return Err(BackendError::InvalidConfiguration);
        }

        Ok(Self {
            backend_id,
            device,
            psm,
            interval,
            window,
            scanner: None,
            scanner_factory: open_hci_scanner,
            buffer: [0; MAX_HCI_EVENT_BYTES],
            registry: CandidateRegistry::new(backend_id),
            candidates: HashMap::new(),
            session: None,
        })
    }

    #[cfg(test)]
    fn set_scanner_factory(&mut self, factory: ScannerFactory) {
        self.scanner_factory = factory;
    }

    pub(crate) fn connector_registry(&self) -> CandidateRegistry<L2capAddress> {
        self.registry.clone()
    }

    fn map_registry(error: CandidateRegistryError) -> BackendError {
        match error {
            CandidateRegistryError::ClockMovedBackwards => BackendError::ClockMovedBackwards,
            CandidateRegistryError::ResourceLimit => BackendError::ResourceLimit,
            CandidateRegistryError::InvalidState => BackendError::InvalidState,
            _ => BackendError::BackendFailure,
        }
    }

    fn convert_address_type(address_type: u8) -> Option<u8> {
        match address_type {
            0 | 2 => Some(1), // Public and public-identity address.
            1 | 3 => Some(2), // Random and random-identity address.
            _ => None,
        }
    }

    fn stop_scanner(&mut self) -> Result<(), BackendError> {
        let Some(scanner) = self.scanner.as_mut() else {
            return Ok(());
        };
        let deadline = Instant::now()
            .checked_add(START_STOP_TIMEOUT)
            .ok_or(BackendError::BackendFailure)?;
        scanner
            .stop(deadline)
            .map_err(|_| BackendError::BackendFailure)?;
        self.scanner.take();
        Ok(())
    }
}

impl DiscoveryBackend for BluetoothLeDiscoveryBackendV2 {
    fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    fn start(
        &mut self,
        config: DiscoverySessionConfig,
        context: DiscoveryBackendContext,
    ) -> Result<(), BackendError> {
        if self.session.is_some() || self.scanner.is_some() {
            return Err(BackendError::InvalidState);
        }
        let deadline = Instant::now()
            .checked_add(START_STOP_TIMEOUT)
            .ok_or(BackendError::BackendFailure)?;
        self.registry
            .begin_session(context)
            .map_err(Self::map_registry)?;
        match (self.scanner_factory)(self.device, self.interval, self.window, deadline) {
            Ok(scanner) => {
                self.scanner = Some(scanner);
                self.candidates.clear();
                self.session = Some(SessionState {
                    context,
                    config,
                    last_poll: None,
                });
                Ok(())
            }
            Err(_) => {
                self.registry.end_session().map_err(Self::map_registry)?;
                Err(BackendError::BackendUnavailable)
            }
        }
    }

    fn poll(
        &mut self,
        now: Instant,
        events: &mut DiscoveryEventSink<'_>,
    ) -> Result<(), BackendError> {
        let session = self.session.as_mut().ok_or(BackendError::InvalidState)?;
        if session.last_poll.is_some_and(|last| now < last) {
            return Err(BackendError::ClockMovedBackwards);
        }
        session.last_poll = Some(now);

        let expired: Vec<_> = self
            .candidates
            .iter()
            .filter_map(|(key, candidate)| {
                (candidate.expires_at <= now).then_some((*key, candidate.handle))
            })
            .collect();
        for (key, handle) in expired {
            self.registry.remove(handle).map_err(Self::map_registry)?;
            self.candidates.remove(&key);
        }

        let max_events = session.config.max_events_per_poll();
        let mut emitted = 0usize;

        for _ in 0..max_events {
            let event = match self
                .scanner
                .as_ref()
                .ok_or(BackendError::InvalidState)?
                .try_poll_event(&mut self.buffer)
            {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(_) => return Err(BackendError::BackendFailure),
            };

            if event.code != EVT_LE_META_EVENT
                || event.parameters.get(0) != Some(&LE_ADVERTISING_REPORT)
            {
                continue;
            }

            let mut parsed = [None; MAX_LE_ADVERTISING_REPORTS];
            let count = byngonet_bluetooth::hci::parse_le_advertising_reports(event, &mut parsed)
                .map_err(|_| BackendError::BackendFailure)?;

            let reports: [Option<OwnedReport>; MAX_LE_ADVERTISING_REPORTS] =
                std::array::from_fn(|index| parsed[index].map(OwnedReport::from));

            for report in reports.into_iter().take(count).flatten() {
                if emitted >= max_events {
                    break;
                }
                // ADV_IND and ADV_DIRECT_IND are connectable legacy reports.
                if report.event_type != 0 && report.event_type != 1 {
                    continue;
                }
                let Some(address_type) = Self::convert_address_type(report.address_type) else {
                    continue;
                };
                if report.address == [0; 6] || report.address == [0xff; 6] {
                    continue;
                }

                let key = (report.address, address_type);
                if let Some(existing) = self.candidates.get(&key).copied() {
                    if now < existing.expires_at {
                        continue;
                    }
                    self.registry
                        .remove(existing.handle)
                        .map_err(Self::map_registry)?;
                    self.candidates.remove(&key);
                }

                let address = L2capAddress::new(report.address, self.psm, address_type)
                    .map_err(|_| BackendError::InvalidConfiguration)?;
                let expires_at = now
                    .checked_add(session.context.candidate_ttl())
                    .ok_or(BackendError::BackendFailure)?;
                let handle = self
                    .registry
                    .insert(address, now, now)
                    .map_err(Self::map_registry)?;

                self.candidates
                    .insert(key, RegisteredCandidate { handle, expires_at });
                if let Err(error) = events.emit(BackendEvent::CandidateObserved {
                    handle,
                    observed_at: now,
                }) {
                    self.registry.remove(handle).map_err(Self::map_registry)?;
                    self.candidates.remove(&key);
                    return Err(error);
                }
                emitted += 1;
            }
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), BackendError> {
        if self.session.is_none() && self.scanner.is_none() {
            return Ok(());
        }
        self.stop_scanner()?;
        self.registry.end_session().map_err(Self::map_registry)?;
        self.session = None;
        self.candidates.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct FakeScanner(Mutex<VecDeque<Vec<u8>>>);

    impl LeScanner for FakeScanner {
        fn try_poll_event<'a>(
            &self,
            buffer: &'a mut [u8; MAX_HCI_EVENT_BYTES],
        ) -> io::Result<Option<HciEvent<'a>>> {
            let packet = self.0.lock().unwrap().pop_front();
            let Some(packet) = packet else {
                return Ok(None);
            };
            buffer[..packet.len()].copy_from_slice(&packet);
            byngonet_bluetooth::hci::parse_event(&buffer[..packet.len()]).map(Some)
        }

        fn stop(&mut self, _: Instant) -> io::Result<()> {
            Ok(())
        }
    }

    fn fake_scanner(_: u16, _: u16, _: u16, _: Instant) -> io::Result<Box<dyn LeScanner>> {
        let packet = vec![0x04, 0x3e, 12, 0x02, 1, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0xd0];
        Ok(Box::new(FakeScanner(Mutex::new(VecDeque::from([packet])))))
    }

    struct RetryStopScanner(bool);

    impl LeScanner for RetryStopScanner {
        fn try_poll_event<'a>(
            &self,
            _: &'a mut [u8; MAX_HCI_EVENT_BYTES],
        ) -> io::Result<Option<HciEvent<'a>>> {
            Ok(None)
        }

        fn stop(&mut self, _: Instant) -> io::Result<()> {
            if !self.0 {
                self.0 = true;
                Err(io::Error::other("injected stop failure"))
            } else {
                Ok(())
            }
        }
    }

    fn retry_stop_scanner(_: u16, _: u16, _: u16, _: Instant) -> io::Result<Box<dyn LeScanner>> {
        Ok(Box::new(RetryStopScanner(false)))
    }

    fn failing_scanner(_: u16, _: u16, _: u16, _: Instant) -> io::Result<Box<dyn LeScanner>> {
        Err(io::Error::other("injected scanner failure"))
    }

    #[test]
    fn registers_connectable_advertisement_and_expires_candidate() {
        let now = Instant::now();
        let mut backend = BluetoothLeDiscoveryBackendV2::new(
            CandidateBackendId::new(78),
            0,
            0x1001,
            0x0010,
            0x0010,
        )
        .unwrap();
        backend.set_scanner_factory(fake_scanner);
        backend
            .start(
                DiscoverySessionConfig::new(4).unwrap(),
                DiscoveryBackendContext::new(now, Duration::from_secs(5), 4),
            )
            .unwrap();

        let mut events = Vec::new();
        let mut last = None;
        let mut sink =
            DiscoveryEventSink::new(backend.backend_id(), now, now, 4, &mut events, &mut last);
        backend.poll(now, &mut sink).unwrap();
        assert_eq!(events.len(), 1);
        let handle = events[0].handle();
        assert!(backend.registry.resolve(handle, now).is_ok());

        let later = now + Duration::from_secs(5);
        let mut next_events = Vec::new();
        let mut next_last = None;
        let mut next_sink = DiscoveryEventSink::new(
            backend.backend_id(),
            now,
            later,
            4,
            &mut next_events,
            &mut next_last,
        );
        backend.poll(later, &mut next_sink).unwrap();
        assert!(backend.registry.resolve(handle, later).is_err());
        backend.stop().unwrap();
    }

    #[test]
    fn failed_stop_preserves_state_for_retry() {
        let now = Instant::now();
        let mut backend = BluetoothLeDiscoveryBackendV2::new(
            CandidateBackendId::new(79),
            0,
            0x1001,
            0x0010,
            0x0010,
        )
        .unwrap();
        backend.set_scanner_factory(retry_stop_scanner);
        backend
            .start(
                DiscoverySessionConfig::new(2).unwrap(),
                DiscoveryBackendContext::new(now, Duration::from_secs(5), 2),
            )
            .unwrap();

        assert_eq!(backend.stop(), Err(BackendError::BackendFailure));
        assert!(backend.session.is_some());
        assert!(backend.scanner.is_some());
        assert!(
            backend
                .registry
                .resolve(BackendCandidateHandle::new(backend.backend_id(), 0), now,)
                .is_err()
        );

        backend.stop().unwrap();
        assert!(backend.session.is_none());
        assert!(backend.scanner.is_none());
    }

    #[test]
    fn failed_start_leaves_backend_restartable() {
        let now = Instant::now();
        let mut backend = BluetoothLeDiscoveryBackendV2::new(
            CandidateBackendId::new(77),
            0,
            0x1001,
            0x0010,
            0x0010,
        )
        .unwrap();
        backend.set_scanner_factory(failing_scanner);
        let config = DiscoverySessionConfig::new(2).unwrap();
        let context = DiscoveryBackendContext::new(now, Duration::from_secs(5), 2);

        assert_eq!(
            backend.start(config, context),
            Err(BackendError::BackendUnavailable)
        );
        assert_eq!(
            backend.start(config, context),
            Err(BackendError::BackendUnavailable)
        );
        assert!(backend.session.is_none());
        assert!(backend.scanner.is_none());
    }
}
