use super::bluetooth_address_backend_v2::BluetoothAddressBackendV2;
use super::bluetooth_le_discovery_backend_v2::BluetoothLeDiscoveryBackendV2;
use super::bluetooth_transport_v2::BluetoothTransportV2;
use super::candidate_registry_v2::{CandidateRegistry, CandidateRegistryError};
use super::connector_v2::{CandidateConnector, ConnectedTransport, ConnectorError};
use super::discovery_backend_v2::{BackendCandidateHandle, DiscoveryBackend};
use super::discovery_v2::CandidateBackendId;
use byngonet_bluetooth::l2cap::{self, L2capAddress};
use std::os::fd::OwnedFd;
use std::time::Instant;

pub struct BluetoothConnectorV2 {
    backend_id: CandidateBackendId,
    registry: CandidateRegistry<L2capAddress>,
}

impl BluetoothConnectorV2 {
    pub fn new(backend: &BluetoothAddressBackendV2) -> Self {
        Self::from_registry(backend.backend_id(), backend.connector_registry())
    }

    pub fn new_le(backend: &BluetoothLeDiscoveryBackendV2) -> Self {
        Self::from_registry(backend.backend_id(), backend.connector_registry())
    }

    pub(crate) fn from_registry(
        backend_id: CandidateBackendId,
        registry: CandidateRegistry<L2capAddress>,
    ) -> Self {
        Self {
            backend_id,
            registry,
        }
    }

    fn connect_address(
        address: L2capAddress,
        deadline: Instant,
    ) -> Result<Box<dyn ConnectedTransport>, ConnectorError> {
        if Instant::now() >= deadline {
            return Err(ConnectorError::DeadlineExpired);
        }
        let socket: OwnedFd = l2cap::socket().map_err(map_io)?;
        l2cap::connect_until(&socket, &address, deadline).map_err(map_io)?;
        Ok(Box::new(BluetoothTransportV2::new(socket)))
    }
}

impl CandidateConnector for BluetoothConnectorV2 {
    fn backend_id(&self) -> CandidateBackendId {
        self.backend_id
    }

    fn connect(
        &mut self,
        handle: BackendCandidateHandle,
        deadline: Instant,
    ) -> Result<Box<dyn ConnectedTransport>, ConnectorError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(ConnectorError::DeadlineExpired);
        }
        let lease = self.registry.resolve(handle, now).map_err(map_registry)?;
        let effective_deadline = deadline.min(lease.expires_at());
        lease
            .with_endpoint(Instant::now(), |address| {
                Self::connect_address(*address, effective_deadline)
            })
            .map_err(map_registry)?
    }
}

fn map_registry(error: CandidateRegistryError) -> ConnectorError {
    match error {
        CandidateRegistryError::ResourceLimit => ConnectorError::ResourceLimit,
        _ => ConnectorError::BackendUnavailable,
    }
}

fn map_io(error: std::io::Error) -> ConnectorError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            ConnectorError::DeadlineExpired
        }
        _ => ConnectorError::ConnectionFailed,
    }
}
