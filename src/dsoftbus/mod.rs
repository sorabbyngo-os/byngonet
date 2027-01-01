//! Byngonet device-to-device communication primitives.

pub mod bluetooth_transport_v2;
mod candidate_registry_v2;
pub mod connector_v2;
pub mod discovery_backend_v2;
pub mod discovery_coordinator_v2;
pub mod discovery_v2;
pub mod explicit_address_backend_v2;
pub mod secure_connection_v2;
pub mod security_session_v2;
pub mod tcp_tls_connector_v2;
pub mod tcp_tls_listener_v2;

pub use security_session_v2::{
    OutboundMessageV2, OutboundSubmissionTokenV2, SecurityMessageV2, SecuritySessionErrorV2,
    SecuritySessionStateV2, SecuritySessionV2,
};

pub use byngonet_security::{IdentityStatementV2, NodeIdV2, PersistentIdentityV2};

pub use connector_v2::ConnectionId;
pub use discovery_coordinator_v2::{CoordinatorError, CoordinatorState};
pub use secure_connection_v2::{
    ManagedConnectionStateV2, SecureConnectionManager, SecureConnectionManagerError,
};

pub mod bluetooth_address_backend_v2;
pub mod bluetooth_le_discovery_backend_v2;

pub mod bluetooth_connector_v2;
