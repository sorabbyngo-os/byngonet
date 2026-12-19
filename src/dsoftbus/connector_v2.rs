//! Explicit candidate connection and message-oriented transport contracts.
//!
//! Connectors resolve backend-private candidate handles. They return an
//! unauthenticated transport; connection establishment never authenticates,
//! pairs, or authorizes a peer.

use std::fmt;
use std::time::Instant;

use byngonet_security::wire_v2::MAX_SECURITY_MESSAGE_V2_SIZE;

use super::discovery_backend_v2::BackendCandidateHandle;
use super::discovery_v2::CandidateBackendId;

/// Unique local identifier for one established transport.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ConnectionId(u64);

impl ConnectionId {
    pub(crate) const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Errors returned while establishing a candidate connection.
///
/// Errors intentionally carry no endpoint or remote identity information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectorError {
    DeadlineExpired,
    BackendUnavailable,
    ResourceLimit,
    ConnectionFailed,
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeadlineExpired => f.write_str("connection deadline expired"),
            Self::BackendUnavailable => f.write_str("connection backend is unavailable"),
            Self::ResourceLimit => f.write_str("connection resource limit reached"),
            Self::ConnectionFailed => f.write_str("candidate connection failed"),
        }
    }
}

impl std::error::Error for ConnectorError {}

/// Errors returned by an established message-oriented transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportError {
    Timeout,
    Closed,
    MessageTooLarge,
    InvalidMessageBoundary,
    IoFailure,
    ProtocolFailure,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("transport operation timed out"),
            Self::Closed => f.write_str("transport is closed"),
            Self::MessageTooLarge => f.write_str("transport message exceeds the size limit"),
            Self::InvalidMessageBoundary => {
                f.write_str("transport did not provide exactly one complete message")
            }
            Self::IoFailure => f.write_str("transport I/O operation failed"),
            Self::ProtocolFailure => f.write_str("transport protocol operation failed"),
        }
    }
}

impl std::error::Error for TransportError {}

/// One established, unauthenticated, message-oriented transport.
///
/// Each send submits exactly one complete encoded security message.
/// Each receive returns exactly one complete encoded security message.
/// Stream adapters must perform their own framing and reassembly.
///
/// Implementations must honor caller-supplied absolute monotonic deadlines.
/// A deadline cannot forcibly interrupt an implementation that ignores it.
///
/// A successful send means local transport submission only; it does not
/// establish remote receipt or delivery.
pub trait ConnectedTransport {
    fn send_message(&mut self, message: &[u8], deadline: Instant) -> Result<(), TransportError>;

    /// Receive one complete message into the fixed-size V2 message buffer.
    ///
    /// Return a length from 1 through `MAX_SECURITY_MESSAGE_V2_SIZE`.
    /// Return `MessageTooLarge` if the complete message cannot fit.
    /// Never return a partial message or combine multiple messages.
    fn receive_message(
        &mut self,
        buffer: &mut [u8; MAX_SECURITY_MESSAGE_V2_SIZE],
        deadline: Instant,
    ) -> Result<usize, TransportError>;

    /// Close this transport. Implementations should make this operation
    /// idempotent. Subsequent send/receive operations return `Closed`.
    fn close(&mut self) -> Result<(), TransportError>;
}

/// Connects candidates discovered by exactly one registered backend.
///
/// The coordinator verifies `backend_id()` against the candidate's origin
/// before passing the opaque backend-local handle to this method.
///
/// Implementations must honor the supplied deadline and bound their resource
/// use. The coordinator cannot preempt a connector that ignores the deadline.
pub trait CandidateConnector {
    fn backend_id(&self) -> CandidateBackendId;

    fn connect(
        &mut self,
        handle: BackendCandidateHandle,
        deadline: Instant,
    ) -> Result<Box<dyn ConnectedTransport>, ConnectorError>;
}
