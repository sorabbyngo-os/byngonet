//! Bounded, authenticated-connection file transfer lifecycle.
//!
//! This module owns transfer state and chunk accounting. Network transport,
//! peer authorization, and cryptographic integrity verification are handled
//! by their respective layers.

use std::collections::HashMap;
use std::fmt;
use std::time::Instant;

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::{NetworkRuntime, NetworkRuntimeError};

pub const MAX_TRANSFER_BYTES: u64 = 1 << 40; // 1 TiB
pub const MAX_TRANSFER_CHUNK_BYTES: u32 = 320;
/// Application message type reserved for Byngonet transfer frames.
pub const TRANSFER_APPLICATION_MESSAGE_TYPE: u16 = 0x4254;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransferId(pub [u8; 16]);

impl TransferId {
    pub fn is_valid(&self) -> bool {
        self.0.iter().any(|byte| *byte != 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDirection {
    Send,
    Receive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    Created,
    Active,
    Completed,
    Cancelled,
    Failed,
}

impl TransferState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled | Self::Failed)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferSpec {
    pub id: TransferId,
    pub direction: TransferDirection,
    pub total_bytes: u64,
    pub chunk_size: u32,
}

impl TransferSpec {
    pub fn validate(&self) -> Result<(), TransferError> {
        if !self.id.is_valid() {
            return Err(TransferError::InvalidTransferId);
        }

        if self.total_bytes > MAX_TRANSFER_BYTES {
            return Err(TransferError::TransferTooLarge {
                size: self.total_bytes,
                maximum: MAX_TRANSFER_BYTES,
            });
        }

        if self.chunk_size == 0 || self.chunk_size > MAX_TRANSFER_CHUNK_BYTES {
            return Err(TransferError::InvalidChunkSize {
                size: self.chunk_size,
                maximum: MAX_TRANSFER_CHUNK_BYTES,
            });
        }

        Ok(())
    }

    pub fn chunk_count(&self) -> u64 {
        if self.total_bytes == 0 {
            return 0;
        }

        self.total_bytes / u64::from(self.chunk_size)
            + u64::from(self.total_bytes % u64::from(self.chunk_size) != 0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferError {
    InvalidTransferId,
    TransferTooLarge { size: u64, maximum: u64 },
    InvalidChunkSize { size: u32, maximum: u32 },
    InvalidState(TransferState),
    InvalidChunkIndex { expected: u64, received: u64 },
    InvalidChunkLength { expected: u32, received: u32 },
    ChunkIndexExhausted,
    ByteCountOverflow,
    IncompleteTransfer { transferred: u64, expected: u64 },
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransferId => f.write_str("transfer ID must not be zero"),
            Self::TransferTooLarge { size, maximum } => {
                write!(f, "transfer size {size} exceeds maximum {maximum}")
            }
            Self::InvalidChunkSize { size, maximum } => {
                write!(f, "chunk size {size} is invalid; maximum is {maximum}")
            }
            Self::InvalidState(state) => {
                write!(f, "operation is invalid while transfer is {state:?}")
            }
            Self::InvalidChunkIndex { expected, received } => {
                write!(f, "expected chunk {expected}, received {received}")
            }
            Self::InvalidChunkLength { expected, received } => {
                write!(f, "expected chunk length {expected}, received {received}")
            }
            Self::ChunkIndexExhausted => f.write_str("transfer chunk index exhausted"),
            Self::ByteCountOverflow => f.write_str("transfer byte count overflow"),
            Self::IncompleteTransfer {
                transferred,
                expected,
            } => {
                write!(f, "transfer has {transferred} of {expected} bytes")
            }
        }
    }
}

impl std::error::Error for TransferError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferSession {
    spec: TransferSpec,
    state: TransferState,
    transferred_bytes: u64,
    next_chunk_index: u64,
}

impl TransferSession {
    pub fn new(spec: TransferSpec) -> Result<Self, TransferError> {
        spec.validate()?;

        Ok(Self {
            spec,
            state: TransferState::Created,
            transferred_bytes: 0,
            next_chunk_index: 0,
        })
    }

    pub fn spec(&self) -> &TransferSpec {
        &self.spec
    }

    pub fn state(&self) -> TransferState {
        self.state
    }

    pub fn transferred_bytes(&self) -> u64 {
        self.transferred_bytes
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.spec.total_bytes - self.transferred_bytes
    }

    pub fn next_chunk_index(&self) -> u64 {
        self.next_chunk_index
    }

    pub fn progress_percent(&self) -> u8 {
        if self.spec.total_bytes == 0 {
            return u8::from(self.state == TransferState::Completed) * 100;
        }

        ((self.transferred_bytes as u128 * 100) / self.spec.total_bytes as u128) as u8
    }

    pub fn start(&mut self) -> Result<(), TransferError> {
        if self.state != TransferState::Created {
            return Err(TransferError::InvalidState(self.state));
        }

        self.state = TransferState::Active;
        Ok(())
    }

    /// Record one successfully transmitted or verified chunk.
    ///
    /// Chunks must arrive in order and have their exact expected length.
    pub fn record_chunk(&mut self, index: u64, length: u32) -> Result<(), TransferError> {
        if self.state != TransferState::Active {
            return Err(TransferError::InvalidState(self.state));
        }

        if index != self.next_chunk_index {
            return Err(TransferError::InvalidChunkIndex {
                expected: self.next_chunk_index,
                received: index,
            });
        }

        if index >= self.spec.chunk_count() {
            return Err(TransferError::InvalidChunkIndex {
                expected: self.next_chunk_index,
                received: index,
            });
        }

        let remaining = self.remaining_bytes();
        let expected = remaining.min(u64::from(self.spec.chunk_size)) as u32;

        if length != expected {
            return Err(TransferError::InvalidChunkLength {
                expected,
                received: length,
            });
        }

        self.transferred_bytes = self
            .transferred_bytes
            .checked_add(u64::from(length))
            .ok_or(TransferError::ByteCountOverflow)?;

        self.next_chunk_index = self
            .next_chunk_index
            .checked_add(1)
            .ok_or(TransferError::ChunkIndexExhausted)?;

        Ok(())
    }

    pub fn complete(&mut self) -> Result<(), TransferError> {
        if self.state != TransferState::Active {
            return Err(TransferError::InvalidState(self.state));
        }

        if self.transferred_bytes != self.spec.total_bytes {
            return Err(TransferError::IncompleteTransfer {
                transferred: self.transferred_bytes,
                expected: self.spec.total_bytes,
            });
        }

        self.state = TransferState::Completed;
        Ok(())
    }

    pub fn cancel(&mut self) -> Result<(), TransferError> {
        if !matches!(self.state, TransferState::Created | TransferState::Active) {
            return Err(TransferError::InvalidState(self.state));
        }

        self.state = TransferState::Cancelled;
        Ok(())
    }

    pub fn fail(&mut self) -> Result<(), TransferError> {
        if !matches!(self.state, TransferState::Created | TransferState::Active) {
            return Err(TransferError::InvalidState(self.state));
        }

        self.state = TransferState::Failed;
        Ok(())
    }
}

/// Errors while sending or receiving transfer frames over an authenticated
/// Byngonet application connection.
#[derive(Debug)]
pub enum TransferChannelError {
    Network(NetworkRuntimeError),
    Wire(TransferWireError),
    UnexpectedMessageType { received: u16 },
}

impl fmt::Display for TransferChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(error) => write!(f, "transfer network operation failed: {error}"),
            Self::Wire(error) => write!(f, "transfer wire operation failed: {error}"),
            Self::UnexpectedMessageType { received } => write!(
                f,
                "expected transfer application message type {}, received {received}",
                TRANSFER_APPLICATION_MESSAGE_TYPE
            ),
        }
    }
}

impl std::error::Error for TransferChannelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Network(error) => Some(error),
            Self::Wire(error) => Some(error),
            Self::UnexpectedMessageType { .. } => None,
        }
    }
}

/// Encode and submit one transfer frame through the authenticated V2 channel.
///
/// A successful return confirms local network submission only. It does not
/// imply remote receipt, persistence, or transfer completion.
pub fn send_transfer_message(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    message: &TransferWireMessage,
    deadline: Instant,
) -> Result<(), TransferChannelError> {
    let encoded = message.encode().map_err(TransferChannelError::Wire)?;

    runtime
        .send_application_message(
            connection_id,
            TRANSFER_APPLICATION_MESSAGE_TYPE,
            &encoded,
            deadline,
        )
        .map_err(TransferChannelError::Network)
}

/// Receive and decode exactly one transfer frame from an authenticated V2
/// application channel. Other application protocols are rejected.
pub fn receive_transfer_message(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    deadline: Instant,
) -> Result<TransferWireMessage, TransferChannelError> {
    let (message_type, plaintext) = runtime
        .receive_application_message(connection_id, deadline)
        .map_err(TransferChannelError::Network)?;

    if message_type != TRANSFER_APPLICATION_MESSAGE_TYPE {
        return Err(TransferChannelError::UnexpectedMessageType {
            received: message_type,
        });
    }

    TransferWireMessage::decode(&plaintext).map_err(TransferChannelError::Wire)
}

pub const MAX_ACTIVE_TRANSFERS: usize = 64;

/// Errors produced by the transfer session coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferManagerError {
    Transfer(TransferError),
    DuplicateTransferId,
    TransferNotFound,
    ActiveTransferLimit,
    DirectionMismatch,
}

impl fmt::Display for TransferManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transfer(error) => write!(f, "transfer session error: {error}"),
            Self::DuplicateTransferId => f.write_str("transfer ID already exists"),
            Self::TransferNotFound => f.write_str("transfer session was not found"),
            Self::ActiveTransferLimit => f.write_str("active transfer limit reached"),
            Self::DirectionMismatch => f.write_str("message does not match transfer direction"),
        }
    }
}

impl std::error::Error for TransferManagerError {}

impl From<TransferError> for TransferManagerError {
    fn from(error: TransferError) -> Self {
        Self::Transfer(error)
    }
}

/// Events produced while processing a peer's transfer message.
///
/// For IncomingChunk, the caller must handle the data (for example, write
/// and verify it) and then call record_chunk. Progress is not advanced merely
/// because bytes arrived over the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferManagerEvent {
    IncomingOffer {
        id: TransferId,
        total_bytes: u64,
        chunk_size: u32,
    },
    IncomingChunk {
        id: TransferId,
        index: u64,
        data: Vec<u8>,
    },
    RemoteCompleted {
        id: TransferId,
    },
    RemoteCancelled {
        id: TransferId,
        reason_code: u32,
    },
}

/// Coordinates transfer sessions independently of file storage.
///
/// The manager owns lifecycle state, not file contents or filesystem paths.
#[derive(Debug, Default)]
pub struct TransferManager {
    sessions: HashMap<TransferId, TransferSession>,
}

impl TransferManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn active_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| !session.state().is_terminal())
            .count()
    }

    pub fn get(&self, id: TransferId) -> Option<&TransferSession> {
        self.sessions.get(&id)
    }

    fn ensure_capacity(&self) -> Result<(), TransferManagerError> {
        if self.active_count() >= MAX_ACTIVE_TRANSFERS {
            return Err(TransferManagerError::ActiveTransferLimit);
        }
        Ok(())
    }

    fn insert_session(&mut self, session: TransferSession) -> Result<(), TransferManagerError> {
        let id = session.spec().id;

        if self.sessions.contains_key(&id) {
            return Err(TransferManagerError::DuplicateTransferId);
        }

        self.ensure_capacity()?;
        self.sessions.insert(id, session);
        Ok(())
    }

    /// Create and start a locally initiated transfer.
    ///
    /// The returned offer should be sent to the paired peer.
    pub fn create_outgoing(
        &mut self,
        id: TransferId,
        total_bytes: u64,
        chunk_size: u32,
    ) -> Result<TransferWireMessage, TransferManagerError> {
        let spec = TransferSpec {
            id,
            direction: TransferDirection::Send,
            total_bytes,
            chunk_size,
        };
        let mut session = TransferSession::new(spec)?;
        session.start()?;
        self.insert_session(session)?;

        Ok(TransferWireMessage::Offer {
            id,
            total_bytes,
            chunk_size,
        })
    }

    /// Accept an incoming offer into a new receiving session.
    pub fn accept_offer(
        &mut self,
        id: TransferId,
        total_bytes: u64,
        chunk_size: u32,
    ) -> Result<(), TransferManagerError> {
        let spec = TransferSpec {
            id,
            direction: TransferDirection::Receive,
            total_bytes,
            chunk_size,
        };
        let mut session = TransferSession::new(spec)?;
        session.start()?;
        self.insert_session(session)
    }

    /// Record a chunk after the caller has successfully handled it.
    ///
    /// For a receiving transfer, call this only after the chunk has been
    /// written and any required integrity checks have succeeded.
    /// For a sending transfer, call it only after local transport submission.
    pub fn record_chunk(
        &mut self,
        id: TransferId,
        index: u64,
        length: u32,
    ) -> Result<(), TransferManagerError> {
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or(TransferManagerError::TransferNotFound)?;
        session.record_chunk(index, length)?;
        Ok(())
    }

    pub fn complete(&mut self, id: TransferId) -> Result<(), TransferManagerError> {
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or(TransferManagerError::TransferNotFound)?;
        session.complete()?;
        Ok(())
    }

    pub fn cancel(&mut self, id: TransferId) -> Result<(), TransferManagerError> {
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or(TransferManagerError::TransferNotFound)?;
        session.cancel()?;
        Ok(())
    }

    pub fn fail(&mut self, id: TransferId) -> Result<(), TransferManagerError> {
        let session = self
            .sessions
            .get_mut(&id)
            .ok_or(TransferManagerError::TransferNotFound)?;
        session.fail()?;
        Ok(())
    }

    /// Process one decoded message received from the authenticated peer.
    ///
    /// Incoming chunks are validated against a clone of the current session.
    /// The real progress counter advances only after record_chunk is called.
    pub fn process_incoming(
        &mut self,
        message: TransferWireMessage,
    ) -> Result<TransferManagerEvent, TransferManagerError> {
        match message {
            TransferWireMessage::Offer {
                id,
                total_bytes,
                chunk_size,
            } => {
                self.accept_offer(id, total_bytes, chunk_size)?;
                Ok(TransferManagerEvent::IncomingOffer {
                    id,
                    total_bytes,
                    chunk_size,
                })
            }
            TransferWireMessage::Chunk { id, index, data } => {
                let session = self
                    .sessions
                    .get(&id)
                    .ok_or(TransferManagerError::TransferNotFound)?;

                if session.spec().direction != TransferDirection::Receive {
                    return Err(TransferManagerError::DirectionMismatch);
                }

                // Validate ordering, size, and lifecycle without advancing
                // the actual session before the caller handles the data.
                let mut validation = session.clone();
                validation.record_chunk(index, data.len() as u32)?;

                Ok(TransferManagerEvent::IncomingChunk { id, index, data })
            }
            TransferWireMessage::Complete { id } => {
                let session = self
                    .sessions
                    .get_mut(&id)
                    .ok_or(TransferManagerError::TransferNotFound)?;

                if session.spec().direction != TransferDirection::Send {
                    return Err(TransferManagerError::DirectionMismatch);
                }

                session.complete()?;
                Ok(TransferManagerEvent::RemoteCompleted { id })
            }
            TransferWireMessage::Cancel { id, reason_code } => {
                let session = self
                    .sessions
                    .get_mut(&id)
                    .ok_or(TransferManagerError::TransferNotFound)?;

                session.cancel()?;
                Ok(TransferManagerEvent::RemoteCancelled { id, reason_code })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(total_bytes: u64, chunk_size: u32) -> TransferSpec {
        TransferSpec {
            id: TransferId([1; 16]),
            direction: TransferDirection::Send,
            total_bytes,
            chunk_size,
        }
    }

    #[test]
    fn creates_transfer_in_created_state() {
        let session = TransferSession::new(spec(100, 50)).unwrap();

        assert_eq!(session.state(), TransferState::Created);
        assert_eq!(session.transferred_bytes(), 0);
        assert_eq!(session.remaining_bytes(), 100);
        assert_eq!(session.progress_percent(), 0);
    }

    #[test]
    fn rejects_zero_transfer_id() {
        let mut invalid = spec(100, 50);
        invalid.id = TransferId([0; 16]);

        assert_eq!(
            TransferSession::new(invalid),
            Err(TransferError::InvalidTransferId)
        );
    }

    #[test]
    fn rejects_transfer_above_size_limit() {
        assert!(matches!(
            TransferSession::new(spec(MAX_TRANSFER_BYTES + 1, 1024)),
            Err(TransferError::TransferTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_zero_and_oversized_chunks() {
        assert!(matches!(
            TransferSession::new(spec(100, 0)),
            Err(TransferError::InvalidChunkSize { .. })
        ));

        assert!(matches!(
            TransferSession::new(spec(100, MAX_TRANSFER_CHUNK_BYTES + 1)),
            Err(TransferError::InvalidChunkSize { .. })
        ));
    }

    #[test]
    fn calculates_chunk_count_without_rounding_errors() {
        assert_eq!(spec(0, 10).chunk_count(), 0);
        assert_eq!(spec(20, 10).chunk_count(), 2);
        assert_eq!(spec(21, 10).chunk_count(), 3);
    }

    #[test]
    fn tracks_ordered_chunks_and_progress() {
        let mut session = TransferSession::new(spec(25, 10)).unwrap();
        session.start().unwrap();

        session.record_chunk(0, 10).unwrap();
        assert_eq!(session.progress_percent(), 40);

        session.record_chunk(1, 10).unwrap();
        assert_eq!(session.progress_percent(), 80);

        session.record_chunk(2, 5).unwrap();
        assert_eq!(session.remaining_bytes(), 0);
        assert_eq!(session.progress_percent(), 100);

        session.complete().unwrap();
        assert_eq!(session.state(), TransferState::Completed);
    }

    #[test]
    fn rejects_out_of_order_chunks() {
        let mut session = TransferSession::new(spec(20, 10)).unwrap();
        session.start().unwrap();

        assert_eq!(
            session.record_chunk(1, 10),
            Err(TransferError::InvalidChunkIndex {
                expected: 0,
                received: 1,
            })
        );
    }

    #[test]
    fn rejects_incorrect_chunk_lengths() {
        let mut session = TransferSession::new(spec(15, 10)).unwrap();
        session.start().unwrap();

        assert_eq!(
            session.record_chunk(0, 9),
            Err(TransferError::InvalidChunkLength {
                expected: 10,
                received: 9,
            })
        );

        session.record_chunk(0, 10).unwrap();

        assert_eq!(
            session.record_chunk(1, 10),
            Err(TransferError::InvalidChunkLength {
                expected: 5,
                received: 10,
            })
        );
    }

    #[test]
    fn refuses_completion_before_all_bytes_are_transferred() {
        let mut session = TransferSession::new(spec(20, 10)).unwrap();
        session.start().unwrap();
        session.record_chunk(0, 10).unwrap();

        assert_eq!(
            session.complete(),
            Err(TransferError::IncompleteTransfer {
                transferred: 10,
                expected: 20,
            })
        );
    }

    #[test]
    fn supports_empty_transfers() {
        let mut session = TransferSession::new(spec(0, 10)).unwrap();
        session.start().unwrap();
        session.complete().unwrap();

        assert_eq!(session.state(), TransferState::Completed);
        assert_eq!(session.progress_percent(), 100);
    }

    #[test]
    fn cancellation_is_terminal() {
        let mut session = TransferSession::new(spec(20, 10)).unwrap();
        session.start().unwrap();
        session.cancel().unwrap();

        assert_eq!(session.state(), TransferState::Cancelled);
        assert_eq!(
            session.start(),
            Err(TransferError::InvalidState(TransferState::Cancelled))
        );
        assert!(session.state().is_terminal());
    }

    #[test]
    fn failure_is_terminal() {
        let mut session = TransferSession::new(spec(20, 10)).unwrap();
        session.start().unwrap();
        session.fail().unwrap();

        assert_eq!(session.state(), TransferState::Failed);
        assert!(session.state().is_terminal());
    }

    #[test]
    fn completed_transfer_cannot_be_cancelled_or_failed() {
        let mut session = TransferSession::new(spec(0, 10)).unwrap();
        session.start().unwrap();
        session.complete().unwrap();

        assert_eq!(
            session.cancel(),
            Err(TransferError::InvalidState(TransferState::Completed))
        );
        assert_eq!(
            session.fail(),
            Err(TransferError::InvalidState(TransferState::Completed))
        );
    }
}

// ---- Versioned Protobuf transfer wire protocol ----------------------------

pub const TRANSFER_WIRE_VERSION: u32 = 1;
pub const MAX_TRANSFER_WIRE_BYTES: usize = 385;

#[derive(Clone, PartialEq, prost::Message)]
struct TransferWireFrame {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(oneof = "transfer_wire_frame::Body", tags = "10, 11, 12, 13")]
    body: Option<transfer_wire_frame::Body>,
}

mod transfer_wire_frame {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        Offer(super::TransferOffer),
        #[prost(message, tag = "11")]
        Chunk(super::TransferChunk),
        #[prost(message, tag = "12")]
        Complete(super::TransferComplete),
        #[prost(message, tag = "13")]
        Cancel(super::TransferCancel),
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct TransferOffer {
    #[prost(bytes = "vec", tag = "1")]
    transfer_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    total_bytes: u64,
    #[prost(uint32, tag = "3")]
    chunk_size: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TransferChunk {
    #[prost(bytes = "vec", tag = "1")]
    transfer_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    index: u64,
    #[prost(bytes = "vec", tag = "3")]
    data: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TransferComplete {
    #[prost(bytes = "vec", tag = "1")]
    transfer_id: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TransferCancel {
    #[prost(bytes = "vec", tag = "1")]
    transfer_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    reason_code: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferWireMessage {
    Offer {
        id: TransferId,
        total_bytes: u64,
        chunk_size: u32,
    },
    Chunk {
        id: TransferId,
        index: u64,
        data: Vec<u8>,
    },
    Complete {
        id: TransferId,
    },
    Cancel {
        id: TransferId,
        reason_code: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferWireError {
    OversizedFrame { size: usize, maximum: usize },
    MalformedProtobuf,
    NonCanonicalEncoding,
    UnsupportedVersion(u32),
    MissingMessage,
    InvalidTransferId,
    InvalidOffer,
    InvalidChunk,
}

impl fmt::Display for TransferWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedFrame { size, maximum } => {
                write!(f, "transfer frame size {size} exceeds maximum {maximum}")
            }
            Self::MalformedProtobuf => f.write_str("malformed transfer Protobuf frame"),
            Self::NonCanonicalEncoding => f.write_str("non-canonical transfer frame encoding"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported transfer wire version {version}")
            }
            Self::MissingMessage => f.write_str("transfer frame has no message body"),
            Self::InvalidTransferId => f.write_str("invalid transfer ID in wire frame"),
            Self::InvalidOffer => f.write_str("invalid transfer offer"),
            Self::InvalidChunk => f.write_str("invalid transfer chunk"),
        }
    }
}

impl std::error::Error for TransferWireError {}

impl TransferWireMessage {
    pub fn encode(&self) -> Result<Vec<u8>, TransferWireError> {
        let body = match self {
            Self::Offer {
                id,
                total_bytes,
                chunk_size,
            } => {
                if !id.is_valid()
                    || *total_bytes > MAX_TRANSFER_BYTES
                    || *chunk_size == 0
                    || *chunk_size > MAX_TRANSFER_CHUNK_BYTES
                {
                    return Err(TransferWireError::InvalidOffer);
                }
                transfer_wire_frame::Body::Offer(TransferOffer {
                    transfer_id: id.0.to_vec(),
                    total_bytes: *total_bytes,
                    chunk_size: *chunk_size,
                })
            }
            Self::Chunk { id, index, data } => {
                if !id.is_valid()
                    || data.is_empty()
                    || data.len() > MAX_TRANSFER_CHUNK_BYTES as usize
                {
                    return Err(TransferWireError::InvalidChunk);
                }
                transfer_wire_frame::Body::Chunk(TransferChunk {
                    transfer_id: id.0.to_vec(),
                    index: *index,
                    data: data.clone(),
                })
            }
            Self::Complete { id } => {
                if !id.is_valid() {
                    return Err(TransferWireError::InvalidTransferId);
                }
                transfer_wire_frame::Body::Complete(TransferComplete {
                    transfer_id: id.0.to_vec(),
                })
            }
            Self::Cancel { id, reason_code } => {
                if !id.is_valid() {
                    return Err(TransferWireError::InvalidTransferId);
                }
                transfer_wire_frame::Body::Cancel(TransferCancel {
                    transfer_id: id.0.to_vec(),
                    reason_code: *reason_code,
                })
            }
        };

        let frame = TransferWireFrame {
            version: TRANSFER_WIRE_VERSION,
            body: Some(body),
        };
        let encoded = prost::Message::encode_to_vec(&frame);

        if encoded.len() > MAX_TRANSFER_WIRE_BYTES {
            return Err(TransferWireError::OversizedFrame {
                size: encoded.len(),
                maximum: MAX_TRANSFER_WIRE_BYTES,
            });
        }

        Ok(encoded)
    }

    pub fn decode(input: &[u8]) -> Result<Self, TransferWireError> {
        if input.len() > MAX_TRANSFER_WIRE_BYTES {
            return Err(TransferWireError::OversizedFrame {
                size: input.len(),
                maximum: MAX_TRANSFER_WIRE_BYTES,
            });
        }

        let frame = <TransferWireFrame as prost::Message>::decode(input)
            .map_err(|_| TransferWireError::MalformedProtobuf)?;

        if frame.version != TRANSFER_WIRE_VERSION {
            return Err(TransferWireError::UnsupportedVersion(frame.version));
        }

        // Reject unknown fields, duplicate fields, and alternate encodings.
        if prost::Message::encode_to_vec(&frame) != input {
            return Err(TransferWireError::NonCanonicalEncoding);
        }

        let id_from_bytes = |bytes: Vec<u8>| -> Result<TransferId, TransferWireError> {
            let id: [u8; 16] = bytes
                .try_into()
                .map_err(|_| TransferWireError::InvalidTransferId)?;
            let id = TransferId(id);
            if !id.is_valid() {
                return Err(TransferWireError::InvalidTransferId);
            }
            Ok(id)
        };

        match frame.body.ok_or(TransferWireError::MissingMessage)? {
            transfer_wire_frame::Body::Offer(offer) => {
                let id = id_from_bytes(offer.transfer_id)?;
                if offer.total_bytes > MAX_TRANSFER_BYTES
                    || offer.chunk_size == 0
                    || offer.chunk_size > MAX_TRANSFER_CHUNK_BYTES
                {
                    return Err(TransferWireError::InvalidOffer);
                }
                Ok(Self::Offer {
                    id,
                    total_bytes: offer.total_bytes,
                    chunk_size: offer.chunk_size,
                })
            }
            transfer_wire_frame::Body::Chunk(chunk) => {
                let id = id_from_bytes(chunk.transfer_id)?;
                if chunk.data.is_empty() || chunk.data.len() > MAX_TRANSFER_CHUNK_BYTES as usize {
                    return Err(TransferWireError::InvalidChunk);
                }
                Ok(Self::Chunk {
                    id,
                    index: chunk.index,
                    data: chunk.data,
                })
            }
            transfer_wire_frame::Body::Complete(message) => Ok(Self::Complete {
                id: id_from_bytes(message.transfer_id)?,
            }),
            transfer_wire_frame::Body::Cancel(message) => Ok(Self::Cancel {
                id: id_from_bytes(message.transfer_id)?,
                reason_code: message.reason_code,
            }),
        }
    }
}

#[cfg(test)]
mod transfer_wire_tests {
    use super::*;

    fn id() -> TransferId {
        TransferId([7; 16])
    }

    fn round_trip(message: TransferWireMessage) {
        let encoded = message.encode().unwrap();
        assert!(encoded.len() <= MAX_TRANSFER_WIRE_BYTES);
        assert_eq!(TransferWireMessage::decode(&encoded).unwrap(), message);
    }

    #[test]
    fn round_trips_every_wire_message_type() {
        round_trip(TransferWireMessage::Offer {
            id: id(),
            total_bytes: 900,
            chunk_size: 320,
        });
        round_trip(TransferWireMessage::Chunk {
            id: id(),
            index: 4,
            data: vec![0x5a; 320],
        });
        round_trip(TransferWireMessage::Complete { id: id() });
        round_trip(TransferWireMessage::Cancel {
            id: id(),
            reason_code: 3,
        });
    }

    #[test]
    fn rejects_oversized_input_before_decoding() {
        let input = vec![0; MAX_TRANSFER_WIRE_BYTES + 1];
        assert!(matches!(
            TransferWireMessage::decode(&input),
            Err(TransferWireError::OversizedFrame { .. })
        ));
    }

    #[test]
    fn rejects_invalid_offer_limits() {
        assert_eq!(
            TransferWireMessage::Offer {
                id: id(),
                total_bytes: MAX_TRANSFER_BYTES + 1,
                chunk_size: 10,
            }
            .encode(),
            Err(TransferWireError::InvalidOffer)
        );
        assert_eq!(
            TransferWireMessage::Offer {
                id: id(),
                total_bytes: 10,
                chunk_size: 0,
            }
            .encode(),
            Err(TransferWireError::InvalidOffer)
        );
    }

    #[test]
    fn rejects_empty_and_oversized_chunks() {
        assert_eq!(
            TransferWireMessage::Chunk {
                id: id(),
                index: 0,
                data: Vec::new(),
            }
            .encode(),
            Err(TransferWireError::InvalidChunk)
        );
        assert_eq!(
            TransferWireMessage::Chunk {
                id: id(),
                index: 0,
                data: vec![0; MAX_TRANSFER_CHUNK_BYTES as usize + 1],
            }
            .encode(),
            Err(TransferWireError::InvalidChunk)
        );
    }

    #[test]
    fn rejects_unknown_wire_version() {
        let mut encoded = TransferWireMessage::Complete { id: id() }.encode().unwrap();
        // Version is the first field: field 1, varint value.
        encoded[1] = TRANSFER_WIRE_VERSION as u8 + 1;
        assert_eq!(
            TransferWireMessage::decode(&encoded),
            Err(TransferWireError::UnsupportedVersion(
                TRANSFER_WIRE_VERSION + 1
            ))
        );
    }

    #[test]
    fn rejects_zero_transfer_id() {
        assert_eq!(
            TransferWireMessage::Complete {
                id: TransferId([0; 16])
            }
            .encode(),
            Err(TransferWireError::InvalidTransferId)
        );
    }

    #[test]
    fn rejects_noncanonical_and_malformed_frames() {
        assert_eq!(
            TransferWireMessage::decode(&[0xff]),
            Err(TransferWireError::MalformedProtobuf)
        );

        let mut encoded = TransferWireMessage::Complete { id: id() }.encode().unwrap();
        encoded.push(0x10);
        encoded.push(0x01);
        assert_eq!(
            TransferWireMessage::decode(&encoded),
            Err(TransferWireError::NonCanonicalEncoding)
        );
    }
}

#[cfg(test)]
mod transfer_manager_tests {
    use super::*;

    fn id(value: u8) -> TransferId {
        TransferId([value; 16])
    }

    #[test]
    fn creates_outgoing_transfer_and_returns_offer() {
        let mut manager = TransferManager::new();

        let offer = manager.create_outgoing(id(1), 100, 50).unwrap();

        assert_eq!(
            offer,
            TransferWireMessage::Offer {
                id: id(1),
                total_bytes: 100,
                chunk_size: 50,
            }
        );
        assert_eq!(manager.get(id(1)).unwrap().state(), TransferState::Active);
    }

    #[test]
    fn rejects_duplicate_transfer_ids() {
        let mut manager = TransferManager::new();
        manager.create_outgoing(id(1), 100, 50).unwrap();

        assert_eq!(
            manager.create_outgoing(id(1), 200, 50),
            Err(TransferManagerError::DuplicateTransferId)
        );
    }

    #[test]
    fn enforces_active_transfer_limit() {
        let mut manager = TransferManager::new();

        for value in 1..=MAX_ACTIVE_TRANSFERS as u8 {
            manager.create_outgoing(id(value), 0, 1).unwrap();
        }

        assert_eq!(
            manager.create_outgoing(id(100), 0, 1),
            Err(TransferManagerError::ActiveTransferLimit)
        );
        assert_eq!(manager.active_count(), MAX_ACTIVE_TRANSFERS);
    }

    #[test]
    fn incoming_chunk_does_not_advance_progress_before_confirmation() {
        let mut manager = TransferManager::new();
        manager.accept_offer(id(2), 100, 50).unwrap();

        let event = manager
            .process_incoming(TransferWireMessage::Chunk {
                id: id(2),
                index: 0,
                data: vec![7; 50],
            })
            .unwrap();

        assert!(matches!(event, TransferManagerEvent::IncomingChunk { .. }));
        assert_eq!(manager.get(id(2)).unwrap().transferred_bytes(), 0);

        manager.record_chunk(id(2), 0, 50).unwrap();
        assert_eq!(manager.get(id(2)).unwrap().transferred_bytes(), 50);
    }

    #[test]
    fn rejects_chunk_for_outgoing_transfer() {
        let mut manager = TransferManager::new();
        manager.create_outgoing(id(3), 10, 10).unwrap();

        assert_eq!(
            manager.process_incoming(TransferWireMessage::Chunk {
                id: id(3),
                index: 0,
                data: vec![1; 10],
            }),
            Err(TransferManagerError::DirectionMismatch)
        );
    }

    #[test]
    fn processes_remote_completion_after_all_outgoing_chunks() {
        let mut manager = TransferManager::new();
        manager.create_outgoing(id(4), 10, 10).unwrap();
        manager.record_chunk(id(4), 0, 10).unwrap();

        let event = manager
            .process_incoming(TransferWireMessage::Complete { id: id(4) })
            .unwrap();

        assert_eq!(event, TransferManagerEvent::RemoteCompleted { id: id(4) });
        assert_eq!(
            manager.get(id(4)).unwrap().state(),
            TransferState::Completed
        );
    }

    #[test]
    fn processes_remote_cancellation() {
        let mut manager = TransferManager::new();
        manager.accept_offer(id(5), 100, 50).unwrap();

        let event = manager
            .process_incoming(TransferWireMessage::Cancel {
                id: id(5),
                reason_code: 7,
            })
            .unwrap();

        assert_eq!(
            event,
            TransferManagerEvent::RemoteCancelled {
                id: id(5),
                reason_code: 7,
            }
        );
        assert_eq!(
            manager.get(id(5)).unwrap().state(),
            TransferState::Cancelled
        );
    }

    #[test]
    fn rejects_incoming_offer_when_capacity_is_full() {
        let mut manager = TransferManager::new();

        for value in 1..=MAX_ACTIVE_TRANSFERS as u8 {
            manager.accept_offer(id(value), 0, 1).unwrap();
        }

        assert_eq!(
            manager.process_incoming(TransferWireMessage::Offer {
                id: id(100),
                total_bytes: 0,
                chunk_size: 1,
            }),
            Err(TransferManagerError::ActiveTransferLimit)
        );
    }
}
