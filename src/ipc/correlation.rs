//! Request ID generation and response correlation for local IPC.

use crate::ipc::protocol::{IPC_REQUEST_ID_LENGTH, IpcEnvelope, IpcMessageType};
use std::collections::HashSet;
use std::fmt;

/// Maximum number of requests awaiting responses on one tracker.
pub const MAX_PENDING_IPC_REQUESTS: usize = 1024;

/// Errors produced by request tracking.
#[derive(Debug, PartialEq, Eq)]
pub enum RequestTrackingError {
    RandomGenerationFailed,
    RequestIdExhausted,
    PendingLimitReached,
    UnknownRequest,
    DuplicateRequest,
    UnexpectedMessageType,
}

impl fmt::Display for RequestTrackingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RandomGenerationFailed => {
                formatter.write_str("IPC request ID initialization failed")
            }
            Self::RequestIdExhausted => formatter.write_str("IPC request ID counter exhausted"),
            Self::PendingLimitReached => {
                formatter.write_str("maximum pending IPC requests reached")
            }
            Self::UnknownRequest => {
                formatter.write_str("response does not match a pending IPC request")
            }
            Self::DuplicateRequest => formatter.write_str("duplicate IPC request ID"),
            Self::UnexpectedMessageType => {
                formatter.write_str("unexpected IPC message type for correlation")
            }
        }
    }
}

impl std::error::Error for RequestTrackingError {}

/// Generates unique request IDs within one tracker instance.
#[derive(Debug)]
struct RequestIdGenerator {
    prefix: [u8; 8],
    next_counter: u64,
}

impl RequestIdGenerator {
    fn new() -> Result<Self, RequestTrackingError> {
        let mut prefix = [0_u8; 8];
        getrandom::fill(&mut prefix).map_err(|_| RequestTrackingError::RandomGenerationFailed)?;

        Ok(Self {
            prefix,
            next_counter: 1,
        })
    }

    fn next(&mut self) -> Result<[u8; IPC_REQUEST_ID_LENGTH], RequestTrackingError> {
        let counter = self.next_counter;
        self.next_counter = counter
            .checked_add(1)
            .ok_or(RequestTrackingError::RequestIdExhausted)?;

        let mut request_id = [0_u8; IPC_REQUEST_ID_LENGTH];
        request_id[..8].copy_from_slice(&self.prefix);
        request_id[8..].copy_from_slice(&counter.to_be_bytes());

        Ok(request_id)
    }
}

/// Tracks outstanding IPC requests and validates their responses.
#[derive(Debug)]
pub struct RequestTracker {
    generator: RequestIdGenerator,
    pending: HashSet<[u8; IPC_REQUEST_ID_LENGTH]>,
}

impl RequestTracker {
    /// Creates a tracker with a fresh random process-instance prefix.
    pub fn new() -> Result<Self, RequestTrackingError> {
        Ok(Self {
            generator: RequestIdGenerator::new()?,
            pending: HashSet::new(),
        })
    }

    /// Creates and registers a request envelope.
    pub fn create_request(
        &mut self,
        payload: Vec<u8>,
    ) -> Result<IpcEnvelope, RequestTrackingError> {
        if self.pending.len() >= MAX_PENDING_IPC_REQUESTS {
            return Err(RequestTrackingError::PendingLimitReached);
        }

        let request_id = self.generator.next()?;
        if !self.pending.insert(request_id) {
            return Err(RequestTrackingError::DuplicateRequest);
        }

        Ok(IpcEnvelope::new(
            IpcMessageType::Request,
            request_id,
            payload,
        ))
    }

    /// Accepts a response or error only when its ID is currently pending.
    ///
    /// A successful call consumes the pending request ID. Replaying the same
    /// response therefore fails as an unknown request.
    pub fn accept_response(
        &mut self,
        response: IpcEnvelope,
    ) -> Result<IpcEnvelope, RequestTrackingError> {
        match response.kind() {
            Ok(IpcMessageType::Response | IpcMessageType::Error) => {}
            _ => return Err(RequestTrackingError::UnexpectedMessageType),
        }

        let request_id: [u8; IPC_REQUEST_ID_LENGTH] = response
            .request_id
            .as_slice()
            .try_into()
            .map_err(|_| RequestTrackingError::UnknownRequest)?;

        if !self.pending.remove(&request_id) {
            return Err(RequestTrackingError::UnknownRequest);
        }

        Ok(response)
    }

    /// Cancels an outstanding request.
    pub fn cancel(
        &mut self,
        request_id: &[u8; IPC_REQUEST_ID_LENGTH],
    ) -> Result<(), RequestTrackingError> {
        if self.pending.remove(request_id) {
            Ok(())
        } else {
            Err(RequestTrackingError::UnknownRequest)
        }
    }

    /// Returns the number of requests currently awaiting responses.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_requests_with_unique_ids() {
        let mut tracker = RequestTracker::new().unwrap();

        let first = tracker.create_request(b"first".to_vec()).unwrap();
        let second = tracker.create_request(b"second".to_vec()).unwrap();

        assert_ne!(first.request_id, second.request_id);
        assert_eq!(tracker.pending_count(), 2);
    }

    #[test]
    fn accepts_matching_response_once() {
        let mut tracker = RequestTracker::new().unwrap();
        let request = tracker.create_request(b"hello".to_vec()).unwrap();

        let response = IpcEnvelope::new(
            IpcMessageType::Response,
            request.request_id.as_slice().try_into().unwrap(),
            b"world".to_vec(),
        );

        assert!(tracker.accept_response(response.clone()).is_ok());
        assert_eq!(tracker.pending_count(), 0);
        assert_eq!(
            tracker.accept_response(response),
            Err(RequestTrackingError::UnknownRequest)
        );
    }

    #[test]
    fn accepts_matching_error_response() {
        let mut tracker = RequestTracker::new().unwrap();
        let request = tracker.create_request(Vec::new()).unwrap();

        let response = IpcEnvelope::new(
            IpcMessageType::Error,
            request.request_id.as_slice().try_into().unwrap(),
            b"operation denied".to_vec(),
        );

        assert!(tracker.accept_response(response).is_ok());
        assert_eq!(tracker.pending_count(), 0);
    }

    #[test]
    fn rejects_response_with_unknown_id() {
        let mut tracker = RequestTracker::new().unwrap();

        let response = IpcEnvelope::new(
            IpcMessageType::Response,
            [0x77; IPC_REQUEST_ID_LENGTH],
            Vec::new(),
        );

        assert_eq!(
            tracker.accept_response(response),
            Err(RequestTrackingError::UnknownRequest)
        );
    }

    #[test]
    fn rejects_request_as_response_without_consuming_pending_request() {
        let mut tracker = RequestTracker::new().unwrap();
        let request = tracker.create_request(Vec::new()).unwrap();

        let invalid = IpcEnvelope::new(
            IpcMessageType::Request,
            request.request_id.as_slice().try_into().unwrap(),
            Vec::new(),
        );

        assert_eq!(
            tracker.accept_response(invalid),
            Err(RequestTrackingError::UnexpectedMessageType)
        );
        assert_eq!(tracker.pending_count(), 1);
    }

    #[test]
    fn cancellation_removes_pending_request() {
        let mut tracker = RequestTracker::new().unwrap();
        let request = tracker.create_request(Vec::new()).unwrap();
        let request_id: [u8; IPC_REQUEST_ID_LENGTH] =
            request.request_id.as_slice().try_into().unwrap();

        assert!(tracker.cancel(&request_id).is_ok());
        assert_eq!(tracker.pending_count(), 0);
        assert_eq!(
            tracker.cancel(&request_id),
            Err(RequestTrackingError::UnknownRequest)
        );
    }

    #[test]
    fn enforces_pending_request_limit() {
        let mut tracker = RequestTracker::new().unwrap();

        for _ in 0..MAX_PENDING_IPC_REQUESTS {
            tracker.create_request(Vec::new()).unwrap();
        }

        assert_eq!(
            tracker.create_request(Vec::new()),
            Err(RequestTrackingError::PendingLimitReached)
        );
        assert_eq!(tracker.pending_count(), MAX_PENDING_IPC_REQUESTS);
    }
}
