//! Versioned Protobuf envelopes for local Byngonet IPC.

use prost::Message;
use std::fmt;

/// Current local IPC protocol version.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum encoded Protobuf envelope size.
pub const MAX_IPC_MESSAGE_SIZE: usize = super::framing::DEFAULT_MAX_FRAME_SIZE;

/// Fixed size of an IPC correlation identifier.
pub const IPC_REQUEST_ID_LENGTH: usize = 16;

/// Message categories carried by an IPC envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum IpcMessageType {
    Unspecified = 0,
    Request = 1,
    Response = 2,
    Event = 3,
    Error = 4,
}

/// Versioned envelope shared by local Byngonet processes.
#[derive(Clone, PartialEq, prost::Message)]
pub struct IpcEnvelope {
    /// Protocol version.
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,

    /// Message category.
    #[prost(enumeration = "IpcMessageType", tag = "2")]
    pub message_type: i32,

    /// Opaque 16-byte request/correlation identifier.
    #[prost(bytes = "vec", tag = "3")]
    pub request_id: Vec<u8>,

    /// Serialized message-specific payload.
    #[prost(bytes = "vec", tag = "4")]
    pub payload: Vec<u8>,
}

/// Errors returned by IPC envelope validation and serialization.
#[derive(Debug)]
pub enum IpcProtocolError {
    UnsupportedVersion(u32),
    InvalidMessageType(i32),
    InvalidRequestIdLength(usize),
    ZeroRequestId,
    MessageTooLarge { length: usize, max: usize },
    Decode(prost::DecodeError),
}

impl fmt::Display for IpcProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported IPC protocol version {version}")
            }
            Self::InvalidMessageType(message_type) => {
                write!(formatter, "invalid IPC message type {message_type}")
            }
            Self::InvalidRequestIdLength(length) => {
                write!(formatter, "invalid IPC request ID length {length}")
            }
            Self::ZeroRequestId => formatter.write_str("IPC request ID must not be zero"),
            Self::MessageTooLarge { length, max } => {
                write!(formatter, "IPC message size {length} exceeds maximum {max}")
            }
            Self::Decode(error) => write!(formatter, "IPC Protobuf decode failed: {error}"),
        }
    }
}

impl std::error::Error for IpcProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<prost::DecodeError> for IpcProtocolError {
    fn from(error: prost::DecodeError) -> Self {
        Self::Decode(error)
    }
}

impl IpcEnvelope {
    /// Constructs an envelope using the current protocol version.
    pub fn new(
        message_type: IpcMessageType,
        request_id: [u8; IPC_REQUEST_ID_LENGTH],
        payload: Vec<u8>,
    ) -> Self {
        Self {
            protocol_version: IPC_PROTOCOL_VERSION,
            message_type: message_type as i32,
            request_id: request_id.to_vec(),
            payload,
        }
    }

    /// Returns the validated message category.
    pub fn kind(&self) -> Result<IpcMessageType, IpcProtocolError> {
        IpcMessageType::try_from(self.message_type)
            .map_err(|_| IpcProtocolError::InvalidMessageType(self.message_type))
    }

    /// Validates the envelope fields and encoded size.
    pub fn validate(&self) -> Result<(), IpcProtocolError> {
        if self.protocol_version != IPC_PROTOCOL_VERSION {
            return Err(IpcProtocolError::UnsupportedVersion(self.protocol_version));
        }

        if self.kind()? == IpcMessageType::Unspecified {
            return Err(IpcProtocolError::InvalidMessageType(self.message_type));
        }

        if self.request_id.len() != IPC_REQUEST_ID_LENGTH {
            return Err(IpcProtocolError::InvalidRequestIdLength(
                self.request_id.len(),
            ));
        }

        if self.request_id.iter().all(|byte| *byte == 0) {
            return Err(IpcProtocolError::ZeroRequestId);
        }

        let length = self.encoded_len();

        if length > MAX_IPC_MESSAGE_SIZE {
            return Err(IpcProtocolError::MessageTooLarge {
                length,
                max: MAX_IPC_MESSAGE_SIZE,
            });
        }

        Ok(())
    }

    /// Encodes a validated envelope as Protobuf.
    pub fn encode(&self) -> Result<Vec<u8>, IpcProtocolError> {
        self.validate()?;
        Ok(self.encode_to_vec())
    }

    /// Decodes and validates a bounded Protobuf envelope.
    pub fn decode(bytes: &[u8]) -> Result<Self, IpcProtocolError> {
        if bytes.len() > MAX_IPC_MESSAGE_SIZE {
            return Err(IpcProtocolError::MessageTooLarge {
                length: bytes.len(),
                max: MAX_IPC_MESSAGE_SIZE,
            });
        }

        let envelope = <Self as Message>::decode(bytes)?;
        envelope.validate()?;
        Ok(envelope)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_id() -> [u8; IPC_REQUEST_ID_LENGTH] {
        [0x42; IPC_REQUEST_ID_LENGTH]
    }

    #[test]
    fn roundtrips_request_envelope() {
        let envelope = IpcEnvelope::new(
            IpcMessageType::Request,
            request_id(),
            b"test payload".to_vec(),
        );

        let encoded = envelope.encode().unwrap();
        let decoded = IpcEnvelope::decode(&encoded).unwrap();

        assert_eq!(decoded, envelope);
        assert_eq!(decoded.kind().unwrap(), IpcMessageType::Request);
    }

    #[test]
    fn supports_all_defined_message_categories() {
        for message_type in [
            IpcMessageType::Request,
            IpcMessageType::Response,
            IpcMessageType::Event,
            IpcMessageType::Error,
        ] {
            let envelope = IpcEnvelope::new(message_type, request_id(), Vec::new());
            let decoded = IpcEnvelope::decode(&envelope.encode().unwrap()).unwrap();

            assert_eq!(decoded.kind().unwrap(), message_type);
        }
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let mut envelope = IpcEnvelope::new(IpcMessageType::Request, request_id(), Vec::new());
        envelope.protocol_version = IPC_PROTOCOL_VERSION + 1;

        assert!(matches!(
            envelope.encode(),
            Err(IpcProtocolError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn rejects_unknown_message_type() {
        let mut envelope = IpcEnvelope::new(IpcMessageType::Request, request_id(), Vec::new());
        envelope.message_type = 99;

        assert!(matches!(
            envelope.validate(),
            Err(IpcProtocolError::InvalidMessageType(99))
        ));
    }

    #[test]
    fn rejects_unspecified_message_type() {
        let envelope = IpcEnvelope::new(IpcMessageType::Unspecified, request_id(), Vec::new());

        assert!(matches!(
            envelope.validate(),
            Err(IpcProtocolError::InvalidMessageType(0))
        ));
    }

    #[test]
    fn rejects_invalid_request_id_length() {
        let mut envelope = IpcEnvelope::new(IpcMessageType::Request, request_id(), Vec::new());
        envelope.request_id.pop();

        assert!(matches!(
            envelope.validate(),
            Err(IpcProtocolError::InvalidRequestIdLength(15))
        ));
    }

    #[test]
    fn rejects_zero_request_id() {
        let envelope = IpcEnvelope::new(
            IpcMessageType::Request,
            [0; IPC_REQUEST_ID_LENGTH],
            Vec::new(),
        );

        assert!(matches!(
            envelope.validate(),
            Err(IpcProtocolError::ZeroRequestId)
        ));
    }

    #[test]
    fn rejects_oversized_encoded_envelope() {
        let envelope = IpcEnvelope::new(
            IpcMessageType::Request,
            request_id(),
            vec![0; MAX_IPC_MESSAGE_SIZE],
        );

        assert!(matches!(
            envelope.encode(),
            Err(IpcProtocolError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_oversized_input_before_decoding() {
        let bytes = vec![0; MAX_IPC_MESSAGE_SIZE + 1];

        assert!(matches!(
            IpcEnvelope::decode(&bytes),
            Err(IpcProtocolError::MessageTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_malformed_protobuf() {
        assert!(matches!(
            IpcEnvelope::decode(&[0x0a, 0x05, 0x01]),
            Err(IpcProtocolError::Decode(_))
        ));
    }
}
