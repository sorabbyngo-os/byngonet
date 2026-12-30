use prost::{Enumeration, Message};

use crate::ipc::protocol::{IpcEnvelope, IpcMessageType, IpcProtocolError};
use crate::ipc::transport::PeerCredentials;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumeration)]
#[repr(i32)]
pub enum CoreOperation {
    Unspecified = 0,
    Ping = 1,
    GetServiceInfo = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct CoreRequest {
    #[prost(enumeration = "CoreOperation", tag = "1")]
    pub operation: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Enumeration)]
#[repr(i32)]
pub enum CoreResponseStatus {
    Unspecified = 0,
    Ok = 1,
    Error = 2,
}

#[derive(Clone, PartialEq, Message)]
pub struct CoreResponse {
    #[prost(enumeration = "CoreResponseStatus", tag = "1")]
    pub status: i32,
    #[prost(string, tag = "2")]
    pub service_name: String,
    #[prost(string, tag = "3")]
    pub version: String,
    #[prost(string, tag = "4")]
    pub message: String,
    #[prost(string, repeated, tag = "5")]
    pub capabilities: Vec<String>,
}

#[derive(Debug)]
pub enum CoreServiceError {
    InvalidEnvelope(IpcProtocolError),
    UnexpectedMessageType,
    InvalidRequest,
    UnknownOperation,
    Unauthorized,
}

impl std::fmt::Display for CoreServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEnvelope(error) => write!(f, "invalid IPC envelope: {error}"),
            Self::UnexpectedMessageType => f.write_str("core accepts request messages only"),
            Self::InvalidRequest => f.write_str("invalid core request payload"),
            Self::UnknownOperation => f.write_str("unsupported core operation"),
            Self::Unauthorized => f.write_str("peer is not authorized for this operation"),
        }
    }
}

impl std::error::Error for CoreServiceError {}

pub trait CoreAuthorizer {
    fn authorize(&self, peer: PeerCredentials, operation: CoreOperation) -> bool;
}

/// Explicit local policy. This is authorization, not peer authentication.
pub struct SameUidCoreAuthorizer {
    allowed_uid: u32,
}

impl SameUidCoreAuthorizer {
    pub fn new(allowed_uid: u32) -> Self {
        Self { allowed_uid }
    }
}

impl CoreAuthorizer for SameUidCoreAuthorizer {
    fn authorize(&self, peer: PeerCredentials, _operation: CoreOperation) -> bool {
        peer.uid == self.allowed_uid
    }
}

pub struct CoreService<A> {
    authorizer: A,
}

impl<A: CoreAuthorizer> CoreService<A> {
    pub fn new(authorizer: A) -> Self {
        Self { authorizer }
    }

    pub fn handle(
        &self,
        peer: PeerCredentials,
        envelope: IpcEnvelope,
    ) -> Result<IpcEnvelope, CoreServiceError> {
        envelope
            .validate()
            .map_err(CoreServiceError::InvalidEnvelope)?;

        if envelope.kind().map_err(CoreServiceError::InvalidEnvelope)? != IpcMessageType::Request {
            return Err(CoreServiceError::UnexpectedMessageType);
        }

        let request = CoreRequest::decode(envelope.payload.as_slice())
            .map_err(|_| CoreServiceError::InvalidRequest)?;

        let operation = CoreOperation::try_from(request.operation)
            .map_err(|_| CoreServiceError::UnknownOperation)?;

        if !self.authorizer.authorize(peer, operation) {
            return Err(CoreServiceError::Unauthorized);
        }

        let response = match operation {
            CoreOperation::Ping => CoreResponse {
                status: CoreResponseStatus::Ok as i32,
                service_name: "byngonet-core".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                message: "pong".to_owned(),
                capabilities: vec!["ping".to_owned()],
            },
            CoreOperation::GetServiceInfo => CoreResponse {
                status: CoreResponseStatus::Ok as i32,
                service_name: "byngonet-core".to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                message: "core service is running".to_owned(),
                capabilities: vec![
                    "ping".to_owned(),
                    "service-info".to_owned(),
                    "unix-socket-ipc".to_owned(),
                    "protobuf-envelope-v1".to_owned(),
                ],
            },
            CoreOperation::Unspecified => {
                return Err(CoreServiceError::UnknownOperation);
            }
        };

        let request_id: [u8; 16] = envelope
            .request_id
            .as_slice()
            .try_into()
            .map_err(|_| CoreServiceError::InvalidRequest)?;

        Ok(IpcEnvelope::new(
            IpcMessageType::Response,
            request_id,
            response.encode_to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AllowAll;

    impl CoreAuthorizer for AllowAll {
        fn authorize(&self, _peer: PeerCredentials, _operation: CoreOperation) -> bool {
            true
        }
    }

    struct DenyAll;

    impl CoreAuthorizer for DenyAll {
        fn authorize(&self, _peer: PeerCredentials, _operation: CoreOperation) -> bool {
            false
        }
    }

    fn peer() -> PeerCredentials {
        PeerCredentials {
            pid: 100,
            uid: 1000,
            gid: 1000,
        }
    }

    fn request(operation: CoreOperation) -> IpcEnvelope {
        IpcEnvelope::new(
            IpcMessageType::Request,
            [7; 16],
            CoreRequest {
                operation: operation as i32,
            }
            .encode_to_vec(),
        )
    }

    #[test]
    fn ping_returns_correlated_pong() {
        let service = CoreService::new(AllowAll);
        let response = service
            .handle(peer(), request(CoreOperation::Ping))
            .unwrap();

        assert_eq!(response.kind().unwrap(), IpcMessageType::Response);
        assert_eq!(response.request_id, [7; 16]);

        let payload = CoreResponse::decode(response.payload.as_slice()).unwrap();
        assert_eq!(payload.status, CoreResponseStatus::Ok as i32);
        assert_eq!(payload.message, "pong");
    }

    #[test]
    fn service_info_reports_capabilities() {
        let service = CoreService::new(AllowAll);
        let response = service
            .handle(peer(), request(CoreOperation::GetServiceInfo))
            .unwrap();

        let payload = CoreResponse::decode(response.payload.as_slice()).unwrap();
        assert_eq!(payload.service_name, "byngonet-core");
        assert!(
            payload
                .capabilities
                .iter()
                .any(|item| item == "service-info")
        );
    }

    #[test]
    fn authorization_is_checked_before_operation_execution() {
        let service = CoreService::new(DenyAll);
        let result = service.handle(peer(), request(CoreOperation::Ping));

        assert!(matches!(result, Err(CoreServiceError::Unauthorized)));
    }

    #[test]
    fn non_request_messages_are_rejected() {
        let service = CoreService::new(AllowAll);
        let envelope = IpcEnvelope::new(IpcMessageType::Event, [7; 16], Vec::new());

        assert!(matches!(
            service.handle(peer(), envelope),
            Err(CoreServiceError::UnexpectedMessageType)
        ));
    }
}
