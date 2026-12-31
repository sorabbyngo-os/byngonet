//! Bounded, canonical Protobuf transport frames for synchronization.

use std::fmt;
use std::time::Instant;

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::{NetworkRuntime, NetworkRuntimeError};
use prost::Message;

use crate::sync::{
    MAX_RESOURCE_ID_BYTES, MAX_SYNC_PAYLOAD_BYTES, MAX_VERSIONS_PER_RESOURCE, NodeId, OperationId,
    ResourceId, SyncRecord, SyncRecordKind, VersionVector,
};
use crate::sync_reconcile::MAX_RECONCILIATION_OPERATIONS;

pub const SYNC_WIRE_VERSION: u32 = 1;
pub const SYNC_APPLICATION_MESSAGE_TYPE: u16 = 0x4253;
pub const MAX_SYNC_WIRE_BYTES: usize = 4 * 1024 * 1024;
pub const SYNC_ACK_MESSAGE_TYPE: u16 = 0x4254;
pub const MAX_SYNC_ACK_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
struct SyncAckFrame {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(message, repeated, tag = "2")]
    acknowledgements: Vec<WireAcknowledgement>,
}

#[derive(Clone, PartialEq, Message)]
struct WireAcknowledgement {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    outcome: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncAckOutcome {
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAcknowledgement {
    pub operation_id: OperationId,
    pub outcome: SyncAckOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncAckBatch {
    pub acknowledgements: Vec<SyncAcknowledgement>,
}

impl SyncAckBatch {
    pub fn encode(&self) -> Result<Vec<u8>, SyncWireError> {
        if self.acknowledgements.is_empty() {
            return Err(SyncWireError::EmptyBatch);
        }
        if self.acknowledgements.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(SyncWireError::TooManyRecords);
        }

        let mut seen = std::collections::BTreeSet::new();
        let acknowledgements = self
            .acknowledgements
            .iter()
            .map(|ack| {
                if !seen.insert(ack.operation_id) {
                    return Err(SyncWireError::InvalidRecord);
                }
                Ok(WireAcknowledgement {
                    operation_id: ack.operation_id.to_vec(),
                    outcome: match ack.outcome {
                        SyncAckOutcome::Accepted => 1,
                        SyncAckOutcome::Rejected => 2,
                    },
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let encoded = SyncAckFrame {
            version: SYNC_WIRE_VERSION,
            acknowledgements,
        }
        .encode_to_vec();

        if encoded.len() > MAX_SYNC_ACK_BYTES {
            return Err(SyncWireError::OversizedFrame {
                size: encoded.len(),
                maximum: MAX_SYNC_ACK_BYTES,
            });
        }
        Ok(encoded)
    }

    pub fn decode(input: &[u8]) -> Result<Self, SyncWireError> {
        if input.len() > MAX_SYNC_ACK_BYTES {
            return Err(SyncWireError::OversizedFrame {
                size: input.len(),
                maximum: MAX_SYNC_ACK_BYTES,
            });
        }
        let frame = SyncAckFrame::decode(input).map_err(|_| SyncWireError::MalformedProtobuf)?;
        if frame.version != SYNC_WIRE_VERSION {
            return Err(SyncWireError::UnsupportedVersion(frame.version));
        }
        if frame.acknowledgements.is_empty() {
            return Err(SyncWireError::EmptyBatch);
        }
        if frame.acknowledgements.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(SyncWireError::TooManyRecords);
        }
        if frame.encode_to_vec() != input {
            return Err(SyncWireError::NonCanonicalEncoding);
        }

        let mut seen = std::collections::BTreeSet::new();
        let acknowledgements = frame
            .acknowledgements
            .into_iter()
            .map(|ack| {
                let operation_id: OperationId = ack
                    .operation_id
                    .try_into()
                    .map_err(|_| SyncWireError::InvalidRecord)?;
                if !seen.insert(operation_id) {
                    return Err(SyncWireError::InvalidRecord);
                }
                let outcome = match ack.outcome {
                    1 => SyncAckOutcome::Accepted,
                    2 => SyncAckOutcome::Rejected,
                    _ => return Err(SyncWireError::InvalidRecord),
                };
                Ok(SyncAcknowledgement {
                    operation_id,
                    outcome,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self { acknowledgements })
    }
}

#[derive(Clone, PartialEq, Message)]
struct SyncWireFrame {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(message, repeated, tag = "2")]
    records: Vec<WireRecord>,
}

#[derive(Clone, PartialEq, Message)]
struct WireRecord {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    resource_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    origin: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    versions: Vec<WireVersion>,
    #[prost(uint32, tag = "5")]
    kind: u32,
    #[prost(bytes = "vec", optional, tag = "6")]
    payload: Option<Vec<u8>>,
}

#[derive(Clone, PartialEq, Message)]
struct WireVersion {
    #[prost(bytes = "vec", tag = "1")]
    node_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncWireError {
    OversizedFrame { size: usize, maximum: usize },
    TooManyRecords,
    EmptyBatch,
    MalformedProtobuf,
    NonCanonicalEncoding,
    UnsupportedVersion(u32),
    InvalidRecord,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncWireBatch {
    pub records: Vec<SyncRecord>,
}

impl SyncWireBatch {
    pub fn encode(&self) -> Result<Vec<u8>, SyncWireError> {
        if self.records.is_empty() {
            return Err(SyncWireError::EmptyBatch);
        }
        if self.records.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(SyncWireError::TooManyRecords);
        }

        let mut records = Vec::with_capacity(self.records.len());

        for record in &self.records {
            validate_record(record)?;
            records.push(WireRecord {
                operation_id: record.operation_id.to_vec(),
                resource_id: record.resource_id.as_bytes().to_vec(),
                origin: record.origin.to_vec(),
                versions: record
                    .version
                    .entries()
                    .iter()
                    .map(|(node, counter)| WireVersion {
                        node_id: node.to_vec(),
                        counter: *counter,
                    })
                    .collect(),
                kind: match record.kind {
                    SyncRecordKind::Update => 1,
                    SyncRecordKind::Tombstone => 2,
                },
                payload: record.payload.clone(),
            });
        }

        let encoded = SyncWireFrame {
            version: SYNC_WIRE_VERSION,
            records,
        }
        .encode_to_vec();

        if encoded.len() > MAX_SYNC_WIRE_BYTES {
            return Err(SyncWireError::OversizedFrame {
                size: encoded.len(),
                maximum: MAX_SYNC_WIRE_BYTES,
            });
        }

        Ok(encoded)
    }

    pub fn decode(input: &[u8]) -> Result<Self, SyncWireError> {
        if input.len() > MAX_SYNC_WIRE_BYTES {
            return Err(SyncWireError::OversizedFrame {
                size: input.len(),
                maximum: MAX_SYNC_WIRE_BYTES,
            });
        }

        let frame = SyncWireFrame::decode(input).map_err(|_| SyncWireError::MalformedProtobuf)?;

        if frame.version != SYNC_WIRE_VERSION {
            return Err(SyncWireError::UnsupportedVersion(frame.version));
        }
        if frame.records.is_empty() {
            return Err(SyncWireError::EmptyBatch);
        }
        if frame.records.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(SyncWireError::TooManyRecords);
        }
        if frame.encode_to_vec() != input {
            return Err(SyncWireError::NonCanonicalEncoding);
        }

        let mut records = Vec::with_capacity(frame.records.len());

        for wire in frame.records {
            let operation_id: OperationId = wire
                .operation_id
                .try_into()
                .map_err(|_| SyncWireError::InvalidRecord)?;
            let resource_id =
                ResourceId::new(wire.resource_id).map_err(|_| SyncWireError::InvalidRecord)?;
            let origin: NodeId = wire
                .origin
                .try_into()
                .map_err(|_| SyncWireError::InvalidRecord)?;

            if wire.versions.is_empty() || wire.versions.len() > MAX_VERSIONS_PER_RESOURCE {
                return Err(SyncWireError::InvalidRecord);
            }

            let mut version = VersionVector::new();
            for entry in wire.versions {
                let node: NodeId = entry
                    .node_id
                    .try_into()
                    .map_err(|_| SyncWireError::InvalidRecord)?;
                if entry.counter == 0 || version.get(&node) != 0 {
                    return Err(SyncWireError::InvalidRecord);
                }
                version
                    .set_counter(node, entry.counter)
                    .map_err(|_| SyncWireError::InvalidRecord)?;
            }

            let kind = match wire.kind {
                1 => SyncRecordKind::Update,
                2 => SyncRecordKind::Tombstone,
                _ => return Err(SyncWireError::InvalidRecord),
            };

            let record = SyncRecord {
                operation_id,
                resource_id,
                origin,
                version,
                kind,
                payload: wire.payload,
            };
            validate_record(&record)?;
            records.push(record);
        }

        Ok(Self { records })
    }
}

fn validate_record(record: &SyncRecord) -> Result<(), SyncWireError> {
    if record.resource_id.as_bytes().is_empty()
        || record.resource_id.as_bytes().len() > MAX_RESOURCE_ID_BYTES
        || record.version.is_empty()
        || record.version.len() > MAX_VERSIONS_PER_RESOURCE
        || record.version.get(&record.origin) == 0
    {
        return Err(SyncWireError::InvalidRecord);
    }

    match (record.kind, &record.payload) {
        (SyncRecordKind::Update, Some(payload)) if payload.len() <= MAX_SYNC_PAYLOAD_BYTES => {}
        (SyncRecordKind::Tombstone, None) => {}
        _ => return Err(SyncWireError::InvalidRecord),
    }

    record.validate().map_err(|_| SyncWireError::InvalidRecord)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::SyncRecord;

    fn sample() -> SyncRecord {
        let origin = [7u8; 32];
        let mut version = VersionVector::new();
        version.increment(origin).unwrap();

        SyncRecord {
            operation_id: [3u8; 16],
            resource_id: ResourceId::new(b"document-1".to_vec()).unwrap(),
            origin,
            version,
            kind: SyncRecordKind::Update,
            payload: Some(b"hello".to_vec()),
        }
    }

    #[test]
    fn round_trip_preserves_records() {
        let batch = SyncWireBatch {
            records: vec![sample()],
        };
        let encoded = batch.encode().unwrap();
        assert_eq!(SyncWireBatch::decode(&encoded).unwrap(), batch);
    }

    #[test]
    fn rejects_oversized_input() {
        let input = vec![0; MAX_SYNC_WIRE_BYTES + 1];
        assert!(matches!(
            SyncWireBatch::decode(&input),
            Err(SyncWireError::OversizedFrame { .. })
        ));
    }

    #[test]
    fn rejects_empty_batch() {
        assert_eq!(
            SyncWireBatch { records: vec![] }.encode(),
            Err(SyncWireError::EmptyBatch)
        );
    }
    #[test]
    fn acknowledgement_round_trip_preserves_outcomes() {
        let batch = SyncAckBatch {
            acknowledgements: vec![
                SyncAcknowledgement {
                    operation_id: [1; 16],
                    outcome: SyncAckOutcome::Accepted,
                },
                SyncAcknowledgement {
                    operation_id: [2; 16],
                    outcome: SyncAckOutcome::Rejected,
                },
            ],
        };
        let encoded = batch.encode().unwrap();
        assert_eq!(SyncAckBatch::decode(&encoded).unwrap(), batch);
    }

    #[test]
    fn acknowledgement_rejects_duplicate_ids() {
        let ack = SyncAcknowledgement {
            operation_id: [1; 16],
            outcome: SyncAckOutcome::Accepted,
        };
        assert_eq!(
            SyncAckBatch {
                acknowledgements: vec![ack.clone(), ack]
            }
            .encode(),
            Err(SyncWireError::InvalidRecord)
        );
    }
}

#[derive(Debug)]
pub enum SyncChannelError {
    Network(NetworkRuntimeError),
    Wire(SyncWireError),
    UnexpectedMessageType { received: u16 },
}

impl fmt::Display for SyncChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Network(error) => write!(f, "sync network operation failed: {error}"),
            Self::Wire(error) => write!(f, "sync wire operation failed: {error:?}"),
            Self::UnexpectedMessageType { received } => {
                write!(f, "unexpected application message type: {received}")
            }
        }
    }
}

impl std::error::Error for SyncChannelError {}

pub fn send_sync_batch(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    batch: &SyncWireBatch,
    deadline: Instant,
) -> Result<(), SyncChannelError> {
    let encoded = batch.encode().map_err(SyncChannelError::Wire)?;
    runtime
        .send_application_message(
            connection_id,
            SYNC_APPLICATION_MESSAGE_TYPE,
            &encoded,
            deadline,
        )
        .map_err(SyncChannelError::Network)
}

pub fn receive_sync_batch(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    deadline: Instant,
) -> Result<SyncWireBatch, SyncChannelError> {
    let (message_type, plaintext) = runtime
        .receive_application_message(connection_id, deadline)
        .map_err(SyncChannelError::Network)?;

    if message_type != SYNC_APPLICATION_MESSAGE_TYPE {
        return Err(SyncChannelError::UnexpectedMessageType {
            received: message_type,
        });
    }

    SyncWireBatch::decode(&plaintext).map_err(SyncChannelError::Wire)
}

pub fn send_sync_acknowledgements(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    batch: &SyncAckBatch,
    deadline: Instant,
) -> Result<(), SyncChannelError> {
    let encoded = batch.encode().map_err(SyncChannelError::Wire)?;
    runtime
        .send_application_message(connection_id, SYNC_ACK_MESSAGE_TYPE, &encoded, deadline)
        .map_err(SyncChannelError::Network)
}

pub fn receive_sync_acknowledgements(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    deadline: Instant,
) -> Result<SyncAckBatch, SyncChannelError> {
    let (message_type, plaintext) = runtime
        .receive_application_message(connection_id, deadline)
        .map_err(SyncChannelError::Network)?;
    if message_type != SYNC_ACK_MESSAGE_TYPE {
        return Err(SyncChannelError::UnexpectedMessageType {
            received: message_type,
        });
    }
    SyncAckBatch::decode(&plaintext).map_err(SyncChannelError::Wire)
}
