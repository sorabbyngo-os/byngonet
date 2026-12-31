use std::fmt;
use std::time::Instant;

use prost::Message;

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::{NetworkRuntime, NetworkRuntimeError};
use crate::sync::{NodeId, OperationId, ResourceId, VersionVector};
use crate::sync_reconcile::{
    MAX_RECONCILIATION_OPERATIONS, OperationSummary, PeerSyncSummary, ReconciliationError,
};

pub const SYNC_INVENTORY_MESSAGE_TYPE: u16 = 0x4255;
pub const MAX_SYNC_INVENTORY_BYTES: usize = 1024 * 1024;
const WIRE_VERSION: u32 = 2;

#[derive(Clone, PartialEq, Message)]
struct InventoryFrame {
    #[prost(uint32, tag = "1")]
    version: u32,
    #[prost(message, repeated, tag = "2")]
    operations: Vec<WireOperation>,
}

#[derive(Clone, PartialEq, Message)]
struct WireOperation {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    resource_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    origin: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    versions: Vec<WireVersion>,
    #[prost(bytes = "vec", tag = "5")]
    record_digest: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct WireVersion {
    #[prost(bytes = "vec", tag = "1")]
    node_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    counter: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InventoryWireError {
    OversizedFrame,
    TooManyOperations,
    MalformedProtobuf,
    NonCanonicalEncoding,
    UnsupportedVersion(u32),
    InvalidOperation,
    InvalidSummary(ReconciliationError),
}

impl fmt::Display for InventoryWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sync inventory wire error: {self:?}")
    }
}

impl std::error::Error for InventoryWireError {}

impl PeerSyncSummary {
    pub fn encode_inventory(&self) -> Result<Vec<u8>, InventoryWireError> {
        self.validate()
            .map_err(InventoryWireError::InvalidSummary)?;

        let operations = self
            .operations
            .iter()
            .map(|operation| WireOperation {
                operation_id: operation.operation_id.to_vec(),
                resource_id: operation.resource_id.as_bytes().to_vec(),
                origin: operation.origin.to_vec(),
                record_digest: operation.record_digest.to_vec(),
                versions: operation
                    .version
                    .entries()
                    .iter()
                    .map(|(node, counter)| WireVersion {
                        node_id: node.to_vec(),
                        counter: *counter,
                    })
                    .collect(),
            })
            .collect();

        let encoded = InventoryFrame {
            version: WIRE_VERSION,
            operations,
        }
        .encode_to_vec();

        if encoded.len() > MAX_SYNC_INVENTORY_BYTES {
            return Err(InventoryWireError::OversizedFrame);
        }
        Ok(encoded)
    }

    pub fn decode_inventory(input: &[u8]) -> Result<Self, InventoryWireError> {
        if input.len() > MAX_SYNC_INVENTORY_BYTES {
            return Err(InventoryWireError::OversizedFrame);
        }

        let frame =
            InventoryFrame::decode(input).map_err(|_| InventoryWireError::MalformedProtobuf)?;

        if frame.version != WIRE_VERSION {
            return Err(InventoryWireError::UnsupportedVersion(frame.version));
        }
        if frame.operations.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(InventoryWireError::TooManyOperations);
        }
        if frame.encode_to_vec() != input {
            return Err(InventoryWireError::NonCanonicalEncoding);
        }

        let mut operations = Vec::with_capacity(frame.operations.len());

        for wire in frame.operations {
            let operation_id: OperationId = wire
                .operation_id
                .try_into()
                .map_err(|_| InventoryWireError::InvalidOperation)?;
            let resource_id = ResourceId::new(wire.resource_id)
                .map_err(|_| InventoryWireError::InvalidOperation)?;
            let origin: NodeId = wire
                .origin
                .try_into()
                .map_err(|_| InventoryWireError::InvalidOperation)?;

            if wire.versions.is_empty()
                || wire.versions.len() > crate::sync::MAX_VERSIONS_PER_RESOURCE
            {
                return Err(InventoryWireError::InvalidOperation);
            }

            let mut version = VersionVector::new();
            for entry in wire.versions {
                let node: NodeId = entry
                    .node_id
                    .try_into()
                    .map_err(|_| InventoryWireError::InvalidOperation)?;
                if entry.counter == 0 || version.get(&node) != 0 {
                    return Err(InventoryWireError::InvalidOperation);
                }
                version
                    .set_counter(node, entry.counter)
                    .map_err(|_| InventoryWireError::InvalidOperation)?;
            }

            let record_digest: [u8; 32] = wire
                .record_digest
                .try_into()
                .map_err(|_| InventoryWireError::InvalidOperation)?;

            operations.push(OperationSummary {
                operation_id,
                resource_id,
                origin,
                version,
                record_digest,
            });
        }

        let summary = PeerSyncSummary { operations };
        summary
            .validate()
            .map_err(InventoryWireError::InvalidSummary)?;
        Ok(summary)
    }
}

#[derive(Debug)]
pub enum InventoryChannelError {
    Network(NetworkRuntimeError),
    Wire(InventoryWireError),
    UnexpectedMessageType(u16),
}

impl fmt::Display for InventoryChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sync inventory channel error: {self:?}")
    }
}

impl std::error::Error for InventoryChannelError {}

pub fn send_sync_inventory(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    summary: &PeerSyncSummary,
    deadline: Instant,
) -> Result<(), InventoryChannelError> {
    let encoded = summary
        .encode_inventory()
        .map_err(InventoryChannelError::Wire)?;
    runtime
        .send_application_message(
            connection_id,
            SYNC_INVENTORY_MESSAGE_TYPE,
            &encoded,
            deadline,
        )
        .map_err(InventoryChannelError::Network)
}

pub fn receive_sync_inventory(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    deadline: Instant,
) -> Result<PeerSyncSummary, InventoryChannelError> {
    let (message_type, plaintext) = runtime
        .receive_application_message(connection_id, deadline)
        .map_err(InventoryChannelError::Network)?;

    if message_type != SYNC_INVENTORY_MESSAGE_TYPE {
        return Err(InventoryChannelError::UnexpectedMessageType(message_type));
    }

    PeerSyncSummary::decode_inventory(&plaintext).map_err(InventoryChannelError::Wire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_inventory_round_trips() {
        let summary = PeerSyncSummary { operations: vec![] };
        let encoded = summary.encode_inventory().unwrap();
        assert_eq!(
            PeerSyncSummary::decode_inventory(&encoded).unwrap(),
            summary
        );
    }

    #[test]
    fn rejects_oversized_inventory() {
        let input = vec![0; MAX_SYNC_INVENTORY_BYTES + 1];
        assert_eq!(
            PeerSyncSummary::decode_inventory(&input),
            Err(InventoryWireError::OversizedFrame)
        );
    }
}
