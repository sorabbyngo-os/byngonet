//! Bounded operation-inventory reconciliation between Byngonet peers.
//!
//! Inventories contain operation metadata, not payloads. The resulting plan
//! identifies which operations must be sent or requested.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::sync::{
    MAX_RESOURCE_ID_BYTES, NodeId, OperationId, ResourceId, SyncEngine, SyncRecord, VersionVector,
};

pub const MAX_RECONCILIATION_OPERATIONS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSummary {
    pub operation_id: OperationId,
    pub resource_id: ResourceId,
    pub origin: NodeId,
    pub version: VersionVector,
    pub record_digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSyncSummary {
    pub operations: Vec<OperationSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconciliationError {
    SummaryTooLarge,
    InvalidResourceId,
    InvalidVersion,
    DuplicateOperationId,
    OperationIdCollision,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconciliationPlan {
    /// Local operations absent from the peer inventory.
    pub operations_to_send: Vec<OperationId>,
    /// Peer operations absent from the local inventory.
    pub operations_to_request: Vec<OperationId>,
    /// Identical operations already present in both inventories.
    pub operations_already_present: Vec<OperationId>,
}

fn digest_record(record: &SyncRecord) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"byngonet-sync-record-v1");
    hash.update(record.operation_id);
    hash.update((record.resource_id.as_bytes().len() as u64).to_be_bytes());
    hash.update(record.resource_id.as_bytes());
    hash.update(record.origin);
    for (node, counter) in record.version.entries() {
        hash.update(node);
        hash.update(counter.to_be_bytes());
    }
    hash.update([match record.kind {
        crate::sync::SyncRecordKind::Update => 1,
        crate::sync::SyncRecordKind::Tombstone => 2,
    }]);
    match &record.payload {
        Some(payload) => {
            hash.update([1]);
            hash.update((payload.len() as u64).to_be_bytes());
            hash.update(payload);
        }
        None => hash.update([0]),
    }
    hash.finalize().into()
}

impl PeerSyncSummary {
    pub fn from_engine(engine: &SyncEngine) -> Result<Self, ReconciliationError> {
        if engine.tracked_operations() > MAX_RECONCILIATION_OPERATIONS {
            return Err(ReconciliationError::SummaryTooLarge);
        }

        let operations = engine
            .operation_records()
            .map(|record| OperationSummary {
                operation_id: record.operation_id,
                resource_id: record.resource_id.clone(),
                origin: record.origin,
                version: record.version.clone(),
                record_digest: digest_record(record),
            })
            .collect();

        Ok(Self { operations })
    }

    pub fn validate(&self) -> Result<(), ReconciliationError> {
        if self.operations.len() > MAX_RECONCILIATION_OPERATIONS {
            return Err(ReconciliationError::SummaryTooLarge);
        }

        let mut seen = BTreeSet::new();

        for operation in &self.operations {
            if operation.resource_id.as_bytes().is_empty()
                || operation.resource_id.as_bytes().len() > MAX_RESOURCE_ID_BYTES
            {
                return Err(ReconciliationError::InvalidResourceId);
            }

            if operation.version.is_empty() || operation.version.get(&operation.origin) == 0 {
                return Err(ReconciliationError::InvalidVersion);
            }

            if !seen.insert(operation.operation_id) {
                return Err(ReconciliationError::DuplicateOperationId);
            }
        }

        Ok(())
    }

    pub fn reconcile(
        local: &Self,
        remote: &Self,
    ) -> Result<ReconciliationPlan, ReconciliationError> {
        local.validate()?;
        remote.validate()?;

        let local_map: std::collections::BTreeMap<_, _> = local
            .operations
            .iter()
            .map(|operation| (operation.operation_id, operation))
            .collect();
        let remote_map: std::collections::BTreeMap<_, _> = remote
            .operations
            .iter()
            .map(|operation| (operation.operation_id, operation))
            .collect();

        for (id, local_operation) in &local_map {
            if let Some(remote_operation) = remote_map.get(id) {
                if *local_operation != *remote_operation {
                    return Err(ReconciliationError::OperationIdCollision);
                }
            }
        }

        let local_ids: BTreeSet<_> = local_map.keys().copied().collect();
        let remote_ids: BTreeSet<_> = remote_map.keys().copied().collect();

        Ok(ReconciliationPlan {
            operations_to_send: local_ids.difference(&remote_ids).copied().collect(),
            operations_to_request: remote_ids.difference(&local_ids).copied().collect(),
            operations_already_present: local_ids.intersection(&remote_ids).copied().collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{SyncRecord, SyncRecordKind};

    fn record(id: u8, origin: u8, resource: &[u8]) -> SyncRecord {
        let node = [origin; 32];
        let mut version = VersionVector::new();
        version.increment(node).unwrap();

        SyncRecord {
            operation_id: [id; 16],
            resource_id: ResourceId::new(resource.to_vec()).unwrap(),
            origin: node,
            version,
            kind: SyncRecordKind::Update,
            payload: Some(vec![id]),
        }
    }

    fn engine(records: Vec<SyncRecord>) -> SyncEngine {
        let mut engine = SyncEngine::new();
        for record in records {
            engine.apply(record).unwrap();
        }
        engine
    }

    #[test]
    fn detects_operations_to_send_and_request() {
        let local = engine(vec![record(1, 1, b"alpha"), record(2, 1, b"beta")]);
        let remote = engine(vec![record(2, 1, b"beta"), record(3, 2, b"gamma")]);

        let local_summary = PeerSyncSummary::from_engine(&local).unwrap();
        let remote_summary = PeerSyncSummary::from_engine(&remote).unwrap();

        let plan = PeerSyncSummary::reconcile(&local_summary, &remote_summary).unwrap();

        assert_eq!(plan.operations_to_send, vec![[1; 16]]);
        assert_eq!(plan.operations_to_request, vec![[3; 16]]);
        assert_eq!(plan.operations_already_present, vec![[2; 16]]);
    }

    #[test]
    fn identical_inventories_produce_empty_plan() {
        let local = engine(vec![record(1, 1, b"alpha")]);
        let summary = PeerSyncSummary::from_engine(&local).unwrap();

        let plan = PeerSyncSummary::reconcile(&summary, &summary).unwrap();

        assert!(plan.operations_to_send.is_empty());
        assert!(plan.operations_to_request.is_empty());
        assert_eq!(plan.operations_already_present, vec![[1; 16]]);
    }

    #[test]
    fn rejects_duplicate_remote_operation_ids() {
        let summary = PeerSyncSummary {
            operations: vec![
                PeerSyncSummary::from_engine(&engine(vec![record(1, 1, b"alpha")]))
                    .unwrap()
                    .operations[0]
                    .clone(),
                PeerSyncSummary::from_engine(&engine(vec![record(1, 1, b"alpha")]))
                    .unwrap()
                    .operations[0]
                    .clone(),
            ],
        };

        assert_eq!(
            summary.validate(),
            Err(ReconciliationError::DuplicateOperationId)
        );
    }

    #[test]
    fn rejects_inventory_over_limit() {
        let summary = PeerSyncSummary {
            operations: vec![
                OperationSummary {
                    operation_id: [1; 16],
                    resource_id: ResourceId::new(b"resource".to_vec()).unwrap(),
                    origin: [1; 32],
                    version: {
                        let mut version = VersionVector::new();
                        version.increment([1; 32]).unwrap();
                        version
                    },
                    record_digest: [0; 32],
                };
                MAX_RECONCILIATION_OPERATIONS + 1
            ],
        };

        assert_eq!(
            summary.validate(),
            Err(ReconciliationError::SummaryTooLarge)
        );
    }

    #[test]
    fn rejects_same_operation_id_with_different_record_content() {
        let base = PeerSyncSummary::from_engine(&engine(vec![record(1, 1, b"alpha")])).unwrap();

        let mut changed_payload = record(1, 1, b"alpha");
        changed_payload.payload = Some(b"different".to_vec());

        let payload_summary = PeerSyncSummary::from_engine(&engine(vec![changed_payload])).unwrap();

        assert_eq!(
            PeerSyncSummary::reconcile(&base, &payload_summary),
            Err(ReconciliationError::OperationIdCollision)
        );

        let mut changed_kind = record(1, 1, b"alpha");
        changed_kind.kind = SyncRecordKind::Tombstone;
        changed_kind.payload = None;

        let kind_summary = PeerSyncSummary::from_engine(&engine(vec![changed_kind])).unwrap();

        assert_eq!(
            PeerSyncSummary::reconcile(&base, &kind_summary),
            Err(ReconciliationError::OperationIdCollision)
        );
    }
}
