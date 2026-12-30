//! Bounded operation-inventory reconciliation between Byngonet peers.
//!
//! Inventories contain operation metadata, not payloads. The resulting plan
//! identifies which operations must be sent or requested.

use std::collections::BTreeSet;

use crate::sync::{
    MAX_RESOURCE_ID_BYTES, NodeId, OperationId, ResourceId, SyncEngine, VersionVector,
};

pub const MAX_RECONCILIATION_OPERATIONS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSummary {
    pub operation_id: OperationId,
    pub resource_id: ResourceId,
    pub origin: NodeId,
    pub version: VersionVector,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconciliationPlan {
    /// Local operations absent from the peer inventory.
    pub operations_to_send: Vec<OperationId>,
    /// Peer operations absent from the local inventory.
    pub operations_to_request: Vec<OperationId>,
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

        let local_ids: BTreeSet<_> = local
            .operations
            .iter()
            .map(|operation| operation.operation_id)
            .collect();

        let remote_ids: BTreeSet<_> = remote
            .operations
            .iter()
            .map(|operation| operation.operation_id)
            .collect();

        Ok(ReconciliationPlan {
            operations_to_send: local_ids.difference(&remote_ids).copied().collect(),
            operations_to_request: remote_ids.difference(&local_ids).copied().collect(),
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
    }

    #[test]
    fn identical_inventories_produce_empty_plan() {
        let local = engine(vec![record(1, 1, b"alpha")]);
        let summary = PeerSyncSummary::from_engine(&local).unwrap();

        let plan = PeerSyncSummary::reconcile(&summary, &summary).unwrap();

        assert!(plan.operations_to_send.is_empty());
        assert!(plan.operations_to_request.is_empty());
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
                };
                MAX_RECONCILIATION_OPERATIONS + 1
            ],
        };

        assert_eq!(
            summary.validate(),
            Err(ReconciliationError::SummaryTooLarge)
        );
    }
}
