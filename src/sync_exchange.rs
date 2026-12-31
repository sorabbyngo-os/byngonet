//! Bounded, journal-backed synchronization operation exchange.

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::NetworkRuntime;
use crate::sync::{OperationId, SyncApplyOutcome, SyncEngine, SyncError, SyncRecord};
use crate::sync_journal::{JournalError, SyncJournal};
use crate::sync_reconcile::MAX_RECONCILIATION_OPERATIONS;
use crate::sync_wire::{
    SyncAckBatch, SyncAckOutcome, SyncAcknowledgement, SyncChannelError, SyncWireBatch,
    receive_sync_acknowledgements, receive_sync_batch, send_sync_acknowledgements, send_sync_batch,
};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    BatchTooLarge,
    InvalidAcknowledgementSet,
    UnknownOperation(OperationId),
    Journal(JournalError),
    Sync(SyncError),
}

impl From<JournalError> for ExchangeError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

impl From<SyncError> for ExchangeError {
    fn from(error: SyncError) -> Self {
        Self::Sync(error)
    }
}

/// Retrieves the exact durable operations requested by a reconciliation plan.
pub fn export_requested(
    journal: &SyncJournal,
    requested: &[OperationId],
) -> Result<Vec<SyncRecord>, ExchangeError> {
    if requested.len() > MAX_RECONCILIATION_OPERATIONS {
        return Err(ExchangeError::BatchTooLarge);
    }

    let mut records = Vec::with_capacity(requested.len());

    for id in requested {
        let record = journal
            .operation(id)
            .ok_or(ExchangeError::UnknownOperation(*id))?;
        records.push(record.clone());
    }

    Ok(records)
}

/// Validates, durably appends, and applies received operations.
///
/// Each operation is applied to a cloned engine first. The journal append
/// must succeed before the updated engine state becomes visible.
pub fn receive_operations(
    journal: &mut SyncJournal,
    engine: &mut SyncEngine,
    incoming: Vec<SyncRecord>,
) -> Result<Vec<SyncApplyOutcome>, ExchangeError> {
    if incoming.len() > MAX_RECONCILIATION_OPERATIONS {
        return Err(ExchangeError::BatchTooLarge);
    }

    let mut outcomes = Vec::with_capacity(incoming.len());

    for record in incoming {
        let mut candidate = engine.clone();
        let outcome = candidate.apply(record.clone())?;

        journal.append_received_operation(record)?;
        *engine = candidate;
        outcomes.push(outcome);
    }

    Ok(outcomes)
}

#[derive(Debug)]
pub enum SyncExchangeChannelError {
    Exchange(ExchangeError),
    Channel(SyncChannelError),
}

impl From<JournalError> for SyncExchangeChannelError {
    fn from(error: JournalError) -> Self {
        Self::Exchange(ExchangeError::Journal(error))
    }
}

impl From<ExchangeError> for SyncExchangeChannelError {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}

impl From<SyncChannelError> for SyncExchangeChannelError {
    fn from(error: SyncChannelError) -> Self {
        Self::Channel(error)
    }
}

/// Sends the exact operations requested by reconciliation.
pub fn send_requested_operations(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    journal: &SyncJournal,
    requested: &[OperationId],
    deadline: Instant,
) -> Result<(), SyncExchangeChannelError> {
    let records = export_requested(journal, requested)?;
    let batch = SyncWireBatch { records };
    send_sync_batch(runtime, connection_id, &batch, deadline)?;
    Ok(())
}

/// Receives a wire batch and durably applies its operations.
pub fn receive_sync_operations(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    journal: &mut SyncJournal,
    engine: &mut SyncEngine,
    deadline: Instant,
) -> Result<Vec<SyncApplyOutcome>, SyncExchangeChannelError> {
    let batch = receive_sync_batch(runtime, connection_id, deadline)?;
    Ok(receive_operations(journal, engine, batch.records)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{ResourceId, SyncRecordKind, VersionVector};
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "byngonet-sync-exchange-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn record(id: u8, node_value: u8, resource: &[u8]) -> SyncRecord {
        let node = [node_value; 32];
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

    #[test]
    fn exports_requested_durable_operations() {
        let path = temp_path("export");
        let mut journal = SyncJournal::open(&path).unwrap();
        let first = record(1, 1, b"alpha");
        let second = record(2, 2, b"beta");
        journal.append_operation(first.clone()).unwrap();
        journal.append_operation(second.clone()).unwrap();

        let exported = export_requested(&journal, &[second.operation_id]).unwrap();

        assert_eq!(exported, vec![second]);
        assert_ne!(exported, vec![first]);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn received_operations_are_durable_and_applied() {
        let path = temp_path("receive");
        let mut journal = SyncJournal::open(&path).unwrap();
        let mut engine = SyncEngine::new();
        let incoming = record(3, 3, b"remote");

        let outcomes =
            receive_operations(&mut journal, &mut engine, vec![incoming.clone()]).unwrap();

        assert_eq!(outcomes, vec![SyncApplyOutcome::Applied]);
        assert_eq!(engine.tracked_operations(), 1);
        assert_eq!(journal.operation(&incoming.operation_id), Some(&incoming));

        drop(journal);
        let reopened = SyncJournal::open(&path).unwrap();
        let recovered = reopened.recover_engine().unwrap();
        assert_eq!(recovered.tracked_operations(), 1);

        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn repeated_received_operation_is_idempotent() {
        let path = temp_path("duplicate");
        let mut journal = SyncJournal::open(&path).unwrap();
        let mut engine = SyncEngine::new();
        let incoming = record(4, 4, b"remote");

        receive_operations(&mut journal, &mut engine, vec![incoming.clone()]).unwrap();

        let outcomes = receive_operations(&mut journal, &mut engine, vec![incoming]).unwrap();

        assert_eq!(outcomes, vec![SyncApplyOutcome::Duplicate]);
        assert_eq!(journal.operation_count(), 1);
        assert_eq!(engine.tracked_operations(), 1);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_operation_id_collision_without_mutating_state() {
        let path = temp_path("collision");
        let mut journal = SyncJournal::open(&path).unwrap();
        let mut engine = SyncEngine::new();
        let original = record(5, 5, b"original");
        receive_operations(&mut journal, &mut engine, vec![original.clone()]).unwrap();

        let collision = record(5, 6, b"different");
        let result = receive_operations(&mut journal, &mut engine, vec![collision]);

        assert_eq!(
            result,
            Err(ExchangeError::Sync(SyncError::OperationIdCollision))
        );
        assert_eq!(engine.tracked_operations(), 1);
        assert_eq!(journal.operation_count(), 1);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_oversized_exchange_batch() {
        let path = temp_path("limit");
        let mut journal = SyncJournal::open(&path).unwrap();
        let mut engine = SyncEngine::new();

        let result = receive_operations(
            &mut journal,
            &mut engine,
            vec![record(6, 6, b"remote"); MAX_RECONCILIATION_OPERATIONS + 1],
        );

        assert_eq!(result, Err(ExchangeError::BatchTooLarge));
        assert_eq!(journal.operation_count(), 0);
        assert_eq!(engine.tracked_operations(), 0);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn rejected_delivery_is_terminal_and_remains_unacknowledged() {
        use crate::sync_delivery::DeliveryState;

        let path = temp_path("rejected");
        {
            let mut journal = SyncJournal::open(&path).unwrap();
            let operation = record(8, 8, b"rejected");
            let id = operation.operation_id;
            journal.append_operation(operation).unwrap();
            journal
                .transition_delivery(id, DeliveryState::Queued)
                .unwrap();
            journal.record_transmission(id).unwrap();
            journal
                .transition_delivery(id, DeliveryState::Received)
                .unwrap();
            journal
                .transition_delivery(id, DeliveryState::Rejected)
                .unwrap();
            assert_eq!(journal.pending_count(), 1);
            assert_eq!(
                journal.schedule_retry(id, Default::default(), 100),
                Err(JournalError::Delivery(
                    crate::sync_delivery::DeliveryError::RetryNotAllowed
                ))
            );
        }
        let journal = SyncJournal::open(&path).unwrap();
        assert_eq!(
            journal.delivery(&[8; 16]).unwrap().state,
            DeliveryState::Rejected
        );
        assert_eq!(journal.pending_count(), 1);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
}

/// Receives operations, durably applies them, then acknowledges acceptance.
pub fn receive_sync_operations_and_acknowledge(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    journal: &mut SyncJournal,
    engine: &mut SyncEngine,
    deadline: Instant,
) -> Result<Vec<SyncApplyOutcome>, SyncExchangeChannelError> {
    let batch = receive_sync_batch(runtime, connection_id, deadline)?;
    let operation_ids: Vec<_> = batch
        .records
        .iter()
        .map(|record| record.operation_id)
        .collect();

    let outcomes = receive_operations(journal, engine, batch.records)?;

    let acknowledgements = operation_ids
        .into_iter()
        .map(|operation_id| SyncAcknowledgement {
            operation_id,
            outcome: SyncAckOutcome::Accepted,
        })
        .collect();

    send_sync_acknowledgements(
        runtime,
        connection_id,
        &SyncAckBatch { acknowledgements },
        deadline,
    )?;

    Ok(outcomes)
}

/// Applies ACKs only to operations explicitly included in the transmitted set.
pub fn receive_sync_acknowledgements_for(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    journal: &mut SyncJournal,
    peer: [u8; 32],
    transmitted: &[OperationId],
    deadline: Instant,
) -> Result<(), SyncExchangeChannelError> {
    use crate::sync_delivery::DeliveryState;

    let batch = receive_sync_acknowledgements(runtime, connection_id, deadline)?;
    let expected: std::collections::BTreeSet<_> = transmitted.iter().copied().collect();

    let received: std::collections::BTreeSet<_> = batch
        .acknowledgements
        .iter()
        .map(|ack| ack.operation_id)
        .collect();

    if received != expected
        || received.len() != batch.acknowledgements.len()
        || expected.len() != transmitted.len()
    {
        return Err(ExchangeError::InvalidAcknowledgementSet.into());
    }

    for ack in &batch.acknowledgements {
        if journal
            .peer_delivery(peer, &ack.operation_id)
            .map(|d| d.state)
            != Some(DeliveryState::Transmitted)
        {
            return Err(ExchangeError::UnknownOperation(ack.operation_id).into());
        }
    }

    for ack in batch.acknowledgements {
        journal.transition_peer_delivery(peer, ack.operation_id, DeliveryState::Received)?;
        match ack.outcome {
            SyncAckOutcome::Accepted => {
                journal.transition_peer_delivery(
                    peer,
                    ack.operation_id,
                    DeliveryState::Accepted,
                )?;
                journal.transition_peer_delivery(
                    peer,
                    ack.operation_id,
                    DeliveryState::Completed,
                )?;
            }
            SyncAckOutcome::Rejected => {
                journal.transition_peer_delivery(
                    peer,
                    ack.operation_id,
                    DeliveryState::Rejected,
                )?;
            }
        }
    }

    Ok(())
}

#[derive(Debug)]
pub enum SyncInventoryExchangeError {
    Channel(crate::sync_inventory_wire::InventoryChannelError),
    Reconciliation(crate::sync_reconcile::ReconciliationError),
}

impl std::fmt::Display for SyncInventoryExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sync inventory exchange failed: {self:?}")
    }
}

impl std::error::Error for SyncInventoryExchangeError {}

pub fn exchange_sync_inventory(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    engine: &SyncEngine,
    deadline: Instant,
) -> Result<crate::sync_reconcile::ReconciliationPlan, SyncInventoryExchangeError> {
    let local = crate::sync_reconcile::PeerSyncSummary::from_engine(engine)
        .map_err(SyncInventoryExchangeError::Reconciliation)?;

    crate::sync_inventory_wire::send_sync_inventory(runtime, connection_id, &local, deadline)
        .map_err(SyncInventoryExchangeError::Channel)?;

    let remote =
        crate::sync_inventory_wire::receive_sync_inventory(runtime, connection_id, deadline)
            .map_err(SyncInventoryExchangeError::Channel)?;

    crate::sync_reconcile::PeerSyncSummary::reconcile(&local, &remote)
        .map_err(SyncInventoryExchangeError::Reconciliation)
}
