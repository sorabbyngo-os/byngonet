//! Durable synchronization delivery coordination.

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::NetworkRuntime;
use crate::sync::OperationId;
use crate::sync_delivery::{DeliveryState, RetryPolicy};
use crate::sync_exchange::{
    SyncExchangeChannelError, export_requested, receive_operations,
    receive_sync_acknowledgements_for,
};
use crate::sync_journal::{JournalError, SyncJournal};
use crate::sync_wire::{
    SyncAckBatch, SyncAckOutcome, SyncAcknowledgement, SyncWireBatch, receive_sync_batch,
    send_sync_acknowledgements, send_sync_batch,
};
use std::time::Instant;

#[derive(Debug)]
pub enum SyncCoordinatorError {
    Journal(JournalError),
    InvalidState(OperationId),
    Channel(SyncExchangeChannelError),
    Inventory(crate::sync_exchange::SyncInventoryExchangeError),
}

impl From<SyncExchangeChannelError> for SyncCoordinatorError {
    fn from(error: SyncExchangeChannelError) -> Self {
        Self::Channel(error)
    }
}

impl From<JournalError> for SyncCoordinatorError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

pub struct SyncDeliveryCoordinator {
    retry_policy: RetryPolicy,
}

impl SyncDeliveryCoordinator {
    pub fn new(retry_policy: RetryPolicy) -> Self {
        Self { retry_policy }
    }

    pub fn prepare(
        &self,
        journal: &mut SyncJournal,
        now_ms: u64,
    ) -> Result<Vec<OperationId>, SyncCoordinatorError> {
        journal.expire_deliveries(self.retry_policy, now_ms)?;

        let records: Vec<_> = journal
            .delivery_records()
            .into_iter()
            .filter(|record| record.peer_node_id.is_none())
            .map(|record| (record.operation_id, record.state, record.next_attempt_at_ms))
            .collect();

        let mut ready = Vec::new();

        for (id, state, next_attempt) in records {
            if matches!(state, DeliveryState::Created) {
                journal.transition_delivery(id, DeliveryState::Queued)?;
                ready.push(id);
            } else if state == DeliveryState::Queued
                && next_attempt.is_none_or(|deadline| now_ms >= deadline)
            {
                ready.push(id);
            }
        }

        Ok(ready)
    }

    pub fn mark_transmitted(
        &self,
        journal: &mut SyncJournal,
        operation_ids: &[OperationId],
    ) -> Result<(), SyncCoordinatorError> {
        for id in operation_ids {
            journal.record_transmission(*id)?;
        }
        Ok(())
    }

    pub fn transmit_ready_to_peer(
        &self,
        runtime: &mut NetworkRuntime<'_>,
        connection_id: ConnectionId,
        journal: &mut SyncJournal,
        peer: [u8; 32],
        operation_ids: &[OperationId],
        deadline: Instant,
    ) -> Result<(), SyncCoordinatorError> {
        let records =
            export_requested(journal, operation_ids).map_err(SyncExchangeChannelError::Exchange)?;
        for id in operation_ids {
            journal.record_peer_transmission(peer, *id)?;
        }
        send_sync_batch(runtime, connection_id, &SyncWireBatch { records }, deadline).map_err(
            |error| SyncCoordinatorError::Channel(SyncExchangeChannelError::Channel(error)),
        )?;
        Ok(())
    }

    pub fn transmit_ready(
        &self,
        runtime: &mut NetworkRuntime<'_>,
        connection_id: ConnectionId,
        journal: &mut SyncJournal,
        operation_ids: &[OperationId],
        deadline: Instant,
    ) -> Result<(), SyncCoordinatorError> {
        let records =
            export_requested(journal, operation_ids).map_err(SyncExchangeChannelError::Exchange)?;
        let batch = SyncWireBatch { records };

        self.mark_transmitted(journal, operation_ids)?;
        if let Err(error) = send_sync_batch(runtime, connection_id, &batch, deadline) {
            return Err(SyncCoordinatorError::Channel(
                SyncExchangeChannelError::Channel(error),
            ));
        }
        Ok(())
    }

    pub fn receive_acknowledgements(
        &self,
        runtime: &mut NetworkRuntime<'_>,
        connection_id: ConnectionId,
        journal: &mut SyncJournal,
        transmitted: &[OperationId],
        deadline: Instant,
    ) -> Result<(), SyncCoordinatorError> {
        let peer = runtime
            .peer_node_id(connection_id)
            .ok_or(SyncCoordinatorError::InvalidState([0; 16]))?;
        receive_sync_acknowledgements_for(
            runtime,
            connection_id,
            journal,
            *peer.as_bytes(),
            transmitted,
            deadline,
        )
        .map_err(SyncCoordinatorError::Channel)
    }

    pub fn retry_failed_for_peer(
        &self,
        journal: &mut SyncJournal,
        peer: [u8; 32],
        operation_ids: &[OperationId],
        now_ms: u64,
    ) -> Result<(), SyncCoordinatorError> {
        for id in operation_ids {
            journal.schedule_peer_retry(peer, *id, self.retry_policy, now_ms)?;
        }
        Ok(())
    }

    pub fn retry_failed(
        &self,
        journal: &mut SyncJournal,
        operation_ids: &[OperationId],
        now_ms: u64,
    ) -> Result<(), SyncCoordinatorError> {
        for id in operation_ids {
            journal.schedule_retry(*id, self.retry_policy, now_ms)?;
        }
        Ok(())
    }
}

impl Default for SyncDeliveryCoordinator {
    fn default() -> Self {
        Self::new(RetryPolicy::default())
    }
}

/// Executes a symmetric, inventory-driven synchronization round.
pub fn synchronize_peer(
    runtime: &mut NetworkRuntime<'_>,
    connection_id: ConnectionId,
    journal: &mut SyncJournal,
    engine: &mut crate::sync::SyncEngine,
    coordinator: &SyncDeliveryCoordinator,
    now_ms: u64,
    deadline: Instant,
) -> Result<(), SyncCoordinatorError> {
    let plan =
        crate::sync_exchange::exchange_sync_inventory(runtime, connection_id, engine, deadline)
            .map_err(SyncCoordinatorError::Inventory)?;

    let peer = runtime
        .peer_node_id(connection_id)
        .ok_or(SyncCoordinatorError::InvalidState([0; 16]))?;
    let peer = *peer.as_bytes();

    journal.expire_deliveries(coordinator.retry_policy, now_ms)?;

    // A matching authenticated inventory proves durable receipt when an ACK
    // was lost after the peer applied the operation.
    for id in &plan.operations_already_present {
        if let Some(record) = journal.peer_delivery(peer, id) {
            match record.state {
                DeliveryState::Queued | DeliveryState::Transmitted => {
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Received)?;
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Accepted)?;
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Completed)?;
                }
                DeliveryState::Received => {
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Accepted)?;
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Completed)?;
                }
                DeliveryState::Accepted => {
                    journal.transition_peer_delivery(peer, *id, DeliveryState::Completed)?;
                }
                _ => {}
            }
        }
    }

    for id in &plan.operations_to_send {
        journal.ensure_peer_delivery(peer, *id, now_ms)?;
        if journal
            .peer_delivery(peer, id)
            .is_some_and(|record| record.state == DeliveryState::Created)
        {
            journal.transition_peer_delivery(peer, *id, DeliveryState::Queued)?;
        }
    }
    let ready: std::collections::BTreeSet<_> = journal
        .delivery_records()
        .into_iter()
        .filter(|record| record.peer_node_id == Some(peer))
        .filter(|record| {
            matches!(record.state, DeliveryState::Created | DeliveryState::Queued)
                && record.next_attempt_at_ms.is_none_or(|time| now_ms >= time)
        })
        .map(|record| record.operation_id)
        .collect();
    let mut outgoing: Vec<_> = plan
        .operations_to_send
        .into_iter()
        .filter(|id| ready.contains(id))
        .collect();
    outgoing.sort_unstable();
    outgoing.dedup();

    let incoming = plan.operations_to_request;

    // Both peers send before either waits to receive.
    if !outgoing.is_empty() {
        coordinator.transmit_ready_to_peer(
            runtime,
            connection_id,
            journal,
            peer,
            &outgoing,
            deadline,
        )?;
    }

    let mut acknowledgements = Vec::new();
    if !incoming.is_empty() {
        let batch = receive_sync_batch(runtime, connection_id, deadline)
            .map_err(SyncExchangeChannelError::Channel)?;
        let received: std::collections::BTreeSet<_> = batch
            .records
            .iter()
            .map(|record| record.operation_id)
            .collect();
        let expected: std::collections::BTreeSet<_> = incoming.iter().copied().collect();

        if received != expected || received.len() != batch.records.len() {
            return Err(SyncCoordinatorError::Channel(
                SyncExchangeChannelError::Exchange(
                    crate::sync_exchange::ExchangeError::UnknownOperation(
                        batch
                            .records
                            .first()
                            .map_or([0; 16], |record| record.operation_id),
                    ),
                ),
            ));
        }

        let outcomes = receive_operations(journal, engine, batch.records).map_err(|error| {
            SyncCoordinatorError::Channel(SyncExchangeChannelError::Exchange(error))
        })?;

        acknowledgements = incoming
            .iter()
            .zip(outcomes)
            .map(|(id, _)| SyncAcknowledgement {
                operation_id: *id,
                outcome: SyncAckOutcome::Accepted,
            })
            .collect();
    }

    // Both peers send ACKs before either waits for ACKs.
    if !acknowledgements.is_empty() {
        send_sync_acknowledgements(
            runtime,
            connection_id,
            &SyncAckBatch { acknowledgements },
            deadline,
        )
        .map_err(|error| SyncCoordinatorError::Channel(SyncExchangeChannelError::Channel(error)))?;
    }

    if !outgoing.is_empty() {
        coordinator.receive_acknowledgements(
            runtime,
            connection_id,
            journal,
            &outgoing,
            deadline,
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{ResourceId, SyncRecord, SyncRecordKind, VersionVector};

    fn journal(name: &str) -> (SyncJournal, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "byngonet-sync-coordinator-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        (SyncJournal::open(&path).unwrap(), path)
    }

    fn record() -> SyncRecord {
        let node = [7; 32];
        let mut version = VersionVector::new();
        version.increment(node).unwrap();
        SyncRecord {
            operation_id: [9; 16],
            resource_id: ResourceId::new(b"coordinator-test".to_vec()).unwrap(),
            origin: node,
            version,
            kind: SyncRecordKind::Update,
            payload: Some(b"test".to_vec()),
        }
    }

    fn policy() -> RetryPolicy {
        RetryPolicy {
            max_attempts: 3,
            initial_delay_ms: 100,
            max_delay_ms: 400,
            max_age_ms: 1_000,
        }
    }

    #[test]
    fn received_operations_never_enter_outbound_delivery_queue() {
        let (mut journal, path) = journal("received-operation");
        journal.append_received_operation(record()).unwrap();
        let coordinator = SyncDeliveryCoordinator::new(policy());

        assert!(journal.delivery_records().is_empty());
        assert!(coordinator.prepare(&mut journal, 100).unwrap().is_empty());
        assert!(journal.delivery_records().is_empty());

        drop(journal);
        let recovered = SyncJournal::open(&path).unwrap();
        assert!(recovered.delivery_records().is_empty());
        drop(recovered);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn prepare_ignores_peer_scoped_deliveries() {
        let (mut journal, path) = journal("peer-only-prepare");
        let operation = record();
        let id = operation.operation_id;
        let peer = [6; 32];
        journal.append_received_operation(operation).unwrap();
        journal.ensure_peer_delivery(peer, id, 100).unwrap();

        let coordinator = SyncDeliveryCoordinator::new(policy());
        assert!(coordinator.prepare(&mut journal, 100).unwrap().is_empty());
        assert_eq!(
            journal.peer_delivery(peer, &id).unwrap().state,
            DeliveryState::Created
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn prepare_queues_created_operations_once() {
        let (mut journal, path) = journal("prepare");
        journal.append_operation_at(record(), 100).unwrap();
        let coordinator = SyncDeliveryCoordinator::new(policy());

        assert_eq!(
            coordinator.prepare(&mut journal, 100).unwrap(),
            vec![[9; 16]]
        );
        assert_eq!(
            journal.delivery(&[9; 16]).unwrap().state,
            DeliveryState::Queued
        );
        assert_eq!(
            coordinator.prepare(&mut journal, 100).unwrap(),
            vec![[9; 16]]
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn recovers_queued_retry_and_deadline_after_restart() {
        let (journal, path) = journal("retry-recovery");
        let coordinator = SyncDeliveryCoordinator::new(policy());
        let mut journal = journal;
        journal.append_operation_at(record(), 100).unwrap();
        coordinator.prepare(&mut journal, 100).unwrap();
        coordinator
            .mark_transmitted(&mut journal, &[[9; 16]])
            .unwrap();
        coordinator
            .retry_failed(&mut journal, &[[9; 16]], 200)
            .unwrap();
        drop(journal);

        let mut recovered = SyncJournal::open(&path).unwrap();
        assert_eq!(
            recovered.delivery(&[9; 16]).unwrap().state,
            DeliveryState::Queued
        );
        assert_eq!(recovered.delivery(&[9; 16]).unwrap().attempts, 1);
        assert_eq!(
            recovered.delivery(&[9; 16]).unwrap().next_attempt_at_ms,
            Some(300)
        );
        assert!(coordinator.prepare(&mut recovered, 299).unwrap().is_empty());
        assert_eq!(
            coordinator.prepare(&mut recovered, 300).unwrap(),
            vec![[9; 16]]
        );

        drop(recovered);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn retry_waits_until_scheduled_deadline() {
        let (mut journal, path) = journal("retry-deadline");
        journal.append_operation_at(record(), 100).unwrap();
        let coordinator = SyncDeliveryCoordinator::new(policy());

        coordinator.prepare(&mut journal, 100).unwrap();
        coordinator
            .mark_transmitted(&mut journal, &[[9; 16]])
            .unwrap();
        coordinator
            .retry_failed(&mut journal, &[[9; 16]], 200)
            .unwrap();

        assert!(coordinator.prepare(&mut journal, 299).unwrap().is_empty());
        assert_eq!(
            coordinator.prepare(&mut journal, 300).unwrap(),
            vec![[9; 16]]
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn prepare_expires_operations_at_maximum_age() {
        let (mut journal, path) = journal("expiry");
        journal.append_operation_at(record(), 100).unwrap();
        let coordinator = SyncDeliveryCoordinator::new(policy());

        assert!(coordinator.prepare(&mut journal, 1_100).unwrap().is_empty());
        assert_eq!(
            journal.delivery(&[9; 16]).unwrap().state,
            DeliveryState::Expired
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
}
