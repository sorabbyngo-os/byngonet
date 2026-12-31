//! Durable synchronization delivery coordination.

use crate::dsoftbus::connector_v2::ConnectionId;
use crate::network_runtime::NetworkRuntime;
use crate::sync::OperationId;
use crate::sync_delivery::{DeliveryState, RetryPolicy};
use crate::sync_exchange::{
    SyncExchangeChannelError, export_requested, receive_sync_acknowledgements_for,
};
use crate::sync_journal::{JournalError, SyncJournal};
use crate::sync_wire::{SyncWireBatch, send_sync_batch};
use std::time::Instant;

#[derive(Debug)]
pub enum SyncCoordinatorError {
    Journal(JournalError),
    InvalidState(OperationId),
    Channel(SyncExchangeChannelError),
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
        receive_sync_acknowledgements_for(runtime, connection_id, journal, transmitted, deadline)
            .map_err(SyncCoordinatorError::Channel)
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
