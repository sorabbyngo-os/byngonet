//! Durable append-only journal for synchronization operations.
//!
//! A successful append is synced to disk before it is reported as durable.
//! Transport receipt is not equivalent to application acknowledgement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use prost::Message;

use crate::sync::{
    MAX_SYNC_PAYLOAD_BYTES, OperationId, ResourceId, SyncError, SyncRecord, SyncRecordKind,
    VersionVector,
};
use crate::sync_delivery::{DeliveryError, DeliveryRecord, DeliveryState, RetryPolicy};

const JOURNAL_SCHEMA_VERSION: u32 = 1;
const MAX_FRAME_BYTES: usize = MAX_SYNC_PAYLOAD_BYTES + 16 * 1024;

#[derive(Clone, PartialEq, Message)]
struct JournalFrame {
    #[prost(uint32, tag = "1")]
    schema_version: u32,
    #[prost(oneof = "journal_frame::Event", tags = "2, 3, 4")]
    event: Option<journal_frame::Event>,
}

mod journal_frame {
    use super::{JournalAcknowledgement, JournalDelivery, JournalOperation};
    use prost::Oneof;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Event {
        #[prost(message, tag = "2")]
        Operation(JournalOperation),
        #[prost(message, tag = "3")]
        Acknowledgement(JournalAcknowledgement),
        #[prost(message, tag = "4")]
        Delivery(JournalDelivery),
    }
}

#[derive(Clone, PartialEq, Message)]
struct JournalOperation {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    resource_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    origin: Vec<u8>,
    #[prost(message, repeated, tag = "4")]
    versions: Vec<JournalVersionEntry>,
    #[prost(uint32, tag = "5")]
    kind: u32,
    #[prost(bytes = "vec", optional, tag = "6")]
    payload: Option<Vec<u8>>,
    #[prost(uint64, tag = "7")]
    created_at_ms: u64,
    #[prost(bool, tag = "8")]
    received: bool,
}

#[derive(Clone, PartialEq, Message)]
struct JournalVersionEntry {
    #[prost(bytes = "vec", tag = "1")]
    node_id: Vec<u8>,
    #[prost(uint64, tag = "2")]
    counter: u64,
}

#[derive(Clone, PartialEq, Message)]
struct JournalAcknowledgement {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
struct JournalDelivery {
    #[prost(bytes = "vec", tag = "1")]
    operation_id: Vec<u8>,
    #[prost(uint32, tag = "2")]
    state: u32,
    #[prost(uint64, tag = "3")]
    created_at_ms: u64,
    #[prost(uint32, tag = "4")]
    attempts: u32,
    #[prost(uint64, optional, tag = "5")]
    next_attempt_at_ms: Option<u64>,
    #[prost(bytes = "vec", optional, tag = "6")]
    peer_node_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Io(String),
    InvalidFrame,
    UnsupportedVersion,
    FrameTooLarge,
    InvalidOperation,
    OperationIdCollision,
    UnknownOperation,
    AlreadyAcknowledged,
    InvalidDeliveryState,
    Delivery(DeliveryError),
}

impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.to_string())
    }
}

impl From<SyncError> for JournalError {
    fn from(_: SyncError) -> Self {
        Self::InvalidOperation
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalEvent {
    Operation(SyncRecord),
    Acknowledgement(OperationId),
    Delivery(DeliveryRecord),
}

pub struct SyncJournal {
    path: PathBuf,
    file: File,
    events: Vec<JournalEvent>,
    operations: BTreeMap<OperationId, SyncRecord>,
    acknowledgements: BTreeSet<OperationId>,
    deliveries: BTreeMap<(Option<[u8; 32]>, OperationId), DeliveryRecord>,
}

impl SyncJournal {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, JournalError> {
        let path = path.as_ref().to_path_buf();

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&path)?;

        let mut events = Vec::new();
        let mut operations = BTreeMap::new();
        let mut acknowledgements = BTreeSet::new();
        let mut deliveries = BTreeMap::new();

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;

        let mut offset = 0usize;

        while offset < bytes.len() {
            if bytes.len() - offset < 4 {
                return Err(JournalError::InvalidFrame);
            }

            let length = u32::from_le_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| JournalError::InvalidFrame)?,
            ) as usize;
            offset += 4;

            if length == 0 || length > MAX_FRAME_BYTES {
                return Err(JournalError::FrameTooLarge);
            }

            let end = offset
                .checked_add(length)
                .ok_or(JournalError::InvalidFrame)?;

            if end > bytes.len() {
                return Err(JournalError::InvalidFrame);
            }

            let frame = JournalFrame::decode(&bytes[offset..end])
                .map_err(|_| JournalError::InvalidFrame)?;
            offset = end;

            if frame.schema_version != JOURNAL_SCHEMA_VERSION {
                return Err(JournalError::UnsupportedVersion);
            }

            match frame.event.ok_or(JournalError::InvalidFrame)? {
                journal_frame::Event::Operation(encoded) => {
                    let created_at_ms = encoded.created_at_ms;
                    let received = encoded.received;
                    let record = decode_operation(encoded)?;
                    let id = record.operation_id;

                    if let Some(existing) = operations.get(&id) {
                        if existing != &record {
                            return Err(JournalError::OperationIdCollision);
                        }
                    } else {
                        operations.insert(id, record.clone());
                        if !received {
                            deliveries.insert((None, id), DeliveryRecord::new(id, created_at_ms));
                        }
                        events.push(JournalEvent::Operation(record));
                    }
                }
                journal_frame::Event::Acknowledgement(ack) => {
                    let id = decode_operation_id(&ack.operation_id)?;

                    if !operations.contains_key(&id) {
                        return Err(JournalError::UnknownOperation);
                    }

                    if acknowledgements.insert(id) {
                        events.push(JournalEvent::Acknowledgement(id));
                    }
                }
                journal_frame::Event::Delivery(encoded) => {
                    let record = decode_delivery(encoded)?;
                    let id = record.operation_id;
                    let key = (record.peer_node_id, id);
                    if !operations.contains_key(&id) {
                        return Err(JournalError::UnknownOperation);
                    }
                    if let Some(previous) = deliveries.get(&key) {
                        let attempts_valid = if record.state == DeliveryState::Transmitted {
                            previous.attempts.checked_add(1) == Some(record.attempts)
                        } else {
                            record.attempts == previous.attempts
                        };
                        if !previous.state.can_transition_to(record.state)
                            || record.created_at_ms != previous.created_at_ms
                            || !attempts_valid
                            || (record.state == DeliveryState::Queued
                                && (record.attempts > 0) != record.next_attempt_at_ms.is_some())
                            || (record.state != DeliveryState::Queued
                                && record.next_attempt_at_ms.is_some())
                        {
                            return Err(JournalError::InvalidDeliveryState);
                        }
                    } else if record.state != DeliveryState::Created
                        || record.attempts != 0
                        || record.next_attempt_at_ms.is_some()
                    {
                        return Err(JournalError::InvalidDeliveryState);
                    }

                    deliveries.insert(key, record.clone());
                    events.push(JournalEvent::Delivery(record));
                }
            }
        }

        Ok(Self {
            path,
            file,
            events,
            operations,
            acknowledgements,
            deliveries,
        })
    }

    /// Rebuilds the complete causal sync state from the durable journal.
    ///
    /// Acknowledged operations are replayed too: acknowledgement affects
    /// delivery bookkeeping, not the causal history of a resource.
    pub fn recover_engine(&self) -> Result<crate::sync::SyncEngine, JournalError> {
        let mut engine = crate::sync::SyncEngine::new();

        for event in &self.events {
            if let JournalEvent::Operation(record) = event {
                engine.apply(record.clone())?;
            }
        }

        Ok(engine)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    pub fn operation_count(&self) -> usize {
        self.operations.len()
    }

    pub fn pending_count(&self) -> usize {
        self.operations
            .keys()
            .filter(|id| !self.acknowledgements.contains(*id))
            .count()
    }

    pub fn events(&self) -> &[JournalEvent] {
        &self.events
    }

    pub fn delivery(&self, id: &OperationId) -> Option<&DeliveryRecord> {
        self.deliveries.get(&(None, *id))
    }

    pub fn delivery_records(&self) -> Vec<&DeliveryRecord> {
        self.deliveries.values().collect()
    }

    pub fn ensure_peer_delivery(
        &mut self,
        peer: [u8; 32],
        id: OperationId,
        created_at_ms: u64,
    ) -> Result<(), JournalError> {
        if !self.operations.contains_key(&id) {
            return Err(JournalError::UnknownOperation);
        }
        let key = (Some(peer), id);
        if self.deliveries.contains_key(&key) {
            return Ok(());
        }
        let mut record = DeliveryRecord::new(id, created_at_ms);
        record.peer_node_id = Some(peer);
        self.persist_delivery(record)
    }

    pub fn peer_delivery(&self, peer: [u8; 32], id: &OperationId) -> Option<&DeliveryRecord> {
        self.deliveries.get(&(Some(peer), *id))
    }

    pub fn pending_operations_for_peer(&self, peer: [u8; 32]) -> Vec<&SyncRecord> {
        self.operations
            .iter()
            .filter(|(id, _)| {
                self.peer_delivery(peer, id)
                    .is_none_or(|delivery| !delivery.state.is_terminal())
            })
            .map(|(_, record)| record)
            .collect()
    }

    pub fn pending_count_for_peer(&self, peer: [u8; 32]) -> usize {
        self.pending_operations_for_peer(peer).len()
    }

    pub fn transition_peer_delivery(
        &mut self,
        peer: [u8; 32],
        id: OperationId,
        next: DeliveryState,
    ) -> Result<(), JournalError> {
        let mut record = self
            .peer_delivery(peer, &id)
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;
        record.transition(next).map_err(JournalError::Delivery)?;
        self.persist_delivery(record)
    }

    pub fn schedule_peer_retry(
        &mut self,
        peer: [u8; 32],
        id: OperationId,
        policy: RetryPolicy,
        now_ms: u64,
    ) -> Result<u64, JournalError> {
        let mut record = self
            .peer_delivery(peer, &id)
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;
        let next = record
            .schedule_retry(policy, now_ms)
            .map_err(JournalError::Delivery)?;
        self.persist_delivery(record)?;
        Ok(next)
    }

    pub fn record_peer_transmission(
        &mut self,
        peer: [u8; 32],
        id: OperationId,
    ) -> Result<(), JournalError> {
        let mut record = self
            .peer_delivery(peer, &id)
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;
        record
            .record_transmission()
            .map_err(JournalError::Delivery)?;
        self.persist_delivery(record)
    }

    /// Retrieves a durable operation by its stable operation ID.
    pub fn operation(&self, id: &OperationId) -> Option<&SyncRecord> {
        self.operations.get(id)
    }

    pub fn transition_delivery(
        &mut self,
        id: OperationId,
        next: DeliveryState,
    ) -> Result<(), JournalError> {
        let mut updated = self
            .deliveries
            .get(&(None, id))
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;

        updated.transition(next).map_err(JournalError::Delivery)?;

        self.persist_delivery(updated)
    }

    pub fn record_transmission(&mut self, id: OperationId) -> Result<(), JournalError> {
        let mut updated = self
            .deliveries
            .get(&(None, id))
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;

        updated
            .record_transmission()
            .map_err(JournalError::Delivery)?;

        self.persist_delivery(updated)
    }

    pub fn schedule_retry(
        &mut self,
        id: OperationId,
        policy: RetryPolicy,
        now_ms: u64,
    ) -> Result<u64, JournalError> {
        let mut updated = self
            .deliveries
            .get(&(None, id))
            .cloned()
            .ok_or(JournalError::UnknownOperation)?;

        let next = updated
            .schedule_retry(policy, now_ms)
            .map_err(JournalError::Delivery)?;

        self.persist_delivery(updated)?;
        Ok(next)
    }

    pub fn expire_deliveries(
        &mut self,
        policy: RetryPolicy,
        now_ms: u64,
    ) -> Result<usize, JournalError> {
        let ids: Vec<(Option<[u8; 32]>, OperationId)> = self.deliveries.keys().copied().collect();
        let mut expired = 0;

        for id in ids {
            let mut updated = self
                .deliveries
                .get(&id)
                .cloned()
                .ok_or(JournalError::UnknownOperation)?;

            if updated
                .expire_if_due(policy, now_ms)
                .map_err(JournalError::Delivery)?
            {
                self.persist_delivery(updated)?;
                expired += 1;
            }
        }

        Ok(expired)
    }

    fn persist_delivery(&mut self, record: DeliveryRecord) -> Result<(), JournalError> {
        let encoded = encode_delivery(&record);

        self.append_frame(JournalFrame {
            schema_version: JOURNAL_SCHEMA_VERSION,
            event: Some(journal_frame::Event::Delivery(encoded)),
        })?;

        self.deliveries
            .insert((record.peer_node_id, record.operation_id), record.clone());
        self.events.push(JournalEvent::Delivery(record));
        Ok(())
    }

    pub fn pending_operations(&self) -> Vec<&SyncRecord> {
        self.operations
            .iter()
            .filter(|(id, _)| !self.acknowledgements.contains(*id))
            .map(|(_, record)| record)
            .collect()
    }

    pub fn append_operation(&mut self, record: SyncRecord) -> Result<(), JournalError> {
        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;

        self.append_operation_at(record, created_at_ms)
    }

    pub fn append_operation_at(
        &mut self,
        record: SyncRecord,
        created_at_ms: u64,
    ) -> Result<(), JournalError> {
        self.append_operation_with_direction(record, created_at_ms, false)
    }

    pub fn append_received_operation(&mut self, record: SyncRecord) -> Result<(), JournalError> {
        let created_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        self.append_operation_with_direction(record, created_at_ms, true)
    }

    fn append_operation_with_direction(
        &mut self,
        record: SyncRecord,
        created_at_ms: u64,
        received: bool,
    ) -> Result<(), JournalError> {
        record.validate()?;

        if let Some(existing) = self.operations.get(&record.operation_id) {
            return if existing == &record {
                Ok(())
            } else {
                Err(JournalError::OperationIdCollision)
            };
        }

        let encoded = encode_operation(&record, created_at_ms, received);
        self.append_frame(JournalFrame {
            schema_version: JOURNAL_SCHEMA_VERSION,
            event: Some(journal_frame::Event::Operation(encoded)),
        })?;

        if !received {
            self.deliveries.insert(
                (None, record.operation_id),
                DeliveryRecord::new(record.operation_id, created_at_ms),
            );
        }
        self.operations.insert(record.operation_id, record.clone());
        self.events.push(JournalEvent::Operation(record));
        Ok(())
    }

    pub fn acknowledge(&mut self, operation_id: OperationId) -> Result<(), JournalError> {
        if !self.operations.contains_key(&operation_id) {
            return Err(JournalError::UnknownOperation);
        }

        if self.acknowledgements.contains(&operation_id) {
            return Err(JournalError::AlreadyAcknowledged);
        }

        self.append_frame(JournalFrame {
            schema_version: JOURNAL_SCHEMA_VERSION,
            event: Some(journal_frame::Event::Acknowledgement(
                JournalAcknowledgement {
                    operation_id: operation_id.to_vec(),
                },
            )),
        })?;

        self.acknowledgements.insert(operation_id);
        self.events
            .push(JournalEvent::Acknowledgement(operation_id));
        Ok(())
    }

    fn append_frame(&mut self, frame: JournalFrame) -> Result<(), JournalError> {
        let encoded = frame.encode_to_vec();

        if encoded.is_empty() || encoded.len() > MAX_FRAME_BYTES {
            return Err(JournalError::FrameTooLarge);
        }

        let length = u32::try_from(encoded.len()).map_err(|_| JournalError::FrameTooLarge)?;

        self.file.write_all(&length.to_le_bytes())?;
        self.file.write_all(&encoded)?;
        self.file.sync_data()?;
        Ok(())
    }
}

fn encode_operation(record: &SyncRecord, created_at_ms: u64, received: bool) -> JournalOperation {
    JournalOperation {
        operation_id: record.operation_id.to_vec(),
        resource_id: record.resource_id.as_bytes().to_vec(),
        origin: record.origin.to_vec(),
        versions: record
            .version
            .entries()
            .iter()
            .map(|(node, counter)| JournalVersionEntry {
                node_id: node.to_vec(),
                counter: *counter,
            })
            .collect(),
        kind: match record.kind {
            SyncRecordKind::Update => 1,
            SyncRecordKind::Tombstone => 2,
        },
        payload: record.payload.clone(),
        created_at_ms,
        received,
    }
}

fn decode_operation(encoded: JournalOperation) -> Result<SyncRecord, JournalError> {
    let operation_id = decode_operation_id(&encoded.operation_id)?;
    let resource_id =
        ResourceId::new(encoded.resource_id).map_err(|_| JournalError::InvalidOperation)?;

    let origin: [u8; 32] = encoded
        .origin
        .try_into()
        .map_err(|_| JournalError::InvalidOperation)?;

    let mut version = VersionVector::new();

    for entry in encoded.versions {
        let node: [u8; 32] = entry
            .node_id
            .try_into()
            .map_err(|_| JournalError::InvalidOperation)?;

        if entry.counter == 0 || version.get(&node) != 0 {
            return Err(JournalError::InvalidOperation);
        }

        version
            .set_counter(node, entry.counter)
            .map_err(|_| JournalError::InvalidOperation)?;
    }

    let kind = match encoded.kind {
        1 => SyncRecordKind::Update,
        2 => SyncRecordKind::Tombstone,
        _ => return Err(JournalError::InvalidOperation),
    };

    let record = SyncRecord {
        operation_id,
        resource_id,
        origin,
        version,
        kind,
        payload: encoded.payload,
    };

    record
        .validate()
        .map_err(|_| JournalError::InvalidOperation)?;

    Ok(record)
}

fn encode_delivery(record: &DeliveryRecord) -> JournalDelivery {
    JournalDelivery {
        operation_id: record.operation_id.to_vec(),
        state: match record.state {
            DeliveryState::Created => 1,
            DeliveryState::Queued => 2,
            DeliveryState::Transmitted => 3,
            DeliveryState::Received => 4,
            DeliveryState::Accepted => 5,
            DeliveryState::Rejected => 6,
            DeliveryState::Completed => 7,
            DeliveryState::Failed => 8,
            DeliveryState::Expired => 9,
            DeliveryState::Cancelled => 10,
        },
        created_at_ms: record.created_at_ms,
        attempts: record.attempts,
        next_attempt_at_ms: record.next_attempt_at_ms,
        peer_node_id: record.peer_node_id.map(|id| id.to_vec()),
    }
}

fn decode_delivery(encoded: JournalDelivery) -> Result<DeliveryRecord, JournalError> {
    let state = match encoded.state {
        1 => DeliveryState::Created,
        2 => DeliveryState::Queued,
        3 => DeliveryState::Transmitted,
        4 => DeliveryState::Received,
        5 => DeliveryState::Accepted,
        6 => DeliveryState::Rejected,
        7 => DeliveryState::Completed,
        8 => DeliveryState::Failed,
        9 => DeliveryState::Expired,
        10 => DeliveryState::Cancelled,
        _ => return Err(JournalError::InvalidDeliveryState),
    };

    let peer_node_id = encoded
        .peer_node_id
        .map(|bytes| bytes.try_into().map_err(|_| JournalError::InvalidOperation))
        .transpose()?;

    Ok(DeliveryRecord {
        peer_node_id,
        operation_id: decode_operation_id(&encoded.operation_id)?,
        state,
        created_at_ms: encoded.created_at_ms,
        attempts: encoded.attempts,
        next_attempt_at_ms: encoded.next_attempt_at_ms,
    })
}

fn decode_operation_id(bytes: &[u8]) -> Result<OperationId, JournalError> {
    bytes.try_into().map_err(|_| JournalError::InvalidOperation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{MAX_SYNC_PAYLOAD_BYTES, SyncRecordKind};

    fn temp_path(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "byngonet-sync-journal-{}-{}",
            std::process::id(),
            name
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn test_record() -> SyncRecord {
        let node = [7u8; 32];
        let mut version = VersionVector::new();
        version.increment(node).unwrap();

        SyncRecord {
            operation_id: [9u8; 16],
            resource_id: ResourceId::new(b"documents/example".to_vec()).unwrap(),
            origin: node,
            version,
            kind: SyncRecordKind::Update,
            payload: Some(b"journal payload".to_vec()),
        }
    }

    #[test]
    fn recovers_resolved_conflict_after_restart() {
        use crate::sync_conflict::SyncConflictResolver;

        let path = temp_path("resolved-conflict-recovery");

        let first = test_record();
        let second_node = [8u8; 32];
        let mut second_version = VersionVector::new();
        second_version.increment(second_node).unwrap();

        let second = SyncRecord {
            operation_id: [10u8; 16],
            resource_id: first.resource_id.clone(),
            origin: second_node,
            version: second_version,
            kind: SyncRecordKind::Update,
            payload: Some(b"concurrent payload".to_vec()),
        };

        let mut engine = crate::sync::SyncEngine::new();
        engine.apply(first.clone()).unwrap();
        engine.apply(second.clone()).unwrap();

        let resolution = SyncConflictResolver::resolve(
            &mut engine,
            &first.resource_id,
            first.operation_id,
            [11u8; 16],
            [11u8; 32],
        )
        .unwrap();

        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation(first).unwrap();
            journal.append_operation(second).unwrap();
            journal.append_operation(resolution).unwrap();
        }

        let journal = SyncJournal::open(&path).unwrap();
        let recovered = journal.recover_engine().unwrap();

        assert_eq!(recovered.tracked_operations(), 3);
        assert!(SyncConflictResolver::inspect(&recovered, &test_record().resource_id).is_none());

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn persists_and_recovers_operations() {
        let path = temp_path("recover");
        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation(test_record()).unwrap();
            assert_eq!(journal.pending_count(), 1);
        }

        let journal = SyncJournal::open(&path).unwrap();
        assert_eq!(journal.operation_count(), 1);
        assert_eq!(journal.pending_count(), 1);
        assert_eq!(journal.pending_operations()[0], &test_record());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn persists_acknowledgements() {
        let path = temp_path("ack");
        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation(test_record()).unwrap();
            journal.acknowledge([9u8; 16]).unwrap();
            assert_eq!(journal.pending_count(), 0);
        }

        let journal = SyncJournal::open(&path).unwrap();
        assert_eq!(journal.operation_count(), 1);
        assert_eq!(journal.pending_count(), 0);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn duplicate_append_is_idempotent() {
        let path = temp_path("duplicate");
        let mut journal = SyncJournal::open(&path).unwrap();

        journal.append_operation(test_record()).unwrap();
        journal.append_operation(test_record()).unwrap();

        assert_eq!(journal.operation_count(), 1);
        assert_eq!(journal.event_count(), 1);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_acknowledgement_for_unknown_operation() {
        let path = temp_path("unknown-ack");
        let mut journal = SyncJournal::open(&path).unwrap();

        assert_eq!(
            journal.acknowledge([4u8; 16]),
            Err(JournalError::UnknownOperation)
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_duplicate_acknowledgement() {
        let path = temp_path("duplicate-ack");
        let mut journal = SyncJournal::open(&path).unwrap();

        journal.append_operation(test_record()).unwrap();
        journal.acknowledge([9u8; 16]).unwrap();

        assert_eq!(
            journal.acknowledge([9u8; 16]),
            Err(JournalError::AlreadyAcknowledged)
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_truncated_journal_tail() {
        let path = temp_path("truncated");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(&[10, 0, 0, 0, 1, 2]).unwrap();
            file.sync_all().unwrap();
        }

        assert!(matches!(
            SyncJournal::open(&path),
            Err(JournalError::InvalidFrame)
        ));

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn persists_delivery_state_attempts_and_retry_deadline() {
        let path = temp_path("delivery-recovery");
        let policy = RetryPolicy {
            max_attempts: 5,
            initial_delay_ms: 1_000,
            max_delay_ms: 8_000,
            max_age_ms: 100_000,
        };

        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation_at(test_record(), 100).unwrap();
            assert_eq!(journal.delivery(&[9u8; 16]).unwrap().created_at_ms, 100);

            journal
                .transition_delivery([9u8; 16], DeliveryState::Queued)
                .unwrap();
            journal.record_transmission([9u8; 16]).unwrap();

            let retry_at = journal.schedule_retry([9u8; 16], policy, 200).unwrap();

            assert_eq!(retry_at, 1_200);
        }

        let journal = SyncJournal::open(&path).unwrap();
        let recovered = journal.delivery(&[9u8; 16]).unwrap();

        assert_eq!(recovered.state, DeliveryState::Queued);
        assert_eq!(recovered.created_at_ms, 100);
        assert_eq!(recovered.attempts, 1);
        assert_eq!(recovered.next_attempt_at_ms, Some(1_200));

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn persists_initial_delivery_creation_time() {
        let path = temp_path("delivery-created-at");

        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation_at(test_record(), 42_000).unwrap();
        }

        let journal = SyncJournal::open(&path).unwrap();
        let delivery = journal.delivery(&[9u8; 16]).unwrap();

        assert_eq!(delivery.state, DeliveryState::Created);
        assert_eq!(delivery.created_at_ms, 42_000);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_oversized_payload() {
        let path = temp_path("oversized");
        let mut journal = SyncJournal::open(&path).unwrap();
        let mut record = test_record();
        record.payload = Some(vec![0; MAX_SYNC_PAYLOAD_BYTES + 1]);

        assert_eq!(
            journal.append_operation(record),
            Err(JournalError::InvalidOperation)
        );

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn rejected_and_failed_peer_deliveries_are_not_pending() {
        let path = temp_path("terminal-peer-deliveries");
        let peer = [4u8; 32];
        let mut journal = SyncJournal::open(&path).unwrap();
        for (id, terminal) in [
            ([10u8; 16], DeliveryState::Rejected),
            ([11u8; 16], DeliveryState::Failed),
        ] {
            let mut record = test_record();
            record.operation_id = id;
            journal.append_operation_at(record, 100).unwrap();
            journal.ensure_peer_delivery(peer, id, 100).unwrap();
            journal
                .transition_peer_delivery(peer, id, DeliveryState::Queued)
                .unwrap();
            journal
                .transition_peer_delivery(peer, id, DeliveryState::Transmitted)
                .unwrap();
            journal
                .transition_peer_delivery(peer, id, DeliveryState::Received)
                .unwrap();
            if terminal == DeliveryState::Failed {
                journal
                    .transition_peer_delivery(peer, id, DeliveryState::Accepted)
                    .unwrap();
            }
            journal
                .transition_peer_delivery(peer, id, terminal)
                .unwrap();
        }
        assert_eq!(journal.pending_count_for_peer(peer), 0);
        drop(journal);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn peer_deliveries_are_isolated_and_recover_after_restart() {
        let path = temp_path("peer-delivery-isolation");
        let peer_a = [1u8; 32];
        let peer_b = [2u8; 32];
        let id = [9u8; 16];

        {
            let mut journal = SyncJournal::open(&path).unwrap();
            journal.append_operation_at(test_record(), 100).unwrap();
            journal.ensure_peer_delivery(peer_a, id, 100).unwrap();
            journal.ensure_peer_delivery(peer_b, id, 100).unwrap();

            for state in [
                DeliveryState::Queued,
                DeliveryState::Transmitted,
                DeliveryState::Received,
                DeliveryState::Accepted,
                DeliveryState::Completed,
            ] {
                if state == DeliveryState::Transmitted {
                    journal.record_peer_transmission(peer_a, id).unwrap();
                } else {
                    journal.transition_peer_delivery(peer_a, id, state).unwrap();
                }
            }

            assert_eq!(
                journal.peer_delivery(peer_a, &id).unwrap().state,
                DeliveryState::Completed
            );
            assert_eq!(
                journal.peer_delivery(peer_b, &id).unwrap().state,
                DeliveryState::Created
            );
            assert_eq!(journal.pending_count_for_peer(peer_a), 0);
            assert_eq!(journal.pending_count_for_peer(peer_b), 1);
        }

        let journal = SyncJournal::open(&path).unwrap();
        assert_eq!(
            journal.peer_delivery(peer_a, &id).unwrap().state,
            DeliveryState::Completed
        );
        assert_eq!(
            journal.peer_delivery(peer_b, &id).unwrap().state,
            DeliveryState::Created
        );
        assert_eq!(journal.pending_count_for_peer(peer_a), 0);
        assert_eq!(journal.pending_count_for_peer(peer_b), 1);

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn received_operations_do_not_create_outbound_deliveries() {
        let path = temp_path("received-no-outbound");
        let mut journal = SyncJournal::open(&path).unwrap();
        journal.append_received_operation(test_record()).unwrap();

        assert_eq!(journal.operation_count(), 1);
        assert!(journal.delivery(&[9u8; 16]).is_none());
        assert_eq!(journal.pending_count_for_peer([3u8; 32]), 1);

        drop(journal);
        let journal = SyncJournal::open(&path).unwrap();
        assert!(journal.delivery(&[9u8; 16]).is_none());

        drop(journal);
        std::fs::remove_file(path).unwrap();
    }
}
