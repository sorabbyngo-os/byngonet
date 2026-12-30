//! Byngonet synchronization core.
//!
//! Tracks causal versions and preserves concurrent changes without
//! imposing application-specific merge semantics.

use std::collections::BTreeMap;

pub type NodeId = [u8; 32];
pub type OperationId = [u8; 16];

pub const MAX_RESOURCE_ID_BYTES: usize = 256;
pub const MAX_SYNC_PAYLOAD_BYTES: usize = 1024 * 1024;
pub const MAX_VERSIONS_PER_RESOURCE: usize = 64;
pub const MAX_TRACKED_OPERATIONS: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CausalOrdering {
    Equal,
    Before,
    After,
    Concurrent,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionVector {
    entries: BTreeMap<NodeId, u64>,
}

impl VersionVector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, node: &NodeId) -> u64 {
        self.entries.get(node).copied().unwrap_or(0)
    }

    pub fn increment(&mut self, node: NodeId) -> Result<u64, SyncError> {
        let current = self.get(&node);
        let next = current.checked_add(1).ok_or(SyncError::CounterExhausted)?;
        self.entries.insert(node, next);
        Ok(next)
    }

    pub fn observe(&mut self, other: &Self) {
        for (node, counter) in &other.entries {
            let current = self.get(node);
            if *counter > current {
                self.entries.insert(*node, *counter);
            }
        }
    }

    pub fn compare(&self, other: &Self) -> CausalOrdering {
        let mut less = false;
        let mut greater = false;

        for node in self.entries.keys().chain(other.entries.keys()) {
            let left = self.get(node);
            let right = other.get(node);

            less |= left < right;
            greater |= left > right;
        }

        match (less, greater) {
            (false, false) => CausalOrdering::Equal,
            (true, false) => CausalOrdering::Before,
            (false, true) => CausalOrdering::After,
            (true, true) => CausalOrdering::Concurrent,
        }
    }

    pub(crate) fn entries(&self) -> &BTreeMap<NodeId, u64> {
        &self.entries
    }

    pub(crate) fn set_counter(&mut self, node: NodeId, counter: u64) -> Result<(), SyncError> {
        if counter == 0 {
            return Err(SyncError::InvalidVersion);
        }
        self.entries.insert(node, counter);
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceId(Vec<u8>);

impl ResourceId {
    pub fn new(value: Vec<u8>) -> Result<Self, SyncError> {
        if value.is_empty() || value.len() > MAX_RESOURCE_ID_BYTES {
            return Err(SyncError::InvalidResourceId);
        }
        Ok(Self(value))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncRecordKind {
    Update,
    Tombstone,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncRecord {
    pub operation_id: OperationId,
    pub resource_id: ResourceId,
    pub origin: NodeId,
    pub version: VersionVector,
    pub kind: SyncRecordKind,
    pub payload: Option<Vec<u8>>,
}

impl SyncRecord {
    pub fn validate(&self) -> Result<(), SyncError> {
        if self.resource_id.0.is_empty() || self.resource_id.0.len() > MAX_RESOURCE_ID_BYTES {
            return Err(SyncError::InvalidResourceId);
        }

        if self.version.is_empty() || self.version.get(&self.origin) == 0 {
            return Err(SyncError::InvalidVersion);
        }

        match (self.kind, &self.payload) {
            (SyncRecordKind::Update, Some(payload)) if payload.len() <= MAX_SYNC_PAYLOAD_BYTES => {
                Ok(())
            }
            (SyncRecordKind::Tombstone, None) => Ok(()),
            (SyncRecordKind::Update, Some(_)) => Err(SyncError::PayloadTooLarge),
            _ => Err(SyncError::InvalidRecordKind),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncApplyOutcome {
    Applied,
    Duplicate,
    Stale,
    ConflictPreserved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    InvalidResourceId,
    InvalidVersion,
    InvalidRecordKind,
    PayloadTooLarge,
    CounterExhausted,
    OperationIdCollision,
    ResourceVersionLimit,
    OperationLimit,
}

#[derive(Clone)]
pub struct SyncEngine {
    versions: BTreeMap<ResourceId, Vec<SyncRecord>>,
    operations: BTreeMap<OperationId, SyncRecord>,
}

impl Default for SyncEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncEngine {
    pub fn new() -> Self {
        Self {
            versions: BTreeMap::new(),
            operations: BTreeMap::new(),
        }
    }

    pub fn tracked_operations(&self) -> usize {
        self.operations.len()
    }

    /// Iterates over every known operation, including stale operations.
    pub fn operation_records(&self) -> impl Iterator<Item = &SyncRecord> {
        self.operations.values()
    }

    pub fn resource_count(&self) -> usize {
        self.versions.len()
    }

    pub fn versions(&self, resource: &ResourceId) -> &[SyncRecord] {
        self.versions
            .get(resource)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn apply(&mut self, incoming: SyncRecord) -> Result<SyncApplyOutcome, SyncError> {
        incoming.validate()?;

        if let Some(existing) = self.operations.get(&incoming.operation_id) {
            return if existing == &incoming {
                Ok(SyncApplyOutcome::Duplicate)
            } else {
                Err(SyncError::OperationIdCollision)
            };
        }

        if self.operations.len() >= MAX_TRACKED_OPERATIONS {
            return Err(SyncError::OperationLimit);
        }

        let current = self.versions(&incoming.resource_id);

        let mut stale = false;
        let mut conflict = false;

        for existing in current {
            match incoming.version.compare(&existing.version) {
                CausalOrdering::Before => stale = true,
                CausalOrdering::Concurrent | CausalOrdering::Equal => {
                    conflict = true;
                }
                CausalOrdering::After => {}
            }
        }

        let current_len = current.len();
        if !stale && current_len >= MAX_VERSIONS_PER_RESOURCE {
            return Err(SyncError::ResourceVersionLimit);
        }

        self.operations
            .insert(incoming.operation_id, incoming.clone());

        if stale {
            return Ok(SyncApplyOutcome::Stale);
        }

        let resource_versions = self
            .versions
            .entry(incoming.resource_id.clone())
            .or_default();

        resource_versions.retain(|existing| {
            !matches!(
                incoming.version.compare(&existing.version),
                CausalOrdering::After
            )
        });

        resource_versions.push(incoming);

        if conflict {
            Ok(SyncApplyOutcome::ConflictPreserved)
        } else {
            Ok(SyncApplyOutcome::Applied)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(value: u8) -> NodeId {
        [value; 32]
    }

    fn operation(value: u8) -> OperationId {
        [value; 16]
    }

    fn record(
        op: u8,
        origin: u8,
        resource: &[u8],
        version: VersionVector,
        payload: Option<&[u8]>,
        kind: SyncRecordKind,
    ) -> SyncRecord {
        SyncRecord {
            operation_id: operation(op),
            resource_id: ResourceId::new(resource.to_vec()).unwrap(),
            origin: node(origin),
            version,
            kind,
            payload: payload.map(ToOwned::to_owned),
        }
    }

    fn version(node_id: u8, counter: u64) -> VersionVector {
        let mut version = VersionVector::new();
        for _ in 0..counter {
            version.increment(node(node_id)).unwrap();
        }
        version
    }

    #[test]
    fn compares_causal_versions() {
        let first = version(1, 1);
        let second = version(1, 2);
        let concurrent = version(2, 1);

        assert_eq!(first.compare(&second), CausalOrdering::Before);
        assert_eq!(second.compare(&first), CausalOrdering::After);
        assert_eq!(first.compare(&first), CausalOrdering::Equal);
        assert_eq!(first.compare(&concurrent), CausalOrdering::Concurrent);
    }

    #[test]
    fn observes_and_merges_version_vectors() {
        let mut left = version(1, 2);
        let right = version(2, 3);

        left.observe(&right);

        assert_eq!(left.get(&node(1)), 2);
        assert_eq!(left.get(&node(2)), 3);
    }

    #[test]
    fn applies_and_deduplicates_operations() {
        let mut engine = SyncEngine::new();
        let update = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"first"),
            SyncRecordKind::Update,
        );

        assert_eq!(
            engine.apply(update.clone()).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(engine.apply(update).unwrap(), SyncApplyOutcome::Duplicate);
        assert_eq!(engine.tracked_operations(), 1);
    }

    #[test]
    fn rejects_operation_id_reuse_with_different_content() {
        let mut engine = SyncEngine::new();

        let first = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"first"),
            SyncRecordKind::Update,
        );
        let second = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"changed"),
            SyncRecordKind::Update,
        );

        engine.apply(first).unwrap();
        assert_eq!(engine.apply(second), Err(SyncError::OperationIdCollision));
    }

    #[test]
    fn newer_causal_version_replaces_older_version() {
        let mut engine = SyncEngine::new();

        let first = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"old"),
            SyncRecordKind::Update,
        );
        let second = record(
            2,
            1,
            b"document/a",
            version(1, 2),
            Some(b"new"),
            SyncRecordKind::Update,
        );

        engine.apply(first).unwrap();
        assert_eq!(engine.apply(second).unwrap(), SyncApplyOutcome::Applied);

        let versions = engine.versions(&ResourceId::new(b"document/a".to_vec()).unwrap());
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].payload.as_deref(), Some(&b"new"[..]));
    }

    #[test]
    fn preserves_concurrent_versions() {
        let mut engine = SyncEngine::new();

        let first = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"from node one"),
            SyncRecordKind::Update,
        );
        let second = record(
            2,
            2,
            b"document/a",
            version(2, 1),
            Some(b"from node two"),
            SyncRecordKind::Update,
        );

        engine.apply(first).unwrap();
        assert_eq!(
            engine.apply(second).unwrap(),
            SyncApplyOutcome::ConflictPreserved
        );

        let resource = ResourceId::new(b"document/a".to_vec()).unwrap();
        assert_eq!(engine.versions(&resource).len(), 2);
    }

    #[test]
    fn preserves_concurrent_update_and_deletion() {
        let mut engine = SyncEngine::new();

        let update = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"content"),
            SyncRecordKind::Update,
        );
        let deletion = record(
            2,
            2,
            b"document/a",
            version(2, 1),
            None,
            SyncRecordKind::Tombstone,
        );

        engine.apply(update).unwrap();
        assert_eq!(
            engine.apply(deletion).unwrap(),
            SyncApplyOutcome::ConflictPreserved
        );

        let resource = ResourceId::new(b"document/a".to_vec()).unwrap();
        assert_eq!(engine.versions(&resource).len(), 2);
    }

    #[test]
    fn ignores_stale_operations_without_losing_deduplication() {
        let mut engine = SyncEngine::new();

        let newer = record(
            1,
            1,
            b"document/a",
            version(1, 2),
            Some(b"new"),
            SyncRecordKind::Update,
        );
        let older = record(
            2,
            1,
            b"document/a",
            version(1, 1),
            Some(b"old"),
            SyncRecordKind::Update,
        );

        engine.apply(newer).unwrap();
        assert_eq!(
            engine.apply(older.clone()).unwrap(),
            SyncApplyOutcome::Stale
        );
        assert_eq!(engine.apply(older).unwrap(), SyncApplyOutcome::Duplicate);
    }

    #[test]
    fn rejects_invalid_tombstone_payload() {
        let invalid = record(
            1,
            1,
            b"document/a",
            version(1, 1),
            Some(b"not allowed"),
            SyncRecordKind::Tombstone,
        );

        assert_eq!(invalid.validate(), Err(SyncError::InvalidRecordKind));
    }

    #[test]
    fn rejects_empty_resource_identifiers() {
        assert_eq!(
            ResourceId::new(Vec::new()),
            Err(SyncError::InvalidResourceId)
        );
    }
}
