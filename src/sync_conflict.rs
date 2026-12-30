//! Explicit conflict inspection and causal reconciliation.
//!
//! Resolution never merges application payloads. A caller selects an existing
//! version, and the resolver creates a new operation that causally observes
//! every currently conflicting version.

use crate::sync::{
    NodeId, OperationId, ResourceId, SyncEngine, SyncError, SyncRecord, SyncRecordKind,
    VersionVector,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    MultipleUpdates,
    MultipleDeletions,
    UpdateDelete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictSet {
    pub resource_id: ResourceId,
    pub kind: ConflictKind,
    pub versions: Vec<SyncRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictError {
    NotConflicted,
    SelectedVersionNotFound,
    Sync(SyncError),
}

impl From<SyncError> for ConflictError {
    fn from(error: SyncError) -> Self {
        Self::Sync(error)
    }
}

pub struct SyncConflictResolver;

impl SyncConflictResolver {
    /// Returns the current competing versions for a resource, if conflicted.
    pub fn inspect(engine: &SyncEngine, resource: &ResourceId) -> Option<ConflictSet> {
        let versions = engine.versions(resource);

        if versions.len() < 2 {
            return None;
        }

        let has_update = versions
            .iter()
            .any(|record| record.kind == SyncRecordKind::Update);
        let has_deletion = versions
            .iter()
            .any(|record| record.kind == SyncRecordKind::Tombstone);

        let kind = match (has_update, has_deletion) {
            (true, true) => ConflictKind::UpdateDelete,
            (true, false) => ConflictKind::MultipleUpdates,
            (false, true) => ConflictKind::MultipleDeletions,
            (false, false) => return None,
        };

        Some(ConflictSet {
            resource_id: resource.clone(),
            kind,
            versions: versions.to_vec(),
        })
    }

    /// Resolves a conflict by selecting one existing version.
    ///
    /// The selected content or tombstone is copied into a new operation.
    /// Its version vector observes all competing versions and increments the
    /// resolver's own node counter. Original operation history is retained.
    pub fn resolve(
        engine: &mut SyncEngine,
        resource: &ResourceId,
        selected_operation: OperationId,
        resolution_operation: OperationId,
        resolver_node: NodeId,
    ) -> Result<SyncRecord, ConflictError> {
        let conflict = Self::inspect(engine, resource).ok_or(ConflictError::NotConflicted)?;

        let selected = conflict
            .versions
            .iter()
            .find(|record| record.operation_id == selected_operation)
            .ok_or(ConflictError::SelectedVersionNotFound)?;

        let mut version = VersionVector::new();

        for competing in &conflict.versions {
            version.observe(&competing.version);
        }

        version.increment(resolver_node)?;

        let resolution = SyncRecord {
            operation_id: resolution_operation,
            resource_id: conflict.resource_id,
            origin: resolver_node,
            version,
            kind: selected.kind,
            payload: selected.payload.clone(),
        };

        engine.apply(resolution.clone())?;
        Ok(resolution)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{CausalOrdering, SyncApplyOutcome};

    fn node(value: u8) -> NodeId {
        [value; 32]
    }

    fn operation(value: u8) -> OperationId {
        [value; 16]
    }

    fn version(node_id: u8) -> VersionVector {
        let mut version = VersionVector::new();
        version.increment(node(node_id)).unwrap();
        version
    }

    fn update(op: u8, origin: u8, payload: &[u8]) -> SyncRecord {
        SyncRecord {
            operation_id: operation(op),
            resource_id: ResourceId::new(b"document/a".to_vec()).unwrap(),
            origin: node(origin),
            version: version(origin),
            kind: SyncRecordKind::Update,
            payload: Some(payload.to_vec()),
        }
    }

    fn deletion(op: u8, origin: u8) -> SyncRecord {
        SyncRecord {
            operation_id: operation(op),
            resource_id: ResourceId::new(b"document/a".to_vec()).unwrap(),
            origin: node(origin),
            version: version(origin),
            kind: SyncRecordKind::Tombstone,
            payload: None,
        }
    }

    #[test]
    fn inspects_concurrent_updates() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"first");
        let second = update(2, 2, b"second");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(second).unwrap();

        let conflict = SyncConflictResolver::inspect(&engine, &resource).unwrap();

        assert_eq!(conflict.kind, ConflictKind::MultipleUpdates);
        assert_eq!(conflict.versions.len(), 2);
    }

    #[test]
    fn classifies_update_delete_conflict() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"content");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(deletion(2, 2)).unwrap();

        let conflict = SyncConflictResolver::inspect(&engine, &resource).unwrap();

        assert_eq!(conflict.kind, ConflictKind::UpdateDelete);
        assert_eq!(conflict.versions.len(), 2);
    }

    #[test]
    fn resolves_by_creating_causally_dominant_operation() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"first");
        let second = update(2, 2, b"second");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(second).unwrap();

        let resolution = SyncConflictResolver::resolve(
            &mut engine,
            &resource,
            operation(1),
            operation(3),
            node(3),
        )
        .unwrap();

        assert_eq!(resolution.payload.as_deref(), Some(&b"first"[..]));
        assert_eq!(resolution.version.get(&node(1)), 1);
        assert_eq!(resolution.version.get(&node(2)), 1);
        assert_eq!(resolution.version.get(&node(3)), 1);

        let current = engine.versions(&resource);
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].operation_id, operation(3));
        assert_eq!(engine.tracked_operations(), 3);

        assert_eq!(
            resolution.version.compare(&version(1)),
            CausalOrdering::After
        );
    }

    #[test]
    fn can_explicitly_resolve_update_delete_in_favor_of_deletion() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"content");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(deletion(2, 2)).unwrap();

        let resolution = SyncConflictResolver::resolve(
            &mut engine,
            &resource,
            operation(2),
            operation(3),
            node(3),
        )
        .unwrap();

        assert_eq!(resolution.kind, SyncRecordKind::Tombstone);
        assert!(resolution.payload.is_none());

        let current = engine.versions(&resource);
        assert_eq!(current.len(), 1);
        assert_eq!(current[0].kind, SyncRecordKind::Tombstone);
    }

    #[test]
    fn rejects_selection_not_in_current_conflict() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"first");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(update(2, 2, b"second")).unwrap();

        assert_eq!(
            SyncConflictResolver::resolve(
                &mut engine,
                &resource,
                operation(99),
                operation(3),
                node(3),
            ),
            Err(ConflictError::SelectedVersionNotFound)
        );

        assert_eq!(engine.versions(&resource).len(), 2);
    }

    #[test]
    fn refuses_to_resolve_non_conflicted_resource() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"only version");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();

        assert_eq!(
            SyncConflictResolver::resolve(
                &mut engine,
                &resource,
                operation(1),
                operation(2),
                node(2),
            ),
            Err(ConflictError::NotConflicted)
        );
    }

    #[test]
    fn resolution_operation_is_deduplicated() {
        let mut engine = SyncEngine::new();
        let first = update(1, 1, b"first");
        let resource = first.resource_id.clone();

        engine.apply(first).unwrap();
        engine.apply(update(2, 2, b"second")).unwrap();

        let resolution = SyncConflictResolver::resolve(
            &mut engine,
            &resource,
            operation(1),
            operation(3),
            node(3),
        )
        .unwrap();

        assert_eq!(engine.apply(resolution), Ok(SyncApplyOutcome::Duplicate));
    }
}
