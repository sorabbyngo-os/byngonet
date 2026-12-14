//! Controlled in-memory migration from historical V1 identity to V2.
//!
//! Migration preserves the existing device signing key and creates a fresh,
//! geography-independent NodeIdV2. The continuity proof establishes key
//! continuity; it does not grant authorization or independent approval.

use std::fmt;

use crate::identity_continuity::{
    IdentityContinuityProofError,
    IdentityContinuityProofV1ToV2,
};
use crate::node_id_v2::NodeIdV2Error;
use crate::persistent_identity_v2::{
    PersistentIdentityV2,
    PersistentIdentityV2Error,
};

/// The result of successfully migrating a V1 identity to V2.
///
/// The identity and proof are kept together so callers can persist and
/// publish the migration as one logical operation.
pub struct IdentityMigrationV1ToV2 {
    identity: PersistentIdentityV2,
    proof: IdentityContinuityProofV1ToV2,
}

impl IdentityMigrationV1ToV2 {
    pub(crate) fn new(
        identity: PersistentIdentityV2,
        proof: IdentityContinuityProofV1ToV2,
    ) -> Self {
        Self { identity, proof }
    }

    pub const fn identity(&self) -> &PersistentIdentityV2 {
        &self.identity
    }

    pub const fn proof(&self) -> &IdentityContinuityProofV1ToV2 {
        &self.proof
    }

    /// Consume the result and return the V2 identity and continuity proof.
    pub fn into_parts(
        self,
    ) -> (PersistentIdentityV2, IdentityContinuityProofV1ToV2) {
        (self.identity, self.proof)
    }
}

#[derive(Debug)]
pub enum IdentityMigrationError {
    InvalidSourceStatement,
    SourceIdentityMismatch,
    NodeIdGeneration(NodeIdV2Error),
    V2Statement(crate::identity_statement_v2::IdentityStatementV2Error),
    ContinuityProof(IdentityContinuityProofError),
    DestinationIdentity(PersistentIdentityV2Error),
}

impl fmt::Display for IdentityMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSourceStatement =>
                f.write_str("source V1 identity statement is invalid"),
            Self::SourceIdentityMismatch =>
                f.write_str("source V1 identity fields do not match its signed statement"),
            Self::NodeIdGeneration(error) =>
                write!(f, "V2 NodeId generation failed: {error}"),
            Self::V2Statement(error) =>
                write!(f, "V2 identity statement creation failed: {error}"),
            Self::ContinuityProof(error) =>
                write!(f, "V1-to-V2 continuity proof failed: {error}"),
            Self::DestinationIdentity(error) =>
                write!(f, "V2 identity construction failed: {error}"),
        }
    }
}

impl std::error::Error for IdentityMigrationError {}
