//! Canonical persistent representation of an explicitly approved V2 peer.
//!
//! The record contains public identity metadata and the original signed
//! identity statement used as approval evidence. It contains no private keys,
//! session keys, PINs, or credentials. Encrypt before persistent storage.

use std::fmt;

use crate::cryptography::KeyId;
use crate::identity_statement_v2::{
    IDENTITY_STATEMENT_V2_LENGTH, IdentityStatementV2,
};
use crate::node_id_v2::NodeIdV2;

const PEER_TRUST_RECORD_DOMAIN: &[u8] =
    b"SORABBYNGO-BYNGONET-PEER-TRUST-RECORD-V2";

const PEER_TRUST_RECORD_VERSION: u16 = 1;
const STATE_PAIRED: u8 = 1;
const STATE_REVOKED: u8 = 2;

const VERSION_LENGTH: usize = 2;
const STATE_LENGTH: usize = 1;
const NODE_ID_LENGTH: usize = 32;
const KEY_ID_LENGTH: usize = 32;
const PUBLIC_KEY_LENGTH: usize = 32;
const ALGORITHM_LENGTH: usize = 2;
const TIMESTAMP_LENGTH: usize = 8;

const VERSION_OFFSET: usize = PEER_TRUST_RECORD_DOMAIN.len();
const STATE_OFFSET: usize = VERSION_OFFSET + VERSION_LENGTH;
const NODE_ID_OFFSET: usize = STATE_OFFSET + STATE_LENGTH;
const KEY_ID_OFFSET: usize = NODE_ID_OFFSET + NODE_ID_LENGTH;
const PUBLIC_KEY_OFFSET: usize = KEY_ID_OFFSET + KEY_ID_LENGTH;
const ALGORITHM_OFFSET: usize = PUBLIC_KEY_OFFSET + PUBLIC_KEY_LENGTH;
const APPROVED_AT_OFFSET: usize = ALGORITHM_OFFSET + ALGORITHM_LENGTH;
const REVOKED_AT_OFFSET: usize = APPROVED_AT_OFFSET + TIMESTAMP_LENGTH;
const STATEMENT_OFFSET: usize = REVOKED_AT_OFFSET + TIMESTAMP_LENGTH;

/// Exact canonical serialized length of a peer-trust record.
pub const PEER_TRUST_RECORD_V2_LENGTH: usize =
    STATEMENT_OFFSET + IDENTITY_STATEMENT_V2_LENGTH;

/// Persistent authorization state for a peer identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerTrustStateV2 {
    Paired = STATE_PAIRED,
    Revoked = STATE_REVOKED,
}

/// Errors produced while creating or parsing a peer-trust record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerTrustRecordV2Error {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    InvalidState,
    InvalidIdentityStatement,
    IdentityBindingMismatch,
    InvalidTimestamps,
}

impl fmt::Display for PeerTrustRecordV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "peer-trust record length is invalid",
            Self::InvalidDomain => "peer-trust record domain is invalid",
            Self::UnsupportedVersion => "peer-trust record version is unsupported",
            Self::InvalidState => "peer-trust record state is invalid",
            Self::InvalidIdentityStatement => {
                "peer-trust identity statement is invalid"
            }
            Self::IdentityBindingMismatch => {
                "peer-trust identity fields do not match the signed statement"
            }
            Self::InvalidTimestamps => {
                "peer-trust record timestamps are inconsistent"
            }
        };

        f.write_str(message)
    }
}

impl std::error::Error for PeerTrustRecordV2Error {}

/// A persistent record of explicit approval or revocation of a V2 peer.
///
/// The original signed statement is retained as approval evidence. Its
/// timestamp and signature are not used as the stable identity comparison;
/// the NodeId, KeyId, public key, and algorithm form that binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTrustRecordV2 {
    state: PeerTrustStateV2,
    node_id: NodeIdV2,
    key_id: KeyId,
    public_key: [u8; 32],
    algorithm: u16,
    approved_at_unix_ms: u64,
    revoked_at_unix_ms: u64,
    approval_statement: IdentityStatementV2,
}

impl PeerTrustRecordV2 {
    /// Create a paired record from an already verified identity statement.
    ///
    /// The caller is responsible for obtaining explicit user authorization
    /// before calling this constructor.
    pub(crate) fn paired(
        statement: &IdentityStatementV2,
        approved_at_unix_ms: u64,
    ) -> Result<Self, PeerTrustRecordV2Error> {
        statement
            .verify()
            .map_err(|_| PeerTrustRecordV2Error::InvalidIdentityStatement)?;

        Ok(Self {
            state: PeerTrustStateV2::Paired,
            node_id: *statement.node_id(),
            key_id: statement.key_id(),
            public_key: *statement.public_key(),
            algorithm: statement.algorithm(),
            approved_at_unix_ms,
            revoked_at_unix_ms: 0,
            approval_statement: statement.clone(),
        })
    }

    /// Return a revoked version while preserving the original approval
    /// evidence and approval timestamp.
    pub(crate) fn revoked(
        &self,
        revoked_at_unix_ms: u64,
    ) -> Result<Self, PeerTrustRecordV2Error> {
        if self.state != PeerTrustStateV2::Paired {
            return Err(PeerTrustRecordV2Error::InvalidState);
        }

        let mut record = self.clone();
        record.state = PeerTrustStateV2::Revoked;
        record.revoked_at_unix_ms = revoked_at_unix_ms;
        Ok(record)
    }

    /// Parse and strictly validate the canonical fixed-length record.
    pub fn from_bytes(input: &[u8]) -> Result<Self, PeerTrustRecordV2Error> {
        if input.len() != PEER_TRUST_RECORD_V2_LENGTH {
            return Err(PeerTrustRecordV2Error::InvalidLength);
        }

        if input.get(..PEER_TRUST_RECORD_DOMAIN.len())
            != Some(PEER_TRUST_RECORD_DOMAIN)
        {
            return Err(PeerTrustRecordV2Error::InvalidDomain);
        }

        let version = u16::from_be_bytes([
            input[VERSION_OFFSET],
            input[VERSION_OFFSET + 1],
        ]);

        if version != PEER_TRUST_RECORD_VERSION {
            return Err(PeerTrustRecordV2Error::UnsupportedVersion);
        }

        let state = match input[STATE_OFFSET] {
            STATE_PAIRED => PeerTrustStateV2::Paired,
            STATE_REVOKED => PeerTrustStateV2::Revoked,
            _ => return Err(PeerTrustRecordV2Error::InvalidState),
        };

        let mut node_id_bytes = [0u8; NODE_ID_LENGTH];
        node_id_bytes.copy_from_slice(
            &input[NODE_ID_OFFSET..KEY_ID_OFFSET],
        );
        let node_id = NodeIdV2::from_bytes(node_id_bytes)
            .map_err(|_| PeerTrustRecordV2Error::IdentityBindingMismatch)?;

        let mut key_id_bytes = [0u8; KEY_ID_LENGTH];
        key_id_bytes.copy_from_slice(
            &input[KEY_ID_OFFSET..PUBLIC_KEY_OFFSET],
        );
        let key_id = KeyId::from_bytes(key_id_bytes);

        let mut public_key = [0u8; PUBLIC_KEY_LENGTH];
        public_key.copy_from_slice(
            &input[PUBLIC_KEY_OFFSET..ALGORITHM_OFFSET],
        );

        let algorithm = u16::from_be_bytes([
            input[ALGORITHM_OFFSET],
            input[ALGORITHM_OFFSET + 1],
        ]);

        let approved_at_unix_ms = u64::from_be_bytes(
            input[APPROVED_AT_OFFSET..REVOKED_AT_OFFSET]
                .try_into()
                .map_err(|_| PeerTrustRecordV2Error::InvalidLength)?,
        );

        let revoked_at_unix_ms = u64::from_be_bytes(
            input[REVOKED_AT_OFFSET..STATEMENT_OFFSET]
                .try_into()
                .map_err(|_| PeerTrustRecordV2Error::InvalidLength)?,
        );

        match state {
            PeerTrustStateV2::Paired if revoked_at_unix_ms != 0 => {
                return Err(PeerTrustRecordV2Error::InvalidTimestamps);
            }
            PeerTrustStateV2::Revoked if revoked_at_unix_ms == 0 => {
                return Err(PeerTrustRecordV2Error::InvalidTimestamps);
            }
            _ => {}
        }

        let approval_statement =
            IdentityStatementV2::from_bytes(&input[STATEMENT_OFFSET..])
                .map_err(|_| PeerTrustRecordV2Error::InvalidIdentityStatement)?;

        if node_id != *approval_statement.node_id()
            || key_id != approval_statement.key_id()
            || public_key != *approval_statement.public_key()
            || algorithm != approval_statement.algorithm()
        {
            return Err(PeerTrustRecordV2Error::IdentityBindingMismatch);
        }

        Ok(Self {
            state,
            node_id,
            key_id,
            public_key,
            algorithm,
            approved_at_unix_ms,
            revoked_at_unix_ms,
            approval_statement,
        })
    }

    /// Encode the canonical fixed-length representation.
    pub fn to_bytes(&self) -> [u8; PEER_TRUST_RECORD_V2_LENGTH] {
        let mut output = [0u8; PEER_TRUST_RECORD_V2_LENGTH];

        output[..PEER_TRUST_RECORD_DOMAIN.len()]
            .copy_from_slice(PEER_TRUST_RECORD_DOMAIN);

        output[VERSION_OFFSET..STATE_OFFSET]
            .copy_from_slice(&PEER_TRUST_RECORD_VERSION.to_be_bytes());

        output[STATE_OFFSET] = self.state as u8;

        output[NODE_ID_OFFSET..KEY_ID_OFFSET]
            .copy_from_slice(self.node_id.as_bytes());

        output[KEY_ID_OFFSET..PUBLIC_KEY_OFFSET]
            .copy_from_slice(self.key_id.as_bytes());

        output[PUBLIC_KEY_OFFSET..ALGORITHM_OFFSET]
            .copy_from_slice(&self.public_key);

        output[ALGORITHM_OFFSET..APPROVED_AT_OFFSET]
            .copy_from_slice(&self.algorithm.to_be_bytes());

        output[APPROVED_AT_OFFSET..REVOKED_AT_OFFSET]
            .copy_from_slice(&self.approved_at_unix_ms.to_be_bytes());

        output[REVOKED_AT_OFFSET..STATEMENT_OFFSET]
            .copy_from_slice(&self.revoked_at_unix_ms.to_be_bytes());

        output[STATEMENT_OFFSET..]
            .copy_from_slice(&self.approval_statement.to_bytes());

        output
    }

    pub const fn state(&self) -> PeerTrustStateV2 {
        self.state
    }

    pub const fn node_id(&self) -> &NodeIdV2 {
        &self.node_id
    }

    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }

    pub const fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    pub const fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub const fn approved_at_unix_ms(&self) -> u64 {
        self.approved_at_unix_ms
    }

    pub const fn revoked_at_unix_ms(&self) -> u64 {
        self.revoked_at_unix_ms
    }

    pub const fn approval_statement(&self) -> &IdentityStatementV2 {
        &self.approval_statement
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptography::DeviceKeyPair;

    fn fixture_statement() -> IdentityStatementV2 {
        let node_id = NodeIdV2::from_bytes([0x31; 32]).unwrap();
        let keypair = DeviceKeyPair::from_seed(&[0x42; 32]);

        IdentityStatementV2::create(node_id, &keypair, 1_800_000_000_000)
            .unwrap()
    }

    fn fixture_record() -> PeerTrustRecordV2 {
        PeerTrustRecordV2::paired(&fixture_statement(), 1_800_000_100_000)
            .unwrap()
    }

    #[test]
    fn paired_record_roundtrips_canonically() {
        let record = fixture_record();
        let encoded = record.to_bytes();

        assert_eq!(encoded.len(), PEER_TRUST_RECORD_V2_LENGTH);

        let restored = PeerTrustRecordV2::from_bytes(&encoded).unwrap();

        assert_eq!(restored, record);
        assert_eq!(restored.state(), PeerTrustStateV2::Paired);
        assert_eq!(restored.revoked_at_unix_ms(), 0);
        assert_eq!(restored.to_bytes(), encoded);
    }

    #[test]
    fn revoked_record_preserves_original_approval_evidence() {
        let paired = fixture_record();
        let revoked = paired.revoked(1_800_000_200_000).unwrap();

        assert_eq!(revoked.state(), PeerTrustStateV2::Revoked);
        assert_eq!(revoked.approved_at_unix_ms(), paired.approved_at_unix_ms());
        assert_eq!(revoked.approval_statement(), paired.approval_statement());
        assert_eq!(revoked.revoked_at_unix_ms(), 1_800_000_200_000);

        let restored = PeerTrustRecordV2::from_bytes(&revoked.to_bytes()).unwrap();
        assert_eq!(restored, revoked);
    }

    #[test]
    fn rejects_truncated_and_extended_records() {
        let encoded = fixture_record().to_bytes();

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded[..encoded.len() - 1]),
            Err(PeerTrustRecordV2Error::InvalidLength)
        );

        let mut extended = encoded.to_vec();
        extended.push(0);

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&extended),
            Err(PeerTrustRecordV2Error::InvalidLength)
        );
    }

    #[test]
    fn rejects_invalid_domain() {
        let mut encoded = fixture_record().to_bytes();
        encoded[0] ^= 1;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::InvalidDomain)
        );
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut encoded = fixture_record().to_bytes();
        encoded[VERSION_OFFSET..STATE_OFFSET]
            .copy_from_slice(&2u16.to_be_bytes());

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::UnsupportedVersion)
        );
    }

    #[test]
    fn rejects_unknown_state() {
        let mut encoded = fixture_record().to_bytes();
        encoded[STATE_OFFSET] = 0xFF;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::InvalidState)
        );
    }

    #[test]
    fn rejects_nonzero_revocation_timestamp_for_paired_record() {
        let mut encoded = fixture_record().to_bytes();
        encoded[REVOKED_AT_OFFSET] = 1;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::InvalidTimestamps)
        );
    }

    #[test]
    fn rejects_revoked_record_without_revocation_timestamp() {
        let mut encoded = fixture_record().to_bytes();
        encoded[STATE_OFFSET] = STATE_REVOKED;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::InvalidTimestamps)
        );
    }

    #[test]
    fn rejects_outer_identity_binding_mismatch() {
        let mut encoded = fixture_record().to_bytes();
        encoded[NODE_ID_OFFSET] ^= 1;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::IdentityBindingMismatch)
        );
    }

    #[test]
    fn rejects_tampered_approval_statement() {
        let mut encoded = fixture_record().to_bytes();
        encoded[STATEMENT_OFFSET + IDENTITY_STATEMENT_V2_LENGTH - 1] ^= 1;

        assert_eq!(
            PeerTrustRecordV2::from_bytes(&encoded),
            Err(PeerTrustRecordV2Error::InvalidIdentityStatement)
        );
    }

    #[test]
    fn cannot_revoke_an_already_revoked_record() {
        let revoked = fixture_record().revoked(1_800_000_200_000).unwrap();

        assert_eq!(
            revoked.revoked(1_800_000_300_000),
            Err(PeerTrustRecordV2Error::InvalidState)
        );
    }
}
