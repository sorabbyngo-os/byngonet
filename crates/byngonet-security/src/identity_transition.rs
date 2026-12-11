//! Signed transitions between geographic NodeId classifications.
//!
//! A transition preserves the cryptographic identity. It does not transfer
//! membership, permissions, authorization grants, or trusted relationships.

use crate::cryptography::DeviceKeyPair;
use crate::identity_statement::IdentityStatement;
use crate::mapping::{CountryMapping, MappingError};
use crate::node_id::{NODE_ID_BINARY_LENGTH, NodeId};

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

const DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-TRANSITION-V1";

const VERSION: u16 = 1;
const REASON_COUNTRY_CHANGE: u8 = 1;
const REASON_CONTINENT_CHANGE: u8 = 2;

const SIGNED_FIELDS_LENGTH: usize = DOMAIN.len() + 2 + NODE_ID_BINARY_LENGTH * 2 + 32 + 32 + 1 + 8;

pub const IDENTITY_TRANSITION_LENGTH: usize = SIGNED_FIELDS_LENGTH + 64 + 64;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
pub enum TransitionReason {
    CountryMarkerChange = REASON_COUNTRY_CHANGE,
    ContinentChange = REASON_CONTINENT_CHANGE,
}

impl TransitionReason {
    fn from_byte(value: u8) -> Result<Self, IdentityTransitionError> {
        match value {
            REASON_COUNTRY_CHANGE => Ok(Self::CountryMarkerChange),
            REASON_CONTINENT_CHANGE => Ok(Self::ContinentChange),
            _ => Err(IdentityTransitionError::InvalidReason),
        }
    }
}

#[derive(Debug)]
pub enum IdentityTransitionError {
    InvalidLength,
    InvalidDomain,
    UnsupportedVersion,
    InvalidReason,
    InvalidNodeId,
    InvalidTransition,
    IdentityKeyMismatch,
    InvalidPreviousStatement,
    InvalidNewStatement,
    InvalidPreviousSignature,
    InvalidNewSignature,
    Mapping(MappingError),
}

impl fmt::Display for IdentityTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "identity transition has an invalid length",
            Self::InvalidDomain => "identity transition domain is invalid",
            Self::UnsupportedVersion => "identity transition version is unsupported",
            Self::InvalidReason => "identity transition reason is invalid",
            Self::InvalidNodeId => "identity transition NodeId is invalid",
            Self::InvalidTransition => "identity transition violates geographic rules",
            Self::IdentityKeyMismatch => "identity transition cryptographic keys do not match",
            Self::InvalidPreviousStatement => "previous identity statement is invalid",
            Self::InvalidNewStatement => "new identity statement is invalid",
            Self::InvalidPreviousSignature => "previous identity transition signature is invalid",
            Self::InvalidNewSignature => "new identity transition signature is invalid",
            Self::Mapping(_) => "identity transition mapping validation failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for IdentityTransitionError {}

impl From<MappingError> for IdentityTransitionError {
    fn from(error: MappingError) -> Self {
        Self::Mapping(error)
    }
}

/// A dual-role signed transition between two NodeId identity statements.
///
/// Both signatures are produced by the retained device identity key.
/// They sign distinct role-specific messages: previous-identity approval
/// and new-identity acceptance.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct IdentityTransition {
    previous_node_id: NodeId,
    new_node_id: NodeId,
    previous_statement_hash: [u8; 32],
    new_statement_hash: [u8; 32],
    reason: TransitionReason,
    issued_at_unix_ms: u64,
    previous_signature: [u8; 64],
    new_signature: [u8; 64],
}

impl IdentityTransition {
    pub(crate) fn create(
        previous: &IdentityStatement,
        new: &IdentityStatement,
        key_pair: &DeviceKeyPair,
        issued_at_unix_ms: u64,
    ) -> Result<Self, IdentityTransitionError> {
        previous
            .verify()
            .map_err(|_| IdentityTransitionError::InvalidPreviousStatement)?;

        new.verify()
            .map_err(|_| IdentityTransitionError::InvalidNewStatement)?;

        if previous.public_key() != key_pair.public_key()
            || new.public_key() != key_pair.public_key()
            || previous.key_id() != key_pair.key_id()
            || new.key_id() != key_pair.key_id()
        {
            return Err(IdentityTransitionError::IdentityKeyMismatch);
        }

        let reason = validate_geographic_transition(previous.node_id(), new.node_id())?;

        let mut transition = Self {
            previous_node_id: *previous.node_id(),
            new_node_id: *new.node_id(),
            previous_statement_hash: statement_hash(previous),
            new_statement_hash: statement_hash(new),
            reason,
            issued_at_unix_ms,
            previous_signature: [0; 64],
            new_signature: [0; 64],
        };

        let signing_bytes = transition.signing_bytes();

        transition.previous_signature = key_pair.sign(&role_message(&signing_bytes, b"PREVIOUS"));

        transition.new_signature = key_pair.sign(&role_message(&signing_bytes, b"NEW"));

        Ok(transition)
    }

    /// Parse the exact canonical binary representation.
    ///
    /// Parsing validates NodeId encodings and transition structure.
    /// Call verify() with both identity statements to authenticate it.
    pub fn from_bytes(
        input: &[u8],
        mapping: &CountryMapping,
    ) -> Result<Self, IdentityTransitionError> {
        if input.len() != IDENTITY_TRANSITION_LENGTH {
            return Err(IdentityTransitionError::InvalidLength);
        }

        if input.get(..DOMAIN.len()) != Some(DOMAIN) {
            return Err(IdentityTransitionError::InvalidDomain);
        }

        let mut offset = DOMAIN.len();

        let version = read_u16(input, &mut offset)?;

        if version != VERSION {
            return Err(IdentityTransitionError::UnsupportedVersion);
        }

        let previous_node_id = read_node_id(input, &mut offset, mapping)?;
        let new_node_id = read_node_id(input, &mut offset, mapping)?;

        let previous_statement_hash = read_array::<32>(input, &mut offset)?;
        let new_statement_hash = read_array::<32>(input, &mut offset)?;

        let reason = TransitionReason::from_byte(read_u8(input, &mut offset)?)?;

        let issued_at_unix_ms = u64::from_be_bytes(read_array::<8>(input, &mut offset)?);

        let previous_signature = read_array::<64>(input, &mut offset)?;
        let new_signature = read_array::<64>(input, &mut offset)?;

        let transition = Self {
            previous_node_id,
            new_node_id,
            previous_statement_hash,
            new_statement_hash,
            reason,
            issued_at_unix_ms,
            previous_signature,
            new_signature,
        };

        let actual_reason =
            validate_geographic_transition(&transition.previous_node_id, &transition.new_node_id)?;

        if actual_reason != transition.reason {
            return Err(IdentityTransitionError::InvalidTransition);
        }

        Ok(transition)
    }

    /// Verify both identity statements, their hashes, and both signatures.
    pub fn verify(
        &self,
        previous: &IdentityStatement,
        new: &IdentityStatement,
    ) -> Result<(), IdentityTransitionError> {
        previous
            .verify()
            .map_err(|_| IdentityTransitionError::InvalidPreviousStatement)?;

        new.verify()
            .map_err(|_| IdentityTransitionError::InvalidNewStatement)?;

        if previous.node_id() != &self.previous_node_id
            || new.node_id() != &self.new_node_id
            || statement_hash(previous) != self.previous_statement_hash
            || statement_hash(new) != self.new_statement_hash
        {
            return Err(IdentityTransitionError::InvalidTransition);
        }

        if previous.public_key() != new.public_key() || previous.key_id() != new.key_id() {
            return Err(IdentityTransitionError::IdentityKeyMismatch);
        }

        let reason = validate_geographic_transition(previous.node_id(), new.node_id())?;

        if reason != self.reason {
            return Err(IdentityTransitionError::InvalidTransition);
        }

        let verifying_key = VerifyingKey::from_bytes(previous.public_key())
            .map_err(|_| IdentityTransitionError::InvalidPreviousSignature)?;

        let signing_bytes = self.signing_bytes();

        verifying_key
            .verify_strict(
                &role_message(&signing_bytes, b"PREVIOUS"),
                &Signature::from_bytes(&self.previous_signature),
            )
            .map_err(|_| IdentityTransitionError::InvalidPreviousSignature)?;

        verifying_key
            .verify_strict(
                &role_message(&signing_bytes, b"NEW"),
                &Signature::from_bytes(&self.new_signature),
            )
            .map_err(|_| IdentityTransitionError::InvalidNewSignature)?;

        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut output = self.signing_bytes();
        output.extend_from_slice(&self.previous_signature);
        output.extend_from_slice(&self.new_signature);
        output
    }

    pub const fn previous_node_id(&self) -> &NodeId {
        &self.previous_node_id
    }

    pub const fn new_node_id(&self) -> &NodeId {
        &self.new_node_id
    }

    pub const fn reason(&self) -> TransitionReason {
        self.reason
    }

    pub const fn issued_at_unix_ms(&self) -> u64 {
        self.issued_at_unix_ms
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut output = Vec::with_capacity(SIGNED_FIELDS_LENGTH);

        output.extend_from_slice(DOMAIN);
        output.extend_from_slice(&VERSION.to_be_bytes());
        output.extend_from_slice(self.previous_node_id.as_bytes());
        output.extend_from_slice(self.new_node_id.as_bytes());
        output.extend_from_slice(&self.previous_statement_hash);
        output.extend_from_slice(&self.new_statement_hash);
        output.push(self.reason as u8);
        output.extend_from_slice(&self.issued_at_unix_ms.to_be_bytes());

        output
    }
}

fn validate_geographic_transition(
    previous: &NodeId,
    new: &NodeId,
) -> Result<TransitionReason, IdentityTransitionError> {
    if previous == new {
        return Err(IdentityTransitionError::InvalidTransition);
    }

    if previous.continent() == new.continent() {
        if previous.random_component() != new.random_component()
            || previous.country() == new.country()
        {
            return Err(IdentityTransitionError::InvalidTransition);
        }

        return Ok(TransitionReason::CountryMarkerChange);
    }

    if previous.random_component() == new.random_component() {
        return Err(IdentityTransitionError::InvalidTransition);
    }

    Ok(TransitionReason::ContinentChange)
}

fn statement_hash(statement: &IdentityStatement) -> [u8; 32] {
    Sha256::digest(statement.to_bytes()).into()
}

fn role_message(fields: &[u8], role: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(fields.len() + role.len() + 1);
    output.extend_from_slice(fields);
    output.push(0);
    output.extend_from_slice(role);
    output
}

fn read_u8(input: &[u8], offset: &mut usize) -> Result<u8, IdentityTransitionError> {
    let value = *input
        .get(*offset)
        .ok_or(IdentityTransitionError::InvalidLength)?;

    *offset += 1;
    Ok(value)
}

fn read_u16(input: &[u8], offset: &mut usize) -> Result<u16, IdentityTransitionError> {
    Ok(u16::from_be_bytes(read_array::<2>(input, offset)?))
}

fn read_array<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], IdentityTransitionError> {
    let end = offset
        .checked_add(N)
        .ok_or(IdentityTransitionError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(IdentityTransitionError::InvalidLength)?;

    *offset = end;

    bytes
        .try_into()
        .map_err(|_| IdentityTransitionError::InvalidLength)
}

fn read_node_id(
    input: &[u8],
    offset: &mut usize,
    mapping: &CountryMapping,
) -> Result<NodeId, IdentityTransitionError> {
    let bytes = read_array::<NODE_ID_BINARY_LENGTH>(input, offset)?;

    NodeId::from_bytes(bytes, mapping).map_err(|_| IdentityTransitionError::InvalidNodeId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cryptography::DeviceKeyPair;
    use crate::identity_statement::IdentityStatement;
    use crate::mapping::{Continent, CountryCode, CountryMapping};

    fn fixture(
        continent: Continent,
        country: Option<&str>,
        random_seed: u8,
        key_pair: &DeviceKeyPair,
        timestamp: u64,
    ) -> (CountryMapping, IdentityStatement) {
        let mapping = CountryMapping::embedded().unwrap();

        let country = country.map(|value| CountryCode::parse(value).unwrap());

        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];
        bytes[0] = 1;
        bytes[1..3].copy_from_slice(continent.marker().as_bytes());

        match country {
            Some(country) => {
                bytes[3] = 1;
                bytes[4..6].copy_from_slice(country.as_bytes());
            }
            None => {
                bytes[3] = 0;
                bytes[4..6].copy_from_slice(&[0, 0]);
            }
        }

        bytes[6..38].fill(random_seed);

        let node_id = NodeId::from_bytes(bytes, &mapping).unwrap();

        let statement = IdentityStatement::create(node_id, key_pair, timestamp);

        (mapping, statement)
    }

    #[test]
    fn country_marker_transition_preserves_random_component() {
        let key_pair = DeviceKeyPair::from_seed(&[0x41; 32]);

        let (mapping, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Africa,
            Some("ZA"),
            0x11,
            &key_pair,
            1_800_000_000_001,
        );

        let transition =
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002).unwrap();

        assert_eq!(transition.reason(), TransitionReason::CountryMarkerChange);

        assert!(transition.verify(&previous, &new).is_ok());

        let bytes = transition.to_bytes();
        let decoded = IdentityTransition::from_bytes(&bytes, &mapping).unwrap();

        assert_eq!(decoded, transition);
        assert!(decoded.verify(&previous, &new).is_ok());
    }

    #[test]
    fn continent_transition_requires_new_random_component() {
        let key_pair = DeviceKeyPair::from_seed(&[0x42; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Europe,
            Some("DE"),
            0x22,
            &key_pair,
            1_800_000_000_001,
        );

        let transition =
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002).unwrap();

        assert_eq!(transition.reason(), TransitionReason::ContinentChange);

        assert!(transition.verify(&previous, &new).is_ok());
    }

    #[test]
    fn rejects_country_change_that_changes_random_component() {
        let key_pair = DeviceKeyPair::from_seed(&[0x43; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Africa,
            Some("ZA"),
            0x22,
            &key_pair,
            1_800_000_000_001,
        );

        assert!(matches!(
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002),
            Err(IdentityTransitionError::InvalidTransition)
        ));
    }

    #[test]
    fn rejects_continent_change_that_reuses_random_component() {
        let key_pair = DeviceKeyPair::from_seed(&[0x44; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Europe,
            Some("DE"),
            0x11,
            &key_pair,
            1_800_000_000_001,
        );

        assert!(matches!(
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002),
            Err(IdentityTransitionError::InvalidTransition)
        ));
    }

    #[test]
    fn rejects_transition_with_different_identity_key() {
        let first_key = DeviceKeyPair::from_seed(&[0x45; 32]);
        let second_key = DeviceKeyPair::from_seed(&[0x46; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &first_key,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Europe,
            Some("DE"),
            0x22,
            &second_key,
            1_800_000_000_001,
        );

        assert!(matches!(
            IdentityTransition::create(&previous, &new, &first_key, 1_800_000_000_002),
            Err(IdentityTransitionError::IdentityKeyMismatch)
        ));
    }

    #[test]
    fn rejects_modified_transition_signature() {
        let key_pair = DeviceKeyPair::from_seed(&[0x47; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Europe,
            Some("DE"),
            0x22,
            &key_pair,
            1_800_000_000_001,
        );

        let mut transition =
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002).unwrap();

        transition.new_signature[0] ^= 1;

        assert!(matches!(
            transition.verify(&previous, &new),
            Err(IdentityTransitionError::InvalidNewSignature)
        ));
    }

    #[test]
    fn rejects_transition_bound_to_different_statement() {
        let key_pair = DeviceKeyPair::from_seed(&[0x48; 32]);

        let (_, previous) = fixture(
            Continent::Africa,
            Some("KE"),
            0x11,
            &key_pair,
            1_800_000_000_000,
        );

        let (_, new) = fixture(
            Continent::Europe,
            Some("DE"),
            0x22,
            &key_pair,
            1_800_000_000_001,
        );

        let transition =
            IdentityTransition::create(&previous, &new, &key_pair, 1_800_000_000_002).unwrap();

        let (_, substituted) = fixture(
            Continent::Europe,
            Some("DE"),
            0x33,
            &key_pair,
            1_800_000_000_003,
        );

        assert!(matches!(
            transition.verify(&previous, &substituted),
            Err(IdentityTransitionError::InvalidTransition)
        ));
    }
}
