//! Private, canonical codecs for crash-safe V1-to-V2 identity migration.
//!
//! Journal buffers contain a serialized V2 private-key seed and are therefore
//! zeroized. The active marker contains public identity evidence only.

use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

use crate::identity_continuity::IdentityContinuityProofV1ToV2;
use crate::identity_statement::{IDENTITY_STATEMENT_LENGTH, IdentityStatement};
use crate::identity_statement_v2::{IDENTITY_STATEMENT_V2_LENGTH, IdentityStatementV2};
use crate::mapping::CountryMapping;
use crate::persistent_identity_v2::{PERSISTENT_IDENTITY_V2_RECORD_LENGTH, PersistentIdentityV2};

const JOURNAL_MAGIC: &[u8; 8] = b"BYNGMIG\0";
const MARKER_MAGIC: &[u8; 8] = b"BYNGACT\0";
const FORMAT_VERSION: u32 = 1;
const ACTIVE_IDENTITY_VERSION_V2: u32 = 2;
const VERSION_FIELD_LENGTH: usize = 4;
const DIGEST_LENGTH: usize = 32;

const JOURNAL_LENGTH: usize = 8
    + VERSION_FIELD_LENGTH
    + IDENTITY_STATEMENT_LENGTH
    + IDENTITY_STATEMENT_V2_LENGTH
    + crate::identity_continuity::IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH
    + PERSISTENT_IDENTITY_V2_RECORD_LENGTH;

const MARKER_LENGTH: usize = 8
    + VERSION_FIELD_LENGTH
    + VERSION_FIELD_LENGTH
    + IDENTITY_STATEMENT_LENGTH
    + IDENTITY_STATEMENT_V2_LENGTH
    + crate::identity_continuity::IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH
    + DIGEST_LENGTH;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum MigrationStorageCodecError {
    InvalidLength,
    InvalidMagic,
    UnsupportedFormatVersion,
    UnsupportedActiveIdentityVersion,
    InvalidV1Statement,
    InvalidV2Statement,
    InvalidContinuityProof,
    InvalidV2Record,
    V2RecordStatementMismatch,
}

impl fmt::Display for MigrationStorageCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidLength => "migration storage structure has an invalid length",
            Self::InvalidMagic => "migration storage structure has invalid magic",
            Self::UnsupportedFormatVersion => "migration storage format version is unsupported",
            Self::UnsupportedActiveIdentityVersion => "active identity version is unsupported",
            Self::InvalidV1Statement => "migration V1 identity statement is invalid",
            Self::InvalidV2Statement => "migration V2 identity statement is invalid",
            Self::InvalidContinuityProof => "migration continuity proof is invalid",
            Self::InvalidV2Record => "migration V2 identity record is invalid",
            Self::V2RecordStatementMismatch => "V2 record does not match migration statement",
        };
        f.write_str(message)
    }
}

impl std::error::Error for MigrationStorageCodecError {}

pub(crate) struct MigrationJournal {
    v1_statement: IdentityStatement,
    v2_statement: IdentityStatementV2,
    proof: IdentityContinuityProofV1ToV2,
    v2_record: Zeroizing<Vec<u8>>,
}

impl MigrationJournal {
    pub(crate) fn encode(
        v1_statement: &IdentityStatement,
        v2_statement: &IdentityStatementV2,
        proof: &IdentityContinuityProofV1ToV2,
        v2_record: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, MigrationStorageCodecError> {
        validate_components(v1_statement, v2_statement, proof)?;

        validate_v2_record(v2_record, v2_statement)?;

        let mut output = Zeroizing::new(Vec::with_capacity(JOURNAL_LENGTH));
        output.extend_from_slice(JOURNAL_MAGIC);
        output.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        output.extend_from_slice(&v1_statement.to_bytes());
        output.extend_from_slice(&v2_statement.to_bytes());
        output.extend_from_slice(&proof.to_bytes());
        output.extend_from_slice(v2_record);

        if output.len() != JOURNAL_LENGTH {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        Ok(output)
    }

    pub(crate) fn decode(
        input: &[u8],
        mapping: &CountryMapping,
    ) -> Result<Self, MigrationStorageCodecError> {
        if input.len() != JOURNAL_LENGTH {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        if input.get(..8) != Some(JOURNAL_MAGIC.as_slice()) {
            return Err(MigrationStorageCodecError::InvalidMagic);
        }

        let mut offset = 8;
        let version = read_u32(input, &mut offset)?;

        if version != FORMAT_VERSION {
            return Err(MigrationStorageCodecError::UnsupportedFormatVersion);
        }

        let v1_statement = parse_v1_statement(input, &mut offset, mapping)?;
        let v2_statement = parse_v2_statement(input, &mut offset)?;
        let proof = parse_proof(input, &mut offset)?;

        validate_components(&v1_statement, &v2_statement, &proof)?;

        let record_end = offset
            .checked_add(PERSISTENT_IDENTITY_V2_RECORD_LENGTH)
            .ok_or(MigrationStorageCodecError::InvalidLength)?;

        let v2_record = Zeroizing::new(
            input
                .get(offset..record_end)
                .ok_or(MigrationStorageCodecError::InvalidLength)?
                .to_vec(),
        );

        if record_end != input.len() {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        validate_v2_record(&v2_record, &v2_statement)?;

        Ok(Self {
            v1_statement,
            v2_statement,
            proof,
            v2_record,
        })
    }

    pub(crate) const fn v1_statement(&self) -> &IdentityStatement {
        &self.v1_statement
    }

    pub(crate) const fn v2_statement(&self) -> &IdentityStatementV2 {
        &self.v2_statement
    }

    pub(crate) const fn proof(&self) -> &IdentityContinuityProofV1ToV2 {
        &self.proof
    }

    pub(crate) fn v2_record(&self) -> &[u8] {
        &self.v2_record
    }

    pub(crate) fn into_v2_record(self) -> Zeroizing<Vec<u8>> {
        self.v2_record
    }
}

pub(crate) struct ActiveIdentityMarker {
    v1_statement: IdentityStatement,
    v2_statement: IdentityStatementV2,
    proof: IdentityContinuityProofV1ToV2,
    v2_record_digest: [u8; DIGEST_LENGTH],
}

impl ActiveIdentityMarker {
    pub(crate) fn encode(
        v1_statement: &IdentityStatement,
        v2_statement: &IdentityStatementV2,
        proof: &IdentityContinuityProofV1ToV2,
        v2_record_digest: [u8; DIGEST_LENGTH],
    ) -> Result<Vec<u8>, MigrationStorageCodecError> {
        validate_components(v1_statement, v2_statement, proof)?;

        let mut output = Vec::with_capacity(MARKER_LENGTH);
        output.extend_from_slice(MARKER_MAGIC);
        output.extend_from_slice(&FORMAT_VERSION.to_be_bytes());
        output.extend_from_slice(&ACTIVE_IDENTITY_VERSION_V2.to_be_bytes());
        output.extend_from_slice(&v1_statement.to_bytes());
        output.extend_from_slice(&v2_statement.to_bytes());
        output.extend_from_slice(&proof.to_bytes());
        output.extend_from_slice(&v2_record_digest);

        if output.len() != MARKER_LENGTH {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        Ok(output)
    }

    pub(crate) fn decode(
        input: &[u8],
        mapping: &CountryMapping,
    ) -> Result<Self, MigrationStorageCodecError> {
        if input.len() != MARKER_LENGTH {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        if input.get(..8) != Some(MARKER_MAGIC.as_slice()) {
            return Err(MigrationStorageCodecError::InvalidMagic);
        }

        let mut offset = 8;
        let version = read_u32(input, &mut offset)?;

        if version != FORMAT_VERSION {
            return Err(MigrationStorageCodecError::UnsupportedFormatVersion);
        }

        let active_version = read_u32(input, &mut offset)?;

        if active_version != ACTIVE_IDENTITY_VERSION_V2 {
            return Err(MigrationStorageCodecError::UnsupportedActiveIdentityVersion);
        }

        let v1_statement = parse_v1_statement(input, &mut offset, mapping)?;
        let v2_statement = parse_v2_statement(input, &mut offset)?;
        let proof = parse_proof(input, &mut offset)?;

        validate_components(&v1_statement, &v2_statement, &proof)?;

        let digest_end = offset
            .checked_add(DIGEST_LENGTH)
            .ok_or(MigrationStorageCodecError::InvalidLength)?;

        let digest_slice = input
            .get(offset..digest_end)
            .ok_or(MigrationStorageCodecError::InvalidLength)?;

        if digest_end != input.len() {
            return Err(MigrationStorageCodecError::InvalidLength);
        }

        let mut v2_record_digest = [0u8; DIGEST_LENGTH];
        v2_record_digest.copy_from_slice(digest_slice);

        Ok(Self {
            v1_statement,
            v2_statement,
            proof,
            v2_record_digest,
        })
    }

    pub(crate) const fn v1_statement(&self) -> &IdentityStatement {
        &self.v1_statement
    }

    pub(crate) const fn v2_statement(&self) -> &IdentityStatementV2 {
        &self.v2_statement
    }

    pub(crate) const fn proof(&self) -> &IdentityContinuityProofV1ToV2 {
        &self.proof
    }

    pub(crate) const fn v2_record_digest(&self) -> &[u8; DIGEST_LENGTH] {
        &self.v2_record_digest
    }
}

pub(crate) fn digest_v2_record(record: &[u8]) -> [u8; DIGEST_LENGTH] {
    Sha256::digest(record).into()
}

fn validate_components(
    v1: &IdentityStatement,
    v2: &IdentityStatementV2,
    proof: &IdentityContinuityProofV1ToV2,
) -> Result<(), MigrationStorageCodecError> {
    v1.verify()
        .map_err(|_| MigrationStorageCodecError::InvalidV1Statement)?;

    v2.verify()
        .map_err(|_| MigrationStorageCodecError::InvalidV2Statement)?;

    proof
        .verify(v1, v2)
        .map_err(|_| MigrationStorageCodecError::InvalidContinuityProof)?;

    Ok(())
}

fn validate_v2_record(
    record: &[u8],
    expected_statement: &IdentityStatementV2,
) -> Result<(), MigrationStorageCodecError> {
    let identity = PersistentIdentityV2::from_record_bytes(record)
        .map_err(|_| MigrationStorageCodecError::InvalidV2Record)?;

    if identity.statement() != expected_statement {
        return Err(MigrationStorageCodecError::V2RecordStatementMismatch);
    }

    Ok(())
}

fn parse_v1_statement(
    input: &[u8],
    offset: &mut usize,
    mapping: &CountryMapping,
) -> Result<IdentityStatement, MigrationStorageCodecError> {
    let end = offset
        .checked_add(IDENTITY_STATEMENT_LENGTH)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    *offset = end;

    let statement = IdentityStatement::from_bytes(bytes, mapping)
        .map_err(|_| MigrationStorageCodecError::InvalidV1Statement)?;

    statement
        .verify()
        .map_err(|_| MigrationStorageCodecError::InvalidV1Statement)?;

    Ok(statement)
}

fn parse_v2_statement(
    input: &[u8],
    offset: &mut usize,
) -> Result<IdentityStatementV2, MigrationStorageCodecError> {
    let end = offset
        .checked_add(IDENTITY_STATEMENT_V2_LENGTH)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    *offset = end;

    IdentityStatementV2::from_bytes(bytes)
        .map_err(|_| MigrationStorageCodecError::InvalidV2Statement)
}

fn parse_proof(
    input: &[u8],
    offset: &mut usize,
) -> Result<IdentityContinuityProofV1ToV2, MigrationStorageCodecError> {
    let length = crate::identity_continuity::IDENTITY_CONTINUITY_PROOF_V1_TO_V2_LENGTH;

    let end = offset
        .checked_add(length)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    *offset = end;

    IdentityContinuityProofV1ToV2::from_bytes(bytes)
        .map_err(|_| MigrationStorageCodecError::InvalidContinuityProof)
}

fn read_u32(input: &[u8], offset: &mut usize) -> Result<u32, MigrationStorageCodecError> {
    let end = offset
        .checked_add(4)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    let bytes = input
        .get(*offset..end)
        .ok_or(MigrationStorageCodecError::InvalidLength)?;

    *offset = end;

    Ok(u32::from_be_bytes(
        bytes
            .try_into()
            .map_err(|_| MigrationStorageCodecError::InvalidLength)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapping::{Continent, CountryCode};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn fixture() -> (
        CountryMapping,
        IdentityStatement,
        IdentityStatementV2,
        IdentityContinuityProofV1ToV2,
        Zeroizing<Vec<u8>>,
    ) {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("KE").unwrap();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        let v1 = crate::persistent_identity::PersistentIdentity::generate(
            Continent::Africa,
            Some(country),
            &mapping,
            timestamp,
        )
        .unwrap();

        let v1_statement = v1.statement().clone();
        let migration = v1.migrate_to_v2(timestamp + 1).unwrap();
        let (v2, proof) = migration.into_parts();
        let v2_statement = v2.statement().clone();
        let record = v2.to_record_bytes();

        (mapping, v1_statement, v2_statement, proof, record)
    }

    #[test]
    fn migration_journal_roundtrips_and_validates_record() {
        let (mapping, v1, v2, proof, record) = fixture();

        let encoded = MigrationJournal::encode(&v1, &v2, &proof, &record).unwrap();
        assert_eq!(encoded.len(), JOURNAL_LENGTH);

        let decoded = MigrationJournal::decode(&encoded, &mapping).unwrap();

        assert_eq!(decoded.v1_statement(), &v1);
        assert_eq!(decoded.v2_statement(), &v2);
        assert_eq!(decoded.proof(), &proof);
        assert_eq!(decoded.v2_record(), record.as_slice());
    }

    #[test]
    fn active_marker_roundtrips_public_continuity_evidence() {
        let (mapping, v1, v2, proof, record) = fixture();
        let digest = digest_v2_record(&record);

        let encoded = ActiveIdentityMarker::encode(&v1, &v2, &proof, digest).unwrap();
        assert_eq!(encoded.len(), MARKER_LENGTH);

        let decoded = ActiveIdentityMarker::decode(&encoded, &mapping).unwrap();

        assert_eq!(decoded.v1_statement(), &v1);
        assert_eq!(decoded.v2_statement(), &v2);
        assert_eq!(decoded.proof(), &proof);
        assert_eq!(decoded.v2_record_digest(), &digest);
    }

    #[test]
    fn journal_rejects_truncation_and_trailing_data() {
        let (mapping, v1, v2, proof, record) = fixture();
        let encoded = MigrationJournal::encode(&v1, &v2, &proof, &record).unwrap();

        assert_eq!(
            MigrationJournal::decode(&encoded[..encoded.len() - 1], &mapping).err(),
            Some(MigrationStorageCodecError::InvalidLength),
        );

        let mut extended = encoded.to_vec();
        extended.push(0);

        assert_eq!(
            MigrationJournal::decode(&extended, &mapping).err(),
            Some(MigrationStorageCodecError::InvalidLength),
        );
    }

    #[test]
    fn journal_rejects_record_substitution() {
        let (mapping, v1, v2, proof, record) = fixture();
        let mut encoded = MigrationJournal::encode(&v1, &v2, &proof, &record).unwrap();

        let record_offset = JOURNAL_LENGTH - PERSISTENT_IDENTITY_V2_RECORD_LENGTH;
        encoded[record_offset] ^= 1;

        assert_eq!(
            MigrationJournal::decode(&encoded, &mapping).err(),
            Some(MigrationStorageCodecError::InvalidV2Record),
        );
    }

    #[test]
    fn marker_rejects_invalid_magic_and_versions() {
        let (mapping, v1, v2, proof, record) = fixture();
        let digest = digest_v2_record(&record);
        let encoded = ActiveIdentityMarker::encode(&v1, &v2, &proof, digest).unwrap();

        let mut bad_magic = encoded.clone();
        bad_magic[0] ^= 1;
        assert_eq!(
            ActiveIdentityMarker::decode(&bad_magic, &mapping).err(),
            Some(MigrationStorageCodecError::InvalidMagic),
        );

        let mut bad_version = encoded.clone();
        bad_version[8..12].copy_from_slice(&99u32.to_be_bytes());
        assert_eq!(
            ActiveIdentityMarker::decode(&bad_version, &mapping).err(),
            Some(MigrationStorageCodecError::UnsupportedFormatVersion),
        );

        let mut bad_active_version = encoded;
        bad_active_version[12..16].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(
            ActiveIdentityMarker::decode(&bad_active_version, &mapping).err(),
            Some(MigrationStorageCodecError::UnsupportedActiveIdentityVersion),
        );
    }
}
