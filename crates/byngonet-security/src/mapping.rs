//! Pinned country-to-continent classification.
//!
//! The mapping is embedded at compile time and checked against the SHA-256
//! recorded in the repository manifest. It is classification metadata,
//! not proof of physical location or authority.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAPPING_JSON: &str = include_str!("../../../data/identity/continent-mapping.json");
const MANIFEST_JSON: &str = include_str!("../../../data/identity/manifest.json");

const EXPECTED_MAPPING_SHA256: &str =
    "5aa2fd2167316447810a4d8cba587cbcc32ea8543c4fe1746211a0402131a13d";

#[derive(Debug, Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Continent {
    Africa,
    Asia,
    Europe,
    NorthAmerica,
    SouthAmerica,
    Oceania,
    Antarctica,
}

impl Continent {
    pub const ALL: [Self; 7] = [
        Self::Africa,
        Self::Asia,
        Self::Europe,
        Self::NorthAmerica,
        Self::SouthAmerica,
        Self::Oceania,
        Self::Antarctica,
    ];

    pub const fn marker(self) -> &'static str {
        match self {
            Self::Africa => "AF",
            Self::Asia => "AS",
            Self::Europe => "EU",
            Self::NorthAmerica => "NA",
            Self::SouthAmerica => "SA",
            Self::Oceania => "OC",
            Self::Antarctica => "AN",
        }
    }

    fn from_marker(value: &str) -> Option<Self> {
        match value {
            "AF" => Some(Self::Africa),
            "AS" => Some(Self::Asia),
            "EU" => Some(Self::Europe),
            "NA" => Some(Self::NorthAmerica),
            "SA" => Some(Self::SouthAmerica),
            "OC" => Some(Self::Oceania),
            "AN" => Some(Self::Antarctica),
            _ => None,
        }
    }

    pub(crate) fn from_bytes(value: [u8; 2]) -> Option<Self> {
        let marker = std::str::from_utf8(&value).ok()?;
        Self::from_marker(marker)
    }
}

impl fmt::Display for Continent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.marker())
    }
}

/// An uppercase ISO 3166-1 alpha-2 country code.
#[derive(Debug, Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    pub fn parse(value: &str) -> Result<Self, MappingError> {
        let bytes = value.as_bytes();

        if bytes.len() != 2 || !bytes.iter().all(|byte| byte.is_ascii_uppercase()) {
            return Err(MappingError::InvalidCountryCode);
        }

        Ok(Self([bytes[0], bytes[1]]))
    }

    pub const fn as_bytes(&self) -> &[u8; 2] {
        &self.0
    }

    pub fn as_str(&self) -> &str {
        // Construction only permits two uppercase ASCII bytes.
        std::str::from_utf8(&self.0).expect("validated ASCII country code")
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum MappingError {
    InvalidJson,
    InvalidManifest,
    UnsupportedSchema,
    ChecksumMismatch,
    InvalidCountryCode,
    InvalidContinent,
    DuplicateCountry,
    CountMismatch,
    UnknownCountry,
    CountryContinentMismatch,
}

impl fmt::Display for MappingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidJson => "mapping JSON is invalid",
            Self::InvalidManifest => "mapping manifest is invalid",
            Self::UnsupportedSchema => "mapping schema version is unsupported",
            Self::ChecksumMismatch => "mapping checksum does not match the manifest",
            Self::InvalidCountryCode => "country code must be two uppercase ASCII letters",
            Self::InvalidContinent => "continent marker is invalid",
            Self::DuplicateCountry => "mapping contains a duplicate country code",
            Self::CountMismatch => "mapping entry or continent counts do not match",
            Self::UnknownCountry => "country code is not in the pinned mapping",
            Self::CountryContinentMismatch => {
                "country code does not belong to the supplied continent"
            }
        };

        f.write_str(message)
    }
}

impl std::error::Error for MappingError {}

/// Validated, immutable country classification loaded from the embedded data.
#[derive(Debug, Clone)]
pub struct CountryMapping {
    version: String,
    entries: BTreeMap<CountryCode, Continent>,
}

impl CountryMapping {
    /// Load and validate the repository's embedded mapping and manifest.
    ///
    /// This validates the raw mapping checksum before parsing its contents.
    pub fn embedded() -> Result<Self, MappingError> {
        let digest = Sha256::digest(MAPPING_JSON.as_bytes());
        let actual_checksum = hex_lower(&digest);

        if actual_checksum != EXPECTED_MAPPING_SHA256 {
            return Err(MappingError::ChecksumMismatch);
        }

        let manifest: serde_json::Value =
            serde_json::from_str(MANIFEST_JSON).map_err(|_| MappingError::InvalidManifest)?;

        if manifest["manifest_schema_version"].as_u64() != Some(1) {
            return Err(MappingError::UnsupportedSchema);
        }

        if manifest["mapping_sha256"].as_str() != Some(EXPECTED_MAPPING_SHA256)
            || manifest["mapping_file"].as_str() != Some("continent-mapping.json")
        {
            return Err(MappingError::InvalidManifest);
        }

        let manifest_version = manifest["mapping_version"]
            .as_str()
            .ok_or(MappingError::InvalidManifest)?;

        let manifest_count = manifest["record_count"]
            .as_u64()
            .ok_or(MappingError::InvalidManifest)? as usize;

        let data: serde_json::Value =
            serde_json::from_str(MAPPING_JSON).map_err(|_| MappingError::InvalidJson)?;

        if data["schema_version"].as_u64() != Some(1) {
            return Err(MappingError::UnsupportedSchema);
        }

        if data["mapping_version"].as_str() != Some(manifest_version) {
            return Err(MappingError::InvalidManifest);
        }

        let data_count = data["entry_count"]
            .as_u64()
            .ok_or(MappingError::InvalidJson)? as usize;

        if data_count != manifest_count {
            return Err(MappingError::CountMismatch);
        }

        let entries_json = data["entries"]
            .as_array()
            .ok_or(MappingError::InvalidJson)?;

        if entries_json.len() != manifest_count {
            return Err(MappingError::CountMismatch);
        }

        let mut entries = BTreeMap::new();
        let mut actual_counts: BTreeMap<String, usize> = BTreeMap::new();

        for entry in entries_json {
            let code = entry["alpha2"].as_str().ok_or(MappingError::InvalidJson)?;
            let marker = entry["continent"]
                .as_str()
                .ok_or(MappingError::InvalidJson)?;

            let country = CountryCode::parse(code)?;
            let continent = Continent::from_marker(marker).ok_or(MappingError::InvalidContinent)?;

            if entries.insert(country, continent).is_some() {
                return Err(MappingError::DuplicateCountry);
            }

            *actual_counts.entry(marker.to_owned()).or_insert(0) += 1;
        }

        if entries.len() != manifest_count {
            return Err(MappingError::CountMismatch);
        }

        let expected_counts = manifest["continent_counts"]
            .as_object()
            .ok_or(MappingError::InvalidManifest)?;

        if expected_counts.len() != Continent::ALL.len() {
            return Err(MappingError::CountMismatch);
        }

        for continent in Continent::ALL {
            let marker = continent.marker();

            let expected = expected_counts
                .get(marker)
                .and_then(serde_json::Value::as_u64)
                .ok_or(MappingError::InvalidManifest)? as usize;

            if actual_counts.get(marker).copied().unwrap_or(0) != expected {
                return Err(MappingError::CountMismatch);
            }
        }

        let declared_markers = data["continent_markers"]
            .as_array()
            .ok_or(MappingError::InvalidJson)?;

        let declared: BTreeSet<&str> = declared_markers
            .iter()
            .map(|value| value.as_str().ok_or(MappingError::InvalidJson))
            .collect::<Result<_, _>>()?;

        let expected: BTreeSet<&str> = Continent::ALL
            .iter()
            .map(|continent| continent.marker())
            .collect();

        if declared != expected {
            return Err(MappingError::CountMismatch);
        }

        Ok(Self {
            version: manifest_version.to_owned(),
            entries,
        })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn classify(&self, country: &CountryCode) -> Option<Continent> {
        self.entries.get(country).copied()
    }

    pub fn validate(
        &self,
        country: &CountryCode,
        continent: Continent,
    ) -> Result<(), MappingError> {
        match self.classify(country) {
            None => Err(MappingError::UnknownCountry),
            Some(actual) if actual != continent => Err(MappingError::CountryContinentMismatch),
            Some(_) => Ok(()),
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut output = String::with_capacity(bytes.len() * 2);

    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }

    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_mapping_passes_integrity_checks() {
        let mapping = CountryMapping::embedded().unwrap();

        assert_eq!(mapping.version(), "1.0.0");
        assert_eq!(mapping.len(), 249);
        assert!(!mapping.is_empty());
    }

    #[test]
    fn all_continents_have_expected_markers() {
        let markers: BTreeSet<&str> = Continent::ALL
            .iter()
            .map(|continent| continent.marker())
            .collect();

        assert_eq!(
            markers,
            BTreeSet::from(["AF", "AS", "EU", "NA", "SA", "OC", "AN"])
        );
    }

    #[test]
    fn country_classification_matches_pinned_data() {
        let mapping = CountryMapping::embedded().unwrap();

        let kenya = CountryCode::parse("KE").unwrap();
        assert_eq!(mapping.classify(&kenya), Some(Continent::Africa));

        let antarctica = CountryCode::parse("AQ").unwrap();
        assert_eq!(mapping.classify(&antarctica), Some(Continent::Antarctica));

        let taiwan = CountryCode::parse("TW").unwrap();
        assert_eq!(mapping.classify(&taiwan), Some(Continent::Asia));
    }

    #[test]
    fn rejects_country_continent_mismatch() {
        let mapping = CountryMapping::embedded().unwrap();
        let kenya = CountryCode::parse("KE").unwrap();

        assert_eq!(
            mapping.validate(&kenya, Continent::Europe),
            Err(MappingError::CountryContinentMismatch)
        );
    }

    #[test]
    fn country_codes_require_uppercase_ascii() {
        assert!(CountryCode::parse("KE").is_ok());
        assert_eq!(
            CountryCode::parse("ke"),
            Err(MappingError::InvalidCountryCode)
        );
        assert_eq!(
            CountryCode::parse("K1"),
            Err(MappingError::InvalidCountryCode)
        );
        assert_eq!(
            CountryCode::parse("KEN"),
            Err(MappingError::InvalidCountryCode)
        );
    }
}
