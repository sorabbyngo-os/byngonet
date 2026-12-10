//! Canonical version-1 Byngonet NodeId.
//!
//! Binary layout (38 bytes):
//!   0       format version: 0x01
//!   1..=2   uppercase ASCII continent marker
//!   3       country-present flag: 0x00 or 0x01
//!   4..=5   uppercase ASCII country code, or zero bytes
//!   6..=37  32-byte cryptographically random component
//!
//! Canonical text is exactly 73 uppercase ASCII characters.

use crate::mapping::{Continent, CountryCode, CountryMapping, MappingError};
use std::fmt;

pub const NODE_ID_BINARY_VERSION: u8 = 0x01;
pub const NODE_ID_BINARY_LENGTH: usize = 38;
pub const NODE_ID_TEXT_LENGTH: usize = 73;

#[derive(Debug)]
pub enum NodeIdError {
    InvalidLength,
    InvalidPrefix,
    InvalidHex,
    UnsupportedVersion,
    InvalidContinent,
    InvalidCountryFlag,
    InvalidCountryEncoding,
    Mapping(MappingError),
    Random(getrandom::Error),
}

impl fmt::Display for NodeIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => write!(f, "NodeId has an invalid length"),
            Self::InvalidPrefix => write!(f, "NodeId text prefix or separators are invalid"),
            Self::InvalidHex => write!(f, "NodeId random component must use uppercase hexadecimal"),
            Self::UnsupportedVersion => write!(f, "NodeId binary version is unsupported"),
            Self::InvalidContinent => write!(f, "NodeId continent marker is invalid"),
            Self::InvalidCountryFlag => write!(f, "NodeId country-present flag is invalid"),
            Self::InvalidCountryEncoding => write!(f, "NodeId country encoding is invalid"),
            Self::Mapping(error) => write!(f, "NodeId mapping validation failed: {error}"),
            Self::Random(error) => write!(f, "secure random generation failed: {error}"),
        }
    }
}

impl std::error::Error for NodeIdError {}

impl From<MappingError> for NodeIdError {
    fn from(error: MappingError) -> Self {
        Self::Mapping(error)
    }
}

/// A validated, opaque 38-byte NodeId.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeId([u8; NODE_ID_BINARY_LENGTH]);

impl NodeId {
    /// Generate a NodeId using the operating system CSPRNG.
    pub fn generate(
        continent: Continent,
        country: Option<CountryCode>,
        mapping: &CountryMapping,
    ) -> Result<Self, NodeIdError> {
        if let Some(country) = country {
            mapping.validate(&country, continent)?;
        }

        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];

        bytes[0] = NODE_ID_BINARY_VERSION;
        bytes[1..3].copy_from_slice(continent.marker().as_bytes());

        match country {
            Some(country) => {
                bytes[3] = 0x01;
                bytes[4..6].copy_from_slice(country.as_bytes());
            }
            None => {
                bytes[3] = 0x00;
                bytes[4..6].copy_from_slice(&[0, 0]);
            }
        }

        getrandom::fill(&mut bytes[6..38]).map_err(NodeIdError::Random)?;

        Self::from_bytes(bytes, mapping)
    }

    /// Validate and construct a NodeId from its exact binary representation.
    pub fn from_bytes(
        bytes: [u8; NODE_ID_BINARY_LENGTH],
        mapping: &CountryMapping,
    ) -> Result<Self, NodeIdError> {
        if bytes[0] != NODE_ID_BINARY_VERSION {
            return Err(NodeIdError::UnsupportedVersion);
        }

        let continent =
            Continent::from_bytes([bytes[1], bytes[2]]).ok_or(NodeIdError::InvalidContinent)?;

        match bytes[3] {
            0x00 => {
                if bytes[4] != 0 || bytes[5] != 0 {
                    return Err(NodeIdError::InvalidCountryEncoding);
                }
            }
            0x01 => {
                if !bytes[4].is_ascii_uppercase() || !bytes[5].is_ascii_uppercase() {
                    return Err(NodeIdError::InvalidCountryEncoding);
                }

                let country = CountryCode::parse(
                    std::str::from_utf8(&bytes[4..6])
                        .map_err(|_| NodeIdError::InvalidCountryEncoding)?,
                )?;

                mapping.validate(&country, continent)?;
            }
            _ => return Err(NodeIdError::InvalidCountryFlag),
        }

        Ok(Self(bytes))
    }

    /// Parse only the exact canonical version-1 text representation.
    pub fn parse(value: &str, mapping: &CountryMapping) -> Result<Self, NodeIdError> {
        let input = value.as_bytes();

        if input.len() != NODE_ID_TEXT_LENGTH {
            return Err(NodeIdError::InvalidLength);
        }

        if input[0] != b'N'
            || input[1] != b'1'
            || input[2] != b'-'
            || input[5] != b'-'
            || input[8] != b'-'
        {
            return Err(NodeIdError::InvalidPrefix);
        }

        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];
        bytes[0] = NODE_ID_BINARY_VERSION;
        bytes[1..3].copy_from_slice(&input[3..5]);

        if input[6] == b'-' && input[7] == b'-' {
            bytes[3] = 0x00;
            bytes[4..6].copy_from_slice(&[0, 0]);
        } else {
            if !input[6].is_ascii_uppercase() || !input[7].is_ascii_uppercase() {
                return Err(NodeIdError::InvalidCountryEncoding);
            }

            bytes[3] = 0x01;
            bytes[4..6].copy_from_slice(&input[6..8]);
        }

        for index in 0..32 {
            let high = decode_upper_hex(input[9 + index * 2]).ok_or(NodeIdError::InvalidHex)?;
            let low = decode_upper_hex(input[10 + index * 2]).ok_or(NodeIdError::InvalidHex)?;

            bytes[6 + index] = (high << 4) | low;
        }

        Self::from_bytes(bytes, mapping)
    }

    pub const fn as_bytes(&self) -> &[u8; NODE_ID_BINARY_LENGTH] {
        &self.0
    }

    pub fn continent(&self) -> Continent {
        Continent::from_bytes([self.0[1], self.0[2]])
            .expect("NodeId continent was validated at construction")
    }

    pub fn country(&self) -> Option<CountryCode> {
        if self.0[3] == 0x00 {
            None
        } else {
            Some(
                CountryCode::parse(
                    std::str::from_utf8(&self.0[4..6]).expect("validated country bytes"),
                )
                .expect("NodeId country was validated at construction"),
            )
        }
    }

    pub fn random_component(&self) -> &[u8; 32] {
        self.0[6..38]
            .try_into()
            .expect("NodeId random component has a fixed length")
    }

    /// Return the exact canonical uppercase text form.
    pub fn to_canonical_string(&self) -> String {
        let mut output = String::with_capacity(NODE_ID_TEXT_LENGTH);

        output.push_str("N1-");
        output.push_str(self.continent().marker());
        output.push('-');

        match self.country() {
            Some(country) => output.push_str(country.as_str()),
            None => output.push_str("--"),
        }

        output.push('-');

        const HEX: &[u8; 16] = b"0123456789ABCDEF";

        for byte in self.random_component() {
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }

        output
    }
}

fn decode_upper_hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapping() -> CountryMapping {
        CountryMapping::embedded().unwrap()
    }

    #[test]
    fn generates_exact_38_byte_node_id() {
        let mapping = mapping();
        let kenya = CountryCode::parse("KE").unwrap();

        let id = NodeId::generate(Continent::Africa, Some(kenya), &mapping).unwrap();

        assert_eq!(id.as_bytes().len(), 38);
        assert_eq!(id.as_bytes()[0], 0x01);
        assert_eq!(&id.as_bytes()[1..3], b"AF");
        assert_eq!(id.as_bytes()[3], 0x01);
        assert_eq!(&id.as_bytes()[4..6], b"KE");
        assert_eq!(id.continent(), Continent::Africa);
        assert_eq!(id.country(), Some(kenya));
    }

    #[test]
    fn canonical_text_roundtrips() {
        let mapping = mapping();
        let id = NodeId::generate(Continent::Europe, None, &mapping).unwrap();

        let text = id.to_canonical_string();

        assert_eq!(text.len(), NODE_ID_TEXT_LENGTH);
        assert!(text.starts_with("N1-EU----"));

        let parsed = NodeId::parse(&text, &mapping).unwrap();

        assert_eq!(parsed, id);
        assert_eq!(parsed.as_bytes(), id.as_bytes());
    }

    #[test]
    fn country_node_id_roundtrips() {
        let mapping = mapping();
        let country = CountryCode::parse("KE").unwrap();

        let id = NodeId::generate(Continent::Africa, Some(country), &mapping).unwrap();

        let text = id.to_canonical_string();
        assert!(text.starts_with("N1-AF-KE-"));

        assert_eq!(NodeId::parse(&text, &mapping).unwrap(), id);
    }

    #[test]
    fn rejects_lowercase_text() {
        let mapping = mapping();
        let text = format!("N1-AF-KE-{}", "a".repeat(64));

        assert!(matches!(
            NodeId::parse(&text, &mapping),
            Err(NodeIdError::InvalidHex)
        ));
    }

    #[test]
    fn rejects_wrong_text_length() {
        let mapping = mapping();

        assert!(matches!(
            NodeId::parse("N1-AF-KE-1234", &mapping),
            Err(NodeIdError::InvalidLength)
        ));
    }

    #[test]
    fn rejects_country_continent_mismatch() {
        let mapping = mapping();
        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];

        bytes[0] = NODE_ID_BINARY_VERSION;
        bytes[1..3].copy_from_slice(b"EU");
        bytes[3] = 0x01;
        bytes[4..6].copy_from_slice(b"KE");

        assert!(matches!(
            NodeId::from_bytes(bytes, &mapping),
            Err(NodeIdError::Mapping(MappingError::CountryContinentMismatch))
        ));
    }

    #[test]
    fn rejects_unknown_binary_version() {
        let mapping = mapping();
        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];
        bytes[0] = 0x02;

        assert!(matches!(
            NodeId::from_bytes(bytes, &mapping),
            Err(NodeIdError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_invalid_country_flag() {
        let mapping = mapping();
        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];

        bytes[0] = NODE_ID_BINARY_VERSION;
        bytes[1..3].copy_from_slice(b"AF");
        bytes[3] = 0x02;

        assert!(matches!(
            NodeId::from_bytes(bytes, &mapping),
            Err(NodeIdError::InvalidCountryFlag)
        ));
    }

    #[test]
    fn rejects_nonzero_country_bytes_when_country_absent() {
        let mapping = mapping();
        let mut bytes = [0u8; NODE_ID_BINARY_LENGTH];

        bytes[0] = NODE_ID_BINARY_VERSION;
        bytes[1..3].copy_from_slice(b"AF");
        bytes[3] = 0x00;
        bytes[4..6].copy_from_slice(b"KE");

        assert!(matches!(
            NodeId::from_bytes(bytes, &mapping),
            Err(NodeIdError::InvalidCountryEncoding)
        ));
    }

    #[test]
    fn rejects_country_with_wrong_continent_during_generation() {
        let mapping = mapping();
        let kenya = CountryCode::parse("KE").unwrap();

        assert!(matches!(
            NodeId::generate(Continent::Europe, Some(kenya), &mapping),
            Err(NodeIdError::Mapping(MappingError::CountryContinentMismatch))
        ));
    }
}
