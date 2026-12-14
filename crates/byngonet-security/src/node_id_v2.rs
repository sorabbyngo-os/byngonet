//! Geography-independent version-2 Byngonet NodeId.
//!
//! Binary representation: exactly 32 cryptographically random bytes.
//!
//! Canonical text representation:
//! N2- followed by 64 uppercase hexadecimal characters.
//!
//! NodeIdV2 identifies a device independently of its physical location.
//! It is not proof of ownership, membership, trust, or authorization.

use std::fmt;

pub const NODE_ID_V2_BINARY_LENGTH: usize = 32;
pub const NODE_ID_V2_TEXT_LENGTH: usize = 67;

#[derive(Debug)]
pub enum NodeIdV2Error {
    InvalidLength,
    InvalidPrefix,
    InvalidHex,
    ReservedValue,
    Random(getrandom::Error),
}

impl fmt::Display for NodeIdV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                write!(f, "NodeId V2 has an invalid length")
            }
            Self::InvalidPrefix => {
                write!(f, "NodeId V2 text prefix is invalid")
            }
            Self::InvalidHex => {
                write!(f, "NodeId V2 must use uppercase hexadecimal")
            }
            Self::ReservedValue => {
                write!(f, "NodeId V2 cannot be the reserved all-zero value")
            }
            Self::Random(error) => {
                write!(f, "secure random generation failed: {error}")
            }
        }
    }
}

impl std::error::Error for NodeIdV2Error {}

/// A geography-independent, opaque 32-byte device identifier.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeIdV2([u8; NODE_ID_V2_BINARY_LENGTH]);

impl NodeIdV2 {
    /// Generate a new identifier using the operating-system CSPRNG.
    ///
    /// This identifier is independent of the device signing key and
    /// contains no location or regional classification.
    pub fn generate() -> Result<Self, NodeIdV2Error> {
        let mut bytes = [0u8; NODE_ID_V2_BINARY_LENGTH];

        getrandom::fill(&mut bytes).map_err(NodeIdV2Error::Random)?;

        if bytes.iter().all(|byte| *byte == 0) {
            return Err(NodeIdV2Error::ReservedValue);
        }

        Ok(Self(bytes))
    }

    /// Construct an identifier from its exact 32-byte representation.
    pub fn from_bytes(
        bytes: [u8; NODE_ID_V2_BINARY_LENGTH],
    ) -> Result<Self, NodeIdV2Error> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(NodeIdV2Error::ReservedValue);
        }

        Ok(Self(bytes))
    }

    /// Return the exact binary identifier.
    pub const fn as_bytes(&self) -> &[u8; NODE_ID_V2_BINARY_LENGTH] {
        &self.0
    }

    /// Parse the exact canonical N2 text representation.
    pub fn parse(value: &str) -> Result<Self, NodeIdV2Error> {
        let input = value.as_bytes();

        if input.len() != NODE_ID_V2_TEXT_LENGTH {
            return Err(NodeIdV2Error::InvalidLength);
        }

        if &input[..3] != b"N2-" {
            return Err(NodeIdV2Error::InvalidPrefix);
        }

        let mut bytes = [0u8; NODE_ID_V2_BINARY_LENGTH];

        for index in 0..NODE_ID_V2_BINARY_LENGTH {
            let high = decode_upper_hex(input[3 + index * 2]).ok_or(NodeIdV2Error::InvalidHex)?;

            let low = decode_upper_hex(input[4 + index * 2]).ok_or(NodeIdV2Error::InvalidHex)?;

            bytes[index] = (high << 4) | low;
        }

        Self::from_bytes(bytes)
    }

    /// Return the canonical uppercase N2 representation.
    pub fn to_canonical_string(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";

        let mut output = String::with_capacity(NODE_ID_V2_TEXT_LENGTH);
        output.push_str("N2-");

        for byte in &self.0 {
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

impl fmt::Display for NodeIdV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_canonical_string())
    }
}

impl fmt::Debug for NodeIdV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeIdV2({})", self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_exact_32_byte_identifier() {
        let id = NodeIdV2::generate().unwrap();

        assert_eq!(id.as_bytes().len(), 32);
    }

    #[test]
    fn canonical_text_has_exact_format() {
        let id = NodeIdV2::from_bytes([0xAB; 32]).unwrap();
        let text = id.to_canonical_string();

        assert_eq!(text.len(), NODE_ID_V2_TEXT_LENGTH);
        assert_eq!(text, format!("N2-{}", "AB".repeat(32)));
    }

    #[test]
    fn canonical_text_roundtrips() {
        let id = NodeIdV2::generate().unwrap();
        let text = id.to_canonical_string();

        let parsed = NodeIdV2::parse(&text).unwrap();

        assert_eq!(parsed, id);
        assert_eq!(parsed.as_bytes(), id.as_bytes());
    }

    #[test]
    fn rejects_lowercase_hexadecimal() {
        let text = format!("N2-{}", "ab".repeat(32));

        assert!(matches!(
            NodeIdV2::parse(&text),
            Err(NodeIdV2Error::InvalidHex)
        ));
    }

    #[test]
    fn rejects_wrong_prefix() {
        let text = format!("N1-{}", "AB".repeat(32));

        assert!(matches!(
            NodeIdV2::parse(&text),
            Err(NodeIdV2Error::InvalidPrefix)
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        assert!(matches!(
            NodeIdV2::parse("N2-1234"),
            Err(NodeIdV2Error::InvalidLength)
        ));
    }

    #[test]
    fn rejects_reserved_all_zero_binary_value() {
        assert!(matches!(
            NodeIdV2::from_bytes([0u8; 32]),
            Err(NodeIdV2Error::ReservedValue)
        ));
    }

    #[test]
    fn rejects_reserved_all_zero_text_value() {
        let text = format!("N2-{}", "00".repeat(32));

        assert!(matches!(
            NodeIdV2::parse(&text),
            Err(NodeIdV2Error::ReservedValue)
        ));
    }

    #[test]
    fn generated_identifiers_are_independent_values() {
        let first = NodeIdV2::generate().unwrap();
        let second = NodeIdV2::generate().unwrap();

        assert_ne!(first, second);
    }
}
