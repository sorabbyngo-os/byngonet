//! Canonical device identity representation.
//!
//! NodeId is an opaque 256-bit identifier. This module only defines
//! its representation and validation; it does not claim to derive,
//! authenticate, or attest a device identity.

use std::fmt;
use std::str::FromStr;

/// A canonical 256-bit device identifier.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NodeId([u8; 32]);

/// Errors returned when parsing a NodeId.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ParseNodeIdError {
    InvalidLength,
    InvalidHex,
}

impl fmt::Display for ParseNodeIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => {
                write!(f, "NodeID must contain exactly 64 hexadecimal characters")
            }
            Self::InvalidHex => {
                write!(f, "NodeID contains an invalid hexadecimal character")
            }
        }
    }
}

impl std::error::Error for ParseNodeIdError {}

impl NodeId {
    /// Construct a NodeId from exactly 32 bytes.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Return the underlying 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Return the canonical lowercase hexadecimal representation.
    pub fn to_hex(self) -> String {
        let mut output = String::with_capacity(64);

        for byte in self.0 {
            use fmt::Write;
            write!(&mut output, "{byte:02x}").expect("writing to a String cannot fail");
        }

        output
    }
}

impl FromStr for NodeId {
    type Err = ParseNodeIdError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() != 64 {
            return Err(ParseNodeIdError::InvalidLength);
        }

        let bytes = value.as_bytes();
        let mut output = [0u8; 32];

        for index in 0..32 {
            let high = decode_hex(bytes[index * 2]).ok_or(ParseNodeIdError::InvalidHex)?;

            let low = decode_hex(bytes[index * 2 + 1]).ok_or(ParseNodeIdError::InvalidHex)?;

            output[index] = (high << 4) | low;
        }

        Ok(Self(output))
    }
}

fn decode_hex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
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

    #[test]
    fn parses_and_formats_node_id() {
        let input = "0123456789abcdef".repeat(4);
        let node_id: NodeId = input.parse().unwrap();

        assert_eq!(node_id.to_hex(), input);
    }

    #[test]
    fn accepts_uppercase_hex() {
        let input = "ABCDEF0123456789".repeat(4);
        let node_id: NodeId = input.parse().unwrap();

        assert_eq!(node_id.to_hex(), input.to_lowercase());
    }

    #[test]
    fn rejects_short_identifiers() {
        assert_eq!(
            "012345".parse::<NodeId>(),
            Err(ParseNodeIdError::InvalidLength)
        );
    }

    #[test]
    fn rejects_invalid_hexadecimal() {
        let input = format!("{}g", "0".repeat(63));

        assert_eq!(input.parse::<NodeId>(), Err(ParseNodeIdError::InvalidHex));
    }

    #[test]
    fn preserves_all_32_bytes() {
        let bytes = [0xA5; 32];
        let node_id = NodeId::from_bytes(bytes);

        assert_eq!(node_id.as_bytes(), &bytes);
    }
}
