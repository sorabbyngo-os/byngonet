//! Canonical bounded wire codec for encrypted Byngonet V2 application records.
//!
//! Application records are separate from handshake and key-confirmation
//! messages. They use record type 0x06 and the same 512-byte transport limit.

use crate::node_id_v2::{NodeIdV2, NODE_ID_V2_BINARY_LENGTH};
use crate::session_v2::ApplicationMessageV2;
use crate::wire_v2::BYNGONET_PROTOCOL_VERSION_V2;

pub const APPLICATION_RECORD_TYPE_V2: u8 = 0x06;
pub const APPLICATION_RECORD_HEADER_LENGTH_V2: usize = 111;
pub const APPLICATION_AUTH_TAG_LENGTH_V2: usize = 16;
pub const MAX_APPLICATION_RECORD_V2_SIZE: usize = 512;
pub const MAX_APPLICATION_CIPHERTEXT_V2_SIZE: usize =
    MAX_APPLICATION_RECORD_V2_SIZE - APPLICATION_RECORD_HEADER_LENGTH_V2;
pub const MAX_APPLICATION_PLAINTEXT_V2_SIZE: usize =
    MAX_APPLICATION_CIPHERTEXT_V2_SIZE - APPLICATION_AUTH_TAG_LENGTH_V2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationWireCodecError {
    MessageTooLarge,
    Truncated,
    TrailingBytes,
    UnsupportedVersion(u16),
    UnknownRecordType(u8),
    InvalidField,
    InvalidCiphertextLength,
    InternalVersionMismatch,
}

impl std::fmt::Display for ApplicationWireCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLarge => write!(f, "application record exceeds maximum size"),
            Self::Truncated => write!(f, "application record is truncated"),
            Self::TrailingBytes => write!(f, "application record contains trailing bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::UnknownRecordType(t) => write!(f, "unknown application record type: {t:#04x}"),
            Self::InvalidField => write!(f, "invalid application record field"),
            Self::InvalidCiphertextLength => write!(f, "invalid application ciphertext length"),
            Self::InternalVersionMismatch => {
                write!(f, "application message version does not match V2")
            }
        }
    }
}

impl std::error::Error for ApplicationWireCodecError {}

/// Encode one complete encrypted V2 application record.
pub fn encode_application_message_v2(
    message: &ApplicationMessageV2,
) -> Result<Vec<u8>, ApplicationWireCodecError> {
    if message.version != BYNGONET_PROTOCOL_VERSION_V2 {
        return Err(ApplicationWireCodecError::InternalVersionMismatch);
    }

    let ciphertext_length = message.ciphertext.len();

    if !(APPLICATION_AUTH_TAG_LENGTH_V2..=MAX_APPLICATION_CIPHERTEXT_V2_SIZE)
        .contains(&ciphertext_length)
    {
        return Err(ApplicationWireCodecError::InvalidCiphertextLength);
    }

    let ciphertext_length_u16 = u16::try_from(ciphertext_length)
        .map_err(|_| ApplicationWireCodecError::InvalidCiphertextLength)?;

    let mut output = Vec::with_capacity(
        APPLICATION_RECORD_HEADER_LENGTH_V2 + ciphertext_length,
    );

    output.extend_from_slice(&message.version.to_be_bytes());
    output.push(APPLICATION_RECORD_TYPE_V2);
    output.extend_from_slice(&message.session_id);
    output.extend_from_slice(message.sender_node_id.as_bytes());
    output.extend_from_slice(message.recipient_node_id.as_bytes());
    output.extend_from_slice(&message.message_type.to_be_bytes());
    output.extend_from_slice(&message.sequence.to_be_bytes());
    output.extend_from_slice(&ciphertext_length_u16.to_be_bytes());
    output.extend_from_slice(&message.ciphertext);

    if output.len() > MAX_APPLICATION_RECORD_V2_SIZE {
        return Err(ApplicationWireCodecError::MessageTooLarge);
    }

    Ok(output)
}

/// Decode one complete encrypted V2 application record.
///
/// Lengths are validated before allocating or copying ciphertext.
pub fn decode_application_message_v2(
    input: &[u8],
) -> Result<ApplicationMessageV2, ApplicationWireCodecError> {
    if input.len() > MAX_APPLICATION_RECORD_V2_SIZE {
        return Err(ApplicationWireCodecError::MessageTooLarge);
    }

    if input.len() < APPLICATION_RECORD_HEADER_LENGTH_V2 {
        return Err(ApplicationWireCodecError::Truncated);
    }

    let version = u16::from_be_bytes([input[0], input[1]]);
    if version != BYNGONET_PROTOCOL_VERSION_V2 {
        return Err(ApplicationWireCodecError::UnsupportedVersion(version));
    }

    if input[2] != APPLICATION_RECORD_TYPE_V2 {
        return Err(ApplicationWireCodecError::UnknownRecordType(input[2]));
    }

    let ciphertext_length = usize::from(u16::from_be_bytes([input[109], input[110]]));

    if !(APPLICATION_AUTH_TAG_LENGTH_V2..=MAX_APPLICATION_CIPHERTEXT_V2_SIZE)
        .contains(&ciphertext_length)
    {
        return Err(ApplicationWireCodecError::InvalidCiphertextLength);
    }

    let expected_length = APPLICATION_RECORD_HEADER_LENGTH_V2
        .checked_add(ciphertext_length)
        .ok_or(ApplicationWireCodecError::MessageTooLarge)?;

    if input.len() < expected_length {
        return Err(ApplicationWireCodecError::Truncated);
    }

    if input.len() > expected_length {
        return Err(ApplicationWireCodecError::TrailingBytes);
    }

    let session_id = input[3..35]
        .try_into()
        .map_err(|_| ApplicationWireCodecError::Truncated)?;

    let sender_bytes: [u8; NODE_ID_V2_BINARY_LENGTH] = input[35..67]
        .try_into()
        .map_err(|_| ApplicationWireCodecError::Truncated)?;

    let recipient_bytes: [u8; NODE_ID_V2_BINARY_LENGTH] = input[67..99]
        .try_into()
        .map_err(|_| ApplicationWireCodecError::Truncated)?;

    let sender_node_id = NodeIdV2::from_bytes(sender_bytes)
        .map_err(|_| ApplicationWireCodecError::InvalidField)?;

    let recipient_node_id = NodeIdV2::from_bytes(recipient_bytes)
        .map_err(|_| ApplicationWireCodecError::InvalidField)?;

    let message_type = u16::from_be_bytes([input[99], input[100]]);
    let sequence = u64::from_be_bytes(
        input[101..109]
            .try_into()
            .map_err(|_| ApplicationWireCodecError::Truncated)?,
    );

    Ok(ApplicationMessageV2 {
        version,
        session_id,
        sender_node_id,
        recipient_node_id,
        message_type,
        sequence,
        ciphertext: input[APPLICATION_RECORD_HEADER_LENGTH_V2..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(ciphertext_length: usize) -> ApplicationMessageV2 {
        ApplicationMessageV2 {
            version: BYNGONET_PROTOCOL_VERSION_V2,
            session_id: [0x11; 32],
            sender_node_id: NodeIdV2::from_bytes([0x22; 32]).unwrap(),
            recipient_node_id: NodeIdV2::from_bytes([0x33; 32]).unwrap(),
            message_type: 0x1234,
            sequence: 0x0102_0304_0506_0708,
            ciphertext: vec![0x44; ciphertext_length],
        }
    }

    #[test]
    fn application_record_roundtrips_canonically() {
        let original = message(32);
        let encoded = encode_application_message_v2(&original).unwrap();
        let decoded = decode_application_message_v2(&encoded).unwrap();

        assert_eq!(decoded, original);
        assert_eq!(encode_application_message_v2(&decoded).unwrap(), encoded);
    }

    #[test]
    fn maximum_record_fits_transport_limit() {
        let encoded = encode_application_message_v2(
            &message(MAX_APPLICATION_CIPHERTEXT_V2_SIZE),
        )
        .unwrap();

        assert_eq!(encoded.len(), MAX_APPLICATION_RECORD_V2_SIZE);
        assert_eq!(MAX_APPLICATION_PLAINTEXT_V2_SIZE, 385);
    }

    #[test]
    fn rejects_ciphertext_shorter_than_authentication_tag() {
        assert_eq!(
            encode_application_message_v2(&message(APPLICATION_AUTH_TAG_LENGTH_V2 - 1)),
            Err(ApplicationWireCodecError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn rejects_ciphertext_larger_than_record_limit() {
        assert_eq!(
            encode_application_message_v2(
                &message(MAX_APPLICATION_CIPHERTEXT_V2_SIZE + 1)
            ),
            Err(ApplicationWireCodecError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn rejects_internal_version_mismatch() {
        let mut value = message(16);
        value.version = 1;

        assert_eq!(
            encode_application_message_v2(&value),
            Err(ApplicationWireCodecError::InternalVersionMismatch)
        );
    }

    #[test]
    fn rejects_unsupported_wire_version() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[1] = 3;

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::UnsupportedVersion(3))
        );
    }

    #[test]
    fn rejects_unknown_record_type() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[2] = 0x7f;

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::UnknownRecordType(0x7f))
        );
    }

    #[test]
    fn rejects_zero_sender_node_id() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[35..67].fill(0);

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::InvalidField)
        );
    }

    #[test]
    fn rejects_zero_recipient_node_id() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[67..99].fill(0);

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::InvalidField)
        );
    }

    #[test]
    fn rejects_truncated_ciphertext() {
        let mut encoded = encode_application_message_v2(&message(32)).unwrap();
        encoded.pop();

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::Truncated)
        );
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded.push(0);

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::TrailingBytes)
        );
    }

    #[test]
    fn rejects_wire_ciphertext_shorter_than_authentication_tag() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[109..111].copy_from_slice(&15u16.to_be_bytes());

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn rejects_wire_ciphertext_larger_than_record_limit() {
        let mut encoded = encode_application_message_v2(&message(16)).unwrap();
        encoded[109..111].copy_from_slice(
            &((MAX_APPLICATION_CIPHERTEXT_V2_SIZE + 1) as u16).to_be_bytes()
        );

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn rejects_oversized_input_before_decoding() {
        let encoded = vec![0; MAX_APPLICATION_RECORD_V2_SIZE + 1];

        assert_eq!(
            decode_application_message_v2(&encoded),
            Err(ApplicationWireCodecError::MessageTooLarge)
        );
    }

    #[test]
    fn rejects_truncated_header() {
        assert_eq!(
            decode_application_message_v2(&[0; APPLICATION_RECORD_HEADER_LENGTH_V2 - 1]),
            Err(ApplicationWireCodecError::Truncated)
        );
    }
}
