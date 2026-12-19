//! Canonical, versioned binary codec for Byngonet V2 security messages.
//!
//! This codec handles complete messages only. Stream framing and transport
//! boundaries are the responsibility of the transport adapters.

use crate::handshake_v2::{
    HandshakeFinishV2, HandshakeHelloV2, HandshakeResponseV2,
};
use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;
use crate::security_session_v2::SecurityMessageV2;
use crate::session_v2::{
    ConfirmationStageV2, KeyConfirmationMessageV2, SessionOfferV2, SessionRoleV2,
};

pub const BYNGONET_PROTOCOL_VERSION_V2: u16 = 2;
pub const MAX_SECURITY_MESSAGE_V2_SIZE: usize = 512;
pub const SECURITY_MESSAGE_V2_HEADER_LENGTH: usize = 3;

const TYPE_HANDSHAKE_HELLO: u8 = 0x01;
const TYPE_HANDSHAKE_RESPONSE: u8 = 0x02;
const TYPE_HANDSHAKE_FINISH: u8 = 0x03;
const TYPE_SESSION_OFFER: u8 = 0x04;
const TYPE_KEY_CONFIRMATION: u8 = 0x05;

const IDENTITY_LENGTH: usize = 171;
const HELLO_LENGTH: usize = 3 + 2 + IDENTITY_LENGTH + 32;
const RESPONSE_LENGTH: usize = 3 + IDENTITY_LENGTH + 32 + 64;
const FINISH_LENGTH: usize = 3 + 64;
const OFFER_LENGTH: usize = 3 + 226;
const CONFIRMATION_LENGTH: usize = 3 + 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireCodecError {
    MessageTooLarge,
    Truncated,
    TrailingBytes,
    UnsupportedVersion(u16),
    UnknownMessageType(u8),
    InvalidField,
    InvalidIdentityStatement,
    InternalVersionMismatch,
}

impl std::fmt::Display for WireCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MessageTooLarge => write!(f, "security message exceeds maximum size"),
            Self::Truncated => write!(f, "security message is truncated"),
            Self::TrailingBytes => write!(f, "security message contains trailing bytes"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::UnknownMessageType(t) => write!(f, "unknown security message type: {t:#04x}"),
            Self::InvalidField => write!(f, "invalid security message field"),
            Self::InvalidIdentityStatement => write!(f, "invalid identity statement"),
            Self::InternalVersionMismatch => write!(f, "message version does not match V2"),
        }
    }
}

impl std::error::Error for WireCodecError {}

fn header(output: &mut Vec<u8>, message_type: u8) {
    output.extend_from_slice(&BYNGONET_PROTOCOL_VERSION_V2.to_be_bytes());
    output.push(message_type);
}

fn append_identity(
    output: &mut Vec<u8>,
    identity: &IdentityStatementV2,
) -> Result<(), WireCodecError> {
    identity.verify().map_err(|_| WireCodecError::InvalidIdentityStatement)?;
    output.extend_from_slice(&identity.to_bytes());
    Ok(())
}

fn check_length(actual: usize, expected: usize) -> Result<(), WireCodecError> {
    if actual < expected {
        Err(WireCodecError::Truncated)
    } else if actual > expected {
        Err(WireCodecError::TrailingBytes)
    } else {
        Ok(())
    }
}

fn take<const N: usize>(
    input: &[u8],
    offset: &mut usize,
) -> Result<[u8; N], WireCodecError> {
    let end = offset.checked_add(N).ok_or(WireCodecError::Truncated)?;
    let bytes = input.get(*offset..end).ok_or(WireCodecError::Truncated)?;
    let result = bytes.try_into().map_err(|_| WireCodecError::Truncated)?;
    *offset = end;
    Ok(result)
}

fn take_identity(
    input: &[u8],
    offset: &mut usize,
) -> Result<IdentityStatementV2, WireCodecError> {
    let end = offset.checked_add(IDENTITY_LENGTH).ok_or(WireCodecError::Truncated)?;
    let bytes = input.get(*offset..end).ok_or(WireCodecError::Truncated)?;
    let identity = IdentityStatementV2::from_bytes(bytes)
        .map_err(|_| WireCodecError::InvalidIdentityStatement)?;
    *offset = end;
    Ok(identity)
}

/// Encode one complete V2 security message.
pub fn encode_security_message_v2(
    message: &SecurityMessageV2,
) -> Result<Vec<u8>, WireCodecError> {
    let mut output = Vec::with_capacity(MAX_SECURITY_MESSAGE_V2_SIZE);

    match message {
        SecurityMessageV2::HandshakeHello(value) => {
            if value.protocol_version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            header(&mut output, TYPE_HANDSHAKE_HELLO);
            output.extend_from_slice(&value.protocol_version.to_be_bytes());
            append_identity(&mut output, &value.initiator)?;
            output.extend_from_slice(&value.initiator_nonce);
        }
        SecurityMessageV2::HandshakeResponse(value) => {
            header(&mut output, TYPE_HANDSHAKE_RESPONSE);
            append_identity(&mut output, &value.responder)?;
            output.extend_from_slice(&value.responder_nonce);
            output.extend_from_slice(&value.signature);
        }
        SecurityMessageV2::HandshakeFinish(value) => {
            header(&mut output, TYPE_HANDSHAKE_FINISH);
            output.extend_from_slice(&value.signature);
        }
        SecurityMessageV2::SessionOffer(value) => {
            if value.version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            header(&mut output, TYPE_SESSION_OFFER);
            // Preserve the existing 226-byte session-offer transcript order.
            output.extend_from_slice(&value.version.to_be_bytes());
            output.extend_from_slice(value.sender_node_id.as_bytes());
            output.extend_from_slice(value.peer_node_id.as_bytes());
            output.extend_from_slice(&value.ephemeral_public_key);
            output.extend_from_slice(&value.nonce);
            output.extend_from_slice(&value.handshake_digest);
            output.extend_from_slice(&value.signature);
        }
        SecurityMessageV2::KeyConfirmation(value) => {
            if value.version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            header(&mut output, TYPE_KEY_CONFIRMATION);
            output.extend_from_slice(&value.version.to_be_bytes());
            output.extend_from_slice(&value.session_id);
            output.extend_from_slice(&value.transcript_digest);
            output.push(match value.sender_role {
                SessionRoleV2::Initiator => 1,
                SessionRoleV2::Responder => 2,
            });
            output.push(match value.stage {
                ConfirmationStageV2::InitiatorStage1 => 1,
                ConfirmationStageV2::ResponderStage2 => 2,
                ConfirmationStageV2::InitiatorStage3 => 3,
            });
            output.extend_from_slice(&value.tag);
        }
    }

    if output.len() > MAX_SECURITY_MESSAGE_V2_SIZE {
        return Err(WireCodecError::MessageTooLarge);
    }
    Ok(output)
}

/// Decode one complete V2 security message. Trailing bytes are never ignored.
pub fn decode_security_message_v2(
    input: &[u8],
) -> Result<SecurityMessageV2, WireCodecError> {
    if input.len() > MAX_SECURITY_MESSAGE_V2_SIZE {
        return Err(WireCodecError::MessageTooLarge);
    }
    if input.len() < SECURITY_MESSAGE_V2_HEADER_LENGTH {
        return Err(WireCodecError::Truncated);
    }

    let version = u16::from_be_bytes([input[0], input[1]]);
    if version != BYNGONET_PROTOCOL_VERSION_V2 {
        return Err(WireCodecError::UnsupportedVersion(version));
    }

    let message_type = input[2];
    let expected = match message_type {
        TYPE_HANDSHAKE_HELLO => HELLO_LENGTH,
        TYPE_HANDSHAKE_RESPONSE => RESPONSE_LENGTH,
        TYPE_HANDSHAKE_FINISH => FINISH_LENGTH,
        TYPE_SESSION_OFFER => OFFER_LENGTH,
        TYPE_KEY_CONFIRMATION => CONFIRMATION_LENGTH,
        other => return Err(WireCodecError::UnknownMessageType(other)),
    };
    check_length(input.len(), expected)?;

    let mut offset = SECURITY_MESSAGE_V2_HEADER_LENGTH;
    let message = match message_type {
        TYPE_HANDSHAKE_HELLO => {
            let inner_version = u16::from_be_bytes(take::<2>(input, &mut offset)?);
            if inner_version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            let initiator = take_identity(input, &mut offset)?;
            let initiator_nonce = take::<32>(input, &mut offset)?;
            SecurityMessageV2::HandshakeHello(HandshakeHelloV2 {
                protocol_version: inner_version,
                initiator,
                initiator_nonce,
            })
        }
        TYPE_HANDSHAKE_RESPONSE => {
            let responder = take_identity(input, &mut offset)?;
            let responder_nonce = take::<32>(input, &mut offset)?;
            let signature = take::<64>(input, &mut offset)?;
            SecurityMessageV2::HandshakeResponse(HandshakeResponseV2 {
                responder,
                responder_nonce,
                signature,
            })
        }
        TYPE_HANDSHAKE_FINISH => {
            let signature = take::<64>(input, &mut offset)?;
            SecurityMessageV2::HandshakeFinish(HandshakeFinishV2 { signature })
        }
        TYPE_SESSION_OFFER => {
            let inner_version = u16::from_be_bytes(take::<2>(input, &mut offset)?);
            if inner_version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            let sender = NodeIdV2::from_bytes(take::<32>(input, &mut offset)?)
                .map_err(|_| WireCodecError::InvalidField)?;
            let peer = NodeIdV2::from_bytes(take::<32>(input, &mut offset)?)
                .map_err(|_| WireCodecError::InvalidField)?;
            let ephemeral_public_key = take::<32>(input, &mut offset)?;
            let nonce = take::<32>(input, &mut offset)?;
            let handshake_digest = take::<32>(input, &mut offset)?;
            let signature = take::<64>(input, &mut offset)?;
            SecurityMessageV2::SessionOffer(SessionOfferV2 {
                version: inner_version,
                sender_node_id: sender,
                peer_node_id: peer,
                ephemeral_public_key,
                nonce,
                handshake_digest,
                signature,
            })
        }
        TYPE_KEY_CONFIRMATION => {
            let inner_version = u16::from_be_bytes(take::<2>(input, &mut offset)?);
            if inner_version != BYNGONET_PROTOCOL_VERSION_V2 {
                return Err(WireCodecError::InternalVersionMismatch);
            }
            let session_id = take::<32>(input, &mut offset)?;
            let transcript_digest = take::<32>(input, &mut offset)?;
            let sender_role = match take::<1>(input, &mut offset)?[0] {
                1 => SessionRoleV2::Initiator,
                2 => SessionRoleV2::Responder,
                _ => return Err(WireCodecError::InvalidField),
            };
            let stage = match take::<1>(input, &mut offset)?[0] {
                1 => ConfirmationStageV2::InitiatorStage1,
                2 => ConfirmationStageV2::ResponderStage2,
                3 => ConfirmationStageV2::InitiatorStage3,
                _ => return Err(WireCodecError::InvalidField),
            };
            let tag = take::<32>(input, &mut offset)?;
            SecurityMessageV2::KeyConfirmation(KeyConfirmationMessageV2 {
                version: inner_version,
                session_id,
                transcript_digest,
                sender_role,
                stage,
                tag,
            })
        }
        _ => unreachable!("message type was validated above"),
    };

    if offset != input.len() {
        return Err(WireCodecError::TrailingBytes);
    }
    Ok(message)
}


#[cfg(test)]
mod tests {
    use super::*;

    use crate::cryptography::DeviceKeyPair;
    use crate::identity_statement_v2::IdentityStatementV2;
    use crate::node_id_v2::NodeIdV2;

    fn identity() -> IdentityStatementV2 {
        let node = NodeIdV2::from_bytes([0x31; 32]).unwrap();
        let key = DeviceKeyPair::from_seed(&[0x42; 32]);
        IdentityStatementV2::create(node, &key, 1_800_000_000_000).unwrap()
    }

    fn messages() -> Vec<SecurityMessageV2> {
        let identity = identity();

        vec![
            SecurityMessageV2::HandshakeHello(HandshakeHelloV2 {
                protocol_version: 2,
                initiator: identity.clone(),
                initiator_nonce: [0x11; 32],
            }),
            SecurityMessageV2::HandshakeResponse(HandshakeResponseV2 {
                responder: identity,
                responder_nonce: [0x22; 32],
                signature: [0x33; 64],
            }),
            SecurityMessageV2::HandshakeFinish(HandshakeFinishV2 {
                signature: [0x44; 64],
            }),
            SecurityMessageV2::SessionOffer(SessionOfferV2 {
                version: 2,
                sender_node_id: NodeIdV2::from_bytes([0x31; 32]).unwrap(),
                peer_node_id: NodeIdV2::from_bytes([0x32; 32]).unwrap(),
                ephemeral_public_key: [0x51; 32],
                nonce: [0x52; 32],
                handshake_digest: [0x53; 32],
                signature: [0x54; 64],
            }),
            SecurityMessageV2::KeyConfirmation(KeyConfirmationMessageV2 {
                version: 2,
                session_id: [0x61; 32],
                transcript_digest: [0x62; 32],
                sender_role: SessionRoleV2::Initiator,
                stage: ConfirmationStageV2::InitiatorStage1,
                tag: [0x63; 32],
            }),
        ]
    }

    #[test]
    fn all_five_message_types_roundtrip_canonically() {
        for message in messages() {
            let encoded = encode_security_message_v2(&message).unwrap();
            let decoded = decode_security_message_v2(&encoded).unwrap();
            let reencoded = encode_security_message_v2(&decoded).unwrap();

            assert_eq!(encoded, reencoded);
            assert!(encoded.len() <= MAX_SECURITY_MESSAGE_V2_SIZE);
        }
    }

    #[test]
    fn message_lengths_match_wire_contract() {
        let expected = [208, 270, 67, 229, 103];

        for (message, expected_length) in messages().iter().zip(expected) {
            assert_eq!(
                encode_security_message_v2(message).unwrap().len(),
                expected_length
            );
        }
    }

    #[test]
    fn rejects_truncated_messages() {
        for message in messages() {
            let mut encoded = encode_security_message_v2(&message).unwrap();
            encoded.pop();

            assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::Truncated)
            ));
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        for message in messages() {
            let mut encoded = encode_security_message_v2(&message).unwrap();
            encoded.push(0);

            assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::TrailingBytes)
            ));
        }
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let mut encoded =
            encode_security_message_v2(&messages().remove(2)).unwrap();
        encoded[1] = 3;

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::UnsupportedVersion(3))
            ));
    }

    #[test]
    fn rejects_unknown_message_type() {
        assert!(matches!(
                decode_security_message_v2(&[0, 2, 0x7f]),
                Err(WireCodecError::UnknownMessageType(0x7f))
            ));
    }

    #[test]
    fn rejects_oversized_input() {
        let encoded = vec![0; MAX_SECURITY_MESSAGE_V2_SIZE + 1];

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::MessageTooLarge)
            ));
    }

    #[test]
    fn rejects_invalid_confirmation_role() {
        let mut encoded = encode_security_message_v2(
            &messages().pop().unwrap()
        ).unwrap();

        encoded[3 + 2 + 32 + 32] = 0;

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::InvalidField)
            ));
    }

    #[test]
    fn rejects_invalid_confirmation_stage() {
        let mut encoded = encode_security_message_v2(
            &messages().pop().unwrap()
        ).unwrap();

        encoded[3 + 2 + 32 + 32 + 1] = 4;

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::InvalidField)
            ));
    }

    #[test]
    fn rejects_invalid_embedded_identity_signature() {
        let mut encoded = encode_security_message_v2(
            &messages().remove(0)
        ).unwrap();

        // Identity statement signature begins after the header and
        // the two-byte inner protocol version, at identity offset 107.
        encoded[3 + 2 + 107] ^= 0x80;

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::InvalidIdentityStatement)
            ));
    }

    #[test]
    fn rejects_internal_version_mismatch_on_encode() {
        let message = SecurityMessageV2::HandshakeHello(HandshakeHelloV2 {
            protocol_version: 1,
            initiator: identity(),
            initiator_nonce: [0x11; 32],
        });

        assert_eq!(
            encode_security_message_v2(&message),
            Err(WireCodecError::InternalVersionMismatch)
        );
    }

    #[test]
    fn rejects_internal_version_mismatch_on_decode() {
        let mut encoded =
            encode_security_message_v2(&messages().remove(0)).unwrap();

        encoded[3] = 0;
        encoded[4] = 1;

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::InternalVersionMismatch)
            ));
    }

    #[test]
    fn rejects_zero_node_id_in_session_offer() {
        let mut encoded = encode_security_message_v2(
            &messages()[3]
        ).unwrap();

        encoded[5..37].fill(0);

        assert!(matches!(
                decode_security_message_v2(&encoded),
                Err(WireCodecError::InvalidField)
            ));
    }
}
