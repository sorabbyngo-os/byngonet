//! Version-separated authentication for V2 device identities.
//!
//! This module authenticates IdentityStatementV2 values only.
//! It deliberately does not accept V1 identity statements.
//! Private-key signing remains inside the security crate.

use crate::cryptography::DeviceKeyPair;
use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fmt;

const IDENTITY_FORMAT_VERSION: u16 = 2;

const HANDSHAKE_RESPONDER_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-HANDSHAKE-V2-RESPONDER\0";
const HANDSHAKE_INITIATOR_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-HANDSHAKE-V2-INITIATOR\0";
const SESSION_OFFER_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-IDENTITY-SESSION-OFFER-V2\0";

#[derive(Debug)]
pub enum ProtocolAuthV2Error {
    InvalidIdentityStatement,
    LocalKeyMismatch,
    IdentityMismatch,
    InvalidSignature,
}

impl fmt::Display for ProtocolAuthV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidIdentityStatement => "V2 protocol identity statement is invalid",
            Self::LocalKeyMismatch => "local signing key does not match V2 identity statement",
            Self::IdentityMismatch => "V2 protocol identity references do not match",
            Self::InvalidSignature => "V2 protocol signature verification failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for ProtocolAuthV2Error {}

fn validate_statement(statement: &IdentityStatementV2) -> Result<(), ProtocolAuthV2Error> {
    statement
        .verify()
        .map_err(|_| ProtocolAuthV2Error::InvalidIdentityStatement)
}

fn validate_local_key(
    statement: &IdentityStatementV2,
    key_pair: &DeviceKeyPair,
) -> Result<(), ProtocolAuthV2Error> {
    validate_statement(statement)?;

    if statement.public_key() != key_pair.public_key() || statement.key_id() != key_pair.key_id() {
        return Err(ProtocolAuthV2Error::LocalKeyMismatch);
    }

    Ok(())
}

fn verify_signature(
    statement: &IdentityStatementV2,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthV2Error> {
    validate_statement(statement)?;

    let verifying_key = VerifyingKey::from_bytes(statement.public_key())
        .map_err(|_| ProtocolAuthV2Error::InvalidIdentityStatement)?;

    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| ProtocolAuthV2Error::InvalidSignature)
}

fn append_identity(output: &mut Vec<u8>, statement: &IdentityStatementV2) {
    let bytes = statement.to_bytes();
    output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(&bytes);
}

fn handshake_transcript(
    domain: &[u8],
    protocol_version: u16,
    initiator: &IdentityStatementV2,
    responder: &IdentityStatementV2,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(512);

    output.extend_from_slice(domain);
    output.extend_from_slice(&IDENTITY_FORMAT_VERSION.to_be_bytes());
    output.extend_from_slice(&protocol_version.to_be_bytes());

    append_identity(&mut output, initiator);
    append_identity(&mut output, responder);

    output.extend_from_slice(initiator_nonce);
    output.extend_from_slice(responder_nonce);

    output
}

/// Sign the responder's V2 handshake proof.
///
/// Signing is crate-private so private-key operations remain encapsulated.
pub(crate) fn sign_handshake_response_v2(
    responder: &IdentityStatementV2,
    key_pair: &DeviceKeyPair,
    initiator: &IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Result<[u8; 64], ProtocolAuthV2Error> {
    validate_local_key(responder, key_pair)?;
    validate_statement(initiator)?;

    let message = handshake_transcript(
        HANDSHAKE_RESPONDER_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    Ok(key_pair.sign(&message))
}

/// Verify the responder's V2 handshake proof.
pub fn verify_handshake_response_v2(
    initiator: &IdentityStatementV2,
    responder: &IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthV2Error> {
    validate_statement(initiator)?;

    let message = handshake_transcript(
        HANDSHAKE_RESPONDER_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    verify_signature(responder, &message, signature)
}

/// Sign the initiator's final V2 handshake proof.
pub(crate) fn sign_handshake_finish_v2(
    initiator: &IdentityStatementV2,
    key_pair: &DeviceKeyPair,
    responder: &IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Result<[u8; 64], ProtocolAuthV2Error> {
    validate_local_key(initiator, key_pair)?;
    validate_statement(responder)?;

    let message = handshake_transcript(
        HANDSHAKE_INITIATOR_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    Ok(key_pair.sign(&message))
}

/// Verify the initiator's final V2 handshake proof.
pub fn verify_handshake_finish_v2(
    initiator: &IdentityStatementV2,
    responder: &IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthV2Error> {
    validate_statement(responder)?;

    let message = handshake_transcript(
        HANDSHAKE_INITIATOR_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    verify_signature(initiator, &message, signature)
}

/// Authenticated fields in a V2 ephemeral session offer.
pub struct SessionOfferContextV2<'a> {
    pub sender: &'a IdentityStatementV2,
    pub peer: &'a IdentityStatementV2,
    pub protocol_version: u16,
    pub sender_node_id: &'a NodeIdV2,
    pub peer_node_id: &'a NodeIdV2,
    pub handshake_digest: &'a [u8; 32],
    pub ephemeral_public_key: &'a [u8; 32],
    pub nonce: &'a [u8; 32],
}

fn session_offer_transcript_v2(context: &SessionOfferContextV2<'_>) -> Vec<u8> {
    let sender_node_id = context.sender_node_id.as_bytes();
    let peer_node_id = context.peer_node_id.as_bytes();

    let mut output = Vec::with_capacity(512);

    output.extend_from_slice(SESSION_OFFER_DOMAIN);
    output.extend_from_slice(&IDENTITY_FORMAT_VERSION.to_be_bytes());
    output.extend_from_slice(&context.protocol_version.to_be_bytes());

    append_identity(&mut output, context.sender);
    append_identity(&mut output, context.peer);

    output.extend_from_slice(&(sender_node_id.len() as u16).to_be_bytes());
    output.extend_from_slice(sender_node_id);

    output.extend_from_slice(&(peer_node_id.len() as u16).to_be_bytes());
    output.extend_from_slice(peer_node_id);

    output.extend_from_slice(context.handshake_digest);
    output.extend_from_slice(context.ephemeral_public_key);
    output.extend_from_slice(context.nonce);

    output
}

fn validate_offer_context(context: &SessionOfferContextV2<'_>) -> Result<(), ProtocolAuthV2Error> {
    validate_statement(context.sender)?;
    validate_statement(context.peer)?;

    if context.sender.node_id() != context.sender_node_id
        || context.peer.node_id() != context.peer_node_id
        || context.sender_node_id == context.peer_node_id
    {
        return Err(ProtocolAuthV2Error::IdentityMismatch);
    }

    Ok(())
}

/// Sign a V2 ephemeral session offer addressed to an authenticated peer.
pub(crate) fn sign_session_offer_v2(
    context: &SessionOfferContextV2<'_>,
    key_pair: &DeviceKeyPair,
) -> Result<[u8; 64], ProtocolAuthV2Error> {
    validate_local_key(context.sender, key_pair)?;
    validate_offer_context(context)?;

    let message = session_offer_transcript_v2(context);
    Ok(key_pair.sign(&message))
}

/// Verify a V2 session offer against its sender and intended peer.
pub fn verify_session_offer_v2(
    context: &SessionOfferContextV2<'_>,
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthV2Error> {
    validate_offer_context(context)?;

    let message = session_offer_transcript_v2(context);
    verify_signature(context.sender, &message, signature)
}

/// Domain separating the verified V2 handshake binding from other hashes.
const HANDSHAKE_BINDING_DOMAIN_V2: &[u8] = b"SORABBYNGO-BYNGONET-HANDSHAKE-BINDING-V2\0";

/// Verify both role-specific proofs and derive a digest binding the
/// authenticated identities, protocol version, nonces, and signatures.
///
/// This function is crate-private: callers cannot manufacture a trusted
/// handshake binding from an arbitrary digest.
pub(crate) fn verified_handshake_binding_digest_v2(
    initiator: &IdentityStatementV2,
    responder: &IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    responder_signature: &[u8; 64],
    initiator_signature: &[u8; 64],
) -> Result<[u8; 32], ProtocolAuthV2Error> {
    verify_handshake_response_v2(
        initiator,
        responder,
        protocol_version,
        initiator_nonce,
        responder_nonce,
        responder_signature,
    )?;

    verify_handshake_finish_v2(
        initiator,
        responder,
        protocol_version,
        initiator_nonce,
        responder_nonce,
        initiator_signature,
    )?;

    let responder_transcript = handshake_transcript(
        HANDSHAKE_RESPONDER_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    let initiator_transcript = handshake_transcript(
        HANDSHAKE_INITIATOR_DOMAIN,
        protocol_version,
        initiator,
        responder,
        initiator_nonce,
        responder_nonce,
    );

    let mut binding = Vec::with_capacity(
        HANDSHAKE_BINDING_DOMAIN_V2.len()
            + responder_transcript.len()
            + initiator_transcript.len()
            + 136,
    );

    binding.extend_from_slice(HANDSHAKE_BINDING_DOMAIN_V2);

    binding.extend_from_slice(&(responder_transcript.len() as u32).to_be_bytes());
    binding.extend_from_slice(&responder_transcript);
    binding.extend_from_slice(responder_signature);

    binding.extend_from_slice(&(initiator_transcript.len() as u32).to_be_bytes());
    binding.extend_from_slice(&initiator_transcript);
    binding.extend_from_slice(initiator_signature);

    let digest = Sha256::digest(&binding);

    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::cryptography::DeviceKeyPair;

    fn fixture(seed: u8, node_byte: u8) -> (IdentityStatementV2, DeviceKeyPair) {
        let node_id = NodeIdV2::from_bytes([node_byte; 32]).unwrap();
        let key_pair = DeviceKeyPair::from_seed(&[seed; 32]);

        let statement = IdentityStatementV2::create(node_id, &key_pair, 1_800_000_000_000).unwrap();

        (statement, key_pair)
    }

    #[test]
    fn authenticates_responder_and_initiator_roles() {
        let (initiator, initiator_key) = fixture(0x31, 0x41);
        let (responder, responder_key) = fixture(0x32, 0x42);

        let initiator_nonce = [0x51; 32];
        let responder_nonce = [0x52; 32];

        let response = sign_handshake_response_v2(
            &responder,
            &responder_key,
            &initiator,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        verify_handshake_response_v2(
            &initiator,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
            &response,
        )
        .unwrap();

        let finish = sign_handshake_finish_v2(
            &initiator,
            &initiator_key,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        verify_handshake_finish_v2(
            &initiator,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
            &finish,
        )
        .unwrap();

        assert!(
            verify_handshake_response_v2(
                &initiator,
                &responder,
                3,
                &initiator_nonce,
                &responder_nonce,
                &response,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_changed_handshake_nonce() {
        let (initiator, _) = fixture(0x33, 0x43);
        let (responder, responder_key) = fixture(0x34, 0x44);

        let initiator_nonce = [0x61; 32];
        let responder_nonce = [0x62; 32];

        let signature = sign_handshake_response_v2(
            &responder,
            &responder_key,
            &initiator,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        assert!(
            verify_handshake_response_v2(
                &initiator,
                &responder,
                2,
                &[0x63; 32],
                &responder_nonce,
                &signature,
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_wrong_local_signing_key() {
        let (responder, _) = fixture(0x35, 0x45);
        let (initiator, _) = fixture(0x36, 0x46);
        let (_, wrong_key) = fixture(0x37, 0x47);

        assert!(matches!(
            sign_handshake_response_v2(
                &responder,
                &wrong_key,
                &initiator,
                2,
                &[0x71; 32],
                &[0x72; 32],
            ),
            Err(ProtocolAuthV2Error::LocalKeyMismatch)
        ));
    }

    #[test]
    fn signs_and_verifies_session_offer() {
        let (sender, sender_key) = fixture(0x38, 0x48);
        let (peer, _) = fixture(0x39, 0x49);

        let sender_id = *sender.node_id();
        let peer_id = *peer.node_id();

        let ephemeral_public_key = [0x81; 32];
        let nonce = [0x82; 32];

        let context = SessionOfferContextV2 {
            sender: &sender,
            peer: &peer,
            protocol_version: 2,
            sender_node_id: &sender_id,
            peer_node_id: &peer_id,
            handshake_digest: &[0x80; 32],
            ephemeral_public_key: &ephemeral_public_key,
            nonce: &nonce,
        };

        let signature = sign_session_offer_v2(&context, &sender_key).unwrap();
        verify_session_offer_v2(&context, &signature).unwrap();

        let changed_context = SessionOfferContextV2 {
            nonce: &[0x83; 32],
            ..context
        };

        assert!(verify_session_offer_v2(&changed_context, &signature,).is_err());
    }

    #[test]
    fn rejects_session_offer_when_any_authenticated_field_changes() {
        let (sender, sender_key) = fixture(0x3A, 0x4A);
        let (peer, _) = fixture(0x3B, 0x4B);
        let (other_peer, _) = fixture(0x3C, 0x4C);
        let (other_sender, _) = fixture(0x3D, 0x4D);

        let sender_id = *sender.node_id();
        let peer_id = *peer.node_id();
        let other_sender_id = *other_sender.node_id();

        let handshake_digest = [0x80; 32];
        let ephemeral_public_key = [0x81; 32];
        let nonce = [0x82; 32];

        let context = SessionOfferContextV2 {
            sender: &sender,
            peer: &peer,
            protocol_version: 2,
            sender_node_id: &sender_id,
            peer_node_id: &peer_id,
            handshake_digest: &handshake_digest,
            ephemeral_public_key: &ephemeral_public_key,
            nonce: &nonce,
        };

        let signature = sign_session_offer_v2(&context, &sender_key).unwrap();
        verify_session_offer_v2(&context, &signature).unwrap();

        let changed_digest = [0x83; 32];
        let changed_ephemeral_key = [0x84; 32];
        let changed_nonce = [0x85; 32];

        let changed_contexts = [
            SessionOfferContextV2 {
                protocol_version: 3,
                ..context
            },
            SessionOfferContextV2 {
                sender: &other_sender,
                sender_node_id: &other_sender_id,
                ..context
            },
            SessionOfferContextV2 {
                peer: &other_peer,
                peer_node_id: other_peer.node_id(),
                ..context
            },
            SessionOfferContextV2 {
                handshake_digest: &changed_digest,
                ..context
            },
            SessionOfferContextV2 {
                ephemeral_public_key: &changed_ephemeral_key,
                ..context
            },
            SessionOfferContextV2 {
                nonce: &changed_nonce,
                ..context
            },
        ];

        for changed_context in &changed_contexts {
            assert!(
                verify_session_offer_v2(changed_context, &signature).is_err(),
                "changed authenticated session-offer field was accepted"
            );
        }
    }

    #[test]
    fn rejects_session_offer_with_wrong_peer_id() {
        let (sender, sender_key) = fixture(0x3A, 0x4A);
        let (peer, _) = fixture(0x3B, 0x4B);

        let sender_id = *sender.node_id();
        let wrong_peer_id = NodeIdV2::from_bytes([0x4C; 32]).unwrap();

        let context = SessionOfferContextV2 {
            sender: &sender,
            peer: &peer,
            protocol_version: 2,
            sender_node_id: &sender_id,
            peer_node_id: &wrong_peer_id,
            handshake_digest: &[0x80; 32],
            ephemeral_public_key: &[0x91; 32],
            nonce: &[0x92; 32],
        };

        assert!(matches!(
            sign_session_offer_v2(&context, &sender_key),
            Err(ProtocolAuthV2Error::IdentityMismatch)
        ));
    }

    #[test]
    fn rejects_cross_identity_signature_substitution() {
        let (initiator, _) = fixture(0x3C, 0x4D);
        let (responder, responder_key) = fixture(0x3D, 0x4E);
        let (other_responder, _) = fixture(0x3E, 0x4F);

        let nonce_a = [0xA1; 32];
        let nonce_b = [0xA2; 32];

        let signature = sign_handshake_response_v2(
            &responder,
            &responder_key,
            &initiator,
            2,
            &nonce_a,
            &nonce_b,
        )
        .unwrap();

        assert!(
            verify_handshake_response_v2(
                &initiator,
                &other_responder,
                2,
                &nonce_a,
                &nonce_b,
                &signature,
            )
            .is_err()
        );
    }
}
