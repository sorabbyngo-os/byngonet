//! Narrow, typed authentication operations for Byngonet protocol messages.
//!
//! Private-key signing remains inside this crate. Every operation validates
//! the complete identity statements before signing or accepting a signature.

use crate::cryptography::DeviceKeyPair;
use crate::identity_statement::IdentityStatement;

use ed25519_dalek::{Signature, VerifyingKey};
use std::fmt;

const HANDSHAKE_RESPONDER_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-HANDSHAKE-V2-RESPONDER\0";
const HANDSHAKE_INITIATOR_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-HANDSHAKE-V2-INITIATOR\0";
const SESSION_OFFER_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-SESSION-OFFER-V2\0";

#[derive(Debug)]
pub enum ProtocolAuthError {
    InvalidIdentityStatement,
    LocalKeyMismatch,
    IdentityMismatch,
    InvalidSignature,
}

impl fmt::Display for ProtocolAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidIdentityStatement => "protocol identity statement is invalid",
            Self::LocalKeyMismatch => "local signing key does not match identity statement",
            Self::IdentityMismatch => "protocol identity references do not match",
            Self::InvalidSignature => "protocol signature verification failed",
        };

        f.write_str(message)
    }
}

impl std::error::Error for ProtocolAuthError {}

fn validate_statement(statement: &IdentityStatement) -> Result<(), ProtocolAuthError> {
    statement
        .verify()
        .map_err(|_| ProtocolAuthError::InvalidIdentityStatement)
}

fn validate_local_key(
    statement: &IdentityStatement,
    key_pair: &DeviceKeyPair,
) -> Result<(), ProtocolAuthError> {
    validate_statement(statement)?;

    if statement.public_key() != key_pair.public_key() || statement.key_id() != key_pair.key_id() {
        return Err(ProtocolAuthError::LocalKeyMismatch);
    }

    Ok(())
}

fn verify_signature(
    statement: &IdentityStatement,
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthError> {
    validate_statement(statement)?;

    let verifying_key = VerifyingKey::from_bytes(statement.public_key())
        .map_err(|_| ProtocolAuthError::InvalidIdentityStatement)?;

    verifying_key
        .verify_strict(message, &Signature::from_bytes(signature))
        .map_err(|_| ProtocolAuthError::InvalidSignature)
}

fn append_identity(output: &mut Vec<u8>, statement: &IdentityStatement) {
    let bytes = statement.to_bytes();
    output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(&bytes);
}

fn handshake_transcript(
    domain: &[u8],
    protocol_version: u16,
    initiator: &IdentityStatement,
    responder: &IdentityStatement,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(512);

    output.extend_from_slice(domain);
    output.extend_from_slice(&protocol_version.to_be_bytes());
    append_identity(&mut output, initiator);
    append_identity(&mut output, responder);
    output.extend_from_slice(initiator_nonce);
    output.extend_from_slice(responder_nonce);

    output
}

/// Sign the responder's handshake challenge.
///
/// The transcript binds both complete identity statements, the protocol
/// version, both nonces, and the responder role.
pub(crate) fn sign_handshake_response(
    responder: &IdentityStatement,
    key_pair: &DeviceKeyPair,
    initiator: &IdentityStatement,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Result<[u8; 64], ProtocolAuthError> {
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

/// Verify the responder's handshake challenge.
pub fn verify_handshake_response(
    initiator: &IdentityStatement,
    responder: &IdentityStatement,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthError> {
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

/// Sign the initiator's final handshake proof.
pub(crate) fn sign_handshake_finish(
    initiator: &IdentityStatement,
    key_pair: &DeviceKeyPair,
    responder: &IdentityStatement,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
) -> Result<[u8; 64], ProtocolAuthError> {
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

/// Verify the initiator's final handshake proof.
pub fn verify_handshake_finish(
    initiator: &IdentityStatement,
    responder: &IdentityStatement,
    protocol_version: u16,
    initiator_nonce: &[u8; 32],
    responder_nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthError> {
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

/// Authenticated fields that make up a signed ephemeral session offer.
///
/// Node IDs are typed references rather than caller-supplied byte strings.
pub struct SessionOfferContext<'a> {
    pub sender: &'a IdentityStatement,
    pub peer: &'a IdentityStatement,
    pub protocol_version: u16,
    pub sender_node_id: &'a crate::node_id::NodeId,
    pub peer_node_id: &'a crate::node_id::NodeId,
    pub ephemeral_public_key: &'a [u8; 32],
    pub nonce: &'a [u8; 32],
}

fn session_offer_transcript(context: &SessionOfferContext<'_>) -> Vec<u8> {
    let sender_node_id = context.sender_node_id.as_bytes();
    let peer_node_id = context.peer_node_id.as_bytes();

    let mut output = Vec::with_capacity(512);

    output.extend_from_slice(SESSION_OFFER_DOMAIN);
    output.extend_from_slice(&context.protocol_version.to_be_bytes());
    append_identity(&mut output, context.sender);
    append_identity(&mut output, context.peer);
    output.extend_from_slice(&(sender_node_id.len() as u16).to_be_bytes());
    output.extend_from_slice(sender_node_id);
    output.extend_from_slice(&(peer_node_id.len() as u16).to_be_bytes());
    output.extend_from_slice(peer_node_id);
    output.extend_from_slice(context.ephemeral_public_key);
    output.extend_from_slice(context.nonce);

    output
}

/// Sign an ephemeral session offer addressed to an authenticated peer.
pub(crate) fn sign_session_offer(
    context: &SessionOfferContext<'_>,
    key_pair: &DeviceKeyPair,
) -> Result<[u8; 64], ProtocolAuthError> {
    validate_local_key(context.sender, key_pair)?;
    validate_statement(context.peer)?;

    if context.sender.node_id() != context.sender_node_id
        || context.peer.node_id() != context.peer_node_id
        || context.sender_node_id == context.peer_node_id
    {
        return Err(ProtocolAuthError::IdentityMismatch);
    }

    let message = session_offer_transcript(context);
    Ok(key_pair.sign(&message))
}

/// Verify an ephemeral session offer against the authenticated sender
/// and the identity to which the offer is addressed.
pub fn verify_session_offer(
    context: &SessionOfferContext<'_>,
    signature: &[u8; 64],
) -> Result<(), ProtocolAuthError> {
    validate_statement(context.peer)?;

    if context.sender.node_id() != context.sender_node_id
        || context.peer.node_id() != context.peer_node_id
        || context.sender_node_id == context.peer_node_id
    {
        return Err(ProtocolAuthError::IdentityMismatch);
    }

    let message = session_offer_transcript(context);
    verify_signature(context.sender, &message, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity_statement::IdentityStatement;
    use crate::mapping::{Continent, CountryCode, CountryMapping};
    use crate::node_id::NodeId;

    fn fixture(seed: u8) -> (IdentityStatement, DeviceKeyPair) {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("KE").unwrap();
        let node_id = NodeId::generate(Continent::Africa, Some(country), &mapping).unwrap();
        let key_pair = DeviceKeyPair::from_seed(&[seed; 32]);
        let statement = IdentityStatement::create(node_id, &key_pair, 1_800_000_000_000);

        (statement, key_pair)
    }

    #[test]
    fn handshake_response_and_finish_authenticate_both_roles() {
        let (initiator, initiator_key) = fixture(0x31);
        let (responder, responder_key) = fixture(0x32);
        let initiator_nonce = [0x41; 32];
        let responder_nonce = [0x42; 32];

        let response = sign_handshake_response(
            &responder,
            &responder_key,
            &initiator,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        verify_handshake_response(
            &initiator,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
            &response,
        )
        .unwrap();

        let finish = sign_handshake_finish(
            &initiator,
            &initiator_key,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        verify_handshake_finish(
            &initiator,
            &responder,
            2,
            &initiator_nonce,
            &responder_nonce,
            &finish,
        )
        .unwrap();
    }

    #[test]
    fn handshake_signature_cannot_be_reused_for_other_role() {
        let (initiator, _) = fixture(0x31);
        let (responder, responder_key) = fixture(0x32);
        let initiator_nonce = [0x41; 32];
        let responder_nonce = [0x42; 32];

        let response = sign_handshake_response(
            &responder,
            &responder_key,
            &initiator,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        assert!(matches!(
            verify_handshake_finish(
                &initiator,
                &responder,
                2,
                &initiator_nonce,
                &responder_nonce,
                &response,
            ),
            Err(ProtocolAuthError::InvalidSignature)
        ));
    }

    #[test]
    fn handshake_signature_binds_version_and_nonces() {
        let (initiator, _) = fixture(0x31);
        let (responder, responder_key) = fixture(0x32);
        let initiator_nonce = [0x41; 32];
        let responder_nonce = [0x42; 32];

        let signature = sign_handshake_response(
            &responder,
            &responder_key,
            &initiator,
            2,
            &initiator_nonce,
            &responder_nonce,
        )
        .unwrap();

        assert!(
            verify_handshake_response(
                &initiator,
                &responder,
                3,
                &initiator_nonce,
                &responder_nonce,
                &signature,
            )
            .is_err()
        );

        let changed_nonce = [0x43; 32];

        assert!(
            verify_handshake_response(
                &initiator,
                &responder,
                2,
                &initiator_nonce,
                &changed_nonce,
                &signature,
            )
            .is_err()
        );
    }

    #[test]
    fn session_offer_authenticates_sender_peer_and_ephemeral_key() {
        let (sender, sender_key) = fixture(0x31);
        let (peer, _) = fixture(0x32);
        let ephemeral = [0x51; 32];
        let nonce = [0x61; 32];

        let context = SessionOfferContext {
            sender: &sender,
            peer: &peer,
            protocol_version: 2,
            sender_node_id: sender.node_id(),
            peer_node_id: peer.node_id(),
            ephemeral_public_key: &ephemeral,
            nonce: &nonce,
        };

        let signature = sign_session_offer(&context, &sender_key).unwrap();
        verify_session_offer(&context, &signature).unwrap();

        let changed_ephemeral = [0x52; 32];
        let changed_context = SessionOfferContext {
            ephemeral_public_key: &changed_ephemeral,
            ..context
        };

        assert!(matches!(
            verify_session_offer(&changed_context, &signature),
            Err(ProtocolAuthError::InvalidSignature)
        ));
    }

    #[test]
    fn session_offer_rejects_wrong_peer_reference() {
        let (sender, sender_key) = fixture(0x31);
        let (peer, _) = fixture(0x32);
        let ephemeral = [0x51; 32];
        let nonce = [0x61; 32];

        let context = SessionOfferContext {
            sender: &sender,
            peer: &peer,
            protocol_version: 2,
            sender_node_id: sender.node_id(),
            peer_node_id: sender.node_id(),
            ephemeral_public_key: &ephemeral,
            nonce: &nonce,
        };

        assert!(matches!(
            sign_session_offer(&context, &sender_key),
            Err(ProtocolAuthError::IdentityMismatch)
        ));
    }

    #[test]
    fn signing_rejects_a_key_that_does_not_match_the_statement() {
        let (statement, _) = fixture(0x31);
        let (_, wrong_key) = fixture(0x32);
        let (peer, _) = fixture(0x33);

        assert!(matches!(
            sign_handshake_finish(&statement, &wrong_key, &peer, 2, &[1; 32], &[2; 32],),
            Err(ProtocolAuthError::LocalKeyMismatch)
        ));
    }
}
