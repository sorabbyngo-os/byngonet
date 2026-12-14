//! Security-owned mutual authentication for Byngonet V2.
//!
//! This module uses V2 identity statements exclusively.
//! A handshake binding is created only after the relevant local
//! authentication checks have succeeded.
//!
//! The initiator's binding means it has authenticated the responder and
//! generated its final proof. It does not prove that the responder received
//! that proof. The responder obtains its binding only after verifying it.
//!
//! Session establishment and key confirmation are handled separately
//! by the V2 session layer.

use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::protocol_auth_v2::{
    ProtocolAuthV2Error, verified_handshake_binding_digest_v2, verify_handshake_response_v2,
};

use std::fmt;

/// Initial V2 handshake protocol version.
pub const BYNGONET_PROTOCOL_VERSION_V2: u16 = 2;

const NONCE_LENGTH: usize = 32;

/// Errors produced by the V2 handshake state machine.
#[derive(Debug)]
pub enum HandshakeV2Error {
    UnsupportedProtocolVersion,
    RandomGenerationFailed,
    InvalidIdentityStatement,
    IdentityMismatch,
    ProtocolAuthentication(ProtocolAuthV2Error),
}

impl fmt::Display for HandshakeV2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProtocolVersion => {
                f.write_str("unsupported Byngonet V2 handshake version")
            }
            Self::RandomGenerationFailed => f.write_str("failed to generate handshake nonce"),
            Self::InvalidIdentityStatement => f.write_str("invalid V2 identity statement"),
            Self::IdentityMismatch => f.write_str("V2 handshake identity mismatch"),
            Self::ProtocolAuthentication(error) => {
                write!(f, "V2 protocol authentication failed: {error}")
            }
        }
    }
}

impl std::error::Error for HandshakeV2Error {}

impl From<ProtocolAuthV2Error> for HandshakeV2Error {
    fn from(error: ProtocolAuthV2Error) -> Self {
        Self::ProtocolAuthentication(error)
    }
}

/// Initial message sent by the initiator.
///
/// Fields are public so transport implementations can encode and decode
/// the message. Receiving a message does not make it trusted.
pub struct HandshakeHelloV2 {
    pub protocol_version: u16,
    pub initiator: IdentityStatementV2,
    pub initiator_nonce: [u8; NONCE_LENGTH],
}

/// Responder's authenticated reply.
pub struct HandshakeResponseV2 {
    pub responder: IdentityStatementV2,
    pub responder_nonce: [u8; NONCE_LENGTH],
    pub signature: [u8; 64],
}

/// Initiator's final authentication proof.
pub struct HandshakeFinishV2 {
    pub signature: [u8; 64],
}

/// Opaque evidence that the local endpoint completed its V2
/// authentication checks.
///
/// There is no public constructor, mutable digest, Clone implementation,
/// or serialization implementation. The V2 session layer consumes this
/// value when creating a session handshake.
pub struct HandshakeBindingV2 {
    initiator: IdentityStatementV2,
    responder: IdentityStatementV2,
    initiator_node_id: NodeIdV2,
    responder_node_id: NodeIdV2,
    protocol_version: u16,
    initiator_nonce: [u8; NONCE_LENGTH],
    responder_nonce: [u8; NONCE_LENGTH],
    digest: [u8; 32],
}

impl HandshakeBindingV2 {
    pub(crate) fn initiator(&self) -> &IdentityStatementV2 {
        &self.initiator
    }

    pub(crate) fn responder(&self) -> &IdentityStatementV2 {
        &self.responder
    }

    pub(crate) fn initiator_node_id(&self) -> NodeIdV2 {
        self.initiator_node_id
    }

    pub(crate) fn responder_node_id(&self) -> NodeIdV2 {
        self.responder_node_id
    }

    pub(crate) fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub(crate) fn initiator_nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.initiator_nonce
    }

    pub(crate) fn responder_nonce(&self) -> &[u8; NONCE_LENGTH] {
        &self.responder_nonce
    }

    pub(crate) fn digest(&self) -> &[u8; 32] {
        &self.digest
    }
}

fn validate_statement(statement: &IdentityStatementV2) -> Result<(), HandshakeV2Error> {
    statement
        .verify()
        .map_err(|_| HandshakeV2Error::InvalidIdentityStatement)
}

fn validate_distinct_identities(
    initiator: &IdentityStatementV2,
    responder: &IdentityStatementV2,
) -> Result<(), HandshakeV2Error> {
    if initiator.node_id() == responder.node_id() {
        return Err(HandshakeV2Error::IdentityMismatch);
    }

    Ok(())
}

fn create_binding(
    initiator: IdentityStatementV2,
    responder: IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: [u8; NONCE_LENGTH],
    responder_nonce: [u8; NONCE_LENGTH],
    digest: [u8; 32],
) -> HandshakeBindingV2 {
    HandshakeBindingV2 {
        initiator_node_id: *initiator.node_id(),
        responder_node_id: *responder.node_id(),
        initiator,
        responder,
        protocol_version,
        initiator_nonce,
        responder_nonce,
        digest,
    }
}

/// Initiator state before receiving the responder's authenticated reply.
pub struct HandshakeInitiatorV2 {
    initiator: IdentityStatementV2,
    expected_responder: IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: [u8; NONCE_LENGTH],
}

impl HandshakeInitiatorV2 {
    /// Begin a new V2 handshake.
    ///
    /// The expected responder identity is pinned before the exchange.
    pub fn start(
        identity: &PersistentIdentityV2,
        expected_responder: IdentityStatementV2,
        protocol_version: u16,
    ) -> Result<(Self, HandshakeHelloV2), HandshakeV2Error> {
        if protocol_version != BYNGONET_PROTOCOL_VERSION_V2 {
            return Err(HandshakeV2Error::UnsupportedProtocolVersion);
        }

        let initiator = identity.statement().clone();

        validate_statement(&initiator)?;
        validate_statement(&expected_responder)?;
        validate_distinct_identities(&initiator, &expected_responder)?;

        let mut nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut nonce).map_err(|_| HandshakeV2Error::RandomGenerationFailed)?;

        let hello = HandshakeHelloV2 {
            protocol_version,
            initiator: initiator.clone(),
            initiator_nonce: nonce,
        };

        let state = Self {
            initiator,
            expected_responder,
            protocol_version,
            initiator_nonce: nonce,
        };

        Ok((state, hello))
    }

    /// Verify the responder and produce the initiator's final proof.
    ///
    /// This consumes the initiator state, preventing accidental reuse.
    pub fn verify_response(
        self,
        identity: &PersistentIdentityV2,
        response: HandshakeResponseV2,
    ) -> Result<(HandshakeFinishV2, HandshakeBindingV2), HandshakeV2Error> {
        if identity.statement() != &self.initiator {
            return Err(HandshakeV2Error::IdentityMismatch);
        }

        if response.responder != self.expected_responder {
            return Err(HandshakeV2Error::IdentityMismatch);
        }

        validate_statement(&response.responder)?;
        validate_distinct_identities(&self.initiator, &response.responder)?;

        verify_handshake_response_v2(
            &self.initiator,
            &response.responder,
            self.protocol_version,
            &self.initiator_nonce,
            &response.responder_nonce,
            &response.signature,
        )?;

        let finish_signature = identity.sign_handshake_finish_v2(
            &response.responder,
            self.protocol_version,
            &self.initiator_nonce,
            &response.responder_nonce,
        )?;

        let digest = verified_handshake_binding_digest_v2(
            &self.initiator,
            &response.responder,
            self.protocol_version,
            &self.initiator_nonce,
            &response.responder_nonce,
            &response.signature,
            &finish_signature,
        )?;

        let finish = HandshakeFinishV2 {
            signature: finish_signature,
        };

        let binding = create_binding(
            self.initiator,
            response.responder,
            self.protocol_version,
            self.initiator_nonce,
            response.responder_nonce,
            digest,
        );

        Ok((finish, binding))
    }
}

/// Responder state after creating its authenticated reply.
pub struct HandshakeResponderV2 {
    initiator: IdentityStatementV2,
    responder: IdentityStatementV2,
    protocol_version: u16,
    initiator_nonce: [u8; NONCE_LENGTH],
    responder_nonce: [u8; NONCE_LENGTH],
    responder_signature: [u8; 64],
}

impl HandshakeResponderV2 {
    /// Validate the hello and create an authenticated response.
    pub fn accept(
        identity: &PersistentIdentityV2,
        hello: HandshakeHelloV2,
    ) -> Result<(Self, HandshakeResponseV2), HandshakeV2Error> {
        if hello.protocol_version != BYNGONET_PROTOCOL_VERSION_V2 {
            return Err(HandshakeV2Error::UnsupportedProtocolVersion);
        }

        let responder = identity.statement().clone();
        validate_statement(&responder)?;
        validate_statement(&hello.initiator)?;
        validate_distinct_identities(&hello.initiator, &responder)?;

        let mut responder_nonce = [0u8; NONCE_LENGTH];
        getrandom::fill(&mut responder_nonce)
            .map_err(|_| HandshakeV2Error::RandomGenerationFailed)?;

        let signature = identity.sign_handshake_response_v2(
            &hello.initiator,
            hello.protocol_version,
            &hello.initiator_nonce,
            &responder_nonce,
        )?;

        let response = HandshakeResponseV2 {
            responder: responder.clone(),
            responder_nonce,
            signature,
        };

        let state = Self {
            initiator: hello.initiator,
            responder,
            protocol_version: hello.protocol_version,
            initiator_nonce: hello.initiator_nonce,
            responder_nonce,
            responder_signature: signature,
        };

        Ok((state, response))
    }

    /// Verify the initiator's final proof and create the responder binding.
    ///
    /// The responder obtains a binding only after the initiator's signature
    /// has been verified successfully.
    pub fn verify_finish(
        self,
        finish: HandshakeFinishV2,
    ) -> Result<HandshakeBindingV2, HandshakeV2Error> {
        let digest = verified_handshake_binding_digest_v2(
            &self.initiator,
            &self.responder,
            self.protocol_version,
            &self.initiator_nonce,
            &self.responder_nonce,
            &self.responder_signature,
            &finish.signature,
        )?;

        Ok(create_binding(
            self.initiator,
            self.responder,
            self.protocol_version,
            self.initiator_nonce,
            self.responder_nonce,
            digest,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_identity_v2::PersistentIdentityV2;

    fn identity() -> PersistentIdentityV2 {
        PersistentIdentityV2::generate(1_800_000_000_000).unwrap()
    }

    fn exchange() -> (HandshakeBindingV2, HandshakeBindingV2) {
        let initiator = identity();
        let responder = identity();

        let (initiator_state, hello) = HandshakeInitiatorV2::start(
            &initiator,
            responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let (responder_state, response) = HandshakeResponderV2::accept(&responder, hello).unwrap();

        let (finish, initiator_binding) = initiator_state
            .verify_response(&initiator, response)
            .unwrap();

        let responder_binding = responder_state.verify_finish(finish).unwrap();

        (initiator_binding, responder_binding)
    }

    #[test]
    fn completes_mutual_authentication() {
        let (initiator, responder) = exchange();

        assert_eq!(initiator.digest(), responder.digest());
        assert_eq!(initiator.initiator_node_id(), responder.initiator_node_id());
        assert_eq!(initiator.responder_node_id(), responder.responder_node_id());
        assert_eq!(initiator.protocol_version(), BYNGONET_PROTOCOL_VERSION_V2);
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let initiator = identity();
        let responder = identity();

        let result = HandshakeInitiatorV2::start(&initiator, responder.statement().clone(), 99);

        assert!(matches!(
            result,
            Err(HandshakeV2Error::UnsupportedProtocolVersion)
        ));
    }

    #[test]
    fn rejects_changed_local_identity() {
        let initiator = identity();
        let responder = identity();
        let other_identity = identity();

        let (state, _) = HandshakeInitiatorV2::start(
            &initiator,
            responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let result = state.verify_response(
            &other_identity,
            HandshakeResponseV2 {
                responder: responder.statement().clone(),
                responder_nonce: [1u8; 32],
                signature: [0u8; 64],
            },
        );

        assert!(matches!(result, Err(HandshakeV2Error::IdentityMismatch)));
    }

    #[test]
    fn rejects_tampered_responder_signature() {
        let initiator = identity();
        let responder = identity();

        let (initiator_state, hello) = HandshakeInitiatorV2::start(
            &initiator,
            responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let (_, mut response) = HandshakeResponderV2::accept(&responder, hello).unwrap();

        response.signature[0] ^= 0x80;

        assert!(
            initiator_state
                .verify_response(&initiator, response)
                .is_err()
        );
    }

    #[test]
    fn rejects_tampered_initiator_finish() {
        let initiator = identity();
        let responder = identity();

        let (initiator_state, hello) = HandshakeInitiatorV2::start(
            &initiator,
            responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let (responder_state, response) = HandshakeResponderV2::accept(&responder, hello).unwrap();

        let (mut finish, _) = initiator_state
            .verify_response(&initiator, response)
            .unwrap();

        finish.signature[0] ^= 0x40;

        assert!(responder_state.verify_finish(finish).is_err());
    }

    #[test]
    fn rejects_response_from_unexpected_identity() {
        let initiator = identity();
        let expected_responder = identity();
        let unexpected_responder = identity();

        let (initiator_state, hello) = HandshakeInitiatorV2::start(
            &initiator,
            expected_responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let (_, response) = HandshakeResponderV2::accept(&unexpected_responder, hello).unwrap();

        assert!(matches!(
            initiator_state.verify_response(&initiator, response),
            Err(HandshakeV2Error::IdentityMismatch)
        ));
    }
}
