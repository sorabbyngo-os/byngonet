//! V2 authenticated ephemeral session offers.
//!
//! This module consumes verified handshake bindings. It does not derive
//! session keys, confirm keys, or encrypt application messages; those
//! operations belong to later V2 session work packages.

use std::fmt;

use getrandom::fill;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::handshake_v2::{
    BYNGONET_PROTOCOL_VERSION_V2, HandshakeBindingV2,
};
use crate::identity_statement_v2::IdentityStatementV2;
use crate::node_id_v2::NodeIdV2;
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::protocol_auth_v2::{
    ProtocolAuthV2Error, SessionOfferContextV2, verify_session_offer_v2,
};

const SESSION_OFFER_NONCE_LENGTH: usize = 32;

/// The authenticated role of this endpoint in the completed handshake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRoleV2 {
    Initiator,
    Responder,
}

/// Public transport representation of a signed V2 session offer.
///
/// The ephemeral private key is never included in this structure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionOfferV2 {
    pub version: u16,
    pub sender_node_id: NodeIdV2,
    pub peer_node_id: NodeIdV2,
    pub ephemeral_public_key: [u8; 32],
    pub nonce: [u8; SESSION_OFFER_NONCE_LENGTH],
    pub handshake_digest: [u8; 32],
    pub signature: [u8; 64],
}

/// Errors produced while creating or authenticating V2 session offers.
#[derive(Debug)]
pub enum SessionErrorV2 {
    UnsupportedProtocolVersion,
    RandomGenerationFailed,
    InvalidHandshakeBinding,
    IdentityMismatch,
    InvalidOffer,
    InvalidEphemeralPublicKey,
    DuplicatePeerOffer,
    ProtocolAuthentication(ProtocolAuthV2Error),
}

impl fmt::Display for SessionErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProtocolVersion =>
                f.write_str("unsupported Byngonet V2 session protocol version"),
            Self::RandomGenerationFailed =>
                f.write_str("secure V2 session randomness generation failed"),
            Self::InvalidHandshakeBinding =>
                f.write_str("V2 session requires a valid verified handshake binding"),
            Self::IdentityMismatch =>
                f.write_str("V2 session identity does not match the handshake binding"),
            Self::InvalidOffer =>
                f.write_str("V2 session offer does not match the authenticated session"),
            Self::InvalidEphemeralPublicKey =>
                f.write_str("V2 session offer contains an invalid ephemeral public key"),
            Self::DuplicatePeerOffer =>
                f.write_str("a peer offer has already been accepted for this session"),
            Self::ProtocolAuthentication(error) =>
                write!(f, "V2 session offer authentication failed: {error}"),
        }
    }
}

impl std::error::Error for SessionErrorV2 {}

impl From<ProtocolAuthV2Error> for SessionErrorV2 {
    fn from(error: ProtocolAuthV2Error) -> Self {
        Self::ProtocolAuthentication(error)
    }
}

/// Pending V2 session-offer exchange.
///
/// The verified handshake binding is consumed during construction.
/// The ephemeral private key and authenticated peer state remain inside
/// the Security crate.
pub struct SessionHandshakeV2 {
    role: SessionRoleV2,
    local_node_id: NodeIdV2,
    peer_node_id: NodeIdV2,
    local_statement: IdentityStatementV2,
    peer_statement: IdentityStatementV2,
    protocol_version: u16,
    handshake_digest: [u8; 32],
    ephemeral_secret: StaticSecret,
    local_offer: SessionOfferV2,
    peer_offer: Option<SessionOfferV2>,
}

impl SessionHandshakeV2 {
    /// Consume a verified handshake binding and create this endpoint's
    /// fresh, signed session offer.
    ///
    /// The caller cannot supply a peer identity, handshake digest, or
    /// arbitrary signing context.
    pub fn start(
        identity: &PersistentIdentityV2,
        binding: HandshakeBindingV2,
    ) -> Result<(Self, SessionOfferV2), SessionErrorV2> {
        if binding.protocol_version() != BYNGONET_PROTOCOL_VERSION_V2 {
            return Err(SessionErrorV2::UnsupportedProtocolVersion);
        }

        let local_statement = identity.statement();

        let (role, peer_statement, local_node_id, peer_node_id) =
            if local_statement == binding.initiator()
                && *identity.node_id() == binding.initiator_node_id()
            {
                (
                    SessionRoleV2::Initiator,
                    binding.responder().clone(),
                    binding.initiator_node_id(),
                    binding.responder_node_id(),
                )
            } else if local_statement == binding.responder()
                && *identity.node_id() == binding.responder_node_id()
            {
                (
                    SessionRoleV2::Responder,
                    binding.initiator().clone(),
                    binding.responder_node_id(),
                    binding.initiator_node_id(),
                )
            } else {
                return Err(SessionErrorV2::IdentityMismatch);
            };

        if local_node_id == peer_node_id
            || peer_statement.node_id() != &peer_node_id
            || local_statement.node_id() != &local_node_id
        {
            return Err(SessionErrorV2::InvalidHandshakeBinding);
        }

        // Keep temporary random secret bytes zeroized.
        let mut ephemeral_seed = Zeroizing::new([0u8; 32]);
        fill(&mut ephemeral_seed[..])
            .map_err(|_| SessionErrorV2::RandomGenerationFailed)?;

        let ephemeral_secret = StaticSecret::from(*ephemeral_seed);
        ephemeral_seed.zeroize();

        let ephemeral_public_key =
            PublicKey::from(&ephemeral_secret).to_bytes();

        let mut nonce = Zeroizing::new([0u8; SESSION_OFFER_NONCE_LENGTH]);
        fill(&mut nonce[..])
            .map_err(|_| SessionErrorV2::RandomGenerationFailed)?;

        let handshake_digest = *binding.digest();

        let signature = identity.sign_session_offer_v2(
            &peer_statement,
            binding.protocol_version(),
            &ephemeral_public_key,
            &nonce,
            &handshake_digest,
        )?;

        let offer = SessionOfferV2 {
            version: binding.protocol_version(),
            sender_node_id: local_node_id,
            peer_node_id,
            ephemeral_public_key,
            nonce: *nonce,
            handshake_digest,
            signature,
        };

        let state = Self {
            role,
            local_node_id,
            peer_node_id,
            local_statement: local_statement.clone(),
            peer_statement,
            protocol_version: binding.protocol_version(),
            handshake_digest,
            ephemeral_secret,
            local_offer: offer.clone(),
            peer_offer: None,
        };

        Ok((state, offer))
    }

    /// Authenticate and retain the peer's one session offer.
    ///
    /// A peer offer is accepted at most once. Its identity, intended
    /// recipient, protocol version, handshake digest, ephemeral key,
    /// and Ed25519 signature are checked before it is retained.
    pub fn accept_peer_offer(
        &mut self,
        offer: SessionOfferV2,
    ) -> Result<(), SessionErrorV2> {
        if self.peer_offer.is_some() {
            return Err(SessionErrorV2::DuplicatePeerOffer);
        }

        if offer.version != self.protocol_version {
            return Err(SessionErrorV2::UnsupportedProtocolVersion);
        }

        if offer.sender_node_id != self.peer_node_id
            || offer.peer_node_id != self.local_node_id
        {
            return Err(SessionErrorV2::IdentityMismatch);
        }

        if offer.handshake_digest != self.handshake_digest {
            return Err(SessionErrorV2::InvalidOffer);
        }

        // Reject the obvious invalid point encoding here. Other low-order
        // inputs are rejected later by WP3's all-zero shared-secret check.
        if offer.ephemeral_public_key == [0u8; 32] {
            return Err(SessionErrorV2::InvalidEphemeralPublicKey);
        }

        let context = SessionOfferContextV2 {
            sender: &self.peer_statement,
            peer: &self.local_statement,
            protocol_version: offer.version,
            sender_node_id: &offer.sender_node_id,
            peer_node_id: &offer.peer_node_id,
            handshake_digest: &offer.handshake_digest,
            ephemeral_public_key: &offer.ephemeral_public_key,
            nonce: &offer.nonce,
        };

        verify_session_offer_v2(&context, &offer.signature)?;

        self.peer_offer = Some(offer);
        Ok(())
    }

    pub const fn role(&self) -> SessionRoleV2 {
        self.role
    }

    pub const fn local_node_id(&self) -> NodeIdV2 {
        self.local_node_id
    }

    pub const fn peer_node_id(&self) -> NodeIdV2 {
        self.peer_node_id
    }

    pub const fn protocol_version(&self) -> u16 {
        self.protocol_version
    }

    pub const fn handshake_digest(&self) -> &[u8; 32] {
        &self.handshake_digest
    }

    /// The locally generated signed offer, retained for the later
    /// canonical session transcript.
    pub const fn local_offer(&self) -> &SessionOfferV2 {
        &self.local_offer
    }

    /// The authenticated peer offer, if one has been accepted.
    pub const fn peer_offer(&self) -> Option<&SessionOfferV2> {
        self.peer_offer.as_ref()
    }

}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake_v2::{
        HandshakeInitiatorV2, HandshakeResponderV2,
    };

    fn identity() -> PersistentIdentityV2 {
        PersistentIdentityV2::generate(1_800_000_000_000).unwrap()
    }

    fn authenticated_bindings(
        initiator: &PersistentIdentityV2,
        responder: &PersistentIdentityV2,
    ) -> (HandshakeBindingV2, HandshakeBindingV2) {
        let (initiator_state, hello) = HandshakeInitiatorV2::start(
            initiator,
            responder.statement().clone(),
            BYNGONET_PROTOCOL_VERSION_V2,
        )
        .unwrap();

        let (responder_state, response) =
            HandshakeResponderV2::accept(responder, hello).unwrap();

        let (finish, initiator_binding) =
            initiator_state.verify_response(initiator, response).unwrap();

        let responder_binding = responder_state.verify_finish(finish).unwrap();

        (initiator_binding, responder_binding)
    }

    fn paired_sessions() -> (
        SessionHandshakeV2,
        SessionOfferV2,
        SessionHandshakeV2,
        SessionOfferV2,
    ) {
        let initiator = identity();
        let responder = identity();

        let (initiator_binding, responder_binding) =
            authenticated_bindings(&initiator, &responder);

        let (initiator_state, initiator_offer) =
            SessionHandshakeV2::start(&initiator, initiator_binding).unwrap();

        let (responder_state, responder_offer) =
            SessionHandshakeV2::start(&responder, responder_binding).unwrap();

        (
            initiator_state,
            initiator_offer,
            responder_state,
            responder_offer,
        )
    }

    #[test]
    fn creates_and_authenticates_reciprocal_offers() {
        let (
            mut initiator_state,
            initiator_offer,
            mut responder_state,
            responder_offer,
        ) = paired_sessions();

        assert_eq!(initiator_state.role(), SessionRoleV2::Initiator);
        assert_eq!(responder_state.role(), SessionRoleV2::Responder);

        assert_eq!(
            initiator_offer.handshake_digest,
            responder_offer.handshake_digest
        );

        initiator_state
            .accept_peer_offer(responder_offer)
            .unwrap();

        responder_state
            .accept_peer_offer(initiator_offer)
            .unwrap();

        assert!(initiator_state.peer_offer().is_some());
        assert!(responder_state.peer_offer().is_some());
    }

    #[test]
    fn rejects_wrong_sender_identity() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.sender_node_id = NodeIdV2::generate().unwrap();

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::IdentityMismatch)
        ));
    }

    #[test]
    fn rejects_wrong_recipient_identity() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.peer_node_id = NodeIdV2::generate().unwrap();

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::IdentityMismatch)
        ));
    }

    #[test]
    fn rejects_unsupported_offer_version() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.version = BYNGONET_PROTOCOL_VERSION_V2 + 1;

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::UnsupportedProtocolVersion)
        ));
    }

    #[test]
    fn rejects_offer_from_a_different_handshake() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.handshake_digest[0] ^= 1;

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::InvalidOffer)
        ));
    }

    #[test]
    fn rejects_zero_ephemeral_public_key() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.ephemeral_public_key = [0u8; 32];

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::InvalidEphemeralPublicKey)
        ));
    }

    #[test]
    fn rejects_modified_ephemeral_key() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.ephemeral_public_key[0] ^= 1;

        assert!(state.accept_peer_offer(peer_offer).is_err());
    }

    #[test]
    fn rejects_modified_offer_nonce() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.nonce[0] ^= 1;

        assert!(state.accept_peer_offer(peer_offer).is_err());
    }

    #[test]
    fn rejects_invalid_offer_signature() {
        let (mut state, _, _, mut peer_offer) = paired_sessions();

        peer_offer.signature[0] ^= 1;

        assert!(state.accept_peer_offer(peer_offer).is_err());
    }

    #[test]
    fn rejects_duplicate_peer_offer() {
        let (mut state, _, _, peer_offer) = paired_sessions();

        state.accept_peer_offer(peer_offer.clone()).unwrap();

        assert!(matches!(
            state.accept_peer_offer(peer_offer),
            Err(SessionErrorV2::DuplicatePeerOffer)
        ));
    }
}
