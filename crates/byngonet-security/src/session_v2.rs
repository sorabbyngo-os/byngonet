//! V2 authenticated ephemeral session offers.
//!
//! This module consumes verified handshake bindings, authenticates
//! reciprocal session offers, and derives transcript-bound V2 session keys.
//! Key confirmation and application-message encryption are handled by
//! subsequent V2 session work packages.

use std::fmt;

use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use getrandom::fill;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::handshake_v2::{BYNGONET_PROTOCOL_VERSION_V2, HandshakeBindingV2};
use crate::identity_statement_v2::{IDENTITY_STATEMENT_V2_VERSION, IdentityStatementV2};
use crate::node_id_v2::NodeIdV2;
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::protocol_auth_v2::{
    ProtocolAuthV2Error, SessionOfferContextV2, verify_session_offer_v2,
};

const SESSION_OFFER_NONCE_LENGTH: usize = 32;

const SESSION_TRANSCRIPT_DOMAIN_V2: &[u8] = b"SORABBYNGO-BYNGONET-V2-SESSION-TRANSCRIPT";

const SESSION_KEY_SCHEDULE_DOMAIN_V2: &[u8] = b"SORABBYNGO-BYNGONET-V2-KEY-SCHEDULE";

const KEY_LABEL_CONFIRM_I2R: &[u8] = b"confirmation-initiator-to-responder";
const KEY_LABEL_CONFIRM_R2I: &[u8] = b"confirmation-responder-to-initiator";
const KEY_LABEL_APP_I2R: &[u8] = b"application-initiator-to-responder";
const KEY_LABEL_APP_R2I: &[u8] = b"application-responder-to-initiator";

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
    MissingPeerOffer,
    KeyMaterialAlreadyDerived,
    InvalidSharedSecret,
    KeyDerivationFailed,
    ProtocolAuthentication(ProtocolAuthV2Error),
}

impl fmt::Display for SessionErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProtocolVersion => {
                f.write_str("unsupported Byngonet V2 session protocol version")
            }
            Self::RandomGenerationFailed => {
                f.write_str("secure V2 session randomness generation failed")
            }
            Self::InvalidHandshakeBinding => {
                f.write_str("V2 session requires a valid verified handshake binding")
            }
            Self::IdentityMismatch => {
                f.write_str("V2 session identity does not match the handshake binding")
            }
            Self::InvalidOffer => {
                f.write_str("V2 session offer does not match the authenticated session")
            }
            Self::InvalidEphemeralPublicKey => {
                f.write_str("V2 session offer contains an invalid ephemeral public key")
            }
            Self::DuplicatePeerOffer => {
                f.write_str("a peer offer has already been accepted for this session")
            }
            Self::MissingPeerOffer => {
                f.write_str("cannot derive V2 session keys before accepting the peer offer")
            }
            Self::KeyMaterialAlreadyDerived => {
                f.write_str("V2 session key material has already been derived")
            }
            Self::InvalidSharedSecret => {
                f.write_str("X25519 produced an invalid all-zero shared secret")
            }
            Self::KeyDerivationFailed => f.write_str("V2 session HKDF key derivation failed"),
            Self::ProtocolAuthentication(error) => {
                write!(f, "V2 session offer authentication failed: {error}")
            }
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
    ephemeral_secret: Option<StaticSecret>,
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

        let (role, peer_statement, local_node_id, peer_node_id) = if local_statement
            == binding.initiator()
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
        fill(&mut ephemeral_seed[..]).map_err(|_| SessionErrorV2::RandomGenerationFailed)?;

        let ephemeral_secret = StaticSecret::from(*ephemeral_seed);
        ephemeral_seed.zeroize();

        let ephemeral_public_key = PublicKey::from(&ephemeral_secret).to_bytes();

        let mut nonce = Zeroizing::new([0u8; SESSION_OFFER_NONCE_LENGTH]);
        fill(&mut nonce[..]).map_err(|_| SessionErrorV2::RandomGenerationFailed)?;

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
            ephemeral_secret: Some(ephemeral_secret),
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
    pub fn accept_peer_offer(&mut self, offer: SessionOfferV2) -> Result<(), SessionErrorV2> {
        if self.peer_offer.is_some() {
            return Err(SessionErrorV2::DuplicatePeerOffer);
        }

        if offer.version != self.protocol_version {
            return Err(SessionErrorV2::UnsupportedProtocolVersion);
        }

        if offer.sender_node_id != self.peer_node_id || offer.peer_node_id != self.local_node_id {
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

    /// Derive the transcript-bound V2 session key material.
    ///
    /// The peer offer must first be authenticated. Once key derivation
    /// begins, the ephemeral private key is consumed, preventing retries or
    /// repeated derivation. A failure requires a fresh session handshake.
    ///
    /// A missing peer offer does not consume the ephemeral private key.
    pub(crate) fn derive_key_material(&mut self) -> Result<SessionKeyMaterialV2, SessionErrorV2> {
        let peer_offer = self
            .peer_offer
            .as_ref()
            .ok_or(SessionErrorV2::MissingPeerOffer)?;

        let transcript = self.canonical_transcript(peer_offer);
        let transcript_hash = Sha256::digest(&transcript);

        let mut transcript_digest = [0u8; 32];
        transcript_digest.copy_from_slice(&transcript_hash);

        // Consume the ephemeral secret. StaticSecret zeroizes its
        // internal scalar when dropped, through the enabled feature.
        let ephemeral_secret = self
            .ephemeral_secret
            .take()
            .ok_or(SessionErrorV2::KeyMaterialAlreadyDerived)?;

        let peer_public_key = PublicKey::from(peer_offer.ephemeral_public_key);
        let shared = ephemeral_secret.diffie_hellman(&peer_public_key);

        // Copy the raw shared secret into zeroizing storage, then promptly
        // destroy both X25519 intermediate secret objects.
        let shared_secret = Zeroizing::new(shared.to_bytes());
        drop(shared);
        drop(ephemeral_secret);

        if shared_secret.iter().all(|byte| *byte == 0) {
            return Err(SessionErrorV2::InvalidSharedSecret);
        }

        // AWS-LC performs HKDF-SHA256. Its PRK and sensitive internal
        // buffers use the backend's cleansing wrappers.
        let salt = Salt::new(HKDF_SHA256, &transcript_digest);
        let prk = salt.extract(&shared_secret[..]);

        let confirmation_i2r = expand_session_key(&prk, KEY_LABEL_CONFIRM_I2R)?;
        let confirmation_r2i = expand_session_key(&prk, KEY_LABEL_CONFIRM_R2I)?;
        let application_i2r = expand_session_key(&prk, KEY_LABEL_APP_I2R)?;
        let application_r2i = expand_session_key(&prk, KEY_LABEL_APP_R2I)?;

        // The full transcript digest is the session identifier.
        // It is public transcript-derived data, not secret material.
        let session_id = transcript_digest;

        Ok(SessionKeyMaterialV2 {
            session_id,
            transcript_digest,
            confirmation_i2r,
            confirmation_r2i,
            application_i2r,
            application_r2i,
        })
    }

    fn canonical_transcript(&self, peer_offer: &SessionOfferV2) -> Vec<u8> {
        let (
            initiator_statement,
            responder_statement,
            initiator_node_id,
            responder_node_id,
            initiator_offer,
            responder_offer,
        ) = match self.role {
            SessionRoleV2::Initiator => (
                &self.local_statement,
                &self.peer_statement,
                &self.local_node_id,
                &self.peer_node_id,
                &self.local_offer,
                peer_offer,
            ),
            SessionRoleV2::Responder => (
                &self.peer_statement,
                &self.local_statement,
                &self.peer_node_id,
                &self.local_node_id,
                peer_offer,
                &self.local_offer,
            ),
        };

        let initiator_statement_bytes = initiator_statement.to_bytes();
        let responder_statement_bytes = responder_statement.to_bytes();

        let initiator_offer_bytes = serialize_session_offer_v2(initiator_offer);
        let responder_offer_bytes = serialize_session_offer_v2(responder_offer);

        let mut transcript = Vec::with_capacity(1024);

        append_length_prefixed(&mut transcript, SESSION_TRANSCRIPT_DOMAIN_V2);

        transcript.push(IDENTITY_STATEMENT_V2_VERSION);
        transcript.extend_from_slice(&self.protocol_version.to_be_bytes());

        append_length_prefixed(&mut transcript, &initiator_statement_bytes);
        append_length_prefixed(&mut transcript, &responder_statement_bytes);

        transcript.extend_from_slice(initiator_node_id.as_bytes());
        transcript.extend_from_slice(responder_node_id.as_bytes());

        transcript.extend_from_slice(&self.handshake_digest);

        append_length_prefixed(&mut transcript, &initiator_offer_bytes);
        append_length_prefixed(&mut transcript, &responder_offer_bytes);

        transcript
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

/// Secret session key material. This type and its fields remain crate-private
/// so application and transport callers cannot obtain raw session keys.
pub(crate) struct SessionKeyMaterialV2 {
    pub(crate) session_id: [u8; 32],
    pub(crate) transcript_digest: [u8; 32],
    pub(crate) confirmation_i2r: Zeroizing<[u8; 32]>,
    pub(crate) confirmation_r2i: Zeroizing<[u8; 32]>,
    pub(crate) application_i2r: Zeroizing<[u8; 32]>,
    pub(crate) application_r2i: Zeroizing<[u8; 32]>,
}

fn append_length_prefixed(output: &mut Vec<u8>, value: &[u8]) {
    let length =
        u32::try_from(value.len()).expect("internal V2 transcript field exceeds u32 length");

    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
}

fn serialize_session_offer_v2(offer: &SessionOfferV2) -> Vec<u8> {
    let mut output = Vec::with_capacity(226);

    output.extend_from_slice(&offer.version.to_be_bytes());
    output.extend_from_slice(offer.sender_node_id.as_bytes());
    output.extend_from_slice(offer.peer_node_id.as_bytes());
    output.extend_from_slice(&offer.ephemeral_public_key);
    output.extend_from_slice(&offer.nonce);
    output.extend_from_slice(&offer.handshake_digest);
    output.extend_from_slice(&offer.signature);

    output
}

fn expand_session_key(
    prk: &aws_lc_rs::hkdf::Prk,
    label: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SessionErrorV2> {
    let mut info = Vec::with_capacity(SESSION_KEY_SCHEDULE_DOMAIN_V2.len() + label.len());

    append_length_prefixed(&mut info, SESSION_KEY_SCHEDULE_DOMAIN_V2);
    append_length_prefixed(&mut info, label);

    let mut output = Zeroizing::new([0u8; 32]);

    prk.expand(&[&info], HKDF_SHA256)
        .map_err(|_| SessionErrorV2::KeyDerivationFailed)?
        .fill(&mut output[..])
        .map_err(|_| SessionErrorV2::KeyDerivationFailed)?;

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake_v2::{HandshakeInitiatorV2, HandshakeResponderV2};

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

        let (responder_state, response) = HandshakeResponderV2::accept(responder, hello).unwrap();

        let (finish, initiator_binding) = initiator_state
            .verify_response(initiator, response)
            .unwrap();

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

        let (initiator_binding, responder_binding) = authenticated_bindings(&initiator, &responder);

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
    fn derives_matching_key_material_for_both_roles() {
        let (mut initiator_state, initiator_offer, mut responder_state, responder_offer) =
            paired_sessions();

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        responder_state.accept_peer_offer(initiator_offer).unwrap();

        let initiator_keys = initiator_state.derive_key_material().unwrap();

        let responder_keys = responder_state.derive_key_material().unwrap();

        assert_eq!(
            initiator_keys.transcript_digest,
            responder_keys.transcript_digest,
        );
        assert_eq!(initiator_keys.session_id, responder_keys.session_id,);

        assert_eq!(
            &*initiator_keys.confirmation_i2r,
            &*responder_keys.confirmation_i2r,
        );
        assert_eq!(
            &*initiator_keys.confirmation_r2i,
            &*responder_keys.confirmation_r2i,
        );
        assert_eq!(
            &*initiator_keys.application_i2r,
            &*responder_keys.application_i2r,
        );
        assert_eq!(
            &*initiator_keys.application_r2i,
            &*responder_keys.application_r2i,
        );
    }

    #[test]
    fn derives_four_distinct_directional_keys() {
        let (mut initiator_state, initiator_offer, mut responder_state, responder_offer) =
            paired_sessions();

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        responder_state.accept_peer_offer(initiator_offer).unwrap();

        let keys = initiator_state.derive_key_material().unwrap();

        assert_ne!(&*keys.confirmation_i2r, &*keys.confirmation_r2i,);
        assert_ne!(&*keys.confirmation_i2r, &*keys.application_i2r,);
        assert_ne!(&*keys.confirmation_i2r, &*keys.application_r2i,);
        assert_ne!(&*keys.confirmation_r2i, &*keys.application_i2r,);
        assert_ne!(&*keys.confirmation_r2i, &*keys.application_r2i,);
        assert_ne!(&*keys.application_i2r, &*keys.application_r2i,);
    }

    #[test]
    fn missing_peer_offer_does_not_consume_ephemeral_secret() {
        let initiator = identity();
        let responder = identity();

        // Both session offers must come from the same authenticated
        // handshake so that their handshake digests match.
        let (initiator_binding, responder_binding) = authenticated_bindings(&initiator, &responder);

        let (mut initiator_state, _) =
            SessionHandshakeV2::start(&initiator, initiator_binding).unwrap();

        let (_responder_state, responder_offer) =
            SessionHandshakeV2::start(&responder, responder_binding).unwrap();

        assert!(matches!(
            initiator_state.derive_key_material(),
            Err(SessionErrorV2::MissingPeerOffer),
        ));

        assert!(initiator_state.ephemeral_secret.is_some());

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        assert!(initiator_state.derive_key_material().is_ok());
        assert!(initiator_state.ephemeral_secret.is_none());
    }

    #[test]
    fn rejects_all_zero_x25519_shared_secret() {
        let (mut initiator_state, _, responder_state, responder_offer) = paired_sessions();

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        // This test deliberately bypasses offer verification after
        // acceptance to exercise the low-order shared-secret defense.
        initiator_state
            .peer_offer
            .as_mut()
            .unwrap()
            .ephemeral_public_key = [0u8; 32];

        assert!(matches!(
            initiator_state.derive_key_material(),
            Err(SessionErrorV2::InvalidSharedSecret),
        ));

        drop(responder_state);
    }

    #[test]
    fn prevents_repeated_key_derivation() {
        let (mut initiator_state, initiator_offer, mut responder_state, responder_offer) =
            paired_sessions();

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        responder_state.accept_peer_offer(initiator_offer).unwrap();

        assert!(initiator_state.derive_key_material().is_ok());

        assert!(matches!(
            initiator_state.derive_key_material(),
            Err(SessionErrorV2::KeyMaterialAlreadyDerived),
        ));
    }

    #[test]
    fn fresh_sessions_have_distinct_ephemeral_keys_and_session_ids() {
        let (mut first_i, first_i_offer, mut first_r, first_r_offer) = paired_sessions();

        let (mut second_i, second_i_offer, mut second_r, second_r_offer) = paired_sessions();

        assert_ne!(
            first_i_offer.ephemeral_public_key,
            second_i_offer.ephemeral_public_key,
        );
        assert_ne!(
            first_r_offer.ephemeral_public_key,
            second_r_offer.ephemeral_public_key,
        );

        first_i.accept_peer_offer(first_r_offer).unwrap();
        first_r.accept_peer_offer(first_i_offer).unwrap();

        second_i.accept_peer_offer(second_r_offer).unwrap();
        second_r.accept_peer_offer(second_i_offer).unwrap();

        let first_keys = first_i.derive_key_material().unwrap();
        let second_keys = second_i.derive_key_material().unwrap();

        assert_ne!(first_keys.session_id, second_keys.session_id);
        assert_ne!(first_keys.transcript_digest, second_keys.transcript_digest,);
    }

    #[test]
    fn creates_and_authenticates_reciprocal_offers() {
        let (mut initiator_state, initiator_offer, mut responder_state, responder_offer) =
            paired_sessions();

        assert_eq!(initiator_state.role(), SessionRoleV2::Initiator);
        assert_eq!(responder_state.role(), SessionRoleV2::Responder);

        assert_eq!(
            initiator_offer.handshake_digest,
            responder_offer.handshake_digest
        );

        initiator_state.accept_peer_offer(responder_offer).unwrap();

        responder_state.accept_peer_offer(initiator_offer).unwrap();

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

    #[test]
    fn aws_lc_hkdf_sha256_matches_rfc5869_case_one() {
        struct TestOutputLength(usize);

        impl aws_lc_rs::hkdf::KeyType for TestOutputLength {
            fn len(&self) -> usize {
                self.0
            }
        }

        let ikm = [0x0b_u8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expected = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];

        let prk = Salt::new(HKDF_SHA256, &salt).extract(&ikm);
        let mut output = [0_u8; 42];

        prk.expand(&[&info], TestOutputLength(42))
            .unwrap()
            .fill(&mut output)
            .unwrap();

        assert_eq!(output, expected);
    }
}
