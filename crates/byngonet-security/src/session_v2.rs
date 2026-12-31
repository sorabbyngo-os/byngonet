//! V2 authenticated ephemeral session offers.
//!
//! This module consumes verified handshake bindings, authenticates
//! reciprocal session offers, and derives transcript-bound V2 session keys.
//! Key confirmation and application-message encryption are handled by
//! subsequent V2 session work packages.

use std::fmt;

use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};

use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::hmac;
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
const KEY_LABEL_NONCE_I2R: &[u8] = b"application-nonce-prefix-initiator-to-responder";
const KEY_LABEL_NONCE_R2I: &[u8] = b"application-nonce-prefix-responder-to-initiator";

const KEY_CONFIRMATION_DOMAIN_V2: &[u8] = b"SORABBYNGO-BYNGONET-V2-KEY-CONFIRMATION";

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
    InvalidConfirmationMessage,
    InvalidConfirmationTag,
    InvalidConfirmationState,
    ConfirmationCryptoFailed,
    ConfirmationFailed,
    InvalidApplicationMessage,
    InvalidApplicationState,
    ApplicationCryptoFailed,
    ApplicationSessionFailed,
    ApplicationSessionClosed,
    ApplicationSequenceMismatch,
    ApplicationSequenceExhausted,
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
            Self::InvalidConfirmationMessage => {
                f.write_str("V2 key confirmation message does not match this session")
            }
            Self::InvalidConfirmationTag => {
                f.write_str("V2 key confirmation authentication failed")
            }
            Self::InvalidConfirmationState => {
                f.write_str("V2 key confirmation message is invalid for the current state")
            }
            Self::ConfirmationCryptoFailed => {
                f.write_str("V2 key confirmation HMAC operation failed")
            }
            Self::ConfirmationFailed => f.write_str("V2 key confirmation has permanently failed"),
            Self::InvalidApplicationMessage => {
                f.write_str("V2 application message metadata is invalid")
            }
            Self::InvalidApplicationState => {
                f.write_str("V2 application session is not in an active state")
            }
            Self::ApplicationCryptoFailed => {
                f.write_str("V2 application message encryption or authentication failed")
            }
            Self::ApplicationSessionFailed => {
                f.write_str("V2 application session has permanently failed")
            }
            Self::ApplicationSessionClosed => f.write_str("V2 application session is closed"),
            Self::ApplicationSequenceMismatch => {
                f.write_str("V2 application message sequence is replayed or out of order")
            }
            Self::ApplicationSequenceExhausted => {
                f.write_str("V2 application message sequence space is exhausted")
            }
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

        let nonce_prefix_i2r = expand_nonce_prefix(&prk, KEY_LABEL_NONCE_I2R)?;
        let nonce_prefix_r2i = expand_nonce_prefix(&prk, KEY_LABEL_NONCE_R2I)?;

        // The full transcript digest is the session identifier.
        // It is public transcript-derived data, not secret material.
        let session_id = transcript_digest;

        Ok(SessionKeyMaterialV2 {
            role: self.role,
            local_node_id: self.local_node_id,
            peer_node_id: self.peer_node_id,
            protocol_version: self.protocol_version,
            session_id,
            transcript_digest,
            confirmation_i2r,
            confirmation_r2i,
            application_i2r,
            application_r2i,
            nonce_prefix_i2r,
            nonce_prefix_r2i,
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
    pub(crate) role: SessionRoleV2,
    pub(crate) local_node_id: NodeIdV2,
    pub(crate) peer_node_id: NodeIdV2,
    pub(crate) protocol_version: u16,
    pub(crate) session_id: [u8; 32],
    pub(crate) transcript_digest: [u8; 32],
    pub(crate) confirmation_i2r: Zeroizing<[u8; 32]>,
    pub(crate) confirmation_r2i: Zeroizing<[u8; 32]>,
    pub(crate) application_i2r: Zeroizing<[u8; 32]>,
    pub(crate) application_r2i: Zeroizing<[u8; 32]>,
    pub(crate) nonce_prefix_i2r: Zeroizing<[u8; 4]>,
    pub(crate) nonce_prefix_r2i: Zeroizing<[u8; 4]>,
}

/// The protocol stage carried by a V2 key confirmation message.
///
/// Fixed discriminants are part of the canonical authenticated encoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ConfirmationStageV2 {
    InitiatorStage1 = 1,
    ResponderStage2 = 2,
    InitiatorStage3 = 3,
}

/// Public transport representation of a V2 key confirmation message.
///
/// The tag authenticates the session identifier, transcript digest,
/// protocol version, sender role, and confirmation stage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyConfirmationMessageV2 {
    pub version: u16,
    pub session_id: [u8; 32],
    pub transcript_digest: [u8; 32],
    pub sender_role: SessionRoleV2,
    pub stage: ConfirmationStageV2,
    pub tag: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConfirmationPhaseV2 {
    InitiatorReady,
    InitiatorAwaitingStage2,
    InitiatorAwaitingStage3Submission,
    ResponderAwaitingStage1,
    ResponderAwaitingStage3,
    Confirmed,
    Failed,
}

/// Confirmation state for one derived V2 session.
///
/// Application keys remain in zeroizing storage and cannot be transferred
/// into an application session until mutual confirmation succeeds.
pub(crate) struct KeyConfirmationStateV2 {
    role: SessionRoleV2,
    local_node_id: NodeIdV2,
    peer_node_id: NodeIdV2,
    protocol_version: u16,
    session_id: [u8; 32],
    transcript_digest: [u8; 32],
    confirmation_i2r: Zeroizing<[u8; 32]>,
    confirmation_r2i: Zeroizing<[u8; 32]>,
    application_i2r: Zeroizing<[u8; 32]>,
    application_r2i: Zeroizing<[u8; 32]>,
    nonce_prefix_i2r: Zeroizing<[u8; 4]>,
    nonce_prefix_r2i: Zeroizing<[u8; 4]>,
    phase: ConfirmationPhaseV2,
}

impl KeyConfirmationStateV2 {
    pub(crate) const fn role(&self) -> SessionRoleV2 {
        self.role
    }

    pub(crate) fn new(material: SessionKeyMaterialV2) -> Self {
        let SessionKeyMaterialV2 {
            role,
            local_node_id,
            peer_node_id,
            protocol_version,
            session_id,
            transcript_digest,
            confirmation_i2r,
            confirmation_r2i,
            application_i2r,
            application_r2i,
            nonce_prefix_i2r,
            nonce_prefix_r2i,
        } = material;

        let phase = match role {
            SessionRoleV2::Initiator => ConfirmationPhaseV2::InitiatorReady,
            SessionRoleV2::Responder => ConfirmationPhaseV2::ResponderAwaitingStage1,
        };

        Self {
            role,
            local_node_id,
            peer_node_id,
            protocol_version,
            session_id,
            transcript_digest,
            confirmation_i2r,
            confirmation_r2i,
            application_i2r,
            application_r2i,
            nonce_prefix_i2r,
            nonce_prefix_r2i,
            phase,
        }
    }

    /// Generate initiator stage 1.
    ///
    /// The initiator is not confirmed by generating this message.
    pub(crate) fn start_initiator_confirmation(
        &mut self,
    ) -> Result<KeyConfirmationMessageV2, SessionErrorV2> {
        if self.phase == ConfirmationPhaseV2::Failed {
            return Err(SessionErrorV2::ConfirmationFailed);
        }

        if self.role != SessionRoleV2::Initiator
            || self.phase != ConfirmationPhaseV2::InitiatorReady
        {
            return self.fail(SessionErrorV2::InvalidConfirmationState);
        }

        let message = match self.create_message(
            SessionRoleV2::Initiator,
            ConfirmationStageV2::InitiatorStage1,
            &self.confirmation_i2r,
        ) {
            Ok(message) => message,
            Err(error) => return self.fail(error),
        };

        self.phase = ConfirmationPhaseV2::InitiatorAwaitingStage2;
        Ok(message)
    }

    /// Verify initiator stage 1 and generate responder stage 2.
    pub(crate) fn process_responder_stage1(
        &mut self,
        message: &KeyConfirmationMessageV2,
    ) -> Result<KeyConfirmationMessageV2, SessionErrorV2> {
        if self.phase == ConfirmationPhaseV2::Failed {
            return Err(SessionErrorV2::ConfirmationFailed);
        }

        if self.role != SessionRoleV2::Responder
            || self.phase != ConfirmationPhaseV2::ResponderAwaitingStage1
        {
            return self.fail(SessionErrorV2::InvalidConfirmationState);
        }

        if let Err(error) = self.verify_message(
            message,
            SessionRoleV2::Initiator,
            ConfirmationStageV2::InitiatorStage1,
            &self.confirmation_i2r,
        ) {
            return self.fail(error);
        }

        let response = match self.create_message(
            SessionRoleV2::Responder,
            ConfirmationStageV2::ResponderStage2,
            &self.confirmation_r2i,
        ) {
            Ok(message) => message,
            Err(error) => return self.fail(error),
        };

        self.phase = ConfirmationPhaseV2::ResponderAwaitingStage3;
        Ok(response)
    }

    /// Verify responder stage 2 and generate initiator stage 3.
    ///
    /// Generating stage 3 does not confirm the initiator. The trusted
    /// transport integration must subsequently report successful ordered
    /// submission through `mark_initiator_stage3_submitted`.
    pub(crate) fn process_initiator_stage2(
        &mut self,
        message: &KeyConfirmationMessageV2,
    ) -> Result<KeyConfirmationMessageV2, SessionErrorV2> {
        if self.phase == ConfirmationPhaseV2::Failed {
            return Err(SessionErrorV2::ConfirmationFailed);
        }

        if self.role != SessionRoleV2::Initiator
            || self.phase != ConfirmationPhaseV2::InitiatorAwaitingStage2
        {
            return self.fail(SessionErrorV2::InvalidConfirmationState);
        }

        if let Err(error) = self.verify_message(
            message,
            SessionRoleV2::Responder,
            ConfirmationStageV2::ResponderStage2,
            &self.confirmation_r2i,
        ) {
            return self.fail(error);
        }

        let acknowledgement = match self.create_message(
            SessionRoleV2::Initiator,
            ConfirmationStageV2::InitiatorStage3,
            &self.confirmation_i2r,
        ) {
            Ok(message) => message,
            Err(error) => return self.fail(error),
        };

        self.phase = ConfirmationPhaseV2::InitiatorAwaitingStage3Submission;
        Ok(acknowledgement)
    }

    /// Verify initiator stage 3. The responder is confirmed only after
    /// this final message has been authenticated.
    pub(crate) fn process_responder_stage3(
        &mut self,
        message: &KeyConfirmationMessageV2,
    ) -> Result<(), SessionErrorV2> {
        if self.phase == ConfirmationPhaseV2::Failed {
            return Err(SessionErrorV2::ConfirmationFailed);
        }

        if self.role != SessionRoleV2::Responder
            || self.phase != ConfirmationPhaseV2::ResponderAwaitingStage3
        {
            return self.fail(SessionErrorV2::InvalidConfirmationState);
        }

        if let Err(error) = self.verify_message(
            message,
            SessionRoleV2::Initiator,
            ConfirmationStageV2::InitiatorStage3,
            &self.confirmation_i2r,
        ) {
            return self.fail(error);
        }

        self.phase = ConfirmationPhaseV2::Confirmed;
        Ok(())
    }

    /// Record successful ordered submission of initiator stage 3.
    ///
    /// This method is crate-private so an external caller cannot establish
    /// the initiator merely by claiming that submission succeeded.
    /// Transport integration must call it only after its ordered-send
    /// operation has returned success.
    pub(crate) fn mark_initiator_stage3_submitted(&mut self) -> Result<(), SessionErrorV2> {
        if self.phase == ConfirmationPhaseV2::Failed {
            return Err(SessionErrorV2::ConfirmationFailed);
        }

        if self.role != SessionRoleV2::Initiator
            || self.phase != ConfirmationPhaseV2::InitiatorAwaitingStage3Submission
        {
            return self.fail(SessionErrorV2::InvalidConfirmationState);
        }

        self.phase = ConfirmationPhaseV2::Confirmed;
        Ok(())
    }

    pub(crate) const fn is_confirmed(&self) -> bool {
        matches!(self.phase, ConfirmationPhaseV2::Confirmed)
    }

    /// Consume confirmed key material into the application-session layer.
    ///
    /// This is crate-private. No application session can be constructed
    /// through this path before the three-message confirmation completes.
    pub(crate) fn into_application_session(self) -> Result<ApplicationSessionV2, SessionErrorV2> {
        if self.phase != ConfirmationPhaseV2::Confirmed {
            return Err(SessionErrorV2::InvalidConfirmationState);
        }

        ApplicationSessionV2::from_confirmed(self)
    }

    fn create_message(
        &self,
        sender_role: SessionRoleV2,
        stage: ConfirmationStageV2,
        confirmation_key: &[u8; 32],
    ) -> Result<KeyConfirmationMessageV2, SessionErrorV2> {
        let input = confirmation_mac_input(
            self.protocol_version,
            &self.session_id,
            &self.transcript_digest,
            sender_role,
            stage,
        );

        // AWS-LC's public Key constructor can panic if its internal HMAC
        // context cannot be initialized. This backend limitation was
        // explicitly accepted for WP4.
        let key = hmac::Key::new(hmac::HMAC_SHA256, &confirmation_key[..]);

        // Tags are public authenticators, not secret key material.
        let mut tag = [0u8; 32];
        hmac::sign_to_buffer(&key, &input, &mut tag)
            .map_err(|_| SessionErrorV2::ConfirmationCryptoFailed)?;

        Ok(KeyConfirmationMessageV2 {
            version: self.protocol_version,
            session_id: self.session_id,
            transcript_digest: self.transcript_digest,
            sender_role,
            stage,
            tag,
        })
    }

    fn verify_message(
        &self,
        message: &KeyConfirmationMessageV2,
        expected_role: SessionRoleV2,
        expected_stage: ConfirmationStageV2,
        confirmation_key: &[u8; 32],
    ) -> Result<(), SessionErrorV2> {
        if message.version != self.protocol_version
            || message.session_id != self.session_id
            || message.transcript_digest != self.transcript_digest
            || message.sender_role != expected_role
            || message.stage != expected_stage
        {
            return Err(SessionErrorV2::InvalidConfirmationMessage);
        }

        let input = confirmation_mac_input(
            message.version,
            &message.session_id,
            &message.transcript_digest,
            message.sender_role,
            message.stage,
        );

        let key = hmac::Key::new(hmac::HMAC_SHA256, &confirmation_key[..]);

        hmac::verify(&key, &input, &message.tag).map_err(|_| SessionErrorV2::InvalidConfirmationTag)
    }

    fn fail<T>(&mut self, error: SessionErrorV2) -> Result<T, SessionErrorV2> {
        self.phase = ConfirmationPhaseV2::Failed;
        Err(error)
    }
}

const APPLICATION_MESSAGE_DOMAIN_V2: &[u8] = b"SORABBYNGO-BYNGONET-V2-APPLICATION-MESSAGE";

/// Public transport representation of an encrypted V2 application message.
///
/// The metadata is authenticated as AEAD associated data. Ciphertext includes
/// the ChaCha20-Poly1305 authentication tag.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationMessageV2 {
    pub version: u16,
    pub session_id: [u8; 32],
    pub sender_node_id: NodeIdV2,
    pub recipient_node_id: NodeIdV2,
    pub message_type: u16,
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicationSessionPhaseV2 {
    Active,
    Failed,
    Closed,
}

/// Established V2 application session.
///
/// This type has no public constructor and does not implement Clone,
/// Debug, or serialization. Application keys remain private to Security.
pub(crate) struct ApplicationSessionV2 {
    role: SessionRoleV2,
    protocol_version: u16,
    local_node_id: NodeIdV2,
    peer_node_id: NodeIdV2,
    session_id: [u8; 32],
    transcript_digest: [u8; 32],
    send_key: Zeroizing<[u8; 32]>,
    receive_key: Zeroizing<[u8; 32]>,
    send_nonce_prefix: Zeroizing<[u8; 4]>,
    receive_nonce_prefix: Zeroizing<[u8; 4]>,
    send_sequence: Option<u64>,
    receive_sequence: Option<u64>,
    phase: ApplicationSessionPhaseV2,
}

impl ApplicationSessionV2 {
    pub const fn peer_node_id(&self) -> NodeIdV2 {
        self.peer_node_id
    }

    /// The only constructor consumes mutually confirmed key material.
    fn from_confirmed(confirmation: KeyConfirmationStateV2) -> Result<Self, SessionErrorV2> {
        if confirmation.phase != ConfirmationPhaseV2::Confirmed {
            return Err(SessionErrorV2::InvalidConfirmationState);
        }

        let KeyConfirmationStateV2 {
            role,
            local_node_id,
            peer_node_id,
            protocol_version,
            session_id,
            transcript_digest,
            confirmation_i2r: _,
            confirmation_r2i: _,
            application_i2r,
            application_r2i,
            nonce_prefix_i2r,
            nonce_prefix_r2i,
            phase: _,
        } = confirmation;

        let (send_key, receive_key, send_nonce_prefix, receive_nonce_prefix) = match role {
            SessionRoleV2::Initiator => (
                application_i2r,
                application_r2i,
                nonce_prefix_i2r,
                nonce_prefix_r2i,
            ),
            SessionRoleV2::Responder => (
                application_r2i,
                application_i2r,
                nonce_prefix_r2i,
                nonce_prefix_i2r,
            ),
        };

        Ok(Self {
            role,
            protocol_version,
            local_node_id,
            peer_node_id,
            session_id,
            transcript_digest,
            send_key,
            receive_key,
            send_nonce_prefix,
            receive_nonce_prefix,
            send_sequence: Some(0),
            receive_sequence: Some(0),
            phase: ApplicationSessionPhaseV2::Active,
        })
    }

    pub(crate) const fn is_active(&self) -> bool {
        matches!(self.phase, ApplicationSessionPhaseV2::Active)
    }

    pub(crate) const fn role(&self) -> SessionRoleV2 {
        self.role
    }

    /// Encrypt one outbound message.
    ///
    /// The sequence number is consumed before attempting encryption.
    /// An encryption failure therefore cannot permit nonce reuse.
    pub(crate) fn encrypt(
        &mut self,
        message_type: u16,
        plaintext: &[u8],
    ) -> Result<ApplicationMessageV2, SessionErrorV2> {
        self.ensure_active()?;

        let sequence = match self.send_sequence {
            Some(sequence) => sequence,
            None => {
                return self.fail(SessionErrorV2::ApplicationSequenceExhausted);
            }
        };

        // Reserve the sequence before any cryptographic operation.
        self.send_sequence = sequence.checked_add(1);

        let nonce_bytes = make_application_nonce(&self.send_nonce_prefix, sequence);
        let aad = application_message_aad(
            self.protocol_version,
            &self.session_id,
            &self.local_node_id,
            &self.peer_node_id,
            message_type,
            sequence,
        );

        let encryption_result = {
            let cipher = match ChaCha20Poly1305::new_from_slice(&self.send_key[..]) {
                Ok(cipher) => cipher,
                Err(_) => {
                    return self.fail(SessionErrorV2::ApplicationCryptoFailed);
                }
            };

            cipher.encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
        };

        let ciphertext = match encryption_result {
            Ok(ciphertext) => ciphertext,
            Err(_) => return self.fail(SessionErrorV2::ApplicationCryptoFailed),
        };

        Ok(ApplicationMessageV2 {
            version: self.protocol_version,
            session_id: self.session_id,
            sender_node_id: self.local_node_id,
            recipient_node_id: self.peer_node_id,
            message_type,
            sequence,
            ciphertext,
        })
    }

    /// Authenticate and decrypt exactly the next expected inbound message.
    ///
    /// The receive counter advances only after successful authentication.
    /// Any protocol or authentication failure permanently terminates the
    /// session under the V2 fail-closed policy.
    pub(crate) fn decrypt(
        &mut self,
        message: &ApplicationMessageV2,
    ) -> Result<(u16, Vec<u8>), SessionErrorV2> {
        self.ensure_active()?;

        if message.version != self.protocol_version
            || message.session_id != self.session_id
            || message.sender_node_id != self.peer_node_id
            || message.recipient_node_id != self.local_node_id
        {
            return self.fail(SessionErrorV2::InvalidApplicationMessage);
        }

        let expected_sequence = match self.receive_sequence {
            Some(sequence) => sequence,
            None => {
                return self.fail(SessionErrorV2::ApplicationSequenceExhausted);
            }
        };

        if message.sequence != expected_sequence {
            return self.fail(SessionErrorV2::ApplicationSequenceMismatch);
        }

        let nonce_bytes = make_application_nonce(&self.receive_nonce_prefix, message.sequence);

        let aad = application_message_aad(
            message.version,
            &message.session_id,
            &message.sender_node_id,
            &message.recipient_node_id,
            message.message_type,
            message.sequence,
        );

        let decryption_result = {
            let cipher = match ChaCha20Poly1305::new_from_slice(&self.receive_key[..]) {
                Ok(cipher) => cipher,
                Err(_) => {
                    return self.fail(SessionErrorV2::ApplicationCryptoFailed);
                }
            };

            cipher.decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &message.ciphertext,
                    aad: &aad,
                },
            )
        };

        let plaintext = match decryption_result {
            Ok(plaintext) => plaintext,
            Err(_) => return self.fail(SessionErrorV2::ApplicationCryptoFailed),
        };

        // Advance only after successful AEAD authentication.
        self.receive_sequence = expected_sequence.checked_add(1);

        Ok((message.message_type, plaintext))
    }

    /// Close the session and immediately destroy its usable key material.
    pub(crate) fn close(&mut self) {
        if self.phase == ApplicationSessionPhaseV2::Active {
            self.zeroize_keys();
            self.phase = ApplicationSessionPhaseV2::Closed;
        }
    }

    fn ensure_active(&self) -> Result<(), SessionErrorV2> {
        match self.phase {
            ApplicationSessionPhaseV2::Active => Ok(()),
            ApplicationSessionPhaseV2::Failed => Err(SessionErrorV2::ApplicationSessionFailed),
            ApplicationSessionPhaseV2::Closed => Err(SessionErrorV2::ApplicationSessionClosed),
        }
    }

    fn zeroize_keys(&mut self) {
        self.send_key.zeroize();
        self.receive_key.zeroize();
        self.send_nonce_prefix.zeroize();
        self.receive_nonce_prefix.zeroize();
    }

    fn fail<T>(&mut self, error: SessionErrorV2) -> Result<T, SessionErrorV2> {
        self.zeroize_keys();
        self.phase = ApplicationSessionPhaseV2::Failed;
        Err(error)
    }
}

impl Drop for ApplicationSessionV2 {
    fn drop(&mut self) {
        self.zeroize_keys();
        self.session_id.zeroize();
        self.transcript_digest.zeroize();
    }
}

fn make_application_nonce(prefix: &[u8; 4], sequence: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(prefix);
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn application_message_aad(
    version: u16,
    session_id: &[u8; 32],
    sender_node_id: &NodeIdV2,
    recipient_node_id: &NodeIdV2,
    message_type: u16,
    sequence: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(APPLICATION_MESSAGE_DOMAIN_V2.len() + 112);

    append_length_prefixed(&mut aad, APPLICATION_MESSAGE_DOMAIN_V2);
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(sender_node_id.as_bytes());
    aad.extend_from_slice(recipient_node_id.as_bytes());
    aad.extend_from_slice(&message_type.to_be_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());

    aad
}

fn confirmation_mac_input(
    version: u16,
    session_id: &[u8; 32],
    transcript_digest: &[u8; 32],
    sender_role: SessionRoleV2,
    stage: ConfirmationStageV2,
) -> Vec<u8> {
    let mut input = Vec::with_capacity(KEY_CONFIRMATION_DOMAIN_V2.len() + 68);

    append_length_prefixed(&mut input, KEY_CONFIRMATION_DOMAIN_V2);
    input.extend_from_slice(&version.to_be_bytes());
    input.extend_from_slice(session_id);
    input.extend_from_slice(transcript_digest);

    let role_byte = match sender_role {
        SessionRoleV2::Initiator => 1,
        SessionRoleV2::Responder => 2,
    };

    input.push(role_byte);
    input.push(stage as u8);

    input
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

fn expand_nonce_prefix(
    prk: &aws_lc_rs::hkdf::Prk,
    label: &[u8],
) -> Result<Zeroizing<[u8; 4]>, SessionErrorV2> {
    // AWS-LC HKDF expansion uses a full SHA-256 output block here.
    // Derive 32 bytes, then retain only the four-byte nonce prefix.
    // The temporary 32-byte output is zeroized when it is dropped.
    let expanded = expand_session_key(prk, label)?;
    let mut output = Zeroizing::new([0u8; 4]);
    output.copy_from_slice(&expanded[..4]);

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
        assert_eq!(
            &*initiator_keys.nonce_prefix_i2r,
            &*responder_keys.nonce_prefix_i2r,
        );
        assert_eq!(
            &*initiator_keys.nonce_prefix_r2i,
            &*responder_keys.nonce_prefix_r2i,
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
        assert_ne!(&*keys.nonce_prefix_i2r, &*keys.nonce_prefix_r2i,);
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

    fn paired_confirmation_states() -> (KeyConfirmationStateV2, KeyConfirmationStateV2) {
        let (mut initiator_state, initiator_offer, mut responder_state, responder_offer) =
            paired_sessions();

        initiator_state.accept_peer_offer(responder_offer).unwrap();
        responder_state.accept_peer_offer(initiator_offer).unwrap();

        let initiator_keys = initiator_state.derive_key_material().unwrap();
        let responder_keys = responder_state.derive_key_material().unwrap();

        (
            KeyConfirmationStateV2::new(initiator_keys),
            KeyConfirmationStateV2::new(responder_keys),
        )
    }

    fn responder_stage2(
        initiator: &mut KeyConfirmationStateV2,
        responder: &mut KeyConfirmationStateV2,
    ) -> KeyConfirmationMessageV2 {
        let stage1 = initiator.start_initiator_confirmation().unwrap();
        responder.process_responder_stage1(&stage1).unwrap()
    }

    fn confirmed_application_sessions() -> (ApplicationSessionV2, ApplicationSessionV2) {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage1 = initiator.start_initiator_confirmation().unwrap();
        let stage2 = responder.process_responder_stage1(&stage1).unwrap();
        let stage3 = initiator.process_initiator_stage2(&stage2).unwrap();

        initiator.mark_initiator_stage3_submitted().unwrap();
        responder.process_responder_stage3(&stage3).unwrap();

        (
            initiator.into_application_session().unwrap(),
            responder.into_application_session().unwrap(),
        )
    }

    fn assert_application_session_keys_zeroized(session: &ApplicationSessionV2) {
        assert_eq!(*session.send_key, [0u8; 32]);
        assert_eq!(*session.receive_key, [0u8; 32]);
        assert_eq!(*session.send_nonce_prefix, [0u8; 4]);
        assert_eq!(*session.receive_nonce_prefix, [0u8; 4]);
    }

    #[test]
    fn completes_three_message_confirmation_for_both_roles() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        assert!(!initiator.is_confirmed());
        assert!(!responder.is_confirmed());

        let stage1 = initiator.start_initiator_confirmation().unwrap();
        assert!(!initiator.is_confirmed());

        let stage2 = responder.process_responder_stage1(&stage1).unwrap();
        assert!(!responder.is_confirmed());

        let stage3 = initiator.process_initiator_stage2(&stage2).unwrap();
        assert!(!initiator.is_confirmed());

        initiator.mark_initiator_stage3_submitted().unwrap();
        assert!(initiator.is_confirmed());

        responder.process_responder_stage3(&stage3).unwrap();
        assert!(responder.is_confirmed());
    }

    #[test]
    fn initiator_is_not_confirmed_until_stage3_submission_succeeds() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);
        let _stage3 = initiator.process_initiator_stage2(&stage2).unwrap();

        assert!(!initiator.is_confirmed());

        initiator.mark_initiator_stage3_submitted().unwrap();
        assert!(initiator.is_confirmed());
    }

    #[test]
    fn responder_is_not_confirmed_until_stage3_is_verified() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage1 = initiator.start_initiator_confirmation().unwrap();
        let _stage2 = responder.process_responder_stage1(&stage1).unwrap();

        assert!(!responder.is_confirmed());
    }

    #[test]
    fn rejects_modified_confirmation_tag_and_fails_terminally() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.tag[0] ^= 1;

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationTag)
        ));

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::ConfirmationFailed)
        ));
    }

    #[test]
    fn rejects_modified_confirmation_session_id() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.session_id[0] ^= 1;

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));
    }

    #[test]
    fn rejects_modified_confirmation_transcript_digest() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.transcript_digest[0] ^= 1;

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));
    }

    #[test]
    fn rejects_wrong_confirmation_sender_role() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.sender_role = SessionRoleV2::Responder;

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));
    }

    #[test]
    fn rejects_wrong_confirmation_stage() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.stage = ConfirmationStageV2::InitiatorStage3;

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));
    }

    #[test]
    fn rejects_wrong_confirmation_protocol_version() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage1 = initiator.start_initiator_confirmation().unwrap();
        stage1.version = stage1.version.wrapping_add(1);

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));
    }

    #[test]
    fn rejects_stage2_before_initiator_stage1() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);

        let (mut fresh_initiator, _fresh_responder) = paired_confirmation_states();

        assert!(matches!(
            fresh_initiator.process_initiator_stage2(&stage2),
            Err(SessionErrorV2::InvalidConfirmationState)
        ));

        assert!(!fresh_initiator.is_confirmed());
    }

    #[test]
    fn rejects_duplicate_responder_stage1() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage1 = initiator.start_initiator_confirmation().unwrap();

        responder.process_responder_stage1(&stage1).unwrap();

        assert!(matches!(
            responder.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationState)
        ));

        assert!(matches!(
            responder.process_responder_stage3(&stage1),
            Err(SessionErrorV2::ConfirmationFailed)
        ));
    }

    #[test]
    fn rejects_duplicate_initiator_stage2() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);

        initiator.process_initiator_stage2(&stage2).unwrap();

        assert!(matches!(
            initiator.process_initiator_stage2(&stage2),
            Err(SessionErrorV2::InvalidConfirmationState)
        ));
    }

    #[test]
    fn rejects_duplicate_responder_stage3() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);
        let stage3 = initiator.process_initiator_stage2(&stage2).unwrap();

        responder.process_responder_stage3(&stage3).unwrap();
        assert!(responder.is_confirmed());

        assert!(matches!(
            responder.process_responder_stage3(&stage3),
            Err(SessionErrorV2::InvalidConfirmationState)
        ));

        assert!(!responder.is_confirmed());
    }

    #[test]
    fn rejects_modified_responder_stage2_confirmation_metadata() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let mut stage2 = responder_stage2(&mut initiator, &mut responder);
        stage2.transcript_digest[0] ^= 1;

        assert!(matches!(
            initiator.process_initiator_stage2(&stage2),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));

        assert!(!initiator.is_confirmed());
    }

    #[test]
    fn rejects_modified_initiator_stage3_confirmation_metadata() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);
        let mut stage3 = initiator.process_initiator_stage2(&stage2).unwrap();
        stage3.session_id[0] ^= 1;

        assert!(matches!(
            responder.process_responder_stage3(&stage3),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));

        assert!(!responder.is_confirmed());
    }

    #[test]
    fn rejects_confirmation_message_from_another_session() {
        let (mut initiator_a, _responder_a) = paired_confirmation_states();
        let (_initiator_b, mut responder_b) = paired_confirmation_states();

        let stage1 = initiator_a.start_initiator_confirmation().unwrap();

        assert!(matches!(
            responder_b.process_responder_stage1(&stage1),
            Err(SessionErrorV2::InvalidConfirmationMessage)
        ));

        assert!(!responder_b.is_confirmed());
    }

    #[test]
    fn failed_initiator_submission_cannot_be_retried_as_confirmation() {
        let (mut initiator, mut responder) = paired_confirmation_states();

        let stage2 = responder_stage2(&mut initiator, &mut responder);
        let _stage3 = initiator.process_initiator_stage2(&stage2).unwrap();

        initiator
            .fail::<()>(SessionErrorV2::ConfirmationCryptoFailed)
            .unwrap_err();

        assert!(matches!(
            initiator.mark_initiator_stage3_submitted(),
            Err(SessionErrorV2::ConfirmationFailed)
        ));

        assert!(!initiator.is_confirmed());
    }

    #[test]
    fn creates_application_sessions_only_after_mutual_confirmation() {
        let (mut initiator, _responder) = paired_confirmation_states();

        assert!(matches!(
            initiator.into_application_session(),
            Err(SessionErrorV2::InvalidConfirmationState)
        ));
    }

    #[test]
    fn application_sessions_exchange_messages_in_both_directions() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let outbound = initiator.encrypt(7, b"initiator payload").unwrap();
        assert_ne!(outbound.ciphertext, b"initiator payload");

        let (message_type, plaintext) = responder.decrypt(&outbound).unwrap();
        assert_eq!(message_type, 7);
        assert_eq!(plaintext, b"initiator payload");

        let reply = responder.encrypt(9, b"responder payload").unwrap();
        let (message_type, plaintext) = initiator.decrypt(&reply).unwrap();
        assert_eq!(message_type, 9);
        assert_eq!(plaintext, b"responder payload");
    }

    #[test]
    fn rejects_modified_application_ciphertext_and_fails_terminally() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut message = initiator.encrypt(1, b"authenticated payload").unwrap();
        message.ciphertext[0] ^= 1;

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationCryptoFailed)
        ));
        assert!(!responder.is_active());

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationSessionFailed)
        ));
    }

    #[test]
    fn rejects_modified_application_message_type() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut message = initiator.encrypt(1, b"payload").unwrap();
        message.message_type = 2;

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationCryptoFailed)
        ));
        assert!(!responder.is_active());
    }

    #[test]
    fn rejects_modified_application_session_metadata() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut message = initiator.encrypt(1, b"payload").unwrap();
        message.session_id[0] ^= 1;

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::InvalidApplicationMessage)
        ));
        assert!(!responder.is_active());
    }

    #[test]
    fn rejects_modified_application_protocol_version() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut message = initiator.encrypt(1, b"payload").unwrap();
        message.version = message.version.wrapping_add(1);

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::InvalidApplicationMessage)
        ));
        assert!(!responder.is_active());
    }

    #[test]
    fn rejects_wrong_application_sender_and_recipient() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut wrong_sender = initiator.encrypt(1, b"first").unwrap();
        wrong_sender.sender_node_id = wrong_sender.recipient_node_id.clone();

        assert!(matches!(
            responder.decrypt(&wrong_sender),
            Err(SessionErrorV2::InvalidApplicationMessage)
        ));

        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut wrong_recipient = initiator.encrypt(1, b"second").unwrap();
        wrong_recipient.recipient_node_id = wrong_recipient.sender_node_id.clone();

        assert!(matches!(
            responder.decrypt(&wrong_recipient),
            Err(SessionErrorV2::InvalidApplicationMessage)
        ));
    }

    #[test]
    fn rejects_replayed_application_messages() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let message = initiator.encrypt(1, b"one-time payload").unwrap();

        assert!(responder.decrypt(&message).is_ok());

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationSequenceMismatch)
        ));
        assert!(!responder.is_active());
    }

    #[test]
    fn rejects_skipped_application_sequences() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let _first = initiator.encrypt(1, b"first").unwrap();
        let second = initiator.encrypt(1, b"second").unwrap();

        assert_eq!(second.sequence, 1);
        assert!(matches!(
            responder.decrypt(&second),
            Err(SessionErrorV2::ApplicationSequenceMismatch)
        ));
        assert!(!responder.is_active());
    }

    #[test]
    fn failed_authentication_does_not_advance_receive_sequence() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let mut message = initiator.encrypt(1, b"payload").unwrap();
        message.ciphertext[0] ^= 1;

        assert_eq!(responder.receive_sequence, Some(0));

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationCryptoFailed)
        ));

        assert_eq!(responder.receive_sequence, Some(0));
        assert!(!responder.is_active());
        assert_application_session_keys_zeroized(&responder);
    }

    #[test]
    fn closed_application_session_rejects_further_traffic() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        let message = initiator.encrypt(1, b"payload").unwrap();
        responder.close();

        assert!(!responder.is_active());
        assert_application_session_keys_zeroized(&responder);

        assert!(matches!(
            responder.decrypt(&message),
            Err(SessionErrorV2::ApplicationSessionClosed)
        ));

        assert!(matches!(
            responder.encrypt(1, b"another payload"),
            Err(SessionErrorV2::ApplicationSessionClosed)
        ));
    }

    #[test]
    fn application_sequence_exhaustion_is_terminal() {
        let (mut initiator, _responder) = confirmed_application_sessions();

        initiator.send_sequence = Some(u64::MAX);

        let final_message = initiator.encrypt(1, b"final sequence").unwrap();
        assert_eq!(final_message.sequence, u64::MAX);
        assert!(initiator.is_active());
        assert_eq!(initiator.send_sequence, None);

        assert!(matches!(
            initiator.encrypt(1, b"must not be sent"),
            Err(SessionErrorV2::ApplicationSequenceExhausted)
        ));

        assert!(!initiator.is_active());
        assert_application_session_keys_zeroized(&initiator);

        assert!(matches!(
            initiator.encrypt(1, b"retry"),
            Err(SessionErrorV2::ApplicationSessionFailed)
        ));
    }

    #[test]
    fn application_receive_sequence_exhaustion_is_terminal() {
        let (mut initiator, mut responder) = confirmed_application_sessions();

        initiator.send_sequence = Some(u64::MAX);
        responder.receive_sequence = Some(u64::MAX);

        let final_message = initiator.encrypt(1, b"final receive sequence").unwrap();
        assert_eq!(final_message.sequence, u64::MAX);

        let (message_type, plaintext) = responder.decrypt(&final_message).unwrap();
        assert_eq!(message_type, 1);
        assert_eq!(plaintext, b"final receive sequence");
        assert_eq!(responder.receive_sequence, None);
        assert!(responder.is_active());

        assert!(matches!(
            responder.decrypt(&final_message),
            Err(SessionErrorV2::ApplicationSequenceExhausted)
        ));
        assert!(!responder.is_active());
        assert_application_session_keys_zeroized(&responder);

        assert!(matches!(
            responder.decrypt(&final_message),
            Err(SessionErrorV2::ApplicationSessionFailed)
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
