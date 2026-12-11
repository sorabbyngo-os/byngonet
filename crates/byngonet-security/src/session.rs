//! Security-owned ephemeral key exchange and encrypted device sessions.
//!
//! Session v2 binds ephemeral X25519 offers to complete authenticated identity
//! statements. Session secrets, directional keys, AEAD operations, and replay
//! counters remain inside this crate. Callers receive only an opaque session
//! object and bounded encrypt/decrypt operations.

use crate::{
    IdentityStatement, NodeId, PersistentIdentity,
    protocol_auth::{ProtocolAuthError, SessionOfferContext, verify_session_offer},
};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::fmt;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

const SESSION_VERSION: u16 = 2;
const KDF_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-SESSION-KEYS-V2\0";
const AAD_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-SESSION-MESSAGE-V2\0";

#[derive(Debug)]
pub enum SessionError {
    Random(getrandom::Error),
    IdentityMismatch,
    InvalidSignature,
    InvalidKeyExchange,
    KeyDerivation,
    AuthenticationFailed,
    ReplayOrOutOfOrder,
    SequenceExhausted,
    ProtocolAuth(ProtocolAuthError),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(error) => write!(f, "secure random generation failed: {error}"),
            Self::IdentityMismatch => write!(f, "session identity mismatch"),
            Self::InvalidSignature => write!(f, "session offer signature is invalid"),
            Self::InvalidKeyExchange => write!(f, "invalid ephemeral key exchange"),
            Self::KeyDerivation => write!(f, "session key derivation failed"),
            Self::AuthenticationFailed => write!(f, "message authentication failed"),
            Self::ReplayOrOutOfOrder => write!(f, "replayed or out-of-order message"),
            Self::SequenceExhausted => write!(f, "session sequence number exhausted"),
            Self::ProtocolAuth(error) => {
                write!(f, "protocol authentication failed: {error:?}")
            }
        }
    }
}

impl std::error::Error for SessionError {}

impl From<getrandom::Error> for SessionError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

impl From<ProtocolAuthError> for SessionError {
    fn from(error: ProtocolAuthError) -> Self {
        match error {
            ProtocolAuthError::InvalidSignature => Self::InvalidSignature,
            other => Self::ProtocolAuth(other),
        }
    }
}

/// Signed ephemeral key offer exchanged with an authenticated peer.
#[derive(Clone, Debug)]
pub struct SessionOffer {
    pub version: u16,
    pub node_id: NodeId,
    pub peer_id: NodeId,
    pub ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 32],
    pub signature: [u8; 64],
}

/// Encrypted application message.
#[derive(Clone, Debug)]
pub struct SessionMessage {
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

/// Pending session state. The ephemeral private key never leaves Security.
pub struct SessionHandshake {
    local_id: NodeId,
    peer_id: NodeId,
    local_statement: IdentityStatement,
    peer_statement: IdentityStatement,
    ephemeral_secret: StaticSecret,
    local_offer: SessionOffer,
}

/// Established session. Key material and sequence state are private to Security.
///
/// This type deliberately does not implement Clone, Debug, or serialization.
pub struct SecureSession {
    local_id: NodeId,
    peer_id: NodeId,
    session_id: [u8; 32],
    send_key: [u8; 32],
    receive_key: [u8; 32],
    send_sequence: u64,
    receive_sequence: u64,
}

impl SessionHandshake {
    /// Create a signed ephemeral offer for an already-authenticated peer.
    pub fn start(
        identity: &PersistentIdentity,
        peer_statement: &IdentityStatement,
        peer_id: NodeId,
    ) -> Result<(Self, SessionOffer), SessionError> {
        let local_id = *identity.node_id();

        if local_id == peer_id || peer_statement.node_id() != &peer_id {
            return Err(SessionError::IdentityMismatch);
        }

        identity
            .statement()
            .verify()
            .map_err(|_| SessionError::IdentityMismatch)?;
        peer_statement
            .verify()
            .map_err(|_| SessionError::IdentityMismatch)?;

        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut secret_bytes[..])?;
        let ephemeral_secret = StaticSecret::from(*secret_bytes);

        let ephemeral_public_key = PublicKey::from(&ephemeral_secret).to_bytes();

        let mut nonce = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut nonce[..])?;

        let mut offer = SessionOffer {
            version: SESSION_VERSION,
            node_id: local_id,
            peer_id,
            ephemeral_public_key,
            nonce: *nonce,
            signature: [0u8; 64],
        };

        let offer_context = SessionOfferContext {
            sender: identity.statement(),
            peer: peer_statement,
            protocol_version: SESSION_VERSION,
            sender_node_id: &local_id,
            peer_node_id: &peer_id,
            ephemeral_public_key: &offer.ephemeral_public_key,
            nonce: &offer.nonce,
        };

        offer.signature = identity.sign_session_offer(&offer_context)?;

        let state = Self {
            local_id,
            peer_id,
            local_statement: identity.statement().clone(),
            peer_statement: peer_statement.clone(),
            ephemeral_secret,
            local_offer: offer.clone(),
        };

        Ok((state, offer))
    }

    /// Verify the peer's signed offer and establish the encrypted session.
    pub fn complete(
        self,
        identity: &PersistentIdentity,
        peer_statement: &IdentityStatement,
        remote_offer: &SessionOffer,
    ) -> Result<SecureSession, SessionError> {
        if identity.node_id() != &self.local_id
            || identity.statement() != &self.local_statement
            || peer_statement != &self.peer_statement
            || peer_statement.node_id() != &self.peer_id
            || self.local_offer.node_id != self.local_id
            || self.local_offer.peer_id != self.peer_id
        {
            return Err(SessionError::IdentityMismatch);
        }

        if remote_offer.version != SESSION_VERSION
            || remote_offer.node_id != self.peer_id
            || remote_offer.peer_id != self.local_id
        {
            return Err(SessionError::IdentityMismatch);
        }

        let remote_context = SessionOfferContext {
            sender: peer_statement,
            peer: identity.statement(),
            protocol_version: SESSION_VERSION,
            sender_node_id: &remote_offer.node_id,
            peer_node_id: &remote_offer.peer_id,
            ephemeral_public_key: &remote_offer.ephemeral_public_key,
            nonce: &remote_offer.nonce,
        };

        verify_session_offer(&remote_context, &remote_offer.signature)?;

        if remote_offer.ephemeral_public_key == [0u8; 32] {
            return Err(SessionError::InvalidKeyExchange);
        }

        let remote_public = PublicKey::from(remote_offer.ephemeral_public_key);
        let shared_secret = self.ephemeral_secret.diffie_hellman(&remote_public);

        if shared_secret.as_bytes() == &[0u8; 32] {
            return Err(SessionError::InvalidKeyExchange);
        }

        let transcript = canonical_transcript(
            &self.local_statement,
            &self.local_offer,
            &self.peer_statement,
            remote_offer,
        );

        let salt = Sha256::digest(&transcript);
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes());
        let mut key_material = Zeroizing::new([0u8; 64]);

        hkdf.expand(KDF_DOMAIN, &mut key_material[..])
            .map_err(|_| SessionError::KeyDerivation)?;

        let session_digest = Sha256::digest(&transcript);
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&session_digest);

        // The lower NodeId sends with the first key; the higher sends second.
        let (mut send_key, mut receive_key) = ([0u8; 32], [0u8; 32]);
        if self.local_id < self.peer_id {
            send_key.copy_from_slice(&key_material[..32]);
            receive_key.copy_from_slice(&key_material[32..]);
        } else {
            send_key.copy_from_slice(&key_material[32..]);
            receive_key.copy_from_slice(&key_material[..32]);
        }
        key_material.zeroize();

        Ok(SecureSession {
            local_id: self.local_id,
            peer_id: self.peer_id,
            session_id,
            send_key,
            receive_key,
            send_sequence: 0,
            receive_sequence: 0,
        })
    }
}

impl SecureSession {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    /// Encrypt using the next outbound sequence number.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<SessionMessage, SessionError> {
        let sequence = self.send_sequence;
        let next = sequence
            .checked_add(1)
            .ok_or(SessionError::SequenceExhausted)?;

        let nonce_bytes = make_nonce(sequence);
        let aad = make_aad(&self.session_id, sequence);
        let cipher = ChaCha20Poly1305::new_from_slice(&self.send_key)
            .map_err(|_| SessionError::AuthenticationFailed)?;

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::AuthenticationFailed)?;

        self.send_sequence = next;
        Ok(SessionMessage {
            sequence,
            ciphertext,
        })
    }

    /// Authenticate and decrypt only the next expected inbound message.
    ///
    /// Failed authentication does not advance the receive sequence.
    pub fn decrypt(&mut self, message: &SessionMessage) -> Result<Vec<u8>, SessionError> {
        if message.sequence != self.receive_sequence {
            return Err(SessionError::ReplayOrOutOfOrder);
        }

        let next = self
            .receive_sequence
            .checked_add(1)
            .ok_or(SessionError::SequenceExhausted)?;

        let nonce_bytes = make_nonce(message.sequence);
        let aad = make_aad(&self.session_id, message.sequence);
        let cipher = ChaCha20Poly1305::new_from_slice(&self.receive_key)
            .map_err(|_| SessionError::AuthenticationFailed)?;

        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &message.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SessionError::AuthenticationFailed)?;

        self.receive_sequence = next;
        Ok(plaintext)
    }
}

impl Drop for SecureSession {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.receive_key.zeroize();
        self.session_id.zeroize();
    }
}

/// Canonical transcript shared by both peers, independent of local role.
fn canonical_transcript(
    local_statement: &IdentityStatement,
    local_offer: &SessionOffer,
    peer_statement: &IdentityStatement,
    peer_offer: &SessionOffer,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(1024);
    bytes.extend_from_slice(KDF_DOMAIN);
    bytes.extend_from_slice(&SESSION_VERSION.to_be_bytes());

    if local_offer.node_id < peer_offer.node_id {
        append_identity_offer_pair(&mut bytes, local_statement, local_offer);
        append_identity_offer_pair(&mut bytes, peer_statement, peer_offer);
    } else {
        append_identity_offer_pair(&mut bytes, peer_statement, peer_offer);
        append_identity_offer_pair(&mut bytes, local_statement, local_offer);
    }

    bytes
}

fn append_identity_offer_pair(
    output: &mut Vec<u8>,
    statement: &IdentityStatement,
    offer: &SessionOffer,
) {
    let statement_bytes = statement.to_bytes();
    output.extend_from_slice(&(statement_bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(&statement_bytes);
    output.extend_from_slice(&offer.version.to_be_bytes());
    output.extend_from_slice(offer.node_id.as_bytes());
    output.extend_from_slice(offer.peer_id.as_bytes());
    output.extend_from_slice(&offer.ephemeral_public_key);
    output.extend_from_slice(&offer.nonce);
    output.extend_from_slice(&offer.signature);
}

fn make_nonce(sequence: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn make_aad(session_id: &[u8; 32], sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(AAD_DOMAIN);
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}
