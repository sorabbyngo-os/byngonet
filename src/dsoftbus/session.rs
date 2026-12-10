//! Authenticated ephemeral key exchange and encrypted device sessions.
//!
//! Session v2 binds ephemeral X25519 offers to complete authenticated
//! identity statements. Both peers independently derive matching keys.
//!
//! This module provides encrypted messages, not a complete network
//! transport or a replacement for transport-level framing.

use byngonet_security::{
    IdentityStatement, NodeId, PersistentIdentity,
    protocol_auth::{
        ProtocolAuthError, SessionOfferContext, sign_session_offer, verify_session_offer,
    },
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

use super::handshake::AuthenticatedPeer;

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
            Self::Random(error) => {
                write!(f, "secure random generation failed: {error}")
            }
            Self::IdentityMismatch => {
                write!(f, "session identity mismatch")
            }
            Self::InvalidSignature => {
                write!(f, "session offer signature is invalid")
            }
            Self::InvalidKeyExchange => {
                write!(f, "invalid ephemeral key exchange")
            }
            Self::KeyDerivation => {
                write!(f, "session key derivation failed")
            }
            Self::AuthenticationFailed => {
                write!(f, "message authentication failed")
            }
            Self::ReplayOrOutOfOrder => {
                write!(f, "replayed or out-of-order message")
            }
            Self::SequenceExhausted => {
                write!(f, "session sequence number exhausted")
            }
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

/// Signed ephemeral key offer sent to an authenticated peer.
#[derive(Clone, Debug)]
pub struct SessionOffer {
    pub version: u16,
    pub node_id: NodeId,
    pub peer_id: NodeId,
    pub ephemeral_public_key: [u8; 32],
    pub nonce: [u8; 32],
    pub signature: [u8; 64],
}

/// State retained while waiting for the peer's offer.
pub struct SessionHandshake {
    local_id: NodeId,
    peer_id: NodeId,
    local_statement: IdentityStatement,
    peer_statement: IdentityStatement,
    ephemeral_secret: StaticSecret,
    local_offer: SessionOffer,
}

/// Encrypted application message.
#[derive(Clone, Debug)]
pub struct SessionMessage {
    pub sequence: u64,
    pub ciphertext: Vec<u8>,
}

/// Established encrypted session.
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
    /// Create a signed ephemeral key offer for an authenticated peer.
    pub fn start(
        identity: &PersistentIdentity,
        peer: &AuthenticatedPeer,
    ) -> Result<(Self, SessionOffer), SessionError> {
        let local_id = *identity.node_id();
        let peer_id = *peer.node_id();

        if local_id == peer_id {
            return Err(SessionError::IdentityMismatch);
        }

        identity
            .statement()
            .verify()
            .map_err(|_| SessionError::IdentityMismatch)?;

        peer.statement()
            .verify()
            .map_err(|_| SessionError::IdentityMismatch)?;

        let mut secret_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *secret_bytes)?;

        // StaticSecret owns its own secret material. The temporary source
        // buffer is zeroized when this scope exits.
        let ephemeral_secret = StaticSecret::from(*secret_bytes);
        secret_bytes.zeroize();

        let ephemeral_public_key = PublicKey::from(&ephemeral_secret).to_bytes();

        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)?;

        let mut offer = SessionOffer {
            version: SESSION_VERSION,
            node_id: local_id,
            peer_id,
            ephemeral_public_key,
            nonce,
            signature: [0u8; 64],
        };

        let offer_context = SessionOfferContext {
            sender: identity.statement(),
            peer: peer.statement(),
            protocol_version: SESSION_VERSION,
            sender_node_id: &local_id,
            peer_node_id: &peer_id,
            ephemeral_public_key: &offer.ephemeral_public_key,
            nonce: &offer.nonce,
        };

        offer.signature = sign_session_offer(&offer_context, identity.key_pair())?;

        let state = Self {
            local_id,
            peer_id,
            local_statement: identity.statement().clone(),
            peer_statement: peer.statement().clone(),
            ephemeral_secret,
            local_offer: offer.clone(),
        };

        Ok((state, offer))
    }

    /// Verify the peer's signed offer and establish an encrypted session.
    ///
    /// Both peers independently call start() and complete() using the
    /// same pair of offers and the same authenticated identities.
    pub fn complete(
        self,
        identity: &PersistentIdentity,
        peer: &AuthenticatedPeer,
        remote_offer: &SessionOffer,
    ) -> Result<SecureSession, SessionError> {
        if identity.node_id() != &self.local_id
            || peer.node_id() != &self.peer_id
            || identity.statement() != &self.local_statement
            || peer.statement() != &self.peer_statement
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
            sender: peer.statement(),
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

        hkdf.expand(KDF_DOMAIN, &mut *key_material)
            .map_err(|_| SessionError::KeyDerivation)?;

        let session_digest = Sha256::digest(&transcript);
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&session_digest);

        // The lower NodeId sends with the first key.
        // The higher NodeId sends with the second key.
        let (send_key, receive_key) = if self.local_id < self.peer_id {
            (
                key_material[..32].try_into().unwrap(),
                key_material[32..].try_into().unwrap(),
            )
        } else {
            (
                key_material[32..].try_into().unwrap(),
                key_material[..32].try_into().unwrap(),
            )
        };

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

/// Build a canonical transcript independent of which peer constructs it.
///
/// Each identity statement is paired with its corresponding signed offer.
/// Both pairs are ordered by NodeId so both devices hash identical bytes.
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

impl SecureSession {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    /// Encrypt a message using the next outbound sequence number.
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

    /// Authenticate and decrypt the next expected inbound message.
    ///
    /// Messages must arrive in strict sequence order. A failed
    /// authentication does not advance the receive sequence.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsoftbus::handshake::{InitiatorHandshake, ResponderHandshake};
    use byngonet_security::{Continent, CountryCode, CountryMapping};

    fn identity(timestamp: u64) -> PersistentIdentity {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("DE").unwrap();

        PersistentIdentity::generate(Continent::Europe, Some(country), &mapping, timestamp).unwrap()
    }

    fn authenticated_pair() -> (
        PersistentIdentity,
        PersistentIdentity,
        AuthenticatedPeer,
        AuthenticatedPeer,
    ) {
        let alice = identity(1_800_000_000_000);
        let bob = identity(1_800_000_000_001);

        let (alice_state, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (bob_state, response) = ResponderHandshake::accept(&bob, hello).unwrap();
        let (finish, alice_peer) = alice_state.complete(&alice, response).unwrap();
        let bob_peer = bob_state.complete(finish).unwrap();

        (alice, bob, alice_peer, bob_peer)
    }

    fn establish_sessions() -> (SecureSession, SecureSession) {
        let (alice, bob, alice_peer, bob_peer) = authenticated_pair();

        let (alice_state, alice_offer) = SessionHandshake::start(&alice, &alice_peer).unwrap();

        let (bob_state, bob_offer) = SessionHandshake::start(&bob, &bob_peer).unwrap();

        let alice_session = alice_state
            .complete(&alice, &alice_peer, &bob_offer)
            .unwrap();

        let bob_session = bob_state.complete(&bob, &bob_peer, &alice_offer).unwrap();

        (alice_session, bob_session)
    }

    #[test]
    fn establishes_matching_encrypted_sessions() {
        let (alice, bob) = establish_sessions();

        assert_eq!(alice.peer_id(), bob.local_id());
        assert_eq!(bob.peer_id(), alice.local_id());
    }

    #[test]
    fn encrypts_and_decrypts_in_both_directions() {
        let (mut alice, mut bob) = establish_sessions();

        let message = alice.encrypt(b"Hello from Alice").unwrap();
        let plaintext = bob.decrypt(&message).unwrap();

        assert_eq!(plaintext, b"Hello from Alice");

        let reply = bob.encrypt(b"Hello from Bob").unwrap();
        let plaintext = alice.decrypt(&reply).unwrap();

        assert_eq!(plaintext, b"Hello from Bob");
    }

    #[test]
    fn rejects_replayed_messages() {
        let (mut alice, mut bob) = establish_sessions();

        let message = alice.encrypt(b"one-time message").unwrap();

        assert!(bob.decrypt(&message).is_ok());

        assert!(matches!(
            bob.decrypt(&message),
            Err(SessionError::ReplayOrOutOfOrder)
        ));
    }

    #[test]
    fn rejects_out_of_order_messages() {
        let (mut alice, mut bob) = establish_sessions();

        let first = alice.encrypt(b"first").unwrap();
        let second = alice.encrypt(b"second").unwrap();

        assert!(matches!(
            bob.decrypt(&second),
            Err(SessionError::ReplayOrOutOfOrder)
        ));

        assert_eq!(bob.decrypt(&first).unwrap(), b"first");
        assert_eq!(bob.decrypt(&second).unwrap(), b"second");
    }

    #[test]
    fn rejects_tampered_ciphertext() {
        let (mut alice, mut bob) = establish_sessions();

        let mut message = alice.encrypt(b"protected message").unwrap();
        message.ciphertext[0] ^= 1;

        assert!(matches!(
            bob.decrypt(&message),
            Err(SessionError::AuthenticationFailed)
        ));
    }

    #[test]
    fn rejects_tampered_ephemeral_offer() {
        let (alice, bob, alice_peer, bob_peer) = authenticated_pair();

        let (alice_state, _) = SessionHandshake::start(&alice, &alice_peer).unwrap();

        let (_, mut bob_offer) = SessionHandshake::start(&bob, &bob_peer).unwrap();

        bob_offer.ephemeral_public_key[0] ^= 1;

        assert!(matches!(
            alice_state.complete(&alice, &alice_peer, &bob_offer),
            Err(SessionError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_offer_addressed_to_another_device() {
        let (alice, bob, alice_peer, bob_peer) = authenticated_pair();

        let (alice_state, _) = SessionHandshake::start(&alice, &alice_peer).unwrap();

        let (_, mut bob_offer) = SessionHandshake::start(&bob, &bob_peer).unwrap();

        bob_offer.peer_id = bob_offer.node_id;

        assert!(matches!(
            alice_state.complete(&alice, &alice_peer, &bob_offer),
            Err(SessionError::IdentityMismatch)
        ));
    }

    #[test]
    fn session_transcript_binds_complete_identity_statements() {
        let (alice, bob, alice_peer, bob_peer) = authenticated_pair();

        let (alice_state, alice_offer) = SessionHandshake::start(&alice, &alice_peer).unwrap();

        let (bob_state, bob_offer) = SessionHandshake::start(&bob, &bob_peer).unwrap();

        let first =
            canonical_transcript(alice.statement(), &alice_offer, bob.statement(), &bob_offer);

        let second =
            canonical_transcript(bob.statement(), &bob_offer, alice.statement(), &alice_offer);

        assert_eq!(first, second);

        // Replacing one statement while retaining its offer must change
        // the transcript, even if the offer bytes themselves are unchanged.
        let replacement = identity(1_800_000_000_002);

        let changed = canonical_transcript(
            replacement.statement(),
            &alice_offer,
            bob.statement(),
            &bob_offer,
        );

        assert_ne!(first, changed);

        drop(alice_state);
        drop(bob_state);
    }
}
