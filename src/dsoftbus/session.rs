//! Network-facing session orchestration.
//!
//! Session secrets and cryptographic operations are owned by
//! `byngonet-security`. This module adapts the authenticated network peer
//! abstraction to the Security session API.

use super::handshake::AuthenticatedPeer;
use byngonet_security::{
    PersistentIdentity, session::SessionHandshake as SecuritySessionHandshake,
};

pub use byngonet_security::session::{SecureSession, SessionError, SessionMessage, SessionOffer};

/// Network-facing wrapper around Security-owned pending session state.
pub struct SessionHandshake {
    inner: SecuritySessionHandshake,
}

impl SessionHandshake {
    /// Create a signed ephemeral offer for an authenticated network peer.
    pub fn start(
        identity: &PersistentIdentity,
        peer: &AuthenticatedPeer,
    ) -> Result<(Self, SessionOffer), SessionError> {
        let (inner, offer) =
            SecuritySessionHandshake::start(identity, peer.statement(), *peer.node_id())?;

        Ok((Self { inner }, offer))
    }

    /// Complete the exchange; all key agreement remains inside Security.
    pub fn complete(
        self,
        identity: &PersistentIdentity,
        peer: &AuthenticatedPeer,
        remote_offer: &SessionOffer,
    ) -> Result<SecureSession, SessionError> {
        self.inner
            .complete(identity, peer.statement(), remote_offer)
    }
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
}
