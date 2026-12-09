//! Mutual Ed25519 device authentication.
//!
//! This module authenticates two peers. It does not encrypt application
//! traffic or establish transport session keys.

use ed25519_dalek::Signature;
use sha2::{Digest, Sha256};
use std::fmt;

use super::device_identity::{DeviceIdentity, IdentityError};
use super::identity::NodeId;

const PROTOCOL_VERSION: u16 = 1;
const TRANSCRIPT_DOMAIN: &[u8] = b"SORABBYNGO-BYNGONET-HANDSHAKE-V1\0";
const RESPONDER_DOMAIN: &[u8] = b"RESPONDER\0";
const INITIATOR_DOMAIN: &[u8] = b"INITIATOR\0";

#[derive(Debug)]
pub enum HandshakeError {
    Random(getrandom::Error),
    Identity(IdentityError),
    UnsupportedVersion,
    IdentityMismatch,
    LocalIdentityChanged,
    InvalidSignature,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(error) => write!(f, "secure nonce generation failed: {error}"),
            Self::Identity(error) => write!(f, "identity error: {error}"),
            Self::UnsupportedVersion => write!(f, "unsupported handshake version"),
            Self::IdentityMismatch => write!(f, "NodeId does not match public key"),
            Self::LocalIdentityChanged => write!(f, "local identity changed during handshake"),
            Self::InvalidSignature => write!(f, "handshake signature verification failed"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<getrandom::Error> for HandshakeError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

impl From<IdentityError> for HandshakeError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

/// Initial message sent by the authenticating device.
#[derive(Clone, Debug)]
pub struct HandshakeHello {
    pub version: u16,
    pub node_id: NodeId,
    pub public_key: [u8; 32],
    pub nonce: [u8; 32],
}

/// Signed response from the receiving device.
#[derive(Clone, Debug)]
pub struct HandshakeResponse {
    pub version: u16,
    pub node_id: NodeId,
    pub public_key: [u8; 32],
    pub nonce: [u8; 32],
    pub signature: [u8; 64],
}

/// Final proof of possession from the initiating device.
#[derive(Clone, Debug)]
pub struct HandshakeFinish {
    pub signature: [u8; 64],
}

/// An authenticated remote device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPeer {
    node_id: NodeId,
    public_key: [u8; 32],
}

impl AuthenticatedPeer {
    /// Return the authenticated peer's canonical node identifier.
    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Return the authenticated peer's Ed25519 public key.
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }
}

/// State retained by the initiating device.
pub struct InitiatorHandshake {
    hello: HandshakeHello,
}

/// State retained by the responding device.
pub struct ResponderHandshake {
    hello: HandshakeHello,
    response: HandshakeResponse,
}

/// Derive the canonical NodeId from an Ed25519 public key.
pub fn derive_node_id(public_key: &[u8; 32]) -> NodeId {
    let digest = Sha256::digest(public_key);
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    NodeId::from_bytes(bytes)
}

fn transcript(hello: &HandshakeHello, response: &HandshakeResponse) -> Vec<u8> {
    let mut output = Vec::with_capacity(256);

    output.extend_from_slice(TRANSCRIPT_DOMAIN);
    output.extend_from_slice(&hello.version.to_be_bytes());

    output.extend_from_slice(hello.node_id.as_bytes());
    output.extend_from_slice(&hello.public_key);
    output.extend_from_slice(&hello.nonce);

    output.extend_from_slice(response.node_id.as_bytes());
    output.extend_from_slice(&response.public_key);
    output.extend_from_slice(&response.nonce);

    output
}

fn signed_message(domain: &[u8], transcript: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(domain.len() + transcript.len());
    output.extend_from_slice(domain);
    output.extend_from_slice(transcript);
    output
}

fn verify(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), HandshakeError> {
    let signature = Signature::from_bytes(signature);

    DeviceIdentity::verify(public_key, message, &signature)
        .map_err(|_| HandshakeError::InvalidSignature)
}

impl InitiatorHandshake {
    /// Begin a handshake and produce the initial message.
    pub fn start(identity: &DeviceIdentity) -> Result<(Self, HandshakeHello), HandshakeError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)?;

        let hello = HandshakeHello {
            version: PROTOCOL_VERSION,
            node_id: identity.node_id(),
            public_key: identity.public_key(),
            nonce,
        };

        Ok((
            Self {
                hello: hello.clone(),
            },
            hello,
        ))
    }

    /// Verify the responder and produce the final authentication proof.
    ///
    /// The returned peer is authenticated as the responder. The responder
    /// authenticates the initiator after receiving the returned finish.
    pub fn complete(
        self,
        identity: &DeviceIdentity,
        response: HandshakeResponse,
    ) -> Result<(HandshakeFinish, AuthenticatedPeer), HandshakeError> {
        if identity.node_id() != self.hello.node_id
            || identity.public_key() != self.hello.public_key
        {
            return Err(HandshakeError::LocalIdentityChanged);
        }

        if response.version != PROTOCOL_VERSION {
            return Err(HandshakeError::UnsupportedVersion);
        }

        if derive_node_id(&response.public_key) != response.node_id {
            return Err(HandshakeError::IdentityMismatch);
        }

        let transcript = transcript(&self.hello, &response);
        let message = signed_message(RESPONDER_DOMAIN, &transcript);

        verify(&response.public_key, &message, &response.signature)?;

        let finish_message = signed_message(INITIATOR_DOMAIN, &transcript);
        let finish = HandshakeFinish {
            signature: identity.sign(&finish_message).to_bytes(),
        };

        let peer = AuthenticatedPeer {
            node_id: response.node_id,
            public_key: response.public_key,
        };

        Ok((finish, peer))
    }
}

impl ResponderHandshake {
    /// Validate an initial message and produce a signed challenge response.
    pub fn accept(
        identity: &DeviceIdentity,
        hello: HandshakeHello,
    ) -> Result<(Self, HandshakeResponse), HandshakeError> {
        if hello.version != PROTOCOL_VERSION {
            return Err(HandshakeError::UnsupportedVersion);
        }

        if derive_node_id(&hello.public_key) != hello.node_id {
            return Err(HandshakeError::IdentityMismatch);
        }

        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)?;

        let mut response = HandshakeResponse {
            version: PROTOCOL_VERSION,
            node_id: identity.node_id(),
            public_key: identity.public_key(),
            nonce,
            signature: [0u8; 64],
        };

        let transcript = transcript(&hello, &response);
        let message = signed_message(RESPONDER_DOMAIN, &transcript);

        response.signature = identity.sign(&message).to_bytes();

        Ok((
            Self {
                hello,
                response: response.clone(),
            },
            response,
        ))
    }

    /// Verify the initiator's final proof and authenticate that peer.
    pub fn complete(self, finish: HandshakeFinish) -> Result<AuthenticatedPeer, HandshakeError> {
        let transcript = transcript(&self.hello, &self.response);
        let message = signed_message(INITIATOR_DOMAIN, &transcript);

        verify(&self.hello.public_key, &message, &finish.signature)?;

        Ok(AuthenticatedPeer {
            node_id: self.hello.node_id,
            public_key: self.hello.public_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identities() -> (DeviceIdentity, DeviceIdentity) {
        (
            DeviceIdentity::generate().unwrap(),
            DeviceIdentity::generate().unwrap(),
        )
    }

    #[test]
    fn two_devices_authenticate_each_other() {
        let (alice, bob) = identities();

        let (alice_state, hello) = InitiatorHandshake::start(&alice).unwrap();

        let (bob_state, response) = ResponderHandshake::accept(&bob, hello).unwrap();

        let (finish, authenticated_bob) = alice_state.complete(&alice, response).unwrap();

        let authenticated_alice = bob_state.complete(finish).unwrap();

        assert_eq!(authenticated_bob.node_id, bob.node_id());
        assert_eq!(authenticated_bob.public_key, bob.public_key());

        assert_eq!(authenticated_alice.node_id, alice.node_id());
        assert_eq!(authenticated_alice.public_key, alice.public_key());
    }

    #[test]
    fn rejects_tampered_hello_identity() {
        let (alice, bob) = identities();

        let (_, mut hello) = InitiatorHandshake::start(&alice).unwrap();
        hello.node_id = bob.node_id();

        assert!(matches!(
            ResponderHandshake::accept(&bob, hello),
            Err(HandshakeError::IdentityMismatch)
        ));
    }

    #[test]
    fn rejects_tampered_response_signature() {
        let (alice, bob) = identities();

        let (state, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (_, mut response) = ResponderHandshake::accept(&bob, hello).unwrap();

        response.signature[0] ^= 1;

        assert!(matches!(
            state.complete(&alice, response),
            Err(HandshakeError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_wrong_initiator_final_signature() {
        let (alice, bob) = identities();

        let (_, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (bob_state, _) = ResponderHandshake::accept(&bob, hello).unwrap();

        let wrong_identity = DeviceIdentity::generate().unwrap();
        let (_, wrong_hello) = InitiatorHandshake::start(&wrong_identity).unwrap();

        let fake_finish = HandshakeFinish {
            signature: wrong_identity.sign(&wrong_hello.nonce).to_bytes(),
        };

        assert!(matches!(
            bob_state.complete(fake_finish),
            Err(HandshakeError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_tampered_responder_identity() {
        let (alice, bob) = identities();

        let (state, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (_, mut response) = ResponderHandshake::accept(&bob, hello).unwrap();

        response.node_id = alice.node_id();

        assert!(matches!(
            state.complete(&alice, response),
            Err(HandshakeError::IdentityMismatch)
        ));
    }
}
