//! Mutual authentication using signed Byngonet identity statements.
//!
//! Protocol v2 authenticates the complete persistent identity statement.
//! It does not derive NodeIds from signing public keys.

use byngonet_security::{
    IdentityStatement, NodeId, PersistentIdentity,
    protocol_auth::{
        ProtocolAuthError, sign_handshake_finish, sign_handshake_response, verify_handshake_finish,
        verify_handshake_response,
    },
};
use std::fmt;

const PROTOCOL_VERSION: u16 = 2;

#[derive(Debug)]
pub enum HandshakeError {
    Random(getrandom::Error),
    UnsupportedVersion,
    IdentityMismatch,
    LocalIdentityChanged,
    InvalidSignature,
    ProtocolAuth(ProtocolAuthError),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Random(error) => {
                write!(f, "secure nonce generation failed: {error}")
            }
            Self::UnsupportedVersion => {
                write!(f, "unsupported handshake version")
            }
            Self::IdentityMismatch => {
                write!(f, "identity statement is invalid or inconsistent")
            }
            Self::LocalIdentityChanged => {
                write!(f, "local identity changed during handshake")
            }
            Self::InvalidSignature => {
                write!(f, "handshake signature verification failed")
            }
            Self::ProtocolAuth(error) => {
                write!(f, "protocol authentication failed: {error:?}")
            }
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<getrandom::Error> for HandshakeError {
    fn from(error: getrandom::Error) -> Self {
        Self::Random(error)
    }
}

impl From<ProtocolAuthError> for HandshakeError {
    fn from(error: ProtocolAuthError) -> Self {
        match error {
            ProtocolAuthError::InvalidSignature => Self::InvalidSignature,
            other => Self::ProtocolAuth(other),
        }
    }
}

/// Initial message sent by the initiating device.
///
/// The identity statement must be serialized using its canonical
/// `to_bytes()` representation when carried over a network.
#[derive(Clone, Debug)]
pub struct HandshakeHello {
    pub version: u16,
    pub identity: IdentityStatement,
    pub nonce: [u8; 32],
}

/// Signed response from the receiving device.
#[derive(Clone, Debug)]
pub struct HandshakeResponse {
    pub version: u16,
    pub identity: IdentityStatement,
    pub nonce: [u8; 32],
    pub signature: [u8; 64],
}

/// Final proof of possession from the initiating device.
#[derive(Clone, Debug)]
pub struct HandshakeFinish {
    pub signature: [u8; 64],
}

/// A remote identity authenticated through the v2 handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPeer {
    identity: IdentityStatement,
}

impl AuthenticatedPeer {
    /// Return the authenticated peer's NodeId.
    pub fn node_id(&self) -> &NodeId {
        self.identity.node_id()
    }

    /// Return the authenticated peer's Ed25519 public key.
    pub fn public_key(&self) -> &[u8; 32] {
        self.identity.public_key()
    }

    /// Return the complete authenticated identity statement.
    pub fn statement(&self) -> &IdentityStatement {
        &self.identity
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

impl InitiatorHandshake {
    /// Begin a v2 handshake and produce the initial message.
    pub fn start(identity: &PersistentIdentity) -> Result<(Self, HandshakeHello), HandshakeError> {
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)?;

        let hello = HandshakeHello {
            version: PROTOCOL_VERSION,
            identity: identity.statement().clone(),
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
        identity: &PersistentIdentity,
        response: HandshakeResponse,
    ) -> Result<(HandshakeFinish, AuthenticatedPeer), HandshakeError> {
        if identity.statement() != &self.hello.identity {
            return Err(HandshakeError::LocalIdentityChanged);
        }

        if response.version != PROTOCOL_VERSION {
            return Err(HandshakeError::UnsupportedVersion);
        }

        verify_handshake_response(
            &self.hello.identity,
            &response.identity,
            PROTOCOL_VERSION,
            &self.hello.nonce,
            &response.nonce,
            &response.signature,
        )?;

        let signature = sign_handshake_finish(
            identity.statement(),
            identity.key_pair(),
            &response.identity,
            PROTOCOL_VERSION,
            &self.hello.nonce,
            &response.nonce,
        )?;

        let peer = AuthenticatedPeer {
            identity: response.identity,
        };

        Ok((HandshakeFinish { signature }, peer))
    }
}

impl ResponderHandshake {
    /// Validate an initial identity statement and produce a signed response.
    pub fn accept(
        identity: &PersistentIdentity,
        hello: HandshakeHello,
    ) -> Result<(Self, HandshakeResponse), HandshakeError> {
        if hello.version != PROTOCOL_VERSION {
            return Err(HandshakeError::UnsupportedVersion);
        }

        // A statement is not trusted merely because it was decoded.
        // Verify its signature before using it in the challenge.
        hello
            .identity
            .verify()
            .map_err(|_| HandshakeError::IdentityMismatch)?;

        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce)?;

        let mut response = HandshakeResponse {
            version: PROTOCOL_VERSION,
            identity: identity.statement().clone(),
            nonce,
            signature: [0u8; 64],
        };

        response.signature = sign_handshake_response(
            &response.identity,
            identity.key_pair(),
            &hello.identity,
            PROTOCOL_VERSION,
            &hello.nonce,
            &response.nonce,
        )?;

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
        verify_handshake_finish(
            &self.hello.identity,
            &self.response.identity,
            PROTOCOL_VERSION,
            &self.hello.nonce,
            &self.response.nonce,
            &finish.signature,
        )?;

        Ok(AuthenticatedPeer {
            identity: self.hello.identity,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use byngonet_security::{Continent, CountryCode, CountryMapping};

    fn identity(seed_time: u64) -> PersistentIdentity {
        let mapping = CountryMapping::embedded().unwrap();
        let country = CountryCode::parse("DE").unwrap();

        PersistentIdentity::generate(Continent::Europe, Some(country), &mapping, seed_time).unwrap()
    }

    fn identities() -> (PersistentIdentity, PersistentIdentity) {
        (identity(1_800_000_000_000), identity(1_800_000_000_001))
    }

    #[test]
    fn two_devices_authenticate_each_other() {
        let (alice, bob) = identities();

        let (alice_state, hello) = InitiatorHandshake::start(&alice).unwrap();

        let (bob_state, response) = ResponderHandshake::accept(&bob, hello).unwrap();

        let (finish, authenticated_bob) = alice_state.complete(&alice, response).unwrap();

        let authenticated_alice = bob_state.complete(finish).unwrap();

        assert_eq!(authenticated_bob.node_id(), bob.node_id());
        assert_eq!(authenticated_bob.statement(), bob.statement());

        assert_eq!(authenticated_alice.node_id(), alice.node_id());
        assert_eq!(authenticated_alice.statement(), alice.statement());
    }

    #[test]
    fn rejects_invalid_hello_identity_statement() {
        let (alice, bob) = identities();

        let mapping = CountryMapping::embedded().unwrap();
        let (_, mut hello) = InitiatorHandshake::start(&alice).unwrap();

        let mut encoded = hello.identity.to_bytes();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;

        hello.identity = IdentityStatement::from_bytes(&encoded, &mapping).unwrap();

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
        let wrong_identity = identity(1_800_000_000_002);

        let (_, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (bob_state, response) = ResponderHandshake::accept(&bob, hello.clone()).unwrap();

        let wrong_signature = sign_handshake_finish(
            wrong_identity.statement(),
            wrong_identity.key_pair(),
            &response.identity,
            PROTOCOL_VERSION,
            &hello.nonce,
            &response.nonce,
        )
        .unwrap();

        assert!(matches!(
            bob_state.complete(HandshakeFinish {
                signature: wrong_signature,
            }),
            Err(HandshakeError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_response_identity_substitution() {
        let (alice, bob) = identities();

        let (state, hello) = InitiatorHandshake::start(&alice).unwrap();
        let (_, mut response) = ResponderHandshake::accept(&bob, hello).unwrap();

        response.identity = alice.statement().clone();

        assert!(matches!(
            state.complete(&alice, response),
            Err(HandshakeError::InvalidSignature)
        ));
    }

    #[test]
    fn rejects_unsupported_protocol_version() {
        let (alice, bob) = identities();

        let (_, mut hello) = InitiatorHandshake::start(&alice).unwrap();
        hello.version = 1;

        assert!(matches!(
            ResponderHandshake::accept(&bob, hello),
            Err(HandshakeError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_local_identity_change_during_handshake() {
        let (alice, bob) = identities();
        let replacement = identity(1_800_000_000_003);

        let (state, _) = InitiatorHandshake::start(&alice).unwrap();

        let (_, hello) = InitiatorHandshake::start(&bob).unwrap();
        let (_, response) = ResponderHandshake::accept(&bob, hello).unwrap();

        assert!(matches!(
            state.complete(&replacement, response),
            Err(HandshakeError::LocalIdentityChanged)
        ));
    }
}
