//! Byngonet device-to-device communication primitives.

pub mod device_identity;
pub mod handshake;
pub mod identity;
pub mod session;

pub use device_identity::{DeviceIdentity, IdentityError, default_identity_path};

pub use handshake::{
    AuthenticatedPeer, HandshakeError, HandshakeFinish, HandshakeHello, HandshakeResponse,
    InitiatorHandshake, ResponderHandshake, derive_node_id,
};

pub use identity::{NodeId, ParseNodeIdError};

pub use session::{SecureSession, SessionError, SessionHandshake, SessionMessage, SessionOffer};
