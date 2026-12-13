//! Byngonet: secure device-to-device communication for Sorabbyngo OS.

#![forbid(unsafe_code)]

pub mod dsoftbus;

pub use dsoftbus::{
    AuthenticatedPeer, HandshakeError, HandshakeFinish, HandshakeHello, HandshakeResponse,
    IdentityStatement, InitiatorHandshake, NodeId, PersistentIdentity, ResponderHandshake,
    SecureSession, SessionError, SessionHandshake, SessionMessage, SessionOffer,
};

/// Shared local IPC framing and transport primitives.
pub mod ipc;

/// Linux-only startup bootstrap for existing protected stores.
#[cfg(target_os = "linux")]
pub mod bootstrap;
