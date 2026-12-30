//! Shared local inter-process communication primitives.
//!
//! This module currently provides bounded message framing. Socket lifecycle,
//! peer authentication, authorization, and message schemas remain separate
//! responsibilities.

pub mod framing;

/// Request ID generation and response correlation.
pub mod correlation;

/// Versioned Protobuf IPC message envelopes.
pub mod protocol;

/// Linux Unix Domain Socket transport and peer credentials.
#[cfg(target_os = "linux")]
pub mod transport;
