//! Shared local inter-process communication primitives.
//!
//! This module currently provides bounded message framing. Socket lifecycle,
//! peer authentication, authorization, and message schemas remain separate
//! responsibilities.

pub mod framing;

/// Linux Unix Domain Socket transport and peer credentials.
#[cfg(target_os = "linux")]
pub mod transport;
