//! Shared local inter-process communication primitives.
//!
//! This module currently provides bounded message framing. Socket lifecycle,
//! peer authentication, authorization, and message schemas remain separate
//! responsibilities.

pub mod framing;
