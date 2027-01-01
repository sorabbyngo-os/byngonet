//! Byngonet: secure device-to-device communication for Sorabbyngo OS.

#![forbid(unsafe_code)]

pub mod core_server;
pub mod core_service;

pub mod dsoftbus;

pub use dsoftbus::{
    IdentityStatementV2, NodeIdV2, OutboundMessageV2, OutboundSubmissionTokenV2,
    PersistentIdentityV2, SecurityMessageV2, SecuritySessionErrorV2, SecuritySessionStateV2,
    SecuritySessionV2,
};

/// Shared local IPC framing and transport primitives.
pub mod ipc;

/// Explicit-address network runtime and secure connection lifecycle.
pub mod network_runtime;

/// Linux-only startup bootstrap for existing protected stores.
#[cfg(target_os = "linux")]
pub mod bootstrap;

pub mod sync;
pub mod sync_conflict;
pub mod sync_coordinator;
pub mod sync_delivery;
pub mod sync_exchange;
pub mod sync_journal;
pub mod sync_reconcile;
pub mod sync_wire;

pub mod transfer;

pub mod transfer_storage;

pub mod sync_inventory_wire;

pub use byngonet_bluetooth;
