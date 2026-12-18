//! Public DSoftbus interface for authenticated V2 security sessions.
//!
//! DSoftbus transports typed messages. Authentication, key negotiation,
//! confirmation, and application-session protection remain owned by the
//! byngonet-security V2 facade.

pub use byngonet_security::security_session_v2::{
    OutboundMessageV2, OutboundSubmissionTokenV2, SecurityMessageV2, SecuritySessionErrorV2,
    SecuritySessionStateV2, SecuritySessionV2,
};
