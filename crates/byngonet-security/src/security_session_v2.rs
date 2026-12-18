//! Security-owned lifecycle facade for authenticated Byngonet V2 sessions.
//!
//! This facade borrows the bootstrap-owned persistent identity. It owns
//! handshake/session state, preserves protocol message ordering, and never
//! exposes private keys or raw session key material.
//!
//! Transport code must submit every outbound message unchanged and in
//! queue order. Each submission must be reported through
//! `confirm_outbound_submission` before another outbound or inbound message
//! is processed. A failed submission permanently fails the session.
//!
//! The initiator becomes active only after confirmation stage 3 is
//! successfully submitted. Submission confirmation is local transport
//! status, not proof of remote receipt or delivery.

use std::collections::VecDeque;
use std::fmt;

use crate::handshake_v2::{
    HandshakeFinishV2, HandshakeHelloV2, HandshakeInitiatorV2,
    HandshakeResponderV2, HandshakeResponseV2, HandshakeV2Error,
    BYNGONET_PROTOCOL_VERSION_V2,
};
use crate::identity_statement_v2::IdentityStatementV2;
use crate::persistent_identity_v2::PersistentIdentityV2;
use crate::session_v2::{
    ApplicationMessageV2, ApplicationSessionV2, ConfirmationStageV2,
    KeyConfirmationMessageV2, KeyConfirmationStateV2, SessionErrorV2,
    SessionHandshakeV2, SessionOfferV2, SessionRoleV2,
};

/// A protocol message that the transport must encode and submit unchanged.
pub enum SecurityMessageV2 {
    HandshakeHello(HandshakeHelloV2),
    HandshakeResponse(HandshakeResponseV2),
    HandshakeFinish(HandshakeFinishV2),
    SessionOffer(SessionOfferV2),
    KeyConfirmation(KeyConfirmationMessageV2),
}

/// Opaque local token identifying one exact outbound submission.
pub struct OutboundSubmissionTokenV2 {
    id: u64,
}

/// An outbound protocol message paired with its submission token.
pub struct OutboundMessageV2 {
    token: OutboundSubmissionTokenV2,
    message: SecurityMessageV2,
}

impl OutboundMessageV2 {
    pub fn message(&self) -> &SecurityMessageV2 {
        &self.message
    }

    pub fn into_parts(self) -> (OutboundSubmissionTokenV2, SecurityMessageV2) {
        (self.token, self.message)
    }
}

#[derive(Clone, Copy)]
struct PendingSubmissionV2 {
    id: u64,
    activates_initiator: bool,
}

/// Observable lifecycle state. This contains no key material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecuritySessionStateV2 {
    Handshake,
    SessionNegotiation,
    KeyConfirmation,
    Active,
    Failed,
    Closed,
}

/// Errors returned by the V2 security facade.
#[derive(Debug)]
pub enum SecuritySessionErrorV2 {
    Handshake(HandshakeV2Error),
    Session(SessionErrorV2),
    InvalidState,
    InvalidMessage,
    OutboundSubmissionNotReady,
    InvalidSubmissionToken,
    SubmissionTokenExhausted,
    SessionNotActive,
}

impl fmt::Display for SecuritySessionErrorV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Handshake(error) => write!(f, "V2 handshake error: {error}"),
            Self::Session(error) => write!(f, "V2 session error: {error}"),
            Self::InvalidState => f.write_str("invalid V2 security session state"),
            Self::InvalidMessage => f.write_str("message is invalid in the current V2 state"),
            Self::OutboundSubmissionNotReady => {
                f.write_str("an outbound message is queued or awaiting submission confirmation")
            }
            Self::InvalidSubmissionToken => {
                f.write_str("outbound submission token is stale, duplicated, or invalid")
            }
            Self::SubmissionTokenExhausted => {
                f.write_str("outbound submission token space is exhausted")
            }
            Self::SessionNotActive => f.write_str("V2 application session is not active"),
        }
    }
}

impl std::error::Error for SecuritySessionErrorV2 {}

impl From<HandshakeV2Error> for SecuritySessionErrorV2 {
    fn from(error: HandshakeV2Error) -> Self {
        Self::Handshake(error)
    }
}

impl From<SessionErrorV2> for SecuritySessionErrorV2 {
    fn from(error: SessionErrorV2) -> Self {
        Self::Session(error)
    }
}

enum ProtocolStateV2 {
    InitiatorHandshake(HandshakeInitiatorV2),
    ResponderHandshake(HandshakeResponderV2),
    SessionNegotiation(SessionHandshakeV2),
    KeyConfirmation(KeyConfirmationStateV2),
    Active(ApplicationSessionV2),
    Failed,
    Closed,
}

/// Owns one V2 protocol lifecycle while borrowing the persistent identity.
///
/// The identity must outlive this session. No private-key clone or export
/// is performed by this facade.
pub struct SecuritySessionV2<'a> {
    identity: &'a PersistentIdentityV2,
    state: ProtocolStateV2,
    outbound: VecDeque<SecurityMessageV2>,
    next_submission_id: u64,
    pending_submission: Option<PendingSubmissionV2>,
}

impl<'a> SecuritySessionV2<'a> {
    /// Start an initiator session pinned to the expected peer identity.
    pub fn start_initiator(
        identity: &'a PersistentIdentityV2,
        expected_peer: IdentityStatementV2,
    ) -> Result<Self, SecuritySessionErrorV2> {
        let (handshake, hello) = HandshakeInitiatorV2::start(
            identity,
            expected_peer,
            BYNGONET_PROTOCOL_VERSION_V2,
        )?;

        let mut outbound = VecDeque::new();
        outbound.push_back(SecurityMessageV2::HandshakeHello(hello));

        Ok(Self {
            identity,
            state: ProtocolStateV2::InitiatorHandshake(handshake),
            outbound,
            next_submission_id: 1,
            pending_submission: None,
        })
    }

    /// Accept an initial hello and begin the responder side of the exchange.
    pub fn accept_hello(
        identity: &'a PersistentIdentityV2,
        hello: HandshakeHelloV2,
    ) -> Result<Self, SecuritySessionErrorV2> {
        let (handshake, response) = HandshakeResponderV2::accept(identity, hello)?;

        let mut outbound = VecDeque::new();
        outbound.push_back(SecurityMessageV2::HandshakeResponse(response));

        Ok(Self {
            identity,
            state: ProtocolStateV2::ResponderHandshake(handshake),
            outbound,
            next_submission_id: 1,
            pending_submission: None,
        })
    }

    /// Process exactly one inbound protocol message.
    ///
    /// Invalid, duplicated, or out-of-order messages permanently fail this
    /// session. A failed session cannot be restarted or reused.
    pub fn accept_message(
        &mut self,
        message: SecurityMessageV2,
    ) -> Result<(), SecuritySessionErrorV2> {
        if !self.outbound.is_empty() || self.pending_submission.is_some() {
            self.fail();
            return Err(SecuritySessionErrorV2::OutboundSubmissionNotReady);
        }

        let state = std::mem::replace(&mut self.state, ProtocolStateV2::Failed);

        let result = (|| -> Result<ProtocolStateV2, SecuritySessionErrorV2> {
            match (state, message) {
                (ProtocolStateV2::InitiatorHandshake(handshake),
                 SecurityMessageV2::HandshakeResponse(response)) => {
                    let (finish, binding) =
                        handshake.verify_response(self.identity, response)?;

                    let (session, offer) = SessionHandshakeV2::start(self.identity, binding)?;

                    // The finish proof MUST be submitted before the offer.
                    self.outbound
                        .push_back(SecurityMessageV2::HandshakeFinish(finish));
                    self.outbound
                        .push_back(SecurityMessageV2::SessionOffer(offer));

                    Ok(ProtocolStateV2::SessionNegotiation(session))
                }

                (ProtocolStateV2::ResponderHandshake(handshake),
                 SecurityMessageV2::HandshakeFinish(finish)) => {
                    let binding = handshake.verify_finish(finish)?;
                    let (session, offer) = SessionHandshakeV2::start(self.identity, binding)?;

                    self.outbound
                        .push_back(SecurityMessageV2::SessionOffer(offer));

                    Ok(ProtocolStateV2::SessionNegotiation(session))
                }

                (ProtocolStateV2::SessionNegotiation(mut session),
                 SecurityMessageV2::SessionOffer(offer)) => {
                    session.accept_peer_offer(offer)?;

                    let role = session.role();
                    let material = session.derive_key_material()?;
                    let mut confirmation = KeyConfirmationStateV2::new(material);

                    if role == SessionRoleV2::Initiator {
                        let stage1 = confirmation.start_initiator_confirmation()?;
                        self.outbound
                            .push_back(SecurityMessageV2::KeyConfirmation(stage1));
                    }

                    Ok(ProtocolStateV2::KeyConfirmation(confirmation))
                }

                (ProtocolStateV2::KeyConfirmation(mut confirmation),
                 SecurityMessageV2::KeyConfirmation(message)) => {
                    match (confirmation_role(&confirmation), message.stage) {
                        (SessionRoleV2::Responder, ConfirmationStageV2::InitiatorStage1) => {
                            let stage2 =
                                confirmation.process_responder_stage1(&message)?;
                            self.outbound
                                .push_back(SecurityMessageV2::KeyConfirmation(stage2));

                            Ok(ProtocolStateV2::KeyConfirmation(confirmation))
                        }

                        (SessionRoleV2::Initiator, ConfirmationStageV2::ResponderStage2) => {
                            let stage3 =
                                confirmation.process_initiator_stage2(&message)?;
                            self.outbound
                                .push_back(SecurityMessageV2::KeyConfirmation(stage3));

                            Ok(ProtocolStateV2::KeyConfirmation(confirmation))
                        }

                        (SessionRoleV2::Responder, ConfirmationStageV2::InitiatorStage3) => {
                            confirmation.process_responder_stage3(&message)?;
                            let application = confirmation.into_application_session()?;
                            Ok(ProtocolStateV2::Active(application))
                        }

                        _ => Err(SecuritySessionErrorV2::InvalidMessage),
                    }
                }

                (ProtocolStateV2::Active(mut application),
                 other_message) => {
                    application.close();
                    let _ = other_message;
                    Err(SecuritySessionErrorV2::InvalidMessage)
                }

                (ProtocolStateV2::Failed, _) => {
                    Err(SecuritySessionErrorV2::InvalidState)
                }

                (ProtocolStateV2::Closed, _) => {
                    Err(SecuritySessionErrorV2::InvalidState)
                }

                (previous_state, _) => {
                    drop(previous_state);
                    Err(SecuritySessionErrorV2::InvalidMessage)
                }
            }
        })();

        match result {
            Ok(next_state) => {
                self.state = next_state;
                Ok(())
            }
            Err(error) => {
                self.fail();
                Err(error)
            }
        }
    }

    /// Take the next outbound message and create its one-use submission token.
    ///
    /// Consume the returned value with `into_parts`, submit the message
    /// unchanged and in order, then report the result using its token.
    /// Only one message may be outstanding at a time.
    pub fn take_outbound(
        &mut self,
    ) -> Result<Option<OutboundMessageV2>, SecuritySessionErrorV2> {
        if self.pending_submission.is_some() {
            self.fail();
            return Err(SecuritySessionErrorV2::OutboundSubmissionNotReady);
        }

        let activates_initiator = match self.outbound.front() {
            Some(SecurityMessageV2::KeyConfirmation(KeyConfirmationMessageV2 {
                stage: ConfirmationStageV2::InitiatorStage3,
                ..
            })) => true,
            Some(_) => false,
            None => return Ok(None),
        };

        let Some(next_id) = self.next_submission_id.checked_add(1) else {
            self.fail();
            return Err(SecuritySessionErrorV2::SubmissionTokenExhausted);
        };

        let Some(message) = self.outbound.pop_front() else {
            self.fail();
            return Err(SecuritySessionErrorV2::InvalidState);
        };

        let id = self.next_submission_id;
        self.next_submission_id = next_id;
        self.pending_submission = Some(PendingSubmissionV2 {
            id,
            activates_initiator,
        });

        Ok(Some(OutboundMessageV2 {
            token: OutboundSubmissionTokenV2 { id },
            message,
        }))
    }

    /// Confirm successful local transport submission of the exact message.
    ///
    /// This is not a remote receipt or delivery acknowledgement. The
    /// initiator becomes active only after stage 3 is submitted successfully.
    pub fn confirm_outbound_submission(
        &mut self,
        token: OutboundSubmissionTokenV2,
    ) -> Result<(), SecuritySessionErrorV2> {
        let pending = match self.pending_submission {
            Some(pending) if pending.id == token.id => pending,
            _ => {
                self.fail();
                return Err(SecuritySessionErrorV2::InvalidSubmissionToken);
            }
        };

        self.pending_submission = None;

        if !pending.activates_initiator {
            return Ok(());
        }

        let state = std::mem::replace(&mut self.state, ProtocolStateV2::Failed);

        match state {
            ProtocolStateV2::KeyConfirmation(mut confirmation) => {
                if confirmation_role(&confirmation) != SessionRoleV2::Initiator {
                    self.fail();
                    return Err(SecuritySessionErrorV2::InvalidState);
                }

                if let Err(error) = confirmation.mark_initiator_stage3_submitted() {
                    self.fail();
                    return Err(error.into());
                }

                match confirmation.into_application_session() {
                    Ok(application) => {
                        self.state = ProtocolStateV2::Active(application);
                        Ok(())
                    }
                    Err(error) => {
                        self.fail();
                        Err(error.into())
                    }
                }
            }
            other => {
                drop(other);
                self.fail();
                Err(SecuritySessionErrorV2::InvalidState)
            }
        }
    }

    /// Report a failed transport submission.
    ///
    /// A partial stream write makes delivery ambiguous. The session is
    /// permanently failed and the caller must discard the transport.
    pub fn fail_outbound_submission(
        &mut self,
        token: OutboundSubmissionTokenV2,
    ) -> Result<(), SecuritySessionErrorV2> {
        match self.pending_submission {
            Some(pending) if pending.id == token.id => {
                self.fail();
                Ok(())
            }
            _ => {
                self.fail();
                Err(SecuritySessionErrorV2::InvalidSubmissionToken)
            }
        }
    }

    /// Encrypt an application payload using the established V2 session.
    pub fn encrypt_application_message(
        &mut self,
        message_type: u16,
        plaintext: &[u8],
    ) -> Result<ApplicationMessageV2, SecuritySessionErrorV2> {
        let result: Result<ApplicationMessageV2, SecuritySessionErrorV2> =
            match &mut self.state {
                ProtocolStateV2::Active(application) => {
                    application.encrypt(message_type, plaintext).map_err(Into::into)
                }
                _ => return Err(SecuritySessionErrorV2::SessionNotActive),
            };

        if result.is_err() {
            self.fail();
        }

        result
    }

    /// Authenticate and decrypt an application payload.
    pub fn decrypt_application_message(
        &mut self,
        message: &ApplicationMessageV2,
    ) -> Result<(u16, Vec<u8>), SecuritySessionErrorV2> {
        let result = match &mut self.state {
            ProtocolStateV2::Active(application) => {
                application.decrypt(message).map_err(SecuritySessionErrorV2::from)
            }
            _ => return Err(SecuritySessionErrorV2::SessionNotActive),
        };

        if result.is_err() {
            self.fail();
        }

        result
    }

    /// Report the current lifecycle state without exposing internal state.
    pub fn state(&self) -> SecuritySessionStateV2 {
        match &self.state {
            ProtocolStateV2::InitiatorHandshake(_)
            | ProtocolStateV2::ResponderHandshake(_) => {
                SecuritySessionStateV2::Handshake
            }
            ProtocolStateV2::SessionNegotiation(_) => {
                SecuritySessionStateV2::SessionNegotiation
            }
            ProtocolStateV2::KeyConfirmation(_) => {
                SecuritySessionStateV2::KeyConfirmation
            }
            ProtocolStateV2::Active(_) => SecuritySessionStateV2::Active,
            ProtocolStateV2::Failed => SecuritySessionStateV2::Failed,
            ProtocolStateV2::Closed => SecuritySessionStateV2::Closed,
        }
    }

    /// Close this session and destroy active application key material.
    pub fn close(&mut self) {
        if let ProtocolStateV2::Active(application) = &mut self.state {
            application.close();
        }

        self.outbound.clear();
        self.pending_submission = None;
        self.state = ProtocolStateV2::Closed;
    }

    fn fail(&mut self) {
        if let ProtocolStateV2::Active(application) = &mut self.state {
            application.close();
        }

        self.outbound.clear();
        self.pending_submission = None;
        self.state = ProtocolStateV2::Failed;
    }
}

impl Drop for SecuritySessionV2<'_> {
    fn drop(&mut self) {
        if let ProtocolStateV2::Active(application) = &mut self.state {
            application.close();
        }
        self.outbound.clear();
        self.pending_submission = None;
    }
}

// Keep role inspection inside this module. The confirmation state itself
// intentionally exposes no public role or key-material accessor.
fn confirmation_role(
    confirmation: &KeyConfirmationStateV2,
) -> SessionRoleV2 {
    confirmation.role()
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistent_identity_v2::PersistentIdentityV2;

    fn identity() -> PersistentIdentityV2 {
        PersistentIdentityV2::generate(1_800_000_000_000).unwrap()
    }

    fn take_confirmed(
        session: &mut SecuritySessionV2<'_>,
    ) -> SecurityMessageV2 {
        let outbound = session.take_outbound().unwrap().unwrap();
        let (token, message) = outbound.into_parts();
        session.confirm_outbound_submission(token).unwrap();
        message
    }

    #[test]
    fn completes_v2_exchange_and_activates_both_peers() {
        let initiator_identity = identity();
        let responder_identity = identity();

        let mut initiator = SecuritySessionV2::start_initiator(
            &initiator_identity,
            responder_identity.statement().clone(),
        )
        .unwrap();

        let hello = take_confirmed(&mut initiator);
        let mut responder = match hello {
            SecurityMessageV2::HandshakeHello(hello) => {
                SecuritySessionV2::accept_hello(&responder_identity, hello).unwrap()
            }
            _ => panic!("initiator did not produce a handshake hello"),
        };

        let response = take_confirmed(&mut responder);
        initiator.accept_message(response).unwrap();

        let finish = take_confirmed(&mut initiator);
        responder.accept_message(finish).unwrap();

        let initiator_offer = take_confirmed(&mut initiator);
        let responder_offer = take_confirmed(&mut responder);

        responder.accept_message(initiator_offer).unwrap();
        initiator.accept_message(responder_offer).unwrap();

        let stage1 = take_confirmed(&mut initiator);
        responder.accept_message(stage1).unwrap();

        let stage2 = take_confirmed(&mut responder);
        initiator.accept_message(stage2).unwrap();

        let stage3_outbound = initiator.take_outbound().unwrap().unwrap();
        let (stage3_token, stage3) = stage3_outbound.into_parts();

        assert_eq!(initiator.state(), SecuritySessionStateV2::KeyConfirmation);

        responder.accept_message(stage3).unwrap();
        assert_eq!(responder.state(), SecuritySessionStateV2::Active);

        assert_eq!(initiator.state(), SecuritySessionStateV2::KeyConfirmation);
        initiator.confirm_outbound_submission(stage3_token).unwrap();
        assert_eq!(initiator.state(), SecuritySessionStateV2::Active);

        let encrypted = initiator
            .encrypt_application_message(7, b"facade test payload")
            .unwrap();
        let (message_type, plaintext) =
            responder.decrypt_application_message(&encrypted).unwrap();

        assert_eq!(message_type, 7);
        assert_eq!(plaintext, b"facade test payload");
    }

    #[test]
    fn failed_outbound_submission_permanently_fails_session() {
        let peer = identity();
        let local = identity();

        let mut session = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        let outbound = session.take_outbound().unwrap().unwrap();
        let (token, _message) = outbound.into_parts();

        session.fail_outbound_submission(token).unwrap();

        assert_eq!(session.state(), SecuritySessionStateV2::Failed);
        assert!(matches!(
            session.confirm_outbound_submission(OutboundSubmissionTokenV2 { id: 1 }),
            Err(SecuritySessionErrorV2::InvalidSubmissionToken)
        ));
        assert_eq!(session.state(), SecuritySessionStateV2::Failed);
    }

    #[test]
    fn invalid_submission_token_permanently_fails_session() {
        let peer = identity();
        let local = identity();

        let mut session = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        let outbound = session.take_outbound().unwrap().unwrap();
        let (_real_token, _message) = outbound.into_parts();

        let result = session.confirm_outbound_submission(
            OutboundSubmissionTokenV2 { id: 99 },
        );

        assert!(matches!(
            result,
            Err(SecuritySessionErrorV2::InvalidSubmissionToken)
        ));
        assert_eq!(session.state(), SecuritySessionStateV2::Failed);
    }

    fn fresh_hello_message() -> SecurityMessageV2 {
        let local = identity();
        let peer = identity();

        let mut session = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        session.take_outbound().unwrap().unwrap().into_parts().1
    }

    #[test]
    fn inbound_message_rejected_while_submission_is_pending() {
        let local = identity();
        let peer = identity();

        let mut session = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        let result = session.accept_message(fresh_hello_message());

        assert!(matches!(
            result,
            Err(SecuritySessionErrorV2::OutboundSubmissionNotReady)
        ));
        assert_eq!(session.state(), SecuritySessionStateV2::Failed);
    }

    #[test]
    fn inbound_message_rejected_while_multiple_outbound_messages_are_queued() {
        let initiator_identity = identity();
        let responder_identity = identity();

        let mut initiator = SecuritySessionV2::start_initiator(
            &initiator_identity,
            responder_identity.statement().clone(),
        )
        .unwrap();

        let hello = take_confirmed(&mut initiator);
        let mut responder = match hello {
            SecurityMessageV2::HandshakeHello(hello) => {
                SecuritySessionV2::accept_hello(&responder_identity, hello).unwrap()
            }
            _ => panic!("expected handshake hello"),
        };

        let response = take_confirmed(&mut responder);
        initiator.accept_message(response).unwrap();

        // Processing the response queues Finish followed by SessionOffer.
        let result = initiator.accept_message(fresh_hello_message());

        assert!(matches!(
            result,
            Err(SecuritySessionErrorV2::OutboundSubmissionNotReady)
        ));
        assert_eq!(initiator.state(), SecuritySessionStateV2::Failed);
    }

    #[test]
    fn duplicate_handshake_response_permanently_fails_session() {
        let initiator_identity = identity();
        let responder_identity = identity();

        let mut initiator = SecuritySessionV2::start_initiator(
            &initiator_identity,
            responder_identity.statement().clone(),
        )
        .unwrap();

        let hello = take_confirmed(&mut initiator);
        let mut responder = match hello {
            SecurityMessageV2::HandshakeHello(hello) => {
                SecuritySessionV2::accept_hello(&responder_identity, hello).unwrap()
            }
            _ => panic!("expected handshake hello"),
        };

        let response = take_confirmed(&mut responder);
        initiator.accept_message(response).unwrap();

        // A second responder session produces another response message.
        // It is not valid in the initiator's current state.
        let second_hello = match fresh_hello_message() {
            SecurityMessageV2::HandshakeHello(hello) => hello,
            _ => panic!("expected handshake hello"),
        };
        let mut second_responder =
            SecuritySessionV2::accept_hello(&responder_identity, second_hello).unwrap();
        let second_response = take_confirmed(&mut second_responder);

        // Submit both queued messages before attempting the out-of-order response.
        let _finish = take_confirmed(&mut initiator);
        let _offer = take_confirmed(&mut initiator);

        let result = initiator.accept_message(second_response);

        assert!(matches!(
            result,
            Err(SecuritySessionErrorV2::InvalidMessage)
        ));
        assert_eq!(initiator.state(), SecuritySessionStateV2::Failed);
    }

    #[test]
    fn application_encryption_is_rejected_before_activation() {
        let local = identity();
        let peer = identity();

        let mut session = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        let result = session.encrypt_application_message(1, b"early payload");

        assert!(matches!(
            result,
            Err(SecuritySessionErrorV2::SessionNotActive)
        ));

        // An early local API call does not destroy the handshake.
        assert_eq!(session.state(), SecuritySessionStateV2::Handshake);
    }

    #[test]
    fn failed_and_closed_sessions_cannot_be_reused() {
        let local = identity();
        let peer = identity();

        let mut failed = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        let first = failed.accept_message(fresh_hello_message());
        assert!(matches!(
            first,
            Err(SecuritySessionErrorV2::OutboundSubmissionNotReady)
        ));
        assert_eq!(failed.state(), SecuritySessionStateV2::Failed);

        let reuse_failed = failed.accept_message(fresh_hello_message());
        assert!(matches!(
            reuse_failed,
            Err(SecuritySessionErrorV2::InvalidState)
        ));
        assert_eq!(failed.state(), SecuritySessionStateV2::Failed);

        let mut closed = SecuritySessionV2::start_initiator(
            &local,
            peer.statement().clone(),
        )
        .unwrap();

        closed.close();
        assert_eq!(closed.state(), SecuritySessionStateV2::Closed);

        let reuse_closed = closed.accept_message(fresh_hello_message());
        assert!(matches!(
            reuse_closed,
            Err(SecuritySessionErrorV2::InvalidState)
        ));
        assert_eq!(closed.state(), SecuritySessionStateV2::Failed);
    }

}
