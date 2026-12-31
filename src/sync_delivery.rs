//! Bounded synchronization delivery lifecycle and retry scheduling.

use crate::sync::OperationId;

pub const DEFAULT_MAX_ATTEMPTS: u32 = 12;
pub const DEFAULT_INITIAL_RETRY_MS: u64 = 1_000;
pub const DEFAULT_MAX_RETRY_MS: u64 = 15 * 60 * 1_000;
pub const DEFAULT_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryState {
    Created,
    Queued,
    Transmitted,
    Received,
    Accepted,
    Rejected,
    Completed,
    Failed,
    Expired,
    Cancelled,
}

impl DeliveryState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected | Self::Completed | Self::Failed | Self::Expired | Self::Cancelled
        )
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use DeliveryState::*;

        matches!(
            (self, next),
            (Created, Queued)
                | (Created, Cancelled)
                | (Queued, Transmitted)
                | (Queued, Received)
                | (Queued, Expired)
                | (Queued, Cancelled)
                | (Transmitted, Queued)
                | (Transmitted, Received)
                | (Transmitted, Expired)
                | (Transmitted, Failed)
                | (Transmitted, Cancelled)
                | (Received, Accepted)
                | (Received, Rejected)
                | (Received, Expired)
                | (Received, Cancelled)
                | (Accepted, Completed)
                | (Accepted, Failed)
                | (Accepted, Cancelled)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub max_age_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryError {
    InvalidPolicy,
    AttemptsExhausted,
    Expired,
    TimeOverflow,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            initial_delay_ms: DEFAULT_INITIAL_RETRY_MS,
            max_delay_ms: DEFAULT_MAX_RETRY_MS,
            max_age_ms: DEFAULT_MAX_AGE_MS,
        }
    }
}

impl RetryPolicy {
    pub fn validate(self) -> Result<(), RetryError> {
        if self.max_attempts == 0
            || self.initial_delay_ms == 0
            || self.max_delay_ms < self.initial_delay_ms
            || self.max_age_ms == 0
        {
            return Err(RetryError::InvalidPolicy);
        }

        Ok(())
    }

    /// Returns the next retry timestamp using capped exponential backoff.
    ///
    /// `attempt` is the number of transmissions already attempted.
    /// The caller supplies timestamps so scheduling is deterministic and testable.
    pub fn next_attempt_at(
        self,
        created_at_ms: u64,
        now_ms: u64,
        attempt: u32,
    ) -> Result<u64, RetryError> {
        self.validate()?;

        if now_ms < created_at_ms {
            return Err(RetryError::TimeOverflow);
        }

        let expires_at = created_at_ms
            .checked_add(self.max_age_ms)
            .ok_or(RetryError::TimeOverflow)?;

        if now_ms >= expires_at {
            return Err(RetryError::Expired);
        }

        if attempt >= self.max_attempts {
            return Err(RetryError::AttemptsExhausted);
        }

        let shift = attempt.saturating_sub(1).min(63);
        let multiplier = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let delay = self
            .initial_delay_ms
            .saturating_mul(multiplier)
            .min(self.max_delay_ms);

        let next = now_ms.checked_add(delay).ok_or(RetryError::TimeOverflow)?;

        if next >= expires_at {
            return Err(RetryError::Expired);
        }

        Ok(next)
    }

    pub fn expires_at(self, created_at_ms: u64) -> Result<u64, RetryError> {
        self.validate()?;
        created_at_ms
            .checked_add(self.max_age_ms)
            .ok_or(RetryError::TimeOverflow)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub peer_node_id: Option<[u8; 32]>,
    pub operation_id: OperationId,
    pub state: DeliveryState,
    pub created_at_ms: u64,
    pub attempts: u32,
    pub next_attempt_at_ms: Option<u64>,
}

impl DeliveryRecord {
    pub fn new(operation_id: OperationId, created_at_ms: u64) -> Self {
        Self {
            peer_node_id: None,
            operation_id,
            state: DeliveryState::Created,
            created_at_ms,
            attempts: 0,
            next_attempt_at_ms: None,
        }
    }

    pub fn transition(&mut self, next: DeliveryState) -> Result<(), DeliveryError> {
        if !self.state.can_transition_to(next) {
            return Err(DeliveryError::InvalidTransition);
        }

        self.state = next;
        self.next_attempt_at_ms = None;
        Ok(())
    }

    pub fn schedule_retry(
        &mut self,
        policy: RetryPolicy,
        now_ms: u64,
    ) -> Result<u64, DeliveryError> {
        if !matches!(self.state, DeliveryState::Transmitted) {
            return Err(DeliveryError::RetryNotAllowed);
        }

        let next = policy
            .next_attempt_at(self.created_at_ms, now_ms, self.attempts)
            .map_err(DeliveryError::Retry)?;

        self.state = DeliveryState::Queued;
        self.next_attempt_at_ms = Some(next);
        Ok(next)
    }

    pub fn record_transmission(&mut self) -> Result<(), DeliveryError> {
        if self.state != DeliveryState::Queued {
            return Err(DeliveryError::InvalidTransition);
        }

        self.attempts = self
            .attempts
            .checked_add(1)
            .ok_or(DeliveryError::AttemptsExhausted)?;

        self.state = DeliveryState::Transmitted;
        self.next_attempt_at_ms = None;
        Ok(())
    }

    pub fn expire_if_due(
        &mut self,
        policy: RetryPolicy,
        now_ms: u64,
    ) -> Result<bool, DeliveryError> {
        if self.state.is_terminal() {
            return Ok(false);
        }

        let expires_at = policy
            .expires_at(self.created_at_ms)
            .map_err(DeliveryError::Retry)?;

        if now_ms >= expires_at {
            self.state = DeliveryState::Expired;
            self.next_attempt_at_ms = None;
            return Ok(true);
        }

        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryError {
    InvalidTransition,
    RetryNotAllowed,
    AttemptsExhausted,
    Retry(RetryError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_delivery_lifecycle() {
        let mut record = DeliveryRecord::new([1; 16], 100);

        assert_eq!(record.state, DeliveryState::Created);
        record.transition(DeliveryState::Queued).unwrap();
        record.record_transmission().unwrap();
        record.transition(DeliveryState::Received).unwrap();
        record.transition(DeliveryState::Accepted).unwrap();
        record.transition(DeliveryState::Completed).unwrap();

        assert!(record.state.is_terminal());
        assert_eq!(
            record.transition(DeliveryState::Queued),
            Err(DeliveryError::InvalidTransition)
        );
    }

    #[test]
    fn queued_retry_can_recover_confirmed_peer_receipt() {
        let mut record = DeliveryRecord::new([3; 16], 100);
        record.transition(DeliveryState::Queued).unwrap();
        record.record_transmission().unwrap();
        record.transition(DeliveryState::Queued).unwrap();
        record.transition(DeliveryState::Received).unwrap();
        record.transition(DeliveryState::Accepted).unwrap();
        record.transition(DeliveryState::Completed).unwrap();
        assert_eq!(record.state, DeliveryState::Completed);
    }

    #[test]
    fn transport_receipt_is_not_application_acceptance() {
        let mut record = DeliveryRecord::new([2; 16], 100);
        record.transition(DeliveryState::Queued).unwrap();
        record.record_transmission().unwrap();
        record.transition(DeliveryState::Received).unwrap();

        assert_eq!(record.state, DeliveryState::Received);
        assert!(!record.state.is_terminal());
        assert!(!record.state.can_transition_to(DeliveryState::Completed));
    }

    #[test]
    fn retry_backoff_is_exponential_and_capped() {
        let policy = RetryPolicy {
            max_attempts: 5,
            initial_delay_ms: 1_000,
            max_delay_ms: 4_000,
            max_age_ms: 100_000,
        };

        assert_eq!(policy.next_attempt_at(0, 10_000, 1), Ok(11_000));
        assert_eq!(policy.next_attempt_at(0, 10_000, 2), Ok(12_000));
        assert_eq!(policy.next_attempt_at(0, 10_000, 3), Ok(14_000));
        assert_eq!(policy.next_attempt_at(0, 10_000, 4), Ok(14_000));
    }

    #[test]
    fn retry_attempt_limit_is_enforced() {
        let policy = RetryPolicy::default();

        assert_eq!(
            policy.next_attempt_at(0, 1_000, DEFAULT_MAX_ATTEMPTS),
            Err(RetryError::AttemptsExhausted)
        );
    }

    #[test]
    fn retry_expiry_is_enforced() {
        let policy = RetryPolicy {
            max_attempts: 5,
            initial_delay_ms: 1_000,
            max_delay_ms: 4_000,
            max_age_ms: 5_000,
        };

        assert_eq!(
            policy.next_attempt_at(0, 5_000, 1),
            Err(RetryError::Expired)
        );
    }

    #[test]
    fn transmission_count_increments_only_on_transmission() {
        let mut record = DeliveryRecord::new([3; 16], 0);
        record.transition(DeliveryState::Queued).unwrap();

        assert_eq!(record.attempts, 0);
        record.record_transmission().unwrap();
        assert_eq!(record.attempts, 1);
    }

    #[test]
    fn expiry_transitions_nonterminal_delivery() {
        let mut record = DeliveryRecord::new([4; 16], 0);
        let policy = RetryPolicy {
            max_attempts: 3,
            initial_delay_ms: 100,
            max_delay_ms: 1_000,
            max_age_ms: 500,
        };

        assert_eq!(record.expire_if_due(policy, 500), Ok(true));
        assert_eq!(record.state, DeliveryState::Expired);
        assert_eq!(record.expire_if_due(policy, 600), Ok(false));
    }
}
