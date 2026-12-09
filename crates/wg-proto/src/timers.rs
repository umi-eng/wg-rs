//! WireGuard protocol timing constants and per-peer timer state machine.

use crate::time::{Duration, Instant};

pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13) - 1;
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
pub const COOKIE_SECRET_MAX_AGE: Duration = Duration::from_secs(120);

/// Action requested by [`PeerTimers::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerAction {
    SendHandshakeInitiation,
    SendKeepalive,
    ZeroKeys,
}

/// Tracks WireGuard session timers without OS or async runtime coupling.
#[derive(Debug, Clone, Default)]
pub struct PeerTimers {
    pub last_sent_data: Option<Instant>,
    pub last_received_data: Option<Instant>,
    pub last_handshake_sent: Option<Instant>,
    pub handshake_attempts_started: Option<Instant>,
    pub need_passive_keepalive: bool,
    pub passive_keepalive_deadline: Option<Instant>,
    pub persistent_keepalive: Option<Duration>,
    pub rekey_requested: bool,
}

impl PeerTimers {
    pub const fn new(persistent_keepalive: Option<Duration>) -> Self {
        Self {
            last_sent_data: None,
            last_received_data: None,
            last_handshake_sent: None,
            handshake_attempts_started: None,
            need_passive_keepalive: false,
            passive_keepalive_deadline: None,
            persistent_keepalive,
            rekey_requested: false,
        }
    }

    pub fn on_handshake_initiated(&mut self, now: Instant) {
        self.last_handshake_sent = Some(now);
        if self.handshake_attempts_started.is_none() {
            self.handshake_attempts_started = Some(now);
        }
        self.rekey_requested = false;
    }

    pub fn on_handshake_complete(&mut self) {
        self.last_handshake_sent = None;
        self.handshake_attempts_started = None;
        self.rekey_requested = false;
    }

    pub fn on_data_sent(&mut self, now: Instant, is_keepalive: bool) {
        self.last_sent_data = Some(now);
        self.need_passive_keepalive = false;
        self.passive_keepalive_deadline = None;
        if !is_keepalive {
            // If no reply arrives within KEEPALIVE_TIMEOUT + REKEY_TIMEOUT, dead-peer detection fires.
        }
    }

    pub fn on_data_received(&mut self, now: Instant, is_keepalive: bool) {
        self.last_received_data = Some(now);
        if !is_keepalive && !self.need_passive_keepalive {
            self.need_passive_keepalive = true;
            self.passive_keepalive_deadline = Some(now.saturating_add(KEEPALIVE_TIMEOUT));
        }
    }

    pub fn request_rekey(&mut self) {
        self.rekey_requested = true;
    }

    /// Evaluates timers for a peer and returns the next action due at `now`, if any.
    pub fn poll(
        &mut self,
        now: Instant,
        current_session_created: Option<Instant>,
        current_session_is_initiator: bool,
        current_send_nonce: u64,
        has_any_session: bool,
    ) -> Option<TimerAction> {
        // 1. Zero all keys if the newest session has expired past 3 * REJECT_AFTER_TIME
        //    or handshake attempts have failed for REKEY_ATTEMPT_TIME.
        if let Some(started) = self.handshake_attempts_started
            && now.saturating_duration_since(started) >= REKEY_ATTEMPT_TIME
        {
            self.handshake_attempts_started = None;
            self.last_handshake_sent = None;
            self.rekey_requested = false;
            return Some(TimerAction::ZeroKeys);
        }

        if has_any_session
            && let Some(created) = current_session_created
            && now.saturating_duration_since(created) >= Duration(REJECT_AFTER_TIME.0 * 3)
        {
            return Some(TimerAction::ZeroKeys);
        }

        // 2. Retransmit an in-flight handshake after REKEY_TIMEOUT.
        if let Some(last_hs) = self.last_handshake_sent {
            if now.saturating_duration_since(last_hs) >= REKEY_TIMEOUT {
                return Some(TimerAction::SendHandshakeInitiation);
            }
        } else if self.rekey_requested {
            return Some(TimerAction::SendHandshakeInitiation);
        }

        // 3. Initiator rekeys after REKEY_AFTER_TIME or REKEY_AFTER_MESSAGES.
        if let Some(created) = current_session_created {
            let age = now.saturating_duration_since(created);
            let time_rekey = current_session_is_initiator && age >= REKEY_AFTER_TIME;
            let msg_rekey = current_send_nonce >= REKEY_AFTER_MESSAGES;
            if (time_rekey || msg_rekey) && self.last_handshake_sent.is_none() {
                return Some(TimerAction::SendHandshakeInitiation);
            }

            // Dead-peer detection: sent data, no response for KEEPALIVE_TIMEOUT + REKEY_TIMEOUT.
            if let Some(sent) = self.last_sent_data {
                let dead_timeout = Duration(KEEPALIVE_TIMEOUT.0 + REKEY_TIMEOUT.0);
                let heard_since_send = self.last_received_data.is_some_and(|r| r >= sent);
                if !heard_since_send
                    && now.saturating_duration_since(sent) >= dead_timeout
                    && self.last_handshake_sent.is_none()
                {
                    return Some(TimerAction::SendHandshakeInitiation);
                }
            }

            // 4. Passive keepalive: received authenticated data and sent nothing for KEEPALIVE_TIMEOUT.
            if self.need_passive_keepalive
                && self.passive_keepalive_deadline.is_some_and(|d| now >= d)
            {
                self.need_passive_keepalive = false;
                self.passive_keepalive_deadline = None;
                return Some(TimerAction::SendKeepalive);
            }

            // 5. Persistent keepalive.
            if let Some(interval) = self.persistent_keepalive
                && interval.0 > 0
            {
                let elapsed = self
                    .last_sent_data
                    .map(|t| now.saturating_duration_since(t))
                    .unwrap_or(interval);
                if elapsed >= interval {
                    return Some(TimerAction::SendKeepalive);
                }
            }
        } else if let Some(interval) = self.persistent_keepalive
            && interval.0 > 0
            && self.last_handshake_sent.is_none()
        {
            return Some(TimerAction::SendHandshakeInitiation);
        }

        None
    }

    /// Returns the earliest timestamp at which [`Self::poll`] may produce an action.
    pub fn next_deadline(
        &self,
        current_session_created: Option<Instant>,
        current_session_is_initiator: bool,
    ) -> Option<Instant> {
        let mut earliest: Option<Instant> = None;
        let mut consider = |t: Instant| {
            earliest = Some(match earliest {
                Some(cur) if cur < t => cur,
                _ => t,
            });
        };

        if let Some(started) = self.handshake_attempts_started {
            consider(started.saturating_add(REKEY_ATTEMPT_TIME));
        }
        if let Some(last_hs) = self.last_handshake_sent {
            consider(last_hs.saturating_add(REKEY_TIMEOUT));
        }
        if let Some(created) = current_session_created {
            consider(created.saturating_add(Duration(REJECT_AFTER_TIME.0 * 3)));
            if current_session_is_initiator {
                consider(created.saturating_add(REKEY_AFTER_TIME));
            }
            if let Some(d) = self.passive_keepalive_deadline {
                consider(d);
            }
            if let Some(sent) = self.last_sent_data {
                let heard = self.last_received_data.is_some_and(|r| r >= sent);
                if !heard {
                    consider(sent.saturating_add(Duration(KEEPALIVE_TIMEOUT.0 + REKEY_TIMEOUT.0)));
                }
                if let Some(interval) = self.persistent_keepalive
                    && interval.0 > 0
                {
                    consider(sent.saturating_add(interval));
                }
            }
        }
        earliest
    }
}
