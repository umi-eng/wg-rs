//! WireGuard protocol timing constants and per-peer timer state machine.

use crate::time::Duration;
use crate::time::Instant;

/// Rekey after this many sent transport messages.
pub const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
/// Reject transport packets at or above this counter.
pub const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
/// Initiator rekeys after this session age.
pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
/// Sessions expire after this age.
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
/// Give up on handshake attempts after this duration.
pub const REKEY_ATTEMPT_TIME: Duration = Duration::from_secs(90);
/// Retransmit an unanswered handshake after this delay.
pub const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// Passive keepalive delay after receiving data.
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Lifetime of a received cookie.
pub const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
/// Maximum age of the cookie secret before rotation.
pub const COOKIE_SECRET_MAX_AGE: Duration = Duration::from_secs(120);

/// Action requested by [`PeerTimers::poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerAction {
    /// Send a handshake initiation.
    SendHandshakeInitiation,
    /// Send an encrypted keepalive.
    SendKeepalive,
    /// Zero all session keys.
    ZeroKeys,
}

/// Tracks WireGuard session timers without OS or async runtime coupling.
#[derive(Debug, Clone, Default)]
pub struct PeerTimers {
    /// Time of the last authenticated packet sent.
    pub last_sent_data: Option<Instant>,
    /// Time of the last authenticated packet received.
    pub last_received_data: Option<Instant>,
    /// Time the last handshake initiation was sent.
    pub last_handshake_sent: Option<Instant>,
    /// Start of the current handshake attempt window.
    pub handshake_attempts_started: Option<Instant>,
    /// Whether a passive keepalive is owed.
    pub need_passive_keepalive: bool,
    /// Deadline for the passive keepalive.
    pub passive_keepalive_deadline: Option<Instant>,
    /// Configured persistent keepalive interval.
    pub persistent_keepalive: Option<Duration>,
    /// Whether a rekey has been requested.
    pub rekey_requested: bool,
}

impl PeerTimers {
    /// Creates timer state with the given persistent keepalive interval.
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

    /// Clears all runtime timer state, preserving the configured keepalive interval.
    pub fn reset(&mut self) {
        *self = Self::new(self.persistent_keepalive);
    }

    /// Records that a handshake initiation was sent.
    pub fn on_handshake_initiated(&mut self, now: Instant) {
        self.last_handshake_sent = Some(now);
        if self.handshake_attempts_started.is_none() {
            self.handshake_attempts_started = Some(now);
        }
        self.rekey_requested = false;
    }

    /// Clears handshake retransmission state after a session is installed.
    pub fn on_handshake_complete(&mut self) {
        self.last_handshake_sent = None;
        self.handshake_attempts_started = None;
        self.rekey_requested = false;
    }

    /// Records an authenticated packet sent to the peer.
    ///
    /// Keepalives count too: if no authenticated reply arrives within
    /// `KEEPALIVE_TIMEOUT + REKEY_TIMEOUT`, dead-peer detection fires.
    pub fn on_data_sent(&mut self, now: Instant, is_keepalive: bool) {
        self.last_sent_data = Some(now);
        self.need_passive_keepalive = false;
        self.passive_keepalive_deadline = None;
        if !is_keepalive {
            // If no reply arrives within KEEPALIVE_TIMEOUT + REKEY_TIMEOUT, dead-peer detection fires.
        }
    }

    /// Records an authenticated packet received from the peer.
    pub fn on_data_received(&mut self, now: Instant, is_keepalive: bool) {
        self.last_received_data = Some(now);
        if !is_keepalive && !self.need_passive_keepalive {
            self.need_passive_keepalive = true;
            self.passive_keepalive_deadline = Some(now.saturating_add(KEEPALIVE_TIMEOUT));
        }
    }

    /// Requests a rekey on the next poll.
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
    ///
    /// Actions that are already due are reported as `Instant(0)`.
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
        let due_now = Instant(0);

        if let Some(started) = self.handshake_attempts_started {
            consider(started.saturating_add(REKEY_ATTEMPT_TIME));
        }
        if let Some(last_hs) = self.last_handshake_sent {
            consider(last_hs.saturating_add(REKEY_TIMEOUT));
        } else if self.rekey_requested {
            consider(due_now);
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
            } else if self.persistent_keepalive.is_some_and(|interval| interval.0 > 0) {
                consider(due_now);
            }
        } else if self.persistent_keepalive.is_some_and(|interval| interval.0 > 0)
            && self.last_handshake_sent.is_none()
        {
            consider(due_now);
        }
        earliest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PERSISTENT: Duration = Duration::from_secs(25);
    /// Dead-peer window: no authenticated reply within this time means the peer is gone.
    const DEAD_PEER: Duration = Duration(KEEPALIVE_TIMEOUT.0 + REKEY_TIMEOUT.0);

    fn t(secs: u64) -> Instant {
        Instant::from_secs(secs)
    }

    fn after(base: Instant, dur: Duration) -> Instant {
        base.saturating_add(dur)
    }

    #[test]
    fn handshake_attempt_start_survives_retransmits() {
        let mut timers = PeerTimers::new(None);
        assert_eq!(timers.last_handshake_sent, None);

        timers.on_handshake_initiated(t(0));
        assert_eq!(timers.last_handshake_sent, Some(t(0)));
        assert_eq!(timers.handshake_attempts_started, Some(t(0)));

        // Retransmitting moves the per-packet timestamp but not the attempt window.
        timers.on_handshake_initiated(t(5));
        assert_eq!(timers.last_handshake_sent, Some(t(5)));
        assert_eq!(timers.handshake_attempts_started, Some(t(0)));

        timers.request_rekey();
        assert!(timers.rekey_requested);
        timers.on_handshake_complete();
        assert_eq!(timers.last_handshake_sent, None);
        assert_eq!(timers.handshake_attempts_started, None);
        assert!(!timers.rekey_requested);
    }

    #[test]
    fn zeroes_keys_when_handshake_attempts_run_out() {
        let mut timers = PeerTimers::new(None);
        timers.on_handshake_initiated(t(0));

        assert_eq!(
            timers.poll(after(t(0), Duration(REKEY_ATTEMPT_TIME.0 - 1)), None, false, 0, false),
            Some(TimerAction::SendHandshakeInitiation),
            "handshake is retransmitted while the attempt window is open"
        );
        assert_eq!(
            timers.poll(after(t(0), REKEY_ATTEMPT_TIME), None, false, 0, false),
            Some(TimerAction::ZeroKeys)
        );
        assert_eq!(timers.handshake_attempts_started, None);
        assert_eq!(timers.last_handshake_sent, None);
        assert_eq!(
            timers.poll(after(t(0), Duration(REKEY_ATTEMPT_TIME.0 * 2)), None, false, 0, false),
            None
        );
    }

    #[test]
    fn zeroes_keys_when_newest_session_has_expired_long_ago() {
        let mut timers = PeerTimers::new(None);
        let created = t(10);
        let keep_window = Duration(REJECT_AFTER_TIME.0 * 3);

        assert_eq!(
            timers.poll(after(created, Duration(keep_window.0 - 1)), Some(created), false, 0, true),
            None
        );
        assert_eq!(
            timers.poll(after(created, keep_window), Some(created), false, 0, true),
            Some(TimerAction::ZeroKeys)
        );
    }

    #[test]
    fn retransmits_handshake_after_rekey_timeout() {
        let mut timers = PeerTimers::new(None);
        timers.on_handshake_initiated(t(0));

        assert_eq!(
            timers.poll(after(t(0), Duration(REKEY_TIMEOUT.0 - 1)), None, false, 0, false),
            None
        );
        assert_eq!(
            timers.poll(after(t(0), REKEY_TIMEOUT), None, false, 0, false),
            Some(TimerAction::SendHandshakeInitiation)
        );
    }

    #[test]
    fn requested_rekey_sends_a_handshake_immediately() {
        let mut timers = PeerTimers::new(None);
        timers.request_rekey();
        assert_eq!(
            timers.poll(t(1), None, false, 0, false),
            Some(TimerAction::SendHandshakeInitiation)
        );

        // Once a handshake is in flight the request is no longer "due".
        timers.on_handshake_initiated(t(1));
        assert_eq!(timers.poll(t(2), None, false, 0, false), None);
    }

    #[test]
    fn initiator_rekeys_by_time_and_any_side_by_message_count() {
        let created = t(0);
        let just_before = after(created, Duration(REKEY_AFTER_TIME.0 - 1));
        let rekey_at = after(created, REKEY_AFTER_TIME);

        let mut initiator = PeerTimers::new(None);
        assert_eq!(initiator.poll(just_before, Some(created), true, 0, true), None);
        assert_eq!(
            initiator.poll(rekey_at, Some(created), true, 0, true),
            Some(TimerAction::SendHandshakeInitiation)
        );

        // Responders must not start a time-based rekey of their own.
        let mut responder = PeerTimers::new(None);
        assert_eq!(responder.poll(rekey_at, Some(created), false, 0, true), None);
        assert_eq!(
            responder.poll(created, Some(created), false, REKEY_AFTER_MESSAGES, true),
            Some(TimerAction::SendHandshakeInitiation)
        );
    }

    #[test]
    fn rekey_is_suppressed_while_a_handshake_is_in_flight() {
        let mut timers = PeerTimers::new(None);
        let created = t(0);
        timers.on_handshake_initiated(after(created, Duration(REKEY_AFTER_TIME.0 - 1)));

        // The session is old enough to rekey, but the outstanding handshake wins.
        assert_eq!(
            timers.poll(
                after(created, Duration(REKEY_AFTER_TIME.0 + 1)),
                Some(created),
                true,
                0,
                true
            ),
            None
        );
    }

    #[test]
    fn detects_dead_peer_after_send_window() {
        let created = t(0);

        let mut timers = PeerTimers::new(None);
        timers.on_data_sent(t(100), false);
        assert_eq!(
            timers.poll(after(t(100), Duration(DEAD_PEER.0 - 1)), Some(created), false, 0, true),
            None
        );
        assert_eq!(
            timers.poll(after(t(100), DEAD_PEER), Some(created), false, 0, true),
            Some(TimerAction::SendHandshakeInitiation)
        );

        // Any authenticated traffic after the send clears dead-peer detection.
        let mut timers = PeerTimers::new(None);
        timers.on_data_sent(t(100), false);
        timers.on_data_received(t(101), true);
        assert_eq!(timers.poll(after(t(101), DEAD_PEER), Some(created), false, 0, true), None);
    }

    #[test]
    fn receiving_data_arms_a_passive_keepalive() {
        let created = t(0);
        let mut timers = PeerTimers::new(None);
        let deadline = after(t(100), KEEPALIVE_TIMEOUT);

        timers.on_data_received(t(100), false);
        assert!(timers.need_passive_keepalive);
        assert_eq!(timers.passive_keepalive_deadline, Some(deadline));

        assert_eq!(
            timers.poll(
                after(t(100), Duration(KEEPALIVE_TIMEOUT.0 - 1)),
                Some(created),
                false,
                0,
                true
            ),
            None
        );
        assert_eq!(
            timers.poll(deadline, Some(created), false, 0, true),
            Some(TimerAction::SendKeepalive)
        );
        assert!(!timers.need_passive_keepalive);
        assert_eq!(timers.passive_keepalive_deadline, None);

        // Sending anything cancels a pending passive keepalive.
        timers.on_data_received(t(120), false);
        timers.on_data_sent(t(121), true);
        assert!(!timers.need_passive_keepalive);
        assert_eq!(timers.passive_keepalive_deadline, None);

        // Keepalives themselves do not require a reply.
        timers.on_data_received(t(130), true);
        assert!(!timers.need_passive_keepalive);
    }

    #[test]
    fn persistent_keepalive_sends_after_the_interval() {
        let created = t(0);
        let mut timers = PeerTimers::new(Some(PERSISTENT));

        // Nothing has been sent yet, so the interval counts as elapsed.
        assert_eq!(
            timers.poll(created, Some(created), false, 0, true),
            Some(TimerAction::SendKeepalive)
        );

        timers.on_data_sent(t(10), true);
        timers.on_data_received(t(10), true);
        assert_eq!(
            timers.poll(after(t(10), Duration(PERSISTENT.0 - 1)), Some(created), false, 0, true),
            None
        );
        assert_eq!(
            timers.poll(after(t(10), PERSISTENT), Some(created), false, 0, true),
            Some(TimerAction::SendKeepalive)
        );

        // An interval of zero disables the keepalive.
        let mut disabled = PeerTimers::new(Some(Duration::ZERO));
        assert_eq!(disabled.poll(t(1), Some(created), false, 0, true), None);
    }

    #[test]
    fn persistent_keepalive_starts_a_handshake_without_a_session() {
        let mut timers = PeerTimers::new(Some(PERSISTENT));
        assert_eq!(
            timers.poll(t(0), None, false, 0, false),
            Some(TimerAction::SendHandshakeInitiation)
        );

        // While the handshake is in flight no further keepalive handshakes are due.
        timers.on_handshake_initiated(t(0));
        assert_eq!(timers.poll(t(0), None, false, 0, false), None);
    }

    #[test]
    fn reset_clears_runtime_state_and_keeps_the_keepalive_interval() {
        let mut timers = PeerTimers::new(Some(PERSISTENT));
        timers.on_handshake_initiated(t(0));
        timers.on_data_sent(t(1), false);
        timers.on_data_received(t(2), false);
        timers.request_rekey();

        timers.reset();

        assert_eq!(timers.persistent_keepalive, Some(PERSISTENT));
        assert_eq!(timers.last_sent_data, None);
        assert_eq!(timers.last_received_data, None);
        assert_eq!(timers.last_handshake_sent, None);
        assert_eq!(timers.handshake_attempts_started, None);
        assert!(!timers.need_passive_keepalive);
        assert_eq!(timers.passive_keepalive_deadline, None);
        assert!(!timers.rekey_requested);
    }

    #[test]
    fn next_deadline_tracks_the_earliest_timer() {
        let idle = PeerTimers::new(None);
        assert_eq!(idle.next_deadline(None, false), None);

        // Retransmit is sooner than the attempt window.
        let mut retransmit = PeerTimers::new(None);
        retransmit.on_handshake_initiated(t(0));
        assert_eq!(retransmit.next_deadline(None, false), Some(after(t(0), REKEY_TIMEOUT)));

        let mut attempt = PeerTimers::new(None);
        attempt.handshake_attempts_started = Some(t(0));
        assert_eq!(attempt.next_deadline(None, false), Some(after(t(0), REKEY_ATTEMPT_TIME)));

        // Session timers: initiators rekey early, responders only on expiry.
        let timers = PeerTimers::new(None);
        assert_eq!(timers.next_deadline(Some(t(10)), true), Some(after(t(10), REKEY_AFTER_TIME)));
        assert_eq!(
            timers.next_deadline(Some(t(10)), false),
            Some(after(t(10), Duration(REJECT_AFTER_TIME.0 * 3)))
        );

        // Dead-peer detection.
        let mut dead_peer = PeerTimers::new(None);
        dead_peer.on_data_sent(t(20), false);
        assert_eq!(dead_peer.next_deadline(Some(t(10)), false), Some(after(t(20), DEAD_PEER)));

        // Persistent keepalive.
        let mut keepalive = PeerTimers::new(Some(PERSISTENT));
        keepalive.on_data_sent(t(20), false);
        keepalive.on_data_received(t(20), true);
        assert_eq!(keepalive.next_deadline(Some(t(10)), false), Some(after(t(20), PERSISTENT)));

        // Passive keepalive.
        let mut passive = PeerTimers::new(None);
        passive.on_data_received(t(20), false);
        assert_eq!(
            passive.next_deadline(Some(t(10)), false),
            Some(after(t(20), KEEPALIVE_TIMEOUT))
        );

        // A requested rekey is due immediately.
        let mut rekey = PeerTimers::new(None);
        rekey.request_rekey();
        assert_eq!(rekey.next_deadline(None, false), Some(Instant(0)));

        // Persistent keepalive is due immediately until something is sent.
        let unsent = PeerTimers::new(Some(PERSISTENT));
        assert_eq!(unsent.next_deadline(Some(t(10)), false), Some(Instant(0)));
        assert_eq!(unsent.next_deadline(None, false), Some(Instant(0)));

        // A handshake in flight suppresses the no-session keepalive deadline.
        let mut handshaking = PeerTimers::new(Some(PERSISTENT));
        handshaking.on_handshake_initiated(t(10));
        assert_eq!(handshaking.next_deadline(None, false), Some(after(t(10), REKEY_TIMEOUT)));
    }
}
