//! Per-peer WireGuard state (sessions, handshake, cookies, timers, AllowedIPs).

use crate::{
    cookie::{CookieState, derive_cookie_key, derive_mac1_key},
    crypto::{Crypto, CryptoError, PublicKey, SecretKey},
    noise::PendingInitiation,
    routing::{AllowedIp, longest_match},
    session::Session,
    time::{Duration, Instant, Tai64n},
    timers::{PeerTimers, TimerAction},
};
use core::net::IpAddr;
use managed::ManagedSlice;
use zeroize::Zeroize;

/// Configuration needed to instantiate a [`Peer`].
pub struct PeerConfig<'a> {
    pub public_key: PublicKey,
    pub preshared_key: Option<SecretKey>,
    pub allowed_ips: ManagedSlice<'a, AllowedIp>,
    pub persistent_keepalive: Option<Duration>,
}

/// Complete protocol state for a single WireGuard peer.
pub struct Peer<'a, const REPLAY_WORDS: usize = 32> {
    pub public_key: PublicKey,
    pub(crate) preshared_key: SecretKey,
    pub(crate) static_dh: StaticDh,
    pub(crate) mac1_key: [u8; 32],
    pub(crate) cookie_key: [u8; 32],
    pub allowed_ips: ManagedSlice<'a, AllowedIp>,
    pub(crate) last_timestamp: Tai64n,
    pub(crate) pending: Option<PendingInitiation>,
    pub(crate) current: Option<Session<REPLAY_WORDS>>,
    pub(crate) previous: Option<Session<REPLAY_WORDS>>,
    pub(crate) next: Option<Session<REPLAY_WORDS>>,
    pub(crate) cookie: CookieState,
    pub(crate) timers: PeerTimers,
}

pub(crate) struct StaticDh(pub [u8; 32]);

impl Drop for StaticDh {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<'a, const REPLAY_WORDS: usize> Peer<'a, REPLAY_WORDS> {
    /// Creates a peer and precomputes static DH, MAC1 key, and cookie key.
    pub fn new<C: Crypto>(
        crypto: &mut C,
        local_private: &SecretKey,
        config: PeerConfig<'a>,
    ) -> Result<Self, CryptoError> {
        let static_dh = crypto.dh(local_private.as_bytes(), config.public_key.as_bytes())?;
        let mac1_key = derive_mac1_key(crypto, config.public_key.as_bytes());
        let cookie_key = derive_cookie_key(crypto, config.public_key.as_bytes());
        Ok(Self {
            public_key: config.public_key,
            preshared_key: config.preshared_key.unwrap_or(SecretKey::ZERO),
            static_dh: StaticDh(static_dh),
            mac1_key,
            cookie_key,
            allowed_ips: config.allowed_ips,
            last_timestamp: Tai64n::ZERO,
            pending: None,
            current: None,
            previous: None,
            next: None,
            cookie: CookieState::new(),
            timers: PeerTimers::new(config.persistent_keepalive),
        })
    }

    pub fn has_active_session(&self, now: Instant) -> bool {
        self.current.as_ref().is_some_and(|s| !s.is_expired(now))
    }

    pub(crate) fn longest_allowed_match(&self, ip: IpAddr) -> Option<u8> {
        longest_match(&self.allowed_ips, ip)
    }

    pub(crate) fn allows_source(&self, src: IpAddr) -> bool {
        self.longest_allowed_match(src).is_some()
    }

    pub(crate) fn owns_index(&self, idx: u32) -> bool {
        self.pending.as_ref().is_some_and(|p| p.local_index == idx)
            || self.current.as_ref().is_some_and(|s| s.local_index == idx)
            || self.previous.as_ref().is_some_and(|s| s.local_index == idx)
            || self.next.as_ref().is_some_and(|s| s.local_index == idx)
    }

    /// Promotes a newly negotiated initiator session directly to `current`.
    pub(crate) fn install_initiator_session(&mut self, session: Session<REPLAY_WORDS>) {
        self.previous = self.current.take();
        self.current = Some(session);
        self.next = None;
        self.pending = None;
        self.timers.on_handshake_complete();
    }

    /// Installs a responder session into `next` pending key confirmation.
    pub(crate) fn install_responder_session(&mut self, session: Session<REPLAY_WORDS>) {
        self.next = Some(session);
    }

    /// Promotes `next` to `current` upon receiving the first authenticated packet on `next`.
    pub(crate) fn confirm_next_session(&mut self) {
        if let Some(next) = self.next.take() {
            self.previous = self.current.take();
            self.current = Some(next);
            self.timers.on_handshake_complete();
        }
    }

    /// Zeroes all session keys and pending handshake state.
    pub fn zero_keys(&mut self) {
        self.current = None;
        self.previous = None;
        self.next = None;
        self.pending = None;
    }

    pub(crate) fn poll_timers(&mut self, now: Instant) -> Option<TimerAction> {
        let (created, is_init, nonce) = match &self.current {
            Some(s) => (Some(s.created_at), s.is_initiator, s.send_nonce),
            None => (None, false, 0),
        };
        let has_any = self.current.is_some() || self.previous.is_some() || self.next.is_some();
        let action = self
            .timers
            .poll(now, created, is_init, nonce, has_any);
        if action == Some(TimerAction::ZeroKeys) {
            self.zero_keys();
        }
        action
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let (created, is_init) = match &self.current {
            Some(s) => (Some(s.created_at), s.is_initiator),
            None => (None, false),
        };
        self.timers.next_deadline(created, is_init)
    }
}
