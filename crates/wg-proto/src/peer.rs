//! Per-peer WireGuard state (sessions, handshake, cookies, timers, AllowedIPs).

use crate::cookie::CookieState;
use crate::cookie::derive_cookie_key;
use crate::cookie::derive_mac1_key;
use crate::crypto::Crypto;
use crate::crypto::CryptoError;
use crate::crypto::PublicKey;
use crate::crypto::SecretKey;
use crate::noise::PendingInitiation;
use crate::routing::AllowedIp;
use crate::routing::longest_match;
use crate::session::Session;
use crate::time::Duration;
use crate::time::Instant;
use crate::time::Tai64n;
use crate::timers::PeerTimers;
use crate::timers::REJECT_AFTER_TIME;
use crate::timers::TimerAction;
use core::net::IpAddr;
use managed::ManagedSlice;
use zeroize::Zeroize;

/// Configuration needed to instantiate a [`Peer`].
pub struct PeerConfig<'a> {
    /// Remote peer's static public key.
    pub public_key: PublicKey,
    /// Optional preshared key mixed into the handshake.
    pub preshared_key: Option<SecretKey>,
    /// CIDR prefixes routed to this peer.
    pub allowed_ips: ManagedSlice<'a, AllowedIp>,
    /// Optional persistent keepalive interval.
    pub persistent_keepalive: Option<Duration>,
}

/// Complete protocol state for a single WireGuard peer.
pub struct Peer<'a, const REPLAY_WORDS: usize = 128> {
    /// Remote peer's static public key.
    pub(crate) public_key: PublicKey,
    pub(crate) preshared_key: SecretKey,
    pub(crate) static_dh: StaticDh,
    pub(crate) mac1_key: [u8; 32],
    pub(crate) cookie_key: [u8; 32],
    /// CIDR prefixes routed to this peer.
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

    /// Returns the remote peer's static public key.
    pub fn public_key(&self) -> PublicKey {
        self.public_key
    }

    /// Returns `true` if `current` holds a session that has not expired at `now`.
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
    ///
    /// The previous `current` is retained as `previous` so packets still in
    /// flight on it can be received. An unconfirmed responder session in `next`
    /// is left in place: both sides may have initiated concurrently, and the
    /// peer is allowed to confirm it later.
    pub(crate) fn install_initiator_session(&mut self, session: Session<REPLAY_WORDS>) {
        self.previous = self.current.take();
        self.current = Some(session);
        self.pending = None;
        self.timers.on_handshake_complete();
    }

    /// Installs a responder session into `next` pending key confirmation.
    ///
    /// An existing unconfirmed session is demoted to `previous` rather than
    /// dropped, so a peer cannot churn initiations to make it unreachable.
    pub(crate) fn install_responder_session(&mut self, session: Session<REPLAY_WORDS>) {
        if let Some(old) = self.next.take() {
            self.previous = Some(old);
        }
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
        self.timers.reset();
    }

    pub(crate) fn poll_timers(&mut self, now: Instant) -> Option<TimerAction> {
        self.prune_expired_sessions(now);
        let (created, is_init, nonce) = match &self.current {
            Some(s) => (Some(s.created_at), s.is_initiator, s.send_nonce),
            None => (None, false, 0),
        };
        let has_any = self.current.is_some() || self.previous.is_some() || self.next.is_some();
        let action = self.timers.poll(now, created, is_init, nonce, has_any);
        if action == Some(TimerAction::ZeroKeys) {
            self.zero_keys();
        }
        action
    }

    fn prune_expired_sessions(&mut self, now: Instant) {
        if self.previous.as_ref().is_some_and(|s| s.is_expired(now)) {
            self.previous = None;
        }
        if self.next.as_ref().is_some_and(|s| s.is_expired(now)) {
            self.next = None;
        }
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let (created, is_init) = match &self.current {
            Some(s) => (Some(s.created_at), s.is_initiator),
            None => (None, false),
        };
        let mut deadline = self.timers.next_deadline(created, is_init);
        for session in [self.previous.as_ref(), self.next.as_ref()].into_iter().flatten() {
            let expiry = session.created_at.saturating_add(REJECT_AFTER_TIME);
            deadline = Some(deadline.map_or(expiry, |d| d.min(expiry)));
        }
        deadline
    }
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::cookie::derive_cookie_key;
    use crate::cookie::derive_mac1_key;
    use crate::crypto::SoftwareCrypto;
    use crate::timers::REJECT_AFTER_TIME;
    use crate::timers::REKEY_AFTER_TIME;
    use crate::timers::REKEY_ATTEMPT_TIME;
    use core::net::IpAddr;
    use core::net::Ipv4Addr;
    use core::net::Ipv6Addr;

    const LOCAL_PRIVATE: [u8; 32] = [0x01; 32];
    const REMOTE_PRIVATE: [u8; 32] = [0x02; 32];

    fn t(secs: u64) -> Instant {
        Instant::from_secs(secs)
    }

    fn new_peer<'a>(
        crypto: &mut SoftwareCrypto,
        allowed: &'a mut [AllowedIp],
        persistent_keepalive: Option<Duration>,
    ) -> Peer<'a, 4> {
        let local_private = SecretKey::from(LOCAL_PRIVATE);
        let remote_public = PublicKey(crypto.public_key(&REMOTE_PRIVATE));
        Peer::new(
            crypto,
            &local_private,
            PeerConfig {
                public_key: remote_public,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(allowed),
                persistent_keepalive,
            },
        )
        .unwrap()
    }

    fn session(
        local_index: u32,
        remote_index: u32,
        created_at: Instant,
        is_initiator: bool,
    ) -> Session<4> {
        Session::new(local_index, remote_index, [0x11; 32], [0x22; 32], created_at, is_initiator)
    }

    #[test]
    fn new_derives_static_secrets_and_defaults() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);
        let remote = peer.public_key();

        assert_eq!(peer.static_dh.0, crypto.dh(&LOCAL_PRIVATE, remote.as_bytes()).unwrap());
        assert_eq!(peer.mac1_key, derive_mac1_key(&mut crypto, remote.as_bytes()));
        assert_eq!(peer.cookie_key, derive_cookie_key(&mut crypto, remote.as_bytes()));
        assert_eq!(peer.preshared_key.as_bytes(), &[0u8; 32], "no PSK means zeros");
        assert_eq!(peer.last_timestamp, Tai64n::ZERO);
        assert_eq!(peer.allowed_ips.len(), 1);
        assert_eq!(
            peer.longest_allowed_match(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))),
            Some(0),
            "0.0.0.0/0 matches everything"
        );
        assert!(peer.allows_source(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
        assert!(!peer.allows_source(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        assert!(peer.pending.is_none());
        assert!(peer.current.is_none());
        assert!(!peer.has_active_session(t(0)));
        assert!(!peer.owns_index(7));
        assert_eq!(peer.poll_timers(t(0)), None);
        assert_eq!(peer.next_deadline(), None);
    }

    #[test]
    fn session_slots_rotate_on_install_and_confirm() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.install_initiator_session(session(10, 20, t(0), true));
        assert_eq!(peer.current.as_ref().unwrap().local_index, 10);
        assert!(peer.owns_index(10));
        assert!(peer.pending.is_none());

        // A responder session waits in `next` until key confirmation arrives.
        peer.install_responder_session(session(30, 40, t(0), false));
        assert_eq!(peer.next.as_ref().unwrap().local_index, 30);
        assert!(peer.owns_index(30));
        assert_eq!(peer.current.as_ref().unwrap().local_index, 10);

        // A newer initiation demotes the unconfirmed session instead of dropping it.
        peer.install_responder_session(session(35, 45, t(0), false));
        assert_eq!(peer.next.as_ref().unwrap().local_index, 35);
        assert_eq!(peer.previous.as_ref().unwrap().local_index, 30);
        assert!(peer.owns_index(30));

        peer.confirm_next_session();
        assert_eq!(peer.current.as_ref().unwrap().local_index, 35);
        assert_eq!(peer.previous.as_ref().unwrap().local_index, 10);
        assert!(peer.next.is_none());

        // A new initiator session keeps `current` as `previous` and leaves an
        // unconfirmed responder session in `next`.
        peer.install_responder_session(session(40, 50, t(0), false));
        peer.install_initiator_session(session(60, 70, t(0), true));
        assert_eq!(peer.current.as_ref().unwrap().local_index, 60);
        assert_eq!(peer.previous.as_ref().unwrap().local_index, 35);
        assert_eq!(peer.next.as_ref().unwrap().local_index, 40);

        peer.zero_keys();
        assert!(peer.current.is_none());
        assert!(peer.previous.is_none());
        assert!(peer.next.is_none());
        assert!(!peer.owns_index(60));
    }

    #[test]
    fn active_session_expires_at_reject_after_time() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.install_initiator_session(session(1, 2, t(100), true));
        assert!(peer.has_active_session(t(100)));
        assert!(peer.has_active_session(t(100).saturating_add(Duration(REJECT_AFTER_TIME.0 - 1))));
        assert!(!peer.has_active_session(t(100).saturating_add(REJECT_AFTER_TIME)));
    }

    #[test]
    fn timers_report_the_current_session_age() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.install_initiator_session(session(1, 2, t(100), true));
        assert_eq!(peer.next_deadline(), Some(t(100).saturating_add(REKEY_AFTER_TIME)));
        assert_eq!(peer.poll_timers(t(100).saturating_add(Duration(1))), None);
        assert_eq!(
            peer.poll_timers(t(100).saturating_add(REKEY_AFTER_TIME)),
            Some(TimerAction::SendHandshakeInitiation)
        );

        // A responder does not rekey on the initiator schedule.
        peer.zero_keys();
        peer.install_responder_session(session(3, 4, t(100), false));
        peer.confirm_next_session();
        assert_eq!(
            peer.next_deadline(),
            Some(t(100).saturating_add(Duration(REJECT_AFTER_TIME.0 * 3)))
        );
    }

    #[test]
    fn failed_handshake_attempts_zero_the_keys() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.current = Some(session(1, 2, t(0), false));
        peer.timers.on_handshake_initiated(t(0));

        assert_eq!(peer.poll_timers(t(REKEY_ATTEMPT_TIME.as_secs())), Some(TimerAction::ZeroKeys));
        assert!(peer.current.is_none());
    }

    #[test]
    fn zero_keys_resets_timers() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, Some(Duration::from_secs(25)));

        peer.install_initiator_session(session(1, 2, t(0), true));
        peer.timers.on_data_sent(t(1), false);
        peer.timers.on_data_received(t(2), false);
        peer.timers.request_rekey();

        peer.zero_keys();

        assert!(peer.current.is_none());
        assert_eq!(peer.timers.last_sent_data, None);
        assert_eq!(peer.timers.last_received_data, None);
        assert!(!peer.timers.need_passive_keepalive);
        assert!(!peer.timers.rekey_requested);
        assert_eq!(peer.timers.persistent_keepalive, Some(Duration::from_secs(25)));
        assert_eq!(
            peer.next_deadline(),
            Some(Instant(0)),
            "persistent keepalive is due immediately after keys are zeroed"
        );
    }

    #[test]
    fn expired_next_and_previous_sessions_are_pruned() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.install_responder_session(session(1, 2, t(100), false));
        peer.confirm_next_session();
        peer.previous = Some(session(3, 4, t(100), false));
        peer.next = Some(session(5, 6, t(100), false));

        let expiry = t(100).saturating_add(REJECT_AFTER_TIME);
        assert_eq!(peer.next_deadline(), Some(expiry));

        assert_eq!(
            peer.poll_timers(t(100).saturating_add(Duration(REJECT_AFTER_TIME.0 - 1))),
            None
        );
        assert!(peer.previous.is_some());
        assert!(peer.next.is_some());

        assert_eq!(peer.poll_timers(expiry), None);
        assert!(peer.previous.is_none());
        assert!(peer.next.is_none());
        assert!(!peer.owns_index(3));
        assert!(!peer.owns_index(5));
        assert_eq!(
            peer.next_deadline(),
            Some(t(100).saturating_add(Duration(REJECT_AFTER_TIME.0 * 3)))
        );
    }

    #[test]
    fn next_deadline_includes_unconfirmed_session_expiry() {
        let mut crypto = SoftwareCrypto;
        let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peer = new_peer(&mut crypto, &mut allowed, None);

        peer.next = Some(session(1, 2, t(50), false));
        assert_eq!(peer.next_deadline(), Some(t(50).saturating_add(REJECT_AFTER_TIME)));
    }
}
