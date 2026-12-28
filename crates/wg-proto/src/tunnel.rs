//! Top-level WireGuard tunnel managing peers, handshakes, and zero-copy packet dispatch.

use crate::cookie::CookieError;
use crate::cookie::CookieGenerator;
use crate::cookie::derive_cookie_key;
use crate::cookie::derive_mac1_key;
use crate::cookie::verify_mac1;
use crate::crypto::Crypto;
use crate::crypto::CryptoError;
use crate::crypto::PublicKey;
use crate::crypto::Random;
use crate::crypto::RandomError;
use crate::crypto::SecretKey;
use crate::noise::HandshakeError;
use crate::noise::begin_consume_initiation_unchecked;
use crate::noise::consume_response_unchecked;
use crate::noise::create_initiation;
use crate::noise::create_response;
use crate::noise::finish_consume_initiation;
use crate::peer::Peer;
use crate::routing::RoutingError;
use crate::routing::parse_inner_ip;
use crate::session::Session;
use crate::session::SessionError;
use crate::session::SessionPool;
use crate::time::Duration;
use crate::time::Instant;
use crate::time::Tai64n;
use crate::timers::REKEY_AFTER_MESSAGES;
use crate::timers::REKEY_AFTER_TIME;
use crate::timers::TimerAction;
use crate::wire::COOKIE_REPLY_SIZE;
use crate::wire::CookieReply;
use crate::wire::HANDSHAKE_INIT_SIZE;
use crate::wire::HANDSHAKE_RESP_SIZE;
use crate::wire::HandshakeInitiation;
use crate::wire::HandshakeResponse;
use crate::wire::PacketKind;
use crate::wire::TRANSPORT_HEADER_SIZE;
use crate::wire::TRANSPORT_OVERHEAD;
use crate::wire::TransportHeader;
use crate::wire::WireError;
use crate::wire::classify;
use core::net::IpAddr;
use managed::ManagedSlice;
use zeroize::Zeroizing;

/// Inbound handshakes within [`UNDER_LOAD_WINDOW`] that enable cookie mitigation.
const UNDER_LOAD_HANDSHAKE_LIMIT: u32 = 8;
/// Window over which inbound handshakes are counted for automatic under-load detection.
const UNDER_LOAD_WINDOW: Duration = Duration::from_secs(1);

/// Failure from a [`Tunnel`] operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TunnelError {
    /// Peer index is out of range.
    InvalidPeerIndex,
    /// No peer's AllowedIPs match the destination.
    NoRoute,
    /// Decrypted inner packet source address is not allowed for the peer.
    DisallowedSourceIp,
    /// Transport or cookie packet references an unknown session index.
    UnknownSession,
    /// The shared session pool has no free slot.
    SessionPoolFull,
    /// Caller-provided buffer is too small.
    BufferTooSmall,
    /// A decrypted packet is still staged in the RX buffer.
    RxBufferFull,
    /// Malformed wire framing.
    Wire(WireError),
    /// Malformed inner IP packet.
    Routing(RoutingError),
    /// Handshake processing failed.
    Handshake(HandshakeError),
    /// Session encryption or decryption failed.
    Session(SessionError),
    /// Cryptographic operation failed.
    Crypto(CryptoError),
    /// Randomness source failed.
    Random(RandomError),
}

impl core::fmt::Display for TunnelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidPeerIndex => f.write_str("invalid peer index"),
            Self::NoRoute => f.write_str("no route to peer"),
            Self::DisallowedSourceIp => f.write_str("disallowed source IP"),
            Self::UnknownSession => f.write_str("unknown session"),
            Self::SessionPoolFull => f.write_str("session pool full"),
            Self::BufferTooSmall => f.write_str("buffer too small"),
            Self::RxBufferFull => f.write_str("RX buffer full"),
            Self::Wire(e) => write!(f, "wire error: {e}"),
            Self::Routing(e) => write!(f, "routing error: {e}"),
            Self::Handshake(e) => write!(f, "handshake error: {e}"),
            Self::Session(e) => write!(f, "session error: {e}"),
            Self::Crypto(e) => write!(f, "crypto error: {e}"),
            Self::Random(e) => write!(f, "random error: {e}"),
        }
    }
}

impl core::error::Error for TunnelError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Wire(e) => Some(e),
            Self::Routing(e) => Some(e),
            Self::Handshake(e) => Some(e),
            Self::Session(e) => Some(e),
            Self::Crypto(e) => Some(e),
            Self::Random(e) => Some(e),
            _ => None,
        }
    }
}

impl From<WireError> for TunnelError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

impl From<RoutingError> for TunnelError {
    fn from(e: RoutingError) -> Self {
        Self::Routing(e)
    }
}

impl From<HandshakeError> for TunnelError {
    fn from(e: HandshakeError) -> Self {
        Self::Handshake(e)
    }
}

impl From<SessionError> for TunnelError {
    fn from(e: SessionError) -> Self {
        Self::Session(e)
    }
}

impl From<CryptoError> for TunnelError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<RandomError> for TunnelError {
    fn from(e: RandomError) -> Self {
        Self::Random(e)
    }
}

impl From<CookieError> for TunnelError {
    fn from(e: CookieError) -> Self {
        match e {
            CookieError::Random(e) => Self::Random(e),
            CookieError::Crypto(e) => Self::Crypto(e),
        }
    }
}

/// Result of encapsulating an outbound IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EncapResult {
    /// Encrypted WireGuard transport packet written to buffer (`0..len`).
    SendPacket {
        /// Peer the packet is encrypted for.
        peer_idx: usize,
        /// Wire packet length.
        len: usize,
        /// Whether the caller should start a rekey.
        needs_rekey: bool,
    },
    /// Peer has no active session; caller should initiate a handshake.
    NeedsHandshake {
        /// Peer that needs a handshake.
        peer_idx: usize,
    },
}

/// Result of processing an inbound WireGuard UDP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DecapResult {
    /// Decrypted inner IP packet resides in-place at `buf[offset..offset + len]`.
    InnerPacket {
        /// Peer that sent the packet.
        peer_idx: usize,
        /// Offset of the inner IP packet in the input buffer.
        offset: usize,
        /// Length of the inner IP packet.
        len: usize,
    },
    /// Valid empty keepalive received.
    Keepalive {
        /// Peer that sent the keepalive.
        peer_idx: usize,
    },
    /// Control packet processed (e.g., CookieReply); nothing to send.
    Done,
    /// Protocol reply written into `reply_buf[..len]` (HandshakeResponse, CookieReply, or key-confirmation keepalive).
    SendReply {
        /// Peer that triggered the reply, if known.
        peer_idx: Option<usize>,
        /// Length of the reply in `reply_buf`.
        len: usize,
    },
}

/// Timer event emitted by [`Tunnel::poll_timers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TunnelTimerEvent {
    /// Peer whose timer fired.
    pub peer_idx: usize,
    /// Action to perform for the peer.
    pub action: TimerAction,
}

/// WireGuard protocol engine parameterized by a [`Crypto`] backend and backed by `ManagedSlice` peers.
pub struct Tunnel<'a, C: Crypto, const REPLAY_WORDS: usize = 16> {
    local_private: SecretKey,
    local_public: PublicKey,
    local_mac1_key: [u8; 32],
    cookie_gen: CookieGenerator,
    peers: ManagedSlice<'a, Peer<'a, REPLAY_WORDS>>,
    sessions: SessionPool<'a, REPLAY_WORDS>,
    under_load: bool,
    handshake_count: u32,
    handshake_window_start: Option<Instant>,
    crypto: C,
}

impl<'a, C: Crypto, const REPLAY_WORDS: usize> Tunnel<'a, C, REPLAY_WORDS> {
    /// Creates a tunnel with the local static key and peer table.
    pub fn new(
        mut crypto: C,
        local_private: SecretKey,
        peers: ManagedSlice<'a, Peer<'a, REPLAY_WORDS>>,
        sessions: ManagedSlice<'a, Option<Session<REPLAY_WORDS>>>,
    ) -> Self {
        let local_public = PublicKey(crypto.public_key(local_private.as_bytes()));
        let local_mac1_key = derive_mac1_key(&mut crypto, local_public.as_bytes());
        let cookie_gen = CookieGenerator::new(&mut crypto, local_public.as_bytes());
        Self {
            local_private,
            local_public,
            local_mac1_key,
            cookie_gen,
            peers,
            sessions: SessionPool::new(sessions),
            under_load: false,
            handshake_count: 0,
            handshake_window_start: None,
            crypto,
        }
    }

    /// Returns the local static public key.
    pub fn local_public_key(&self) -> PublicKey {
        self.local_public
    }

    /// Returns the configured peers.
    pub fn peers(&self) -> &[Peer<'a, REPLAY_WORDS>] {
        &self.peers
    }

    /// Returns the configured peers mutably.
    pub fn peers_mut(&mut self) -> &mut [Peer<'a, REPLAY_WORDS>] {
        &mut self.peers
    }

    /// Returns `true` if `peer_idx` has a current session that has not expired at `now`.
    pub fn has_active_session(&self, peer_idx: usize, now: Instant) -> bool {
        self.peers.get(peer_idx).is_some_and(|peer| peer.has_active_session(&self.sessions, now))
    }

    /// Returns the crypto backend mutably.
    pub fn crypto_mut(&mut self) -> &mut C {
        &mut self.crypto
    }

    /// Enables or disables MAC2/CookieReply DoS mitigation on incoming handshakes.
    ///
    /// Mitigation also activates automatically after more than 8 valid-MAC1
    /// handshakes in one second. Because MAC1 is derived from public keys, an
    /// attacker can force cookie mode with a burst of valid-MAC1 packets; this
    /// costs legitimate peers an extra cookie round-trip but prevents expensive
    /// Curve25519 work. Call this with `true` when the platform detects pressure
    /// earlier (for example, a full handshake queue) so MAC2 is verified before
    /// any Curve25519 work.
    pub fn set_under_load(&mut self, under_load: bool) {
        self.under_load = under_load;
    }

    /// Returns whether cookie mitigation is active at `now`.
    ///
    /// Automatic detection counts valid-MAC1 handshakes, so an attacker can
    /// trigger cookie mode; see [`Self::set_under_load`] for the tradeoff.
    pub fn is_under_load(&self, now: Instant) -> bool {
        self.under_load
            || self.handshake_window_start.is_some_and(|start| {
                now.saturating_duration_since(start) < UNDER_LOAD_WINDOW
                    && self.handshake_count > UNDER_LOAD_HANDSHAKE_LIMIT
            })
    }

    /// Number of inbound handshakes counted in the current under-load window.
    pub fn handshake_count(&self) -> u32 {
        self.handshake_count
    }

    /// Records an inbound handshake and returns whether cookie mitigation applies.
    ///
    /// Counts valid-MAC1 handshakes so unauthenticated floods trigger cookie
    /// mode before any Curve25519 work; see [`Self::set_under_load`] for the
    /// tradeoff.
    fn note_handshake(&mut self, now: Instant) -> bool {
        let expired = self
            .handshake_window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= UNDER_LOAD_WINDOW);
        if expired {
            self.handshake_window_start = Some(now);
            self.handshake_count = 0;
        }
        self.handshake_count = self.handshake_count.saturating_add(1);
        self.is_under_load(now)
    }

    /// Selects the peer with the longest matching `AllowedIp` prefix for `dst`.
    pub fn route_peer(&self, dst: IpAddr) -> Option<usize> {
        let mut best: Option<(usize, u8)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            if let Some(prefix_len) = peer.longest_allowed_match(dst)
                && best.is_none_or(|(_, b)| prefix_len > b)
            {
                best = Some((idx, prefix_len));
            }
        }
        best.map(|(idx, _)| idx)
    }

    fn alloc_index(&self, rng: &mut impl Random) -> Result<u32, RandomError> {
        let mut bytes = [0u8; 4];
        for _ in 0..16 {
            rng.try_fill_bytes(&mut bytes)?;
            let idx = u32::from_le_bytes(bytes);
            if idx != 0 && !self.peers.iter().any(|p| p.owns_index(&self.sessions, idx)) {
                return Ok(idx);
            }
        }
        // Fallback linear probe if RNG returned colliding values.
        let mut idx = u32::from_le_bytes(bytes).max(1);
        while self.peers.iter().any(|p| p.owns_index(&self.sessions, idx)) {
            idx = idx.wrapping_add(1).max(1);
        }
        Ok(idx)
    }

    /// Writes a 148-byte Handshake Initiation for `peer_idx` into `out`.
    pub fn initiate_handshake(
        &mut self,
        peer_idx: usize,
        now: Instant,
        tai64n: Tai64n,
        rng: &mut impl Random,
        out: &mut [u8],
    ) -> Result<usize, TunnelError> {
        if peer_idx >= self.peers.len() {
            return Err(TunnelError::InvalidPeerIndex);
        }
        let local_index = self.alloc_index(rng)?;
        let msg = HandshakeInitiation::from_bytes_mut(out)?;
        let peer_public = self.peers[peer_idx].public_key();
        let static_dh =
            Zeroizing::new(self.crypto.dh(self.local_private.as_bytes(), peer_public.as_bytes())?);
        let mac1_key = derive_mac1_key(&mut self.crypto, peer_public.as_bytes());
        let peer = &mut self.peers[peer_idx];

        let pending = create_initiation(
            &mut self.crypto,
            rng,
            &self.local_public,
            &peer_public,
            &static_dh,
            &mac1_key,
            &mut peer.cookie,
            local_index,
            tai64n,
            now,
            msg,
        )?;

        peer.pending = Some(pending);
        peer.timers.on_handshake_initiated(now);
        Ok(HANDSHAKE_INIT_SIZE)
    }

    /// Encrypts an outbound IP packet in place.
    ///
    /// The caller must place the inner IP packet at `buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + ip_len]`
    /// and ensure `buf.len() >= transport_packet_len(ip_len)`. Only the packet's IP total length is
    /// encrypted; bytes past it within `ip_len` are ignored.
    pub fn encapsulate_in_place(
        &mut self,
        buf: &mut [u8],
        ip_len: usize,
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        let end = TRANSPORT_HEADER_SIZE.checked_add(ip_len).ok_or(TunnelError::BufferTooSmall)?;
        if buf.len() < end {
            return Err(TunnelError::BufferTooSmall);
        }
        let info = parse_inner_ip(&buf[TRANSPORT_HEADER_SIZE..end])?;
        let peer_idx = self.route_peer(info.dst).ok_or(TunnelError::NoRoute)?;
        self.encapsulate_for_peer_in_place(peer_idx, buf, info.total_len, now)
    }

    /// Convenience wrapper that copies `ip_packet` into `out` and encrypts it.
    pub fn encapsulate(
        &mut self,
        ip_packet: &[u8],
        out: &mut [u8],
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        let end = TRANSPORT_HEADER_SIZE
            .checked_add(ip_packet.len())
            .ok_or(TunnelError::BufferTooSmall)?;
        if out.len() < end {
            return Err(TunnelError::BufferTooSmall);
        }
        out[TRANSPORT_HEADER_SIZE..end].copy_from_slice(ip_packet);
        self.encapsulate_in_place(out, ip_packet.len(), now)
    }

    /// Encrypts a packet (or 0-length keepalive) in place for a known `peer_idx`.
    pub fn encapsulate_for_peer_in_place(
        &mut self,
        peer_idx: usize,
        buf: &mut [u8],
        plaintext_len: usize,
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        let peer = self.peers.get_mut(peer_idx).ok_or(TunnelError::InvalidPeerIndex)?;

        let Some(slot) = peer.current else {
            peer.timers.request_rekey();
            return Ok(EncapResult::NeedsHandshake { peer_idx });
        };
        let Some(session) = self.sessions.get_mut(slot) else {
            peer.timers.request_rekey();
            return Ok(EncapResult::NeedsHandshake { peer_idx });
        };
        if session.is_expired(now) {
            peer.timers.request_rekey();
            return Ok(EncapResult::NeedsHandshake { peer_idx });
        }

        let wire_len = match session.encrypt_in_place(&mut self.crypto, buf, plaintext_len, now) {
            Ok(len) => len,
            Err(SessionError::SessionExpired | SessionError::NonceExhausted) => {
                peer.timers.request_rekey();
                return Ok(EncapResult::NeedsHandshake { peer_idx });
            }
            Err(e) => return Err(e.into()),
        };
        let needs_rekey = session.send_nonce >= REKEY_AFTER_MESSAGES
            || (session.is_initiator
                && now.saturating_duration_since(session.created_at) >= REKEY_AFTER_TIME);
        if needs_rekey {
            peer.timers.request_rekey();
        }
        peer.timers.on_data_sent(now);

        Ok(EncapResult::SendPacket { peer_idx, len: wire_len, needs_rekey })
    }

    /// Writes a 32-byte encrypted keepalive for `peer_idx` into `out`.
    pub fn encapsulate_keepalive(
        &mut self,
        peer_idx: usize,
        out: &mut [u8],
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        self.encapsulate_for_peer_in_place(peer_idx, out, 0, now)
    }

    /// Processes an incoming WireGuard UDP packet in place.
    ///
    /// - `buf` holds the incoming UDP payload and is decrypted in place for transport packets.
    /// - `src_addr` is an opaque byte representation of the remote endpoint (IP + port) used for cookie MAC2.
    /// - `reply_buf` must be at least `HANDSHAKE_RESP_SIZE` (92 bytes) to hold any immediate reply.
    pub fn decapsulate_in_place(
        &mut self,
        buf: &mut [u8],
        src_addr: &[u8],
        now: Instant,
        rng: &mut impl Random,
        reply_buf: &mut [u8],
    ) -> Result<DecapResult, TunnelError> {
        match classify(buf)? {
            PacketKind::HandshakeInitiation => {
                self.handle_initiation(buf, src_addr, now, rng, reply_buf)
            }
            PacketKind::HandshakeResponse => {
                self.handle_response(buf, src_addr, now, rng, reply_buf)
            }
            PacketKind::CookieReply => self.handle_cookie_reply(buf, now),
            PacketKind::TransportData => self.handle_transport(buf, now),
        }
    }

    fn handle_initiation(
        &mut self,
        buf: &[u8],
        src_addr: &[u8],
        now: Instant,
        rng: &mut impl Random,
        reply_buf: &mut [u8],
    ) -> Result<DecapResult, TunnelError> {
        let msg = HandshakeInitiation::from_bytes(buf)?;

        // MAC1 is derived from public information, so it only proves the packet
        // targets this tunnel. Verify it first, then MAC2 (when under load) before
        // the handshake spends a Curve25519 DH on the packet. This is the ordering
        // the protocol requires for cookie-based DoS mitigation.
        if !verify_mac1(&mut self.crypto, &self.local_mac1_key, msg.mac1_input(), &msg.mac1) {
            return Err(TunnelError::Handshake(HandshakeError::InvalidMac1));
        }

        let under_load = self.note_handshake(now);
        if under_load
            && !self.cookie_gen.verify_mac2(
                &mut self.crypto,
                rng,
                msg.mac2_input(),
                &msg.mac2,
                src_addr,
                now,
            )
        {
            let reply = CookieReply::from_bytes_mut(reply_buf)?;
            self.cookie_gen.create_reply(
                &mut self.crypto,
                rng,
                msg.sender_index.get(),
                &msg.mac1,
                src_addr,
                now,
                reply,
            )?;
            return Ok(DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE });
        }

        let mut parsed = begin_consume_initiation_unchecked(
            &mut self.crypto,
            &self.local_private,
            &self.local_public,
            msg,
        )?;

        let peer_idx = self
            .peers
            .iter()
            .position(|p| p.public_key() == parsed.remote_static)
            .ok_or(TunnelError::Handshake(HandshakeError::UnknownPeer))?;

        let local_index = self.alloc_index(rng)?;
        let peer_public = self.peers[peer_idx].public_key();
        let static_dh =
            Zeroizing::new(self.crypto.dh(self.local_private.as_bytes(), peer_public.as_bytes())?);
        let mac1_key = derive_mac1_key(&mut self.crypto, peer_public.as_bytes());
        let peer = &mut self.peers[peer_idx];

        let ts = finish_consume_initiation(
            &mut self.crypto,
            &mut parsed,
            &static_dh,
            &peer.last_timestamp,
        )?;

        // Commit the timestamp only after the response is built, so a short
        // reply buffer or a failed response cannot consume the initiation.
        let resp_msg = HandshakeResponse::from_bytes_mut(reply_buf)?;
        let keys = create_response(
            &mut self.crypto,
            rng,
            &parsed,
            &peer.preshared_key,
            &mac1_key,
            &mut peer.cookie,
            local_index,
            now,
            resp_msg,
        )?;
        peer.last_timestamp = ts;

        let session = Session::new(
            local_index,
            parsed.remote_index,
            keys.send_key,
            keys.recv_key,
            now,
            false,
        );
        if !peer.install_responder_session(&mut self.sessions, session) {
            return Err(TunnelError::SessionPoolFull);
        }

        Ok(DecapResult::SendReply { peer_idx: Some(peer_idx), len: HANDSHAKE_RESP_SIZE })
    }

    fn handle_response(
        &mut self,
        buf: &[u8],
        src_addr: &[u8],
        now: Instant,
        rng: &mut impl Random,
        reply_buf: &mut [u8],
    ) -> Result<DecapResult, TunnelError> {
        let msg = HandshakeResponse::from_bytes(buf)?;
        let receiver_index = msg.receiver_index.get();

        // Validate MAC1 before inspecting peer index or checking MAC2.
        if !verify_mac1(&mut self.crypto, &self.local_mac1_key, msg.mac1_input(), &msg.mac1) {
            return Err(TunnelError::Handshake(HandshakeError::InvalidMac1));
        }

        let under_load = self.note_handshake(now);
        if under_load
            && !self.cookie_gen.verify_mac2(
                &mut self.crypto,
                rng,
                msg.mac2_input(),
                &msg.mac2,
                src_addr,
                now,
            )
        {
            let reply = CookieReply::from_bytes_mut(reply_buf)?;
            self.cookie_gen.create_reply(
                &mut self.crypto,
                rng,
                msg.sender_index.get(),
                &msg.mac1,
                src_addr,
                now,
                reply,
            )?;
            return Ok(DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE });
        }

        let peer_idx = self
            .peers
            .iter()
            .position(|p| p.pending.as_ref().is_some_and(|pend| pend.local_index == receiver_index))
            .ok_or(TunnelError::Handshake(HandshakeError::UnexpectedResponse))?;

        let peer = &mut self.peers[peer_idx];
        let pending = peer
            .pending
            .as_ref()
            .ok_or(TunnelError::Handshake(HandshakeError::UnexpectedResponse))?;

        let keys = consume_response_unchecked(
            &mut self.crypto,
            &self.local_private,
            &peer.preshared_key,
            pending,
            msg,
        )?;

        let mut session = Session::new(
            receiver_index,
            msg.sender_index.get(),
            keys.send_key,
            keys.recv_key,
            now,
            true,
        );

        // Send a 32-byte key-confirmation keepalive immediately so the responder promotes `next`.
        // Validate the buffer before installing the session so a short buffer cannot leave the
        // peer with an unconfirmed session.
        if reply_buf.len() < TRANSPORT_OVERHEAD {
            return Err(TunnelError::BufferTooSmall);
        }
        let len = session.encrypt_in_place(&mut self.crypto, reply_buf, 0, now)?;
        if !peer.install_initiator_session(&mut self.sessions, session) {
            return Err(TunnelError::SessionPoolFull);
        }
        peer.timers.on_data_sent(now);

        Ok(DecapResult::SendReply { peer_idx: Some(peer_idx), len })
    }

    fn handle_cookie_reply(
        &mut self,
        buf: &[u8],
        now: Instant,
    ) -> Result<DecapResult, TunnelError> {
        let msg = CookieReply::from_bytes(buf)?;
        let receiver_index = msg.receiver_index.get();

        let peer_idx = self
            .peers
            .iter()
            .position(|p| p.owns_index(&self.sessions, receiver_index))
            .ok_or(TunnelError::UnknownSession)?;
        let peer_public = self.peers[peer_idx].public_key();
        let cookie_key = derive_cookie_key(&mut self.crypto, peer_public.as_bytes());
        let peer = &mut self.peers[peer_idx];

        peer.cookie.consume_reply(&mut self.crypto, &cookie_key, msg, now)?;
        Ok(DecapResult::Done)
    }

    fn handle_transport(
        &mut self,
        buf: &mut [u8],
        now: Instant,
    ) -> Result<DecapResult, TunnelError> {
        let hdr = TransportHeader::parse(buf)?;
        let receiver_index = hdr.receiver_index.get();

        let mut found: Option<(usize, SessionSlot)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            if peer
                .current
                .and_then(|slot| self.sessions.get(slot))
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Current));
                break;
            }
            if peer
                .next
                .and_then(|slot| self.sessions.get(slot))
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Next));
                break;
            }
            if peer
                .previous
                .and_then(|slot| self.sessions.get(slot))
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Previous));
                break;
            }
        }

        let (peer_idx, slot) = found.ok_or(TunnelError::UnknownSession)?;
        let session_slot = match slot {
            SessionSlot::Current => self.peers[peer_idx].current,
            SessionSlot::Next => self.peers[peer_idx].next,
            SessionSlot::Previous => self.peers[peer_idx].previous,
        }
        .ok_or(TunnelError::UnknownSession)?;

        let session = self.sessions.get_mut(session_slot).ok_or(TunnelError::UnknownSession)?;
        let padded_len = session.decrypt_in_place(&mut self.crypto, buf, now)?;

        if slot == SessionSlot::Next {
            self.peers[peer_idx].confirm_next_session(&mut self.sessions);
        }
        let peer = &mut self.peers[peer_idx];

        if padded_len == 0 {
            peer.timers.on_data_received(now, true);
            return Ok(DecapResult::Keepalive { peer_idx });
        }

        let inner = &buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + padded_len];
        let info = parse_inner_ip(inner)?;
        if !peer.allows_source(info.src) {
            return Err(TunnelError::DisallowedSourceIp);
        }

        peer.timers.on_data_received(now, false);
        Ok(DecapResult::InnerPacket {
            peer_idx,
            offset: TRANSPORT_HEADER_SIZE,
            len: info.total_len,
        })
    }

    /// Polls all peers' timers and returns the first due action at `now`.
    ///
    /// Only one event is returned per call. Act on the event (initiate the
    /// handshake or send the keepalive) and call again until `None` to drain
    /// all due events across peers.
    pub fn poll_timers(&mut self, now: Instant) -> Option<TunnelTimerEvent> {
        for (peer_idx, peer) in self.peers.iter_mut().enumerate() {
            if let Some(action) = peer.poll_timers(&mut self.sessions, now) {
                return Some(TunnelTimerEvent { peer_idx, action });
            }
        }
        None
    }

    /// Returns the earliest future instant at which [`Self::poll_timers`] may fire.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.peers.iter().filter_map(|p| p.next_deadline(&self.sessions)).min()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionSlot {
    Current,
    Next,
    Previous,
}

#[cfg(all(test, feature = "software-crypto"))]
mod tests {
    use super::*;
    use crate::crypto::SoftwareCrypto;
    use crate::peer::PeerConfig;
    use crate::routing::AllowedIp;
    use crate::routing::RoutingError;
    use crate::session::SessionError;
    use crate::time::Duration;
    use crate::timers::KEEPALIVE_TIMEOUT;
    use crate::timers::REJECT_AFTER_MESSAGES;
    use crate::timers::REJECT_AFTER_TIME;
    use crate::timers::REKEY_TIMEOUT;
    use crate::wire::MSG_COOKIE_REPLY;
    use crate::wire::MSG_TRANSPORT_DATA;
    use crate::wire::transport_packet_len;
    use core::net::Ipv4Addr;
    use core::net::Ipv6Addr;

    const PRIVATE_A: [u8; 32] = [0x11; 32];
    const PRIVATE_B: [u8; 32] = [0x22; 32];
    const PRIVATE_C: [u8; 32] = [0x33; 32];

    struct StepRng(u64);

    impl Random for StepRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            for byte in dest.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *byte = (self.0 >> 33) as u8;
            }
            Ok(())
        }
    }

    /// Always produces the sender index `1`, to exercise index-collision handling.
    struct FixedIndexRng;

    impl Random for FixedIndexRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            for (i, byte) in dest.iter_mut().enumerate() {
                *byte = if i % 4 == 0 { 1 } else { 0 };
            }
            Ok(())
        }
    }

    struct FailingRng;

    impl Random for FailingRng {
        fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }

    /// Returns a usable sender index, then fails on the response's ephemeral key.
    struct FailAfterIndexRng {
        calls: usize,
    }

    impl Random for FailAfterIndexRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            self.calls += 1;
            if self.calls == 1 {
                dest.fill(1);
                Ok(())
            } else {
                Err(RandomError)
            }
        }
    }

    fn t(secs: u64) -> Instant {
        Instant::from_secs(secs)
    }

    fn tai(secs: u64, nanos: u32) -> Tai64n {
        Tai64n::from_unix(secs, nanos)
    }

    fn all_ips() -> [AllowedIp; 2] {
        [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0), AllowedIp::v6(Ipv6Addr::UNSPECIFIED, 0)]
    }

    fn empty_sessions<const W: usize, const N: usize>() -> [Option<Session<W>>; N] {
        core::array::from_fn(|_| None)
    }

    fn make_peer<'a>(
        crypto: &mut SoftwareCrypto,
        _local_private: &SecretKey,
        remote_private: &[u8; 32],
        allowed_ips: &'a mut [AllowedIp],
        persistent_keepalive: Option<Duration>,
    ) -> Peer<'a, 4> {
        let remote_public = PublicKey(crypto.public_key(remote_private));
        Peer::new(PeerConfig {
            public_key: remote_public,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(allowed_ips),
            persistent_keepalive,
        })
    }

    fn write_ipv4(buf: &mut [u8], src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> usize {
        let total = 20 + payload.len();
        assert!(buf.len() >= total);
        buf[..total].fill(0);
        buf[0] = 0x45;
        buf[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        buf[8] = 64;
        buf[9] = 17;
        buf[12..16].copy_from_slice(&src);
        buf[16..20].copy_from_slice(&dst);
        buf[20..total].copy_from_slice(payload);
        total
    }

    /// Runs initiate -> response -> key confirmation between two tunnels.
    fn complete_handshake<const W: usize>(
        tun_a: &mut Tunnel<'_, SoftwareCrypto, W>,
        tun_b: &mut Tunnel<'_, SoftwareCrypto, W>,
        rng_a: &mut impl Random,
        rng_b: &mut impl Random,
        now: Instant,
        tai: Tai64n,
    ) {
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai, rng_a, &mut init).unwrap();

        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, rng_b, &mut resp).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );

        let mut confirm = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp, b"b", now, rng_a, &mut confirm).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: TRANSPORT_OVERHEAD }
        );

        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b
                .decapsulate_in_place(
                    &mut confirm[..TRANSPORT_OVERHEAD],
                    b"a",
                    now,
                    rng_b,
                    &mut unused
                )
                .unwrap(),
            DecapResult::Keepalive { peer_idx: 0 }
        );
    }

    #[test]
    fn accessors_expose_keys_peers_and_routing() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let pub_a = PublicKey(crypto.public_key(&PRIVATE_A));
        let mut allowed_0 = [AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 0), 8)];
        let mut allowed_1 = [AllowedIp::v4(Ipv4Addr::new(10, 1, 0, 0), 16)];
        let mut peers = [
            make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_0, None),
            make_peer(&mut crypto, &priv_a, &PRIVATE_C, &mut allowed_1, None),
        ];
        let mut sessions = empty_sessions::<4, 3>();

        let mut tun: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );

        assert_eq!(tun.local_public_key(), pub_a);
        assert_eq!(tun.peers().len(), 2);
        assert_eq!(tun.peers_mut().len(), 2);
        assert_eq!(tun.peers()[1].public_key(), PublicKey(crypto.public_key(&PRIVATE_C)));

        // The longest matching prefix wins across peers.
        assert_eq!(tun.route_peer(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))), Some(1));
        assert_eq!(tun.route_peer(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1))), Some(0));
        assert_eq!(tun.route_peer(IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))), None);

        // The crypto backend is reachable for out-of-band operations.
        assert_eq!(tun.crypto_mut().public_key(&PRIVATE_C), crypto.public_key(&PRIVATE_C));

        // A tunnel with no sessions and no keepalives has no timers pending.
        assert_eq!(tun.poll_timers(t(0)), None);
        assert_eq!(tun.next_deadline(), None);
    }

    #[test]
    fn transport_source_filtering_and_timer_reporting() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        // B only accepts traffic sourced from A's configured address.
        let mut allowed_b = [AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 32)];
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(18);
        let mut rng_b = StepRng(19);

        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"ok");
        let mut wire = [0u8; 128];
        let EncapResult::SendPacket { len, .. } =
            tun_a.encapsulate(&ip_buf[..ip_len], &mut wire, t(10)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert!(matches!(
            tun_b
                .decapsulate_in_place(&mut wire[..len], b"a", t(10), &mut rng_b, &mut reply)
                .unwrap(),
            DecapResult::InnerPacket { .. }
        ));

        // A spoofed inner source address is dropped after decryption.
        let spoof_len = write_ipv4(&mut ip_buf, [10, 0, 0, 99], [10, 0, 0, 2], b"spoof");
        let EncapResult::SendPacket { len, .. } =
            tun_a.encapsulate(&ip_buf[..spoof_len], &mut wire, t(11)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert_eq!(
            tun_b.decapsulate_in_place(&mut wire[..len], b"a", t(11), &mut rng_b, &mut reply),
            Err(TunnelError::DisallowedSourceIp)
        );

        // A sent a key-confirmation keepalive and then data, hearing nothing back.
        let dead_peer = t(11).saturating_add(Duration(KEEPALIVE_TIMEOUT.0 + REKEY_TIMEOUT.0));
        assert_eq!(tun_a.next_deadline(), Some(dead_peer));
        assert_eq!(
            tun_a.poll_timers(
                t(11).saturating_add(Duration(KEEPALIVE_TIMEOUT.0 + REKEY_TIMEOUT.0 - 1))
            ),
            None
        );
        assert_eq!(
            tun_a.poll_timers(dead_peer),
            Some(TunnelTimerEvent { peer_idx: 0, action: TimerAction::SendHandshakeInitiation })
        );

        // B received authenticated data, so it owes a passive keepalive.
        assert_eq!(tun_b.next_deadline(), Some(t(10).saturating_add(KEEPALIVE_TIMEOUT)));
    }

    #[test]
    fn encapsulation_ignores_bytes_past_the_ip_total_length() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(50);
        let mut rng_b = StepRng(51);
        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        // The IP total length is 20, but the caller claims 40 bytes, leaving stale data behind it.
        let mut buf = [0xAAu8; 128];
        let ip_len =
            write_ipv4(&mut buf[TRANSPORT_HEADER_SIZE..], [10, 0, 0, 1], [10, 0, 0, 2], b"");
        assert_eq!(ip_len, 20);
        let mut ip = [0u8; 20];
        ip.copy_from_slice(&buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + ip_len]);

        let EncapResult::SendPacket { len, .. } =
            tun_a.encapsulate_in_place(&mut buf, 40, t(10)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert_eq!(len, transport_packet_len(ip_len));

        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        let DecapResult::InnerPacket { offset, len: out_len, .. } = tun_b
            .decapsulate_in_place(&mut buf[..len], b"a", t(10), &mut rng_b, &mut reply)
            .unwrap()
        else {
            panic!("expected an inner packet");
        };
        assert_eq!(out_len, ip_len);
        assert_eq!(&buf[offset..offset + out_len], ip.as_slice());
    }

    #[test]
    fn rng_failure_aborts_handshake_processing() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(30);
        let now = t(10);

        // Sender index and ephemeral key both require randomness.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        assert_eq!(
            tun_a.initiate_handshake(0, now, tai(1, 0), &mut FailingRng, &mut init),
            Err(TunnelError::Random(RandomError))
        );

        // A valid initiation under load cannot be answered without randomness.
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();
        tun_b.set_under_load(true);
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut FailingRng, &mut reply),
            Err(TunnelError::Random(RandomError))
        );
    }

    #[test]
    fn under_load_requests_a_cookie_for_initiations() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(20);
        let mut rng_b = StepRng(21);
        let now = t(10);

        tun_b.set_under_load(true);

        // Without a cookie, B answers with a CookieReply instead of a response.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();
        let mut cookie_reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b
                .decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut cookie_reply)
                .unwrap(),
            DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE }
        );

        // A stores the cookie, then retransmits with MAC2.
        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a
                .decapsulate_in_place(
                    &mut cookie_reply[..COOKIE_REPLY_SIZE],
                    b"b",
                    now,
                    &mut rng_a,
                    &mut unused,
                )
                .unwrap(),
            DecapResult::Done
        );

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(11), tai(2, 0), &mut rng_a, &mut init).unwrap();
        assert!(
            init[HANDSHAKE_INIT_SIZE - 16..].iter().any(|&b| b != 0),
            "retransmitted initiation must carry a cookie MAC2"
        );
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", t(11), &mut rng_b, &mut unused).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
    }

    #[test]
    fn automatic_under_load_after_handshake_burst() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(40);
        let mut rng_b = StepRng(41);
        let now = t(10);
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];

        for i in 0..=UNDER_LOAD_HANDSHAKE_LIMIT {
            let mut init = [0u8; HANDSHAKE_INIT_SIZE];
            tun_a
                .initiate_handshake(0, now, tai(u64::from(i) + 1, 0), &mut rng_a, &mut init)
                .unwrap();
            let result =
                tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut reply).unwrap();
            if i < UNDER_LOAD_HANDSHAKE_LIMIT {
                assert_eq!(
                    result,
                    DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
                );
            } else {
                assert_eq!(
                    result,
                    DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE }
                );
            }
        }

        assert!(tun_b.is_under_load(now));
        assert_eq!(tun_b.handshake_count(), UNDER_LOAD_HANDSHAKE_LIMIT + 1);
        // The window expires, so a later handshake is no longer treated as under load.
        assert!(!tun_b.is_under_load(now.saturating_add(UNDER_LOAD_WINDOW)));
    }

    #[test]
    fn rejects_invalid_peers_buffers_and_packets() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let mut allowed = [AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 2), 32)];
        let mut peers = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed, None)];
        let mut sessions = empty_sessions::<4, 3>();
        let mut tun: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );
        let mut rng = StepRng(1);
        let now = t(10);

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        assert_eq!(
            tun.initiate_handshake(1, now, tai(1, 0), &mut rng, &mut init),
            Err(TunnelError::InvalidPeerIndex)
        );
        assert_eq!(
            tun.encapsulate_keepalive(1, &mut [0u8; TRANSPORT_OVERHEAD], now),
            Err(TunnelError::InvalidPeerIndex)
        );

        // Outbound buffers must fit the transport header plus payload.
        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"ping");
        let ip = &ip_buf[..ip_len];
        let mut small = [0u8; TRANSPORT_HEADER_SIZE];
        assert_eq!(tun.encapsulate(ip, &mut small, now), Err(TunnelError::BufferTooSmall));
        let mut too_small_for_header = [0u8; TRANSPORT_HEADER_SIZE + 4];
        assert_eq!(
            tun.encapsulate_in_place(&mut too_small_for_header, 5, now),
            Err(TunnelError::BufferTooSmall)
        );
        // A length that overflows the header offset is rejected, not wrapped.
        assert_eq!(
            tun.encapsulate_in_place(&mut ip_buf, usize::MAX, now),
            Err(TunnelError::BufferTooSmall)
        );

        // Unroutable destination.
        let mut wire = [0u8; 128];
        let other_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [192, 168, 1, 1], b"ping");
        assert_eq!(
            tun.encapsulate(&ip_buf[..other_len], &mut wire, now),
            Err(TunnelError::NoRoute)
        );

        // Inner packets are inspected before routing.
        let mut bad = [0u8; 64];
        bad[TRANSPORT_HEADER_SIZE] = 0x00;
        assert_eq!(
            tun.encapsulate_in_place(&mut bad, 20, now),
            Err(TunnelError::Routing(RoutingError::UnknownIpVersion(0)))
        );
        assert_eq!(
            tun.encapsulate_in_place(&mut bad, 0, now),
            Err(TunnelError::Routing(RoutingError::PacketTooShort))
        );

        // Truncated wire packets are rejected before dispatch.
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun.decapsulate_in_place(&mut [0u8; 3], b"a", now, &mut rng, &mut reply),
            Err(TunnelError::Wire(WireError::TooShort))
        );
    }

    #[test]
    fn encapsulation_needs_a_live_session() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(5);
        let mut rng_b = StepRng(6);

        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"ping");
        let ip = &ip_buf[..ip_len];
        let mut wire = [0u8; 128];

        // No session yet: ask the caller to start a handshake.
        assert_eq!(
            tun_a.encapsulate(ip, &mut wire, t(10)),
            Ok(EncapResult::NeedsHandshake { peer_idx: 0 })
        );
        assert_eq!(
            tun_a.poll_timers(t(10)),
            Some(TunnelTimerEvent { peer_idx: 0, action: TimerAction::SendHandshakeInitiation }),
            "a missing session requests a rekey"
        );

        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        let EncapResult::SendPacket { needs_rekey, .. } =
            tun_a.encapsulate(ip, &mut wire, t(10)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert!(!needs_rekey);

        // Empty keepalives encrypt to just header + tag and decrypt back to nothing.
        let mut keepalive = [0u8; TRANSPORT_OVERHEAD];
        let EncapResult::SendPacket { len: keepalive_len, .. } =
            tun_a.encapsulate_keepalive(0, &mut keepalive, t(10)).unwrap()
        else {
            panic!("expected a keepalive packet");
        };
        assert_eq!(keepalive_len, TRANSPORT_OVERHEAD);
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b
                .decapsulate_in_place(
                    &mut keepalive[..keepalive_len],
                    b"a",
                    t(10),
                    &mut rng_b,
                    &mut reply
                )
                .unwrap(),
            DecapResult::Keepalive { peer_idx: 0 }
        );

        // Sessions past REJECT_AFTER_TIME are unusable.
        let expired = t(10).saturating_add(REJECT_AFTER_TIME);
        assert_eq!(
            tun_a.encapsulate(ip, &mut wire, expired),
            Ok(EncapResult::NeedsHandshake { peer_idx: 0 })
        );
    }

    #[test]
    fn aged_or_busy_sessions_request_a_rekey() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(7);
        let mut rng_b = StepRng(8);

        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"ping");
        let ip = &ip_buf[..ip_len];
        let mut wire = [0u8; 128];
        let rekey_at = t(10).saturating_add(REKEY_AFTER_TIME);

        // The initiator asks for a rekey once the session is old enough.
        let EncapResult::SendPacket { needs_rekey, .. } =
            tun_a.encapsulate(ip, &mut wire, rekey_at).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert!(needs_rekey);
        assert_eq!(
            tun_a.poll_timers(rekey_at),
            Some(TunnelTimerEvent { peer_idx: 0, action: TimerAction::SendHandshakeInitiation })
        );

        // The responder keeps using the session until it expires.
        let EncapResult::SendPacket { len, needs_rekey, .. } =
            tun_a.encapsulate(ip, &mut wire, t(10)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert_eq!(len, transport_packet_len(ip_len));
        assert!(!needs_rekey);

        // Either side rekeys once its send counter crosses the message limit.
        let slot = tun_b.peers()[0].current.unwrap();
        tun_b.sessions.get_mut(slot).unwrap().send_nonce = REKEY_AFTER_MESSAGES;
        let EncapResult::SendPacket { needs_rekey, .. } =
            tun_b.encapsulate(ip, &mut wire, t(11)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        assert!(needs_rekey);
    }

    #[test]
    fn retired_sessions_still_decrypt_and_unknown_indices_are_rejected() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(11);
        let mut rng_b = StepRng(12);

        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        // Encrypt a packet on the first session but delay delivering it.
        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"in flight");
        let ip = &ip_buf[..ip_len];
        let mut old_packet = [0u8; 128];
        let EncapResult::SendPacket { len: old_len, .. } =
            tun_a.encapsulate(ip, &mut old_packet, t(10)).unwrap()
        else {
            panic!("expected an encrypted packet");
        };

        // A second handshake moves the first session into `previous` on both sides.
        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(11), tai(2, 0));
        assert!(tun_b.peers()[0].previous.is_some());

        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        let DecapResult::InnerPacket { offset, len, .. } = tun_b
            .decapsulate_in_place(&mut old_packet[..old_len], b"a", t(12), &mut rng_b, &mut reply)
            .unwrap()
        else {
            panic!("expected the retired session to decrypt");
        };
        assert_eq!(&old_packet[offset..offset + len], ip);

        // Replays are rejected on retired sessions too.
        assert_eq!(
            tun_b.decapsulate_in_place(
                &mut old_packet[..old_len],
                b"a",
                t(12),
                &mut rng_b,
                &mut reply
            ),
            Err(TunnelError::Session(SessionError::Replay))
        );

        // Receiver indices we do not own are rejected for both packet kinds.
        let mut unknown_transport = [0u8; TRANSPORT_OVERHEAD];
        unknown_transport[0] = MSG_TRANSPORT_DATA;
        unknown_transport[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            tun_b.decapsulate_in_place(&mut unknown_transport, b"a", t(12), &mut rng_b, &mut reply),
            Err(TunnelError::UnknownSession)
        );

        let mut unknown_cookie = [0u8; COOKIE_REPLY_SIZE];
        unknown_cookie[0] = MSG_COOKIE_REPLY;
        unknown_cookie[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(
            tun_b.decapsulate_in_place(&mut unknown_cookie, b"a", t(12), &mut rng_b, &mut reply),
            Err(TunnelError::UnknownSession)
        );

        // A response for a superseded initiation no longer matches a pending index.
        let mut init_1 = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(20), tai(3, 0), &mut rng_a, &mut init_1).unwrap();
        let mut resp_1 = [0u8; HANDSHAKE_RESP_SIZE];
        tun_b.decapsulate_in_place(&mut init_1, b"a", t(20), &mut rng_b, &mut resp_1).unwrap();

        let mut init_2 = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(21), tai(4, 0), &mut rng_a, &mut init_2).unwrap();
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp_1, b"b", t(21), &mut rng_a, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::UnexpectedResponse))
        );
    }

    #[test]
    fn handshake_messages_are_validated_before_use() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let priv_c = SecretKey::from(PRIVATE_C);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut allowed_c = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut peers_c = [make_peer(&mut crypto, &priv_c, &PRIVATE_B, &mut allowed_c, None)];
        let mut sessions_c = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut tun_c: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_c,
            ManagedSlice::Borrowed(&mut peers_c),
            ManagedSlice::Borrowed(&mut sessions_c),
        );
        let mut rng_a = StepRng(13);
        let mut rng_b = StepRng(14);
        let mut rng_c = StepRng(15);
        let now = t(10);
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];

        // A peer unknown to the responder is refused after MAC1 verification.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_c.initiate_handshake(0, now, tai(1, 0), &mut rng_c, &mut init).unwrap();
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"c", now, &mut rng_b, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::UnknownPeer))
        );

        // A corrupted MAC1 never reaches peer lookup.
        let mut bad_init = init;
        bad_init[HANDSHAKE_INIT_SIZE - 32] ^= 0x01;
        assert_eq!(
            tun_b.decapsulate_in_place(&mut bad_init, b"c", now, &mut rng_b, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::InvalidMac1))
        );

        // A corrupted MAC1 on a response is rejected before any state is touched.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut resp).unwrap();
        let mut bad_resp = resp;
        bad_resp[HANDSHAKE_RESP_SIZE - 32] ^= 0x01;
        assert_eq!(
            tun_a.decapsulate_in_place(&mut bad_resp, b"b", now, &mut rng_a, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::InvalidMac1))
        );

        // A response that authenticates but leaves no room for the confirmation
        // keepalive is refused before the session is installed.
        let mut tiny_reply = [0u8; TRANSPORT_OVERHEAD - 1];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp, b"b", now, &mut rng_a, &mut tiny_reply),
            Err(TunnelError::BufferTooSmall)
        );
        assert!(
            !tun_a.has_active_session(0, now),
            "a short reply buffer must not install a session"
        );

        // A replayed initiation timestamp is rejected.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(11), tai(5, 0), &mut rng_a, &mut init).unwrap();
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", t(11), &mut rng_b, &mut reply).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(12), tai(5, 0), &mut rng_a, &mut init).unwrap();
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", t(12), &mut rng_b, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::ReplayTimestamp))
        );
    }

    #[test]
    fn failed_response_does_not_consume_initiation_timestamp() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(40);
        let mut rng_b = StepRng(41);
        let now = t(10);

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();

        // A short reply buffer fails before the timestamp is committed.
        let mut tiny_reply = [0u8; HANDSHAKE_RESP_SIZE - 1];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut tiny_reply),
            Err(TunnelError::Wire(WireError::TooShort))
        );

        // A response that cannot be built also leaves the timestamp untouched.
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        let mut fail_after_index = FailAfterIndexRng { calls: 0 };
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut fail_after_index, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::Random(RandomError)))
        );

        // The same initiation is still accepted once the response can be built.
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut reply).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
    }

    #[test]
    fn mismatched_preshared_key_breaks_the_handshake() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(22);
        let mut rng_b = StepRng(23);

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(10), tai(1, 0), &mut rng_a, &mut init).unwrap();

        // The responder mixes in a PSK the initiator does not know.
        tun_b.peers_mut()[0].preshared_key = SecretKey::from([0x99; 32]);
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", t(10), &mut rng_b, &mut resp).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );

        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp, b"b", t(10), &mut rng_a, &mut reply),
            Err(TunnelError::Handshake(HandshakeError::Crypto(CryptoError::DecryptionFailed)))
        );
    }

    #[test]
    fn under_load_requires_a_cookie_for_responses() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(16);
        let mut rng_b = StepRng(17);
        let now = t(10);
        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];

        tun_a.set_under_load(true);

        // 1. A initiates and B answers in the clear.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut resp).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );

        // 2. A is under load: the response is answered with a CookieReply.
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp, b"b", now, &mut rng_a, &mut reply).unwrap(),
            DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE }
        );

        // 3. A CookieReply bound to our pending index but failing to decrypt is a crypto error.
        let pending_index = tun_a.peers()[0].pending.as_ref().unwrap().local_index;
        let mut bogus = [0u8; COOKIE_REPLY_SIZE];
        bogus[0] = MSG_COOKIE_REPLY;
        bogus[4..8].copy_from_slice(&pending_index.to_le_bytes());
        bogus[32..].fill(0xAA);
        assert_eq!(
            tun_a.decapsulate_in_place(&mut bogus, b"b", now, &mut rng_a, &mut reply),
            Err(TunnelError::Crypto(CryptoError::DecryptionFailed))
        );

        // 4. B stores the cookie from A's CookieReply.
        assert_eq!(
            tun_b
                .decapsulate_in_place(
                    &mut reply[..COOKIE_REPLY_SIZE],
                    b"a",
                    now,
                    &mut rng_b,
                    &mut resp
                )
                .unwrap(),
            DecapResult::Done
        );

        // 5. A retransmits; B now authenticates its response with MAC2.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 1), &mut rng_a, &mut init).unwrap();
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut resp).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
        assert!(
            resp[HANDSHAKE_RESP_SIZE - 16..].iter().any(|&b| b != 0),
            "response must carry a cookie MAC2"
        );

        // 6. The cookie-authenticated response is accepted and confirmed.
        let mut confirm = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp, b"b", now, &mut rng_a, &mut confirm).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: TRANSPORT_OVERHEAD }
        );
        assert!(tun_a.has_active_session(0, now));
    }

    /// Software backend wrapper that counts X25519 operations.
    #[derive(Default)]
    struct CountingCrypto {
        inner: SoftwareCrypto,
        dh_calls: usize,
    }

    impl Crypto for CountingCrypto {
        fn dh(&mut self, private: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
            self.dh_calls += 1;
            self.inner.dh(private, public)
        }

        fn public_key(&mut self, private: &[u8; 32]) -> [u8; 32] {
            self.inner.public_key(private)
        }

        fn blake2s_256(&mut self, inputs: &[&[u8]]) -> [u8; 32] {
            self.inner.blake2s_256(inputs)
        }

        fn blake2s_mac_128(
            &mut self,
            key: &[u8],
            inputs: &[&[u8]],
        ) -> Result<[u8; 16], CryptoError> {
            self.inner.blake2s_mac_128(key, inputs)
        }

        fn aead_encrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], CryptoError> {
            self.inner.aead_encrypt_in_place(key, nonce, aad, buffer)
        }

        fn aead_decrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 12],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), CryptoError> {
            self.inner.aead_decrypt_in_place(key, nonce, aad, buffer, tag)
        }

        fn xaead_encrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            buffer: &mut [u8],
        ) -> Result<[u8; 16], CryptoError> {
            self.inner.xaead_encrypt_in_place(key, nonce, aad, buffer)
        }

        fn xaead_decrypt_in_place(
            &mut self,
            key: &[u8; 32],
            nonce: &[u8; 24],
            aad: &[u8],
            buffer: &mut [u8],
            tag: &[u8; 16],
        ) -> Result<(), CryptoError> {
            self.inner.xaead_decrypt_in_place(key, nonce, aad, buffer, tag)
        }
    }

    #[test]
    fn under_load_verifies_mac2_before_the_expensive_dh() {
        let mut crypto_a = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let pub_a = PublicKey(crypto_a.public_key(&PRIVATE_A));
        let pub_b = PublicKey(crypto_a.public_key(&PRIVATE_B));

        let mut allowed_a = all_ips();
        let mut peers_a = [Peer::new(PeerConfig {
            public_key: pub_b,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_a),
            persistent_keepalive: None,
        })];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );

        let crypto_b = CountingCrypto::default();
        let mut allowed_b = all_ips();
        let mut peers_b = [Peer::new(PeerConfig {
            public_key: pub_a,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_b),
            persistent_keepalive: None,
        })];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_b: Tunnel<'_, CountingCrypto, 4> = Tunnel::new(
            crypto_b,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        tun_b.set_under_load(true);
        tun_b.crypto_mut().dh_calls = 0;

        let mut rng_a = StepRng(24);
        let mut rng_b = StepRng(25);
        let now = t(10);

        // An initiation without a cookie must be answered with a CookieReply
        // before any Curve25519 operation is attempted.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init).unwrap();
        let mut cookie_reply = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b
                .decapsulate_in_place(&mut init, b"a", now, &mut rng_b, &mut cookie_reply)
                .unwrap(),
            DecapResult::SendReply { peer_idx: None, len: COOKIE_REPLY_SIZE }
        );
        assert_eq!(
            tun_b.crypto_mut().dh_calls,
            0,
            "DH must be deferred until the cookie authenticates the source"
        );

        // The initiator stores the cookie and retransmits with MAC2.
        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a
                .decapsulate_in_place(
                    &mut cookie_reply[..COOKIE_REPLY_SIZE],
                    b"b",
                    now,
                    &mut rng_a,
                    &mut unused,
                )
                .unwrap(),
            DecapResult::Done
        );
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, t(11), tai(2, 0), &mut rng_a, &mut init).unwrap();
        assert!(init[HANDSHAKE_INIT_SIZE - 16..].iter().any(|&b| b != 0));
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init, b"a", t(11), &mut rng_b, &mut unused).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
        assert!(
            tun_b.crypto_mut().dh_calls >= 2,
            "a cookie-authenticated initiation unlocks es and ss DH operations"
        );
    }

    #[test]
    fn concurrent_handshakes_keep_both_sessions_alive() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(26);
        let mut rng_b = StepRng(27);
        let now = t(10);

        // Both peers initiate before either response is consumed.
        let mut init_a = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, tai(1, 0), &mut rng_a, &mut init_a).unwrap();
        let mut init_b = [0u8; HANDSHAKE_INIT_SIZE];
        tun_b.initiate_handshake(0, now, tai(2, 0), &mut rng_b, &mut init_b).unwrap();

        // Each answers the other's initiation, installing a responder session in `next`.
        let mut resp_b = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut init_a, b"a", now, &mut rng_b, &mut resp_b).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );
        let mut resp_a = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut init_b, b"b", now, &mut rng_a, &mut resp_a).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: HANDSHAKE_RESP_SIZE }
        );

        // Each consumes the other's response and emits a confirmation keepalive.
        let mut confirm_a = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_a.decapsulate_in_place(&mut resp_b, b"b", now, &mut rng_a, &mut confirm_a).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: TRANSPORT_OVERHEAD }
        );
        let mut confirm_b = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b.decapsulate_in_place(&mut resp_a, b"a", now, &mut rng_b, &mut confirm_b).unwrap(),
            DecapResult::SendReply { peer_idx: Some(0), len: TRANSPORT_OVERHEAD }
        );

        // The unconfirmed responder session must survive in `next` until confirmed.
        assert!(tun_a.peers()[0].next.is_some());
        assert!(tun_b.peers()[0].next.is_some());

        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            tun_b
                .decapsulate_in_place(
                    &mut confirm_a[..TRANSPORT_OVERHEAD],
                    b"a",
                    now,
                    &mut rng_b,
                    &mut unused,
                )
                .unwrap(),
            DecapResult::Keepalive { peer_idx: 0 }
        );
        assert_eq!(
            tun_a
                .decapsulate_in_place(
                    &mut confirm_b[..TRANSPORT_OVERHEAD],
                    b"b",
                    now,
                    &mut rng_a,
                    &mut unused,
                )
                .unwrap(),
            DecapResult::Keepalive { peer_idx: 0 }
        );

        // Confirmation promotes the responder session and retires the initiator session.
        assert!(tun_a.peers()[0].previous.is_some());
        assert!(tun_b.peers()[0].previous.is_some());

        // Traffic flows in both directions on the two surviving sessions.
        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"a->b");
        let mut wire = [0u8; 128];
        let EncapResult::SendPacket { len, .. } =
            tun_a.encapsulate(&ip_buf[..ip_len], &mut wire, t(11)).unwrap()
        else {
            panic!("expected A to have a usable session");
        };
        assert!(matches!(
            tun_b
                .decapsulate_in_place(&mut wire[..len], b"a", t(11), &mut rng_b, &mut unused)
                .unwrap(),
            DecapResult::InnerPacket { .. }
        ));

        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 2], [10, 0, 0, 1], b"b->a");
        let EncapResult::SendPacket { len, .. } =
            tun_b.encapsulate(&ip_buf[..ip_len], &mut wire, t(11)).unwrap()
        else {
            panic!("expected B to have a usable session");
        };
        assert!(matches!(
            tun_a
                .decapsulate_in_place(&mut wire[..len], b"b", t(11), &mut rng_a, &mut unused)
                .unwrap(),
            DecapResult::InnerPacket { .. }
        ));
    }

    #[test]
    fn nonce_exhaustion_requests_a_rekey() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let priv_b = SecretKey::from(PRIVATE_B);
        let mut allowed_a = all_ips();
        let mut allowed_b = all_ips();
        let mut peers_a = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed_a, None)];
        let mut sessions_a = empty_sessions::<4, 3>();
        let mut peers_b = [make_peer(&mut crypto, &priv_b, &PRIVATE_A, &mut allowed_b, None)];
        let mut sessions_b = empty_sessions::<4, 3>();
        let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers_a),
            ManagedSlice::Borrowed(&mut sessions_a),
        );
        let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_b,
            ManagedSlice::Borrowed(&mut peers_b),
            ManagedSlice::Borrowed(&mut sessions_b),
        );
        let mut rng_a = StepRng(61);
        let mut rng_b = StepRng(62);
        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, t(10), tai(1, 0));

        let slot = tun_a.peers()[0].current.unwrap();
        tun_a.sessions.get_mut(slot).unwrap().send_nonce = REJECT_AFTER_MESSAGES;
        let mut ip_buf = [0u8; 64];
        let ip_len = write_ipv4(&mut ip_buf, [10, 0, 0, 1], [10, 0, 0, 2], b"ping");
        let mut wire = [0u8; 128];
        assert_eq!(
            tun_a.encapsulate(&ip_buf[..ip_len], &mut wire, t(10)),
            Ok(EncapResult::NeedsHandshake { peer_idx: 0 })
        );
        assert_eq!(
            tun_a.poll_timers(t(10)),
            Some(TunnelTimerEvent { peer_idx: 0, action: TimerAction::SendHandshakeInitiation })
        );
    }

    #[test]
    fn poll_timers_drains_multiple_peers() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let mut allowed_0 = all_ips();
        let mut allowed_1 = all_ips();
        let mut peers = [
            make_peer(
                &mut crypto,
                &priv_a,
                &PRIVATE_B,
                &mut allowed_0,
                Some(Duration::from_secs(25)),
            ),
            make_peer(
                &mut crypto,
                &priv_a,
                &PRIVATE_C,
                &mut allowed_1,
                Some(Duration::from_secs(25)),
            ),
        ];
        let mut sessions = empty_sessions::<4, 3>();
        let mut tun: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );
        let mut rng = StepRng(60);
        let now = t(10);
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];

        let first = tun.poll_timers(now).unwrap();
        assert_eq!(first.peer_idx, 0);
        assert_eq!(first.action, TimerAction::SendHandshakeInitiation);
        tun.initiate_handshake(0, now, tai(1, 0), &mut rng, &mut init).unwrap();

        let second = tun.poll_timers(now).unwrap();
        assert_eq!(second.peer_idx, 1);
        assert_eq!(second.action, TimerAction::SendHandshakeInitiation);
        tun.initiate_handshake(1, now, tai(2, 0), &mut rng, &mut init).unwrap();

        assert_eq!(tun.poll_timers(now), None);
    }

    #[test]
    fn sender_indices_avoid_collisions() {
        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from(PRIVATE_A);
        let mut allowed = all_ips();
        let mut peers = [make_peer(&mut crypto, &priv_a, &PRIVATE_B, &mut allowed, None)];
        let mut sessions = empty_sessions::<4, 3>();
        let mut tun: Tunnel<'_, SoftwareCrypto, 4> = Tunnel::new(
            SoftwareCrypto,
            priv_a,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );
        let mut rng = FixedIndexRng;

        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun.initiate_handshake(0, t(0), tai(1, 0), &mut rng, &mut init).unwrap();
        assert_eq!(HandshakeInitiation::from_bytes(&init).unwrap().sender_index.get(), 1);

        // The pending handshake already owns index 1, so the fallback probe must pick 2.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun.initiate_handshake(0, t(1), tai(2, 0), &mut rng, &mut init).unwrap();
        assert_eq!(HandshakeInitiation::from_bytes(&init).unwrap().sender_index.get(), 2);
    }
}
