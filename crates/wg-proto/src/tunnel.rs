//! Top-level WireGuard tunnel managing peers, handshakes, and zero-copy packet dispatch.

use crate::{
    cookie::{CookieGenerator, derive_mac1_key},
    crypto::{Crypto, CryptoError, PublicKey, Random, SecretKey},
    noise::{
        HandshakeError, begin_consume_initiation, consume_response, create_initiation,
        create_response, finish_consume_initiation,
    },
    peer::Peer,
    routing::{RoutingError, parse_inner_ip},
    session::{Session, SessionError},
    time::{Instant, Tai64n},
    timers::{REKEY_AFTER_MESSAGES, REKEY_AFTER_TIME, TimerAction},
    wire::{
        COOKIE_REPLY_SIZE, CookieReply, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE,
        HandshakeInitiation, HandshakeResponse, PacketKind, TRANSPORT_HEADER_SIZE,
        TRANSPORT_OVERHEAD, TransportHeader, WireError, classify,
    },
};
use core::net::IpAddr;
use managed::ManagedSlice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelError {
    InvalidPeerIndex,
    NoRoute,
    DisallowedSourceIp,
    UnknownSession,
    BufferTooSmall,
    Wire(WireError),
    Routing(RoutingError),
    Handshake(HandshakeError),
    Session(SessionError),
    Crypto(CryptoError),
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

/// Result of encapsulating an outbound IP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncapResult {
    /// Encrypted WireGuard transport packet written to buffer (`0..len`).
    SendPacket {
        peer_idx: usize,
        len: usize,
        needs_rekey: bool,
    },
    /// Peer has no active session; caller should initiate a handshake.
    NeedsHandshake { peer_idx: usize },
}

/// Result of processing an inbound WireGuard UDP payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecapResult {
    /// Decrypted inner IP packet resides in-place at `buf[offset..offset + len]`.
    InnerPacket {
        peer_idx: usize,
        offset: usize,
        len: usize,
    },
    /// Valid empty keepalive received.
    Keepalive { peer_idx: usize },
    /// Control packet processed (e.g., CookieReply); nothing to send.
    Done,
    /// Protocol reply written into `reply_buf[..len]` (HandshakeResponse, CookieReply, or key-confirmation keepalive).
    SendReply {
        peer_idx: Option<usize>,
        len: usize,
    },
}

/// Timer event emitted by [`Tunnel::poll_timers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelTimerEvent {
    pub peer_idx: usize,
    pub action: TimerAction,
}

/// WireGuard protocol engine parameterized by a [`Crypto`] backend and backed by `ManagedSlice` peers.
pub struct Tunnel<'a, C: Crypto, const REPLAY_WORDS: usize = 32> {
    local_private: SecretKey,
    local_public: PublicKey,
    local_mac1_key: [u8; 32],
    cookie_gen: CookieGenerator,
    peers: ManagedSlice<'a, Peer<'a, REPLAY_WORDS>>,
    under_load: bool,
    crypto: C,
}

impl<'a, C: Crypto, const REPLAY_WORDS: usize> Tunnel<'a, C, REPLAY_WORDS> {
    pub fn new(
        mut crypto: C,
        local_private: SecretKey,
        peers: ManagedSlice<'a, Peer<'a, REPLAY_WORDS>>,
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
            under_load: false,
            crypto,
        }
    }

    pub fn local_public_key(&self) -> PublicKey {
        self.local_public
    }

    pub fn peers(&self) -> &[Peer<'a, REPLAY_WORDS>] {
        &self.peers
    }

    pub fn peers_mut(&mut self) -> &mut [Peer<'a, REPLAY_WORDS>] {
        &mut self.peers
    }

    pub fn crypto_mut(&mut self) -> &mut C {
        &mut self.crypto
    }

    /// Enables or disables MAC2/CookieReply DoS mitigation on incoming handshakes.
    pub fn set_under_load(&mut self, under_load: bool) {
        self.under_load = under_load;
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

    fn alloc_index(&self, rng: &mut impl Random) -> u32 {
        let mut bytes = [0u8; 4];
        for _ in 0..16 {
            rng.fill_bytes(&mut bytes);
            let idx = u32::from_le_bytes(bytes);
            if idx != 0 && !self.peers.iter().any(|p| p.owns_index(idx)) {
                return idx;
            }
        }
        // Fallback linear probe if RNG returned colliding values.
        let mut idx = u32::from_le_bytes(bytes).max(1);
        while self.peers.iter().any(|p| p.owns_index(idx)) {
            idx = idx.wrapping_add(1).max(1);
        }
        idx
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
        let local_index = self.alloc_index(rng);
        let msg = HandshakeInitiation::from_bytes_mut(out)?;
        let peer = &mut self.peers[peer_idx];

        let pending = create_initiation(
            &mut self.crypto,
            rng,
            &self.local_public,
            &peer.public_key,
            &peer.static_dh.0,
            &peer.mac1_key,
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
    /// and ensure `buf.len() >= transport_packet_len(ip_len)`.
    pub fn encapsulate_in_place(
        &mut self,
        buf: &mut [u8],
        ip_len: usize,
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        if buf.len() < TRANSPORT_HEADER_SIZE + ip_len {
            return Err(TunnelError::BufferTooSmall);
        }
        let info = parse_inner_ip(&buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + ip_len])?;
        let peer_idx = self.route_peer(info.dst).ok_or(TunnelError::NoRoute)?;
        self.encapsulate_for_peer_in_place(peer_idx, buf, ip_len, now)
    }

    /// Convenience wrapper that copies `ip_packet` into `out` and encrypts it.
    pub fn encapsulate(
        &mut self,
        ip_packet: &[u8],
        out: &mut [u8],
        now: Instant,
    ) -> Result<EncapResult, TunnelError> {
        let end = TRANSPORT_HEADER_SIZE + ip_packet.len();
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
        let peer = self
            .peers
            .get_mut(peer_idx)
            .ok_or(TunnelError::InvalidPeerIndex)?;

        let Some(session) = peer.current.as_mut() else {
            peer.timers.request_rekey();
            return Ok(EncapResult::NeedsHandshake { peer_idx });
        };
        if session.is_expired(now) {
            peer.timers.request_rekey();
            return Ok(EncapResult::NeedsHandshake { peer_idx });
        }

        let wire_len =
            session.encrypt_in_place(&mut self.crypto, buf, plaintext_len, now)?;
        let needs_rekey = session.send_nonce >= REKEY_AFTER_MESSAGES
            || (session.is_initiator
                && now.saturating_duration_since(session.created_at) >= REKEY_AFTER_TIME);
        if needs_rekey {
            peer.timers.request_rekey();
        }
        peer.timers.on_data_sent(now, plaintext_len == 0);

        Ok(EncapResult::SendPacket {
            peer_idx,
            len: wire_len,
            needs_rekey,
        })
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
        let mut parsed = begin_consume_initiation(
            &mut self.crypto,
            &self.local_private,
            &self.local_public,
            &self.local_mac1_key,
            msg,
        )?;

        if self.under_load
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
            );
            return Ok(DecapResult::SendReply {
                peer_idx: None,
                len: COOKIE_REPLY_SIZE,
            });
        }

        let peer_idx = self
            .peers
            .iter()
            .position(|p| p.public_key == parsed.remote_static)
            .ok_or(TunnelError::Handshake(HandshakeError::UnknownPeer))?;

        let local_index = self.alloc_index(rng);
        let peer = &mut self.peers[peer_idx];

        let ts = finish_consume_initiation(
            &mut self.crypto,
            &mut parsed,
            &peer.static_dh.0,
            &peer.last_timestamp,
        )?;
        peer.last_timestamp = ts;

        let resp_msg = HandshakeResponse::from_bytes_mut(reply_buf)?;
        let keys = create_response(
            &mut self.crypto,
            rng,
            &parsed,
            &peer.preshared_key,
            &peer.mac1_key,
            &mut peer.cookie,
            local_index,
            now,
            resp_msg,
        )?;

        let session = Session::new(
            local_index,
            parsed.remote_index,
            keys.send_key,
            keys.recv_key,
            now,
            false,
        );
        peer.install_responder_session(session);

        Ok(DecapResult::SendReply {
            peer_idx: Some(peer_idx),
            len: HANDSHAKE_RESP_SIZE,
        })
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
        let expected_mac1 =
            crate::cookie::compute_mac1(&mut self.crypto, &self.local_mac1_key, msg.mac1_input());
        if !crate::crypto::ct_eq(&expected_mac1, &msg.mac1) {
            return Err(TunnelError::Handshake(HandshakeError::InvalidMac1));
        }

        if self.under_load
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
            );
            return Ok(DecapResult::SendReply {
                peer_idx: None,
                len: COOKIE_REPLY_SIZE,
            });
        }

        let peer_idx = self
            .peers
            .iter()
            .position(|p| {
                p.pending
                    .as_ref()
                    .is_some_and(|pend| pend.local_index == receiver_index)
            })
            .ok_or(TunnelError::Handshake(HandshakeError::UnexpectedResponse))?;

        let peer = &mut self.peers[peer_idx];
        let pending = peer
            .pending
            .as_ref()
            .ok_or(TunnelError::Handshake(HandshakeError::UnexpectedResponse))?;

        let keys = consume_response(
            &mut self.crypto,
            &self.local_private,
            &self.local_mac1_key,
            &peer.preshared_key,
            pending,
            msg,
        )?;

        let session = Session::new(
            receiver_index,
            msg.sender_index.get(),
            keys.send_key,
            keys.recv_key,
            now,
            true,
        );
        peer.install_initiator_session(session);

        // Send a 32-byte key-confirmation keepalive immediately so the responder promotes `next`.
        if reply_buf.len() < TRANSPORT_OVERHEAD {
            return Err(TunnelError::BufferTooSmall);
        }
        let session = peer.current.as_mut().expect("just installed");
        let len = session.encrypt_in_place(&mut self.crypto, reply_buf, 0, now)?;
        peer.timers.on_data_sent(now, true);

        Ok(DecapResult::SendReply {
            peer_idx: Some(peer_idx),
            len,
        })
    }

    fn handle_cookie_reply(&mut self, buf: &[u8], now: Instant) -> Result<DecapResult, TunnelError> {
        let msg = CookieReply::from_bytes(buf)?;
        let receiver_index = msg.receiver_index.get();

        let peer = self
            .peers
            .iter_mut()
            .find(|p| p.owns_index(receiver_index))
            .ok_or(TunnelError::UnknownSession)?;

        peer.cookie
            .consume_reply(&mut self.crypto, &peer.cookie_key, msg, now)?;
        Ok(DecapResult::Done)
    }

    fn handle_transport(&mut self, buf: &mut [u8], now: Instant) -> Result<DecapResult, TunnelError> {
        let hdr = TransportHeader::parse(buf)?;
        let receiver_index = hdr.receiver_index.get();

        let mut found: Option<(usize, SessionSlot)> = None;
        for (idx, peer) in self.peers.iter().enumerate() {
            if peer
                .current
                .as_ref()
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Current));
                break;
            }
            if peer
                .next
                .as_ref()
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Next));
                break;
            }
            if peer
                .previous
                .as_ref()
                .is_some_and(|s| s.local_index == receiver_index)
            {
                found = Some((idx, SessionSlot::Previous));
                break;
            }
        }

        let (peer_idx, slot) = found.ok_or(TunnelError::UnknownSession)?;
        let peer = &mut self.peers[peer_idx];

        let session = match slot {
            SessionSlot::Current => peer.current.as_mut(),
            SessionSlot::Next => peer.next.as_mut(),
            SessionSlot::Previous => peer.previous.as_mut(),
        }
        .ok_or(TunnelError::UnknownSession)?;

        let padded_len = session.decrypt_in_place(&mut self.crypto, buf, now)?;

        if slot == SessionSlot::Next {
            peer.confirm_next_session();
        }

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
    pub fn poll_timers(&mut self, now: Instant) -> Option<TunnelTimerEvent> {
        for (peer_idx, peer) in self.peers.iter_mut().enumerate() {
            if let Some(action) = peer.poll_timers(now) {
                return Some(TunnelTimerEvent { peer_idx, action });
            }
        }
        None
    }

    /// Returns the earliest future instant at which [`Self::poll_timers`] may fire.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.peers
            .iter()
            .filter_map(|p| p.next_deadline())
            .min()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionSlot {
    Current,
    Next,
    Previous,
}
