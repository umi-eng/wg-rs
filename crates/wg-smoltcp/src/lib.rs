//! `no_std` `smoltcp::phy::Device` (`Medium::Ip`) adapter for [`wg_proto::Tunnel`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use smoltcp::phy::Device;
use smoltcp::phy::DeviceCapabilities;
use smoltcp::phy::Medium;
use smoltcp::phy::RxToken;
use smoltcp::phy::TxToken;
use smoltcp::time::Instant as SmolInstant;
use wg_proto::Crypto;
use wg_proto::DecapResult;
use wg_proto::EncapResult;
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::Instant as WgInstant;
use wg_proto::Random;
use wg_proto::TRANSPORT_HEADER_SIZE;
use wg_proto::TRANSPORT_OVERHEAD;
use wg_proto::Tai64n;
use wg_proto::TimerAction;
use wg_proto::Tunnel;
use wg_proto::TunnelError;
use wg_proto::padded_len;
use zeroize::Zeroize;

/// Default WireGuard inner MTU (1500 - 20 IPv4 - 8 UDP - 32 WG = 1440; 1420 leaves IPv6 margin).
pub const DEFAULT_MTU: usize = 1420;

/// Wire buffer size needed for an inner packet of `MTU` bytes (`16 + padded(MTU) + 16`).
pub const fn wire_buf_size(mtu: usize) -> usize {
    TRANSPORT_OVERHEAD + padded_len(mtu)
}

/// Result of feeding an incoming UDP datagram into [`WgDevice`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum IngestResult {
    /// Decrypted inner IP packet is staged for the next `smoltcp` `Interface::poll`.
    PacketReady {
        /// Peer that sent the packet.
        peer_idx: usize,
    },
    /// Protocol reply was written into `reply_buf[..len]` and must be sent back to the sender.
    SendReply {
        /// Peer that triggered the reply, if known.
        peer_idx: Option<usize>,
        /// Length of the reply in `reply_buf`.
        len: usize,
    },
    /// Valid keepalive received; no inner packet to deliver.
    Keepalive {
        /// Peer that sent the keepalive.
        peer_idx: usize,
    },
    /// Control message processed (e.g. `CookieReply`); nothing to send.
    Done,
}

/// Converts a `wg_proto::Instant` (ms) to a `smoltcp::time::Instant` (us).
#[inline]
pub fn to_smoltcp_instant(now: WgInstant) -> SmolInstant {
    let micros = now.as_millis().saturating_mul(1000);
    SmolInstant::from_micros(i64::try_from(micros).unwrap_or(i64::MAX))
}

/// Converts a `smoltcp::time::Instant` to a `wg_proto::Instant`.
#[inline]
pub fn from_smoltcp_instant(now: SmolInstant) -> WgInstant {
    WgInstant::from_millis(u64::try_from(now.total_millis()).unwrap_or(0))
}

const PENDING_QUEUE_LEN: usize = 4;

fn push<T: Copy>(queue: &mut [Option<T>; PENDING_QUEUE_LEN], value: T) {
    if let Some(slot) = queue.iter_mut().find(|slot| slot.is_none()) {
        *slot = Some(value);
    }
}

fn push_unique<T: Copy + PartialEq>(queue: &mut [Option<T>; PENDING_QUEUE_LEN], value: T) {
    if queue.contains(&Some(value)) {
        return;
    }
    push(queue, value);
}

fn pop<T: Copy>(queue: &mut [Option<T>; PENDING_QUEUE_LEN]) -> Option<T> {
    queue.iter_mut().find_map(|slot| slot.take())
}

/// `smoltcp` Layer-3 IP device backed by a [`wg_proto::Tunnel`].
///
/// Uses fixed-size staging buffers (`BUF_SIZE >= wire_buf_size(MTU)`) so no heap
/// allocation is required.
pub struct WgDevice<
    'a,
    C: Crypto,
    const MTU: usize = DEFAULT_MTU,
    const BUF_SIZE: usize = 1488,
    const REPLAY_WORDS: usize = 16,
> {
    tunnel: Tunnel<'a, C, REPLAY_WORDS>,
    rx_buf: [u8; BUF_SIZE],
    rx_ready: Option<(usize, usize)>,
    tx_buf: [u8; BUF_SIZE],
    tx_ready: Option<(usize, usize)>,
    tx_errors: [Option<TunnelError>; PENDING_QUEUE_LEN],
    handshake_needed: [Option<usize>; PENDING_QUEUE_LEN],
}

impl<'a, C: Crypto, const MTU: usize, const BUF_SIZE: usize, const REPLAY_WORDS: usize> Drop
    for WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>
{
    fn drop(&mut self) {
        self.rx_buf.zeroize();
        self.tx_buf.zeroize();
    }
}

impl<'a, C: Crypto, const MTU: usize, const BUF_SIZE: usize, const REPLAY_WORDS: usize>
    WgDevice<'a, C, MTU, BUF_SIZE, REPLAY_WORDS>
{
    /// Creates a device wrapping `tunnel` with fixed-size staging buffers.
    pub fn new(tunnel: Tunnel<'a, C, REPLAY_WORDS>) -> Self {
        const { assert!(BUF_SIZE >= wire_buf_size(MTU), "BUF_SIZE must be >= wire_buf_size(MTU)") };
        Self {
            tunnel,
            rx_buf: [0u8; BUF_SIZE],
            rx_ready: None,
            tx_buf: [0u8; BUF_SIZE],
            tx_ready: None,
            tx_errors: [None; PENDING_QUEUE_LEN],
            handshake_needed: [None; PENDING_QUEUE_LEN],
        }
    }

    /// Returns the wrapped WireGuard tunnel.
    pub fn tunnel(&self) -> &Tunnel<'a, C, REPLAY_WORDS> {
        &self.tunnel
    }

    /// Returns the wrapped WireGuard tunnel mutably.
    pub fn tunnel_mut(&mut self) -> &mut Tunnel<'a, C, REPLAY_WORDS> {
        &mut self.tunnel
    }

    /// Returns a mutable reference to the RX staging buffer so the outer UDP socket
    /// can receive directly into it for zero-copy decryption via [`Self::ingest_rx_buf`].
    ///
    /// Do not write here while [`Self::has_rx_packet`] is `true`; it would overwrite
    /// the packet staged for `smoltcp`.
    pub fn rx_buf_mut(&mut self) -> &mut [u8] {
        &mut self.rx_buf
    }

    /// Returns `true` if a decrypted inner IP packet is waiting for `smoltcp` to consume.
    pub fn has_rx_packet(&self) -> bool {
        self.rx_ready.is_some()
    }

    /// Processes `len` bytes already written into [`Self::rx_buf_mut`].
    ///
    /// Returns [`TunnelError::RxBufferFull`] if a decrypted packet is still staged;
    /// let `smoltcp` consume it before ingesting another datagram.
    pub fn ingest_rx_buf(
        &mut self,
        len: usize,
        src_addr: &[u8],
        now: WgInstant,
        rng: &mut impl Random,
        reply_buf: &mut [u8],
    ) -> Result<IngestResult, TunnelError> {
        if len > BUF_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        if self.rx_ready.is_some() {
            return Err(TunnelError::RxBufferFull);
        }
        match self.tunnel.decapsulate_in_place(
            &mut self.rx_buf[..len],
            src_addr,
            now,
            rng,
            reply_buf,
        )? {
            DecapResult::InnerPacket { peer_idx, offset, len } => {
                self.rx_ready = Some((offset, len));
                Ok(IngestResult::PacketReady { peer_idx })
            }
            DecapResult::SendReply { peer_idx, len } => {
                Ok(IngestResult::SendReply { peer_idx, len })
            }
            DecapResult::Keepalive { peer_idx } => Ok(IngestResult::Keepalive { peer_idx }),
            DecapResult::Done => Ok(IngestResult::Done),
        }
    }

    /// Copies `datagram` into the internal RX buffer and processes it.
    pub fn ingest_udp(
        &mut self,
        datagram: &[u8],
        src_addr: &[u8],
        now: WgInstant,
        rng: &mut impl Random,
        reply_buf: &mut [u8],
    ) -> Result<IngestResult, TunnelError> {
        if datagram.len() > BUF_SIZE {
            return Err(TunnelError::BufferTooSmall);
        }
        if self.rx_ready.is_some() {
            return Err(TunnelError::RxBufferFull);
        }
        self.rx_buf[..datagram.len()].copy_from_slice(datagram);
        self.ingest_rx_buf(datagram.len(), src_addr, now, rng, reply_buf)
    }

    /// Takes an encrypted outbound WireGuard packet produced by `smoltcp`, if any.
    ///
    /// Call this after every `smoltcp` poll. While a packet is staged, ingress is
    /// refused so a reply cannot overwrite it.
    pub fn take_tx(&mut self) -> Option<(usize, &[u8])> {
        let (peer_idx, len) = self.tx_ready.take()?;
        Some((peer_idx, &self.tx_buf[..len]))
    }

    /// Takes the next error from staging an outbound packet, if any.
    pub fn take_tx_error(&mut self) -> Option<TunnelError> {
        pop(&mut self.tx_errors)
    }

    /// Returns the next peer index that needs a handshake initiated due to an outbound packet.
    pub fn take_handshake_needed(&mut self) -> Option<usize> {
        pop(&mut self.handshake_needed)
    }

    /// Drives WireGuard timers and writes any due handshake initiation or keepalive into `out_buf`.
    ///
    /// Returns `Some((peer_idx, len))` if `out_buf[..len]` should be sent over UDP.
    /// Only one due event is returned per call; call again until `Ok(None)` to
    /// drain all peers.
    pub fn poll_timers(
        &mut self,
        now: WgInstant,
        tai64n: Tai64n,
        rng: &mut impl Random,
        out_buf: &mut [u8],
    ) -> Result<Option<(usize, usize)>, TunnelError> {
        let Some(ev) = self.tunnel.poll_timers(now) else {
            return Ok(None);
        };
        match ev.action {
            TimerAction::SendHandshakeInitiation => {
                if out_buf.len() < HANDSHAKE_INIT_SIZE {
                    return Err(TunnelError::BufferTooSmall);
                }
                let len = self.tunnel.initiate_handshake(ev.peer_idx, now, tai64n, rng, out_buf)?;
                Ok(Some((ev.peer_idx, len)))
            }
            TimerAction::SendKeepalive => {
                match self.tunnel.encapsulate_keepalive(ev.peer_idx, out_buf, now)? {
                    EncapResult::SendPacket { peer_idx, len, .. } => Ok(Some((peer_idx, len))),
                    EncapResult::NeedsHandshake { .. } => Ok(None),
                }
            }
            TimerAction::ZeroKeys => Ok(None),
        }
    }

    /// Earliest instant at which [`Self::poll_timers`] may need to run.
    pub fn next_deadline(&self) -> Option<WgInstant> {
        self.tunnel.next_deadline()
    }
}

/// RX token handing a decrypted inner IP packet to `smoltcp`.
pub struct WgRxToken<'a> {
    buf: &'a mut [u8],
}

impl RxToken for WgRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let res = f(self.buf);
        self.buf.zeroize();
        res
    }
}

/// TX token staging an outbound inner IP packet and encrypting it in place.
pub struct WgTxToken<'a, 't, C: Crypto, const BUF_SIZE: usize, const REPLAY_WORDS: usize> {
    tunnel: &'a mut Tunnel<'t, C, REPLAY_WORDS>,
    tx_buf: &'a mut [u8; BUF_SIZE],
    tx_ready: &'a mut Option<(usize, usize)>,
    tx_errors: &'a mut [Option<TunnelError>; PENDING_QUEUE_LEN],
    handshake_needed: &'a mut [Option<usize>; PENDING_QUEUE_LEN],
    now: WgInstant,
}

impl<C: Crypto, const BUF_SIZE: usize, const REPLAY_WORDS: usize> TxToken
    for WgTxToken<'_, '_, C, BUF_SIZE, REPLAY_WORDS>
{
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let start = TRANSPORT_HEADER_SIZE;
        let end = start.saturating_add(len);
        // `TxToken::consume` requires a buffer of exactly `len` bytes; fail
        // explicitly rather than handing smoltcp a short slice to index.
        let Some(dst) = self.tx_buf.get_mut(start..end) else {
            panic!("packet length {len} exceeds WgDevice staging buffer");
        };
        let res = f(dst);

        match self.tunnel.encapsulate_in_place(self.tx_buf, len, self.now) {
            Ok(EncapResult::SendPacket { peer_idx, len: wire_len, .. }) => {
                *self.tx_ready = Some((peer_idx, wire_len));
            }
            Ok(EncapResult::NeedsHandshake { peer_idx }) => {
                self.tx_buf[start..end].zeroize();
                push_unique(self.handshake_needed, peer_idx);
            }
            Err(e) => {
                self.tx_buf[start..end].zeroize();
                push(self.tx_errors, e);
            }
        }

        res
    }
}

impl<'t, C: Crypto, const MTU: usize, const BUF_SIZE: usize, const REPLAY_WORDS: usize> Device
    for WgDevice<'t, C, MTU, BUF_SIZE, REPLAY_WORDS>
{
    type RxToken<'a>
        = WgRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = WgTxToken<'a, 't, C, BUF_SIZE, REPLAY_WORDS>
    where
        Self: 'a;

    fn receive(
        &mut self,
        timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        // The reply token shares `tx_buf` with a staged ciphertext, so refuse
        // ingress until the caller drains it with `take_tx`.
        if self.tx_ready.is_some() {
            return None;
        }
        let (offset, len) = self.rx_ready.take()?;
        let rx = WgRxToken { buf: &mut self.rx_buf[offset..offset + len] };
        let tx = WgTxToken {
            tunnel: &mut self.tunnel,
            tx_buf: &mut self.tx_buf,
            tx_ready: &mut self.tx_ready,
            tx_errors: &mut self.tx_errors,
            handshake_needed: &mut self.handshake_needed,
            now: from_smoltcp_instant(timestamp),
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        if self.tx_ready.is_some() {
            return None;
        }
        Some(WgTxToken {
            tunnel: &mut self.tunnel,
            tx_buf: &mut self.tx_buf,
            tx_ready: &mut self.tx_ready,
            tx_errors: &mut self.tx_errors,
            handshake_needed: &mut self.handshake_needed,
            now: from_smoltcp_instant(timestamp),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv4Addr;
    use wg_proto::AllowedIp;
    use wg_proto::Crypto;
    use wg_proto::HANDSHAKE_INIT_SIZE;
    use wg_proto::HANDSHAKE_RESP_SIZE;
    use wg_proto::ManagedSlice;
    use wg_proto::Peer;
    use wg_proto::PeerConfig;
    use wg_proto::PublicKey;
    use wg_proto::RandomError;
    use wg_proto::SecretKey;
    use wg_proto::SoftwareCrypto;
    use wg_proto::Tai64n;
    use wg_proto::routing::RoutingError;
    use wg_proto::session::Session;

    struct TestRng;

    impl Random for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            dest.fill(0x42);
            Ok(())
        }
    }

    fn device<'a>(
        peers: &'a mut [Peer<'a, 4>],
        sessions: &'a mut [Option<Session<4>>],
    ) -> WgDevice<'a, SoftwareCrypto, 1420, 1488, 4> {
        let tunnel = Tunnel::new(
            SoftwareCrypto,
            SecretKey::from([1u8; 32]),
            ManagedSlice::Borrowed(peers),
            ManagedSlice::Borrowed(sessions),
        );
        WgDevice::new(tunnel)
    }

    #[cfg(feature = "proto-ipv4")]
    fn complete_handshake(
        tun_a: &mut Tunnel<'_, SoftwareCrypto, 4>,
        tun_b: &mut Tunnel<'_, SoftwareCrypto, 4>,
        rng_a: &mut impl Random,
        rng_b: &mut impl Random,
        now: WgInstant,
    ) {
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        tun_a.initiate_handshake(0, now, Tai64n::from_unix(1, 0), rng_a, &mut init).unwrap();
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        tun_b.decapsulate_in_place(&mut init, b"a", now, rng_b, &mut resp).unwrap();
        let mut confirm = [0u8; HANDSHAKE_RESP_SIZE];
        tun_a.decapsulate_in_place(&mut resp, b"b", now, rng_a, &mut confirm).unwrap();
        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        tun_b
            .decapsulate_in_place(&mut confirm[..TRANSPORT_OVERHEAD], b"a", now, rng_b, &mut unused)
            .unwrap();
    }

    #[test]
    #[should_panic(expected = "exceeds WgDevice staging buffer")]
    fn tx_token_rejects_lengths_beyond_the_staging_buffer() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();

        token.consume(1488, |buf| buf.len());
    }

    #[test]
    fn tx_token_exposes_the_requested_length() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();

        let seen = token.consume(100, |buf| {
            buf.fill(0);
            buf.len()
        });
        assert_eq!(seen, 100);
    }

    #[test]
    fn ingest_rejects_a_second_packet_while_one_is_staged() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        dev.rx_ready = Some((0, 4));
        dev.rx_buf[..4].copy_from_slice(&[1, 2, 3, 4]);

        let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
        let now = WgInstant::from_millis(0);
        assert_eq!(
            dev.ingest_udp(&[9; 4], b"a", now, &mut TestRng, &mut reply),
            Err(TunnelError::RxBufferFull)
        );
        assert_eq!(
            dev.ingest_rx_buf(4, b"a", now, &mut TestRng, &mut reply),
            Err(TunnelError::RxBufferFull)
        );
        // The staged packet must not be overwritten.
        assert_eq!(&dev.rx_buf[..4], &[1, 2, 3, 4]);
    }

    #[test]
    fn receive_refuses_ingress_while_tx_is_staged() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        dev.rx_ready = Some((0, 4));
        dev.tx_ready = Some((0, 32));

        assert!(dev.receive(SmolInstant::from_millis(0)).is_none());
        dev.tx_ready = None;
        assert!(dev.receive(SmolInstant::from_millis(0)).is_some());
    }

    #[test]
    fn tx_token_records_staging_errors() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();

        token.consume(20, |buf| buf.fill(0xff));

        assert_eq!(
            dev.take_tx_error(),
            Some(TunnelError::Routing(RoutingError::UnknownIpVersion(15)))
        );
        assert!(
            dev.tx_buf[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + 20].iter().all(|&b| b == 0)
        );
    }

    #[test]
    fn tx_token_queues_multiple_errors() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut sessions: [Option<Session<4>>; 0] = [];
        let mut dev = device(&mut peers, &mut sessions);
        for _ in 0..2 {
            let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();
            token.consume(20, |buf| buf.fill(0xff));
        }

        assert_eq!(
            dev.take_tx_error(),
            Some(TunnelError::Routing(RoutingError::UnknownIpVersion(15)))
        );
        assert_eq!(
            dev.take_tx_error(),
            Some(TunnelError::Routing(RoutingError::UnknownIpVersion(15)))
        );
        assert_eq!(dev.take_tx_error(), None);
    }

    #[test]
    fn tx_token_queues_handshakes_for_multiple_peers() {
        let mut crypto = SoftwareCrypto;
        let local = SecretKey::from([1u8; 32]);
        let pub0 = PublicKey(crypto.public_key(&[2u8; 32]));
        let pub1 = PublicKey(crypto.public_key(&[3u8; 32]));
        let mut allowed0 = [AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 32)];
        let mut allowed1 = [AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 2), 32)];
        let mut peers = [
            Peer::new(PeerConfig {
                public_key: pub0,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(&mut allowed0),
                persistent_keepalive: None,
            }),
            Peer::new(PeerConfig {
                public_key: pub1,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(&mut allowed1),
                persistent_keepalive: None,
            }),
        ];
        let mut sessions: [Option<Session<4>>; 3] = core::array::from_fn(|_| None);
        let tunnel = Tunnel::new(
            SoftwareCrypto,
            local,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );
        let mut dev: WgDevice<'_, SoftwareCrypto, 1420, 1488, 4> = WgDevice::new(tunnel);

        let mut pkt = [0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        pkt[12..16].copy_from_slice(&[10, 0, 0, 9]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();
        token.consume(20, |buf| buf.copy_from_slice(&pkt));
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();
        token.consume(20, |buf| buf.copy_from_slice(&pkt));

        assert_eq!(dev.take_handshake_needed(), Some(0));
        assert_eq!(dev.take_handshake_needed(), Some(1));
        assert_eq!(dev.take_handshake_needed(), None);
    }

    #[test]
    fn poll_timers_drains_multiple_peers() {
        let mut crypto = SoftwareCrypto;
        let local = SecretKey::from([1u8; 32]);
        let pub0 = PublicKey(crypto.public_key(&[2u8; 32]));
        let pub1 = PublicKey(crypto.public_key(&[3u8; 32]));
        let mut allowed0 = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut allowed1 = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peers = [
            Peer::new(PeerConfig {
                public_key: pub0,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(&mut allowed0),
                persistent_keepalive: Some(wg_proto::Duration::from_secs(25)),
            }),
            Peer::new(PeerConfig {
                public_key: pub1,
                preshared_key: None,
                allowed_ips: ManagedSlice::Borrowed(&mut allowed1),
                persistent_keepalive: Some(wg_proto::Duration::from_secs(25)),
            }),
        ];
        let mut sessions: [Option<Session<4>>; 3] = core::array::from_fn(|_| None);
        let tunnel = Tunnel::new(
            SoftwareCrypto,
            local,
            ManagedSlice::Borrowed(&mut peers),
            ManagedSlice::Borrowed(&mut sessions),
        );
        let mut dev: WgDevice<'_, SoftwareCrypto, 1420, 1488, 4> = WgDevice::new(tunnel);
        let mut rng = TestRng;
        let mut out = [0u8; HANDSHAKE_INIT_SIZE];
        let now = WgInstant::from_millis(0);

        let first =
            dev.poll_timers(now, Tai64n::from_unix(1, 0), &mut rng, &mut out).unwrap().unwrap();
        assert_eq!(first.0, 0);
        let second =
            dev.poll_timers(now, Tai64n::from_unix(2, 0), &mut rng, &mut out).unwrap().unwrap();
        assert_eq!(second.0, 1);
        assert!(
            dev.poll_timers(now, Tai64n::from_unix(3, 0), &mut rng, &mut out).unwrap().is_none()
        );
    }

    #[test]
    fn instant_conversions_saturate() {
        assert_eq!(
            to_smoltcp_instant(WgInstant::from_millis(u64::MAX)),
            SmolInstant::from_micros(i64::MAX)
        );
        assert_eq!(from_smoltcp_instant(SmolInstant::from_micros(-1)), WgInstant::from_millis(0));
        assert_eq!(
            from_smoltcp_instant(SmolInstant::from_millis(i64::MAX / 1000)),
            WgInstant::from_millis((i64::MAX / 1000) as u64)
        );
        assert_eq!(
            to_smoltcp_instant(WgInstant::from_millis(1234)),
            SmolInstant::from_millis(1234)
        );
    }

    #[test]
    #[cfg(feature = "proto-ipv4")]
    fn interface_receive_does_not_overwrite_staged_tx() {
        use smoltcp::iface::Config;
        use smoltcp::iface::Interface;
        use smoltcp::iface::SocketSet;
        use smoltcp::iface::SocketStorage;
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::socket::udp::PacketBuffer;
        use smoltcp::socket::udp::PacketMetadata;
        use smoltcp::socket::udp::Socket as UdpSocket;
        use smoltcp::wire::HardwareAddress;
        use smoltcp::wire::Icmpv4Packet;
        use smoltcp::wire::Icmpv4Repr;
        use smoltcp::wire::IpAddress;
        use smoltcp::wire::IpCidr;
        use smoltcp::wire::IpProtocol;
        use smoltcp::wire::Ipv4Address;
        use smoltcp::wire::Ipv4Packet;
        use smoltcp::wire::Ipv4Repr;

        let mut crypto = SoftwareCrypto;
        let priv_a = SecretKey::from([0x11; 32]);
        let priv_b = SecretKey::from([0x22; 32]);
        let pub_a = PublicKey(crypto.public_key(priv_a.as_bytes()));
        let pub_b = PublicKey(crypto.public_key(priv_b.as_bytes()));
        let mut allowed_a = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut allowed_b = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
        let mut peers_a = [Peer::new(PeerConfig {
            public_key: pub_b,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_a),
            persistent_keepalive: None,
        })];
        let mut peers_b = [Peer::new(PeerConfig {
            public_key: pub_a,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_b),
            persistent_keepalive: None,
        })];
        let mut sessions_a: [Option<Session<4>>; 3] = core::array::from_fn(|_| None);
        let mut sessions_b: [Option<Session<4>>; 3] = core::array::from_fn(|_| None);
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
        let mut rng_a = TestRng;
        let mut rng_b = TestRng;
        let now = WgInstant::from_millis(1000);
        complete_handshake(&mut tun_a, &mut tun_b, &mut rng_a, &mut rng_b, now);

        let mut dev: WgDevice<'_, SoftwareCrypto, 1420, 1488, 4> = WgDevice::new(tun_a);
        let mut iface =
            Interface::new(Config::new(HardwareAddress::Ip), &mut dev, to_smoltcp_instant(now));
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 24)).unwrap();
        });

        let mut rx_meta = [PacketMetadata::EMPTY; 1];
        let mut rx_payload = [0u8; 64];
        let mut tx_meta = [PacketMetadata::EMPTY; 1];
        let mut tx_payload = [0u8; 64];
        let mut udp = UdpSocket::new(
            PacketBuffer::new(&mut rx_meta[..], &mut rx_payload[..]),
            PacketBuffer::new(&mut tx_meta[..], &mut tx_payload[..]),
        );
        udp.bind(1234).unwrap();
        udp.send_slice(b"pending", (IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)), 4321)).unwrap();
        let mut sock_storage = [SocketStorage::EMPTY; 1];
        let mut sockets = SocketSet::new(&mut sock_storage[..]);
        sockets.add(udp);

        iface.poll(to_smoltcp_instant(now), &mut dev, &mut sockets);
        assert!(dev.tx_ready.is_some());

        let icmp_data = [0xAA, 0xBB, 0xCC, 0xDD];
        let icmp_repr = Icmpv4Repr::EchoRequest { ident: 0x1234, seq_no: 1, data: &icmp_data };
        let ipv4_repr = Ipv4Repr {
            src_addr: Ipv4Address::new(10, 0, 0, 2),
            dst_addr: Ipv4Address::new(10, 0, 0, 1),
            next_header: IpProtocol::Icmp,
            hop_limit: 64,
            payload_len: icmp_repr.buffer_len(),
        };
        let mut inner = [0u8; 64];
        let inner_len = ipv4_repr.buffer_len() + icmp_repr.buffer_len();
        ipv4_repr.emit(
            &mut Ipv4Packet::new_unchecked(&mut inner[..ipv4_repr.buffer_len()]),
            &ChecksumCapabilities::default(),
        );
        icmp_repr.emit(
            &mut Icmpv4Packet::new_unchecked(&mut inner[ipv4_repr.buffer_len()..inner_len]),
            &ChecksumCapabilities::default(),
        );
        let mut wire = [0u8; 128];
        let EncapResult::SendPacket { len, .. } =
            tun_b.encapsulate(&inner[..inner_len], &mut wire, now).unwrap()
        else {
            panic!("expected an encrypted packet");
        };
        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        assert_eq!(
            dev.ingest_udp(&wire[..len], b"b", now, &mut rng_b, &mut reply_buf).unwrap(),
            IngestResult::PacketReady { peer_idx: 0 }
        );

        iface.poll(to_smoltcp_instant(now), &mut dev, &mut sockets);
        assert!(dev.has_rx_packet());

        let (peer_idx, pending) = dev.take_tx().unwrap();
        assert_eq!(peer_idx, 0);
        let mut pending_copy = [0u8; 128];
        pending_copy[..pending.len()].copy_from_slice(pending);
        let DecapResult::InnerPacket { offset, len, .. } = tun_b
            .decapsulate_in_place(
                &mut pending_copy[..pending.len()],
                b"a",
                now,
                &mut rng_b,
                &mut reply_buf,
            )
            .unwrap()
        else {
            panic!("expected an inner packet");
        };
        assert_eq!(&pending_copy[offset + 20 + 8..offset + len], b"pending");

        iface.poll(to_smoltcp_instant(now), &mut dev, &mut sockets);
        let (peer_idx, reply) = dev.take_tx().unwrap();
        assert_eq!(peer_idx, 0);
        let mut reply_copy = [0u8; 128];
        reply_copy[..reply.len()].copy_from_slice(reply);
        let DecapResult::InnerPacket { offset, len, .. } = tun_b
            .decapsulate_in_place(
                &mut reply_copy[..reply.len()],
                b"a",
                now,
                &mut rng_b,
                &mut reply_buf,
            )
            .unwrap()
        else {
            panic!("expected an inner packet");
        };
        let ipv4 = Ipv4Packet::new_checked(&reply_copy[offset..offset + len]).unwrap();
        assert_eq!(ipv4.next_header(), IpProtocol::Icmp);
        let icmp = Icmpv4Packet::new_checked(ipv4.payload()).unwrap();
        let icmp_repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(icmp_repr, Icmpv4Repr::EchoReply { ident: 0x1234, seq_no: 1, .. }));
    }
}
