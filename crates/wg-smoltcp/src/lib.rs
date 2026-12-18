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
    SmolInstant::from_millis(now.as_millis() as i64)
}

/// Converts a `smoltcp::time::Instant` to a `wg_proto::Instant`.
#[inline]
pub fn from_smoltcp_instant(now: SmolInstant) -> WgInstant {
    WgInstant::from_millis(now.total_millis().max(0) as u64)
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
    const REPLAY_WORDS: usize = 128,
> {
    tunnel: Tunnel<'a, C, REPLAY_WORDS>,
    rx_buf: [u8; BUF_SIZE],
    rx_ready: Option<(usize, usize)>,
    tx_buf: [u8; BUF_SIZE],
    tx_ready: Option<(usize, usize)>,
    tx_error: Option<TunnelError>,
    handshake_needed: Option<usize>,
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
            tx_error: None,
            handshake_needed: None,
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
    /// Call this after every `smoltcp` poll. A reply generated while a packet is
    /// still staged replaces it, so an undrained packet can be lost.
    pub fn take_tx(&mut self) -> Option<(usize, &[u8])> {
        let (peer_idx, len) = self.tx_ready.take()?;
        Some((peer_idx, &self.tx_buf[..len]))
    }

    /// Takes the last error from staging an outbound packet, if any.
    pub fn take_tx_error(&mut self) -> Option<TunnelError> {
        self.tx_error.take()
    }

    /// Returns a peer index that needs a handshake initiated due to an outbound packet.
    pub fn take_handshake_needed(&mut self) -> Option<usize> {
        self.handshake_needed.take()
    }

    /// Drives WireGuard timers and writes any due handshake initiation or keepalive into `out_buf`.
    ///
    /// Returns `Some((peer_idx, len))` if `out_buf[..len]` should be sent over UDP.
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
    tx_error: &'a mut Option<TunnelError>,
    handshake_needed: &'a mut Option<usize>,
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
        let Some(dst) = self.tx_buf.get_mut(start..end) else {
            // `len` exceeds the staging buffer; drop the packet instead of panicking.
            return f(&mut []);
        };
        let res = f(dst);

        match self.tunnel.encapsulate_in_place(self.tx_buf, len, self.now) {
            Ok(EncapResult::SendPacket { peer_idx, len: wire_len, .. }) => {
                *self.tx_ready = Some((peer_idx, wire_len));
            }
            Ok(EncapResult::NeedsHandshake { peer_idx }) => {
                self.tx_buf[start..end].zeroize();
                *self.handshake_needed = Some(peer_idx);
            }
            Err(e) => {
                self.tx_buf[start..end].zeroize();
                *self.tx_error = Some(e);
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
        // Deliver ingress even while a TX packet is staged: gating this on
        // `tx_ready` lets an undrained packet stall the interface indefinitely.
        let (offset, len) = self.rx_ready.take()?;
        let rx = WgRxToken { buf: &mut self.rx_buf[offset..offset + len] };
        let tx = WgTxToken {
            tunnel: &mut self.tunnel,
            tx_buf: &mut self.tx_buf,
            tx_ready: &mut self.tx_ready,
            tx_error: &mut self.tx_error,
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
            tx_error: &mut self.tx_error,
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
    use wg_proto::HANDSHAKE_RESP_SIZE;
    use wg_proto::ManagedSlice;
    use wg_proto::Peer;
    use wg_proto::RandomError;
    use wg_proto::SecretKey;
    use wg_proto::SoftwareCrypto;
    use wg_proto::routing::RoutingError;

    struct TestRng;

    impl Random for TestRng {
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
            dest.fill(0x42);
            Ok(())
        }
    }

    fn device<'a>(peers: &'a mut [Peer<'a, 4>]) -> WgDevice<'a, SoftwareCrypto, 1420, 1488, 4> {
        let tunnel =
            Tunnel::new(SoftwareCrypto, SecretKey::from([1u8; 32]), ManagedSlice::Borrowed(peers));
        WgDevice::new(tunnel)
    }

    #[test]
    fn tx_token_rejects_lengths_beyond_the_staging_buffer() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut dev = device(&mut peers);
        let token = dev.transmit(SmolInstant::from_millis(0)).unwrap();

        // 1488 + 16 would index past the buffer; the closure sees an empty slice.
        assert_eq!(token.consume(1488, |buf| buf.len()), 0);
    }

    #[test]
    fn tx_token_exposes_the_requested_length() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut dev = device(&mut peers);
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
        let mut dev = device(&mut peers);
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
    fn receive_delivers_ingress_while_tx_is_staged() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut dev = device(&mut peers);
        dev.rx_ready = Some((0, 4));
        dev.tx_ready = Some((0, 32));

        assert!(dev.receive(SmolInstant::from_millis(0)).is_some());
    }

    #[test]
    fn tx_token_records_staging_errors() {
        let mut peers: [Peer<'_, 4>; 0] = [];
        let mut dev = device(&mut peers);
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
}
