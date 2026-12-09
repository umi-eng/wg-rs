//! Userspace UDP mock runner and `std` helpers for testing `wg-proto`.

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::{Instant as StdInstant, SystemTime, UNIX_EPOCH},
};
use wg_proto::{
    DecapResult, EncapResult, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE, Instant, Random,
    SoftwareCrypto, Tai64n, Tunnel, TunnelError,
};

/// Simple xorshift64* PRNG for deterministic or seeded userspace tests.
pub struct TestRng(u64);

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
}

impl Random for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let val = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
    }
}

/// Returns current wall-clock time as a TAI64N timestamp.
pub fn now_tai64n() -> Tai64n {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos())
}

/// Encodes a `SocketAddr` into opaque bytes for WireGuard cookie MAC2 generation.
pub fn encode_socket_addr(addr: SocketAddr, out: &mut [u8; 18]) -> &[u8] {
    match addr {
        SocketAddr::V4(v4) => {
            out[..4].copy_from_slice(&v4.ip().octets());
            out[4..6].copy_from_slice(&v4.port().to_be_bytes());
            &out[..6]
        }
        SocketAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.ip().octets());
            out[16..18].copy_from_slice(&v6.port().to_be_bytes());
            &out[..18]
        }
    }
}

/// Minimal userspace UDP node wrapping a [`Tunnel`] for loopback integration tests.
pub struct UdpNode<'a> {
    pub tunnel: Tunnel<'a, SoftwareCrypto>,
    pub socket: UdpSocket,
    pub peer_endpoints: Vec<Option<SocketAddr>>,
    epoch: StdInstant,
    rng: TestRng,
}

impl<'a> UdpNode<'a> {
    pub fn bind(
        addr: SocketAddr,
        tunnel: Tunnel<'a, SoftwareCrypto>,
        seed: u64,
    ) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        let peer_endpoints = vec![None; tunnel.peers().len()];
        Ok(Self {
            tunnel,
            socket,
            peer_endpoints,
            epoch: StdInstant::now(),
            rng: TestRng::new(seed),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn now(&self) -> Instant {
        Instant::from_millis(self.epoch.elapsed().as_millis() as u64)
    }

    pub fn initiate_handshake(&mut self, peer_idx: usize) -> Result<(), TunnelError> {
        let mut buf = [0u8; HANDSHAKE_INIT_SIZE];
        let now = self.now();
        let len = self
            .tunnel
            .initiate_handshake(peer_idx, now, now_tai64n(), &mut self.rng, &mut buf)?;
        if let Some(ep) = self.peer_endpoints[peer_idx] {
            let _ = self.socket.send_to(&buf[..len], ep);
        }
        Ok(())
    }

    pub fn send_ip(&mut self, ip_packet: &[u8]) -> Result<EncapResult, TunnelError> {
        let mut buf = vec![0u8; wg_proto::transport_packet_len(ip_packet.len())];
        let res = self.tunnel.encapsulate(ip_packet, &mut buf, self.now())?;
        if let EncapResult::SendPacket { peer_idx, len, .. } = res
            && let Some(ep) = self.peer_endpoints[peer_idx]
        {
            let _ = self.socket.send_to(&buf[..len], ep);
        }
        Ok(res)
    }

    /// Receives one UDP datagram, feeds it to the tunnel, sends any immediate reply,
    /// and returns the decrypted inner IP packet if one arrived.
    pub fn recv_one(&mut self, rx_buf: &mut [u8]) -> io::Result<Result<Option<Vec<u8>>, TunnelError>> {
        let (n, src) = self.socket.recv_from(rx_buf)?;
        let mut addr_bytes = [0u8; 18];
        let src_slice = encode_socket_addr(src, &mut addr_bytes);
        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let now = self.now();

        match self
            .tunnel
            .decapsulate_in_place(&mut rx_buf[..n], src_slice, now, &mut self.rng, &mut reply_buf)
        {
            Ok(DecapResult::SendReply { peer_idx, len }) => {
                if let Some(idx) = peer_idx {
                    self.peer_endpoints[idx] = Some(src);
                }
                self.socket.send_to(&reply_buf[..len], src)?;
                Ok(Ok(None))
            }
            Ok(DecapResult::InnerPacket {
                peer_idx,
                offset,
                len,
            }) => {
                self.peer_endpoints[peer_idx] = Some(src);
                Ok(Ok(Some(rx_buf[offset..offset + len].to_vec())))
            }
            Ok(DecapResult::Keepalive { peer_idx }) => {
                self.peer_endpoints[peer_idx] = Some(src);
                Ok(Ok(None))
            }
            Ok(DecapResult::Done) => Ok(Ok(None)),
            Err(e) => Ok(Err(e)),
        }
    }
}
