//! Userspace UDP mock runner and `std` helpers for testing `wg-proto`.

use std::io;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::time::Instant as StdInstant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use wg_proto::DecapResult;
use wg_proto::EncapResult;
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::Instant;
use wg_proto::Random;
use wg_proto::RandomError;
use wg_proto::SoftwareCrypto;
use wg_proto::Tai64n;
use wg_proto::Tunnel;
use wg_proto::TunnelError;

/// Simple xorshift64* PRNG for deterministic or seeded userspace tests.
pub struct TestRng(u64);

impl TestRng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
}

impl Random for TestRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RandomError> {
        for chunk in dest.chunks_mut(8) {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            let val = self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_le_bytes();
            chunk.copy_from_slice(&val[..chunk.len()]);
        }
        Ok(())
    }
}

/// Returns current wall-clock time as a TAI64N timestamp.
pub fn now_tai64n() -> Tai64n {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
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
        let len =
            self.tunnel.initiate_handshake(peer_idx, now, now_tai64n(), &mut self.rng, &mut buf)?;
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
    pub fn recv_one(
        &mut self,
        rx_buf: &mut [u8],
    ) -> io::Result<Result<Option<Vec<u8>>, TunnelError>> {
        let (n, src) = self.socket.recv_from(rx_buf)?;
        let mut addr_bytes = [0u8; 18];
        let src_slice = encode_socket_addr(src, &mut addr_bytes);
        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let now = self.now();

        match self.tunnel.decapsulate_in_place(
            &mut rx_buf[..n],
            src_slice,
            now,
            &mut self.rng,
            &mut reply_buf,
        ) {
            Ok(DecapResult::SendReply { peer_idx, len }) => {
                if let Some(idx) = peer_idx {
                    self.peer_endpoints[idx] = Some(src);
                }
                self.socket.send_to(&reply_buf[..len], src)?;
                Ok(Ok(None))
            }
            Ok(DecapResult::InnerPacket { peer_idx, offset, len }) => {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;
    use std::time::Duration as StdDuration;
    use wg_proto::AllowedIp;
    use wg_proto::Crypto;
    use wg_proto::ManagedSlice;
    use wg_proto::Peer;
    use wg_proto::PeerConfig;
    use wg_proto::PublicKey;
    use wg_proto::SecretKey;
    use wg_proto::wire::WireError;

    fn make_tunnel(
        local_private: [u8; 32],
        remote_private: [u8; 32],
    ) -> Tunnel<'static, SoftwareCrypto> {
        let mut crypto = SoftwareCrypto;
        let local = SecretKey::from(local_private);
        let remote_public = PublicKey(crypto.public_key(&remote_private));
        let peer = Peer::new(
            &mut crypto,
            &local,
            PeerConfig {
                public_key: remote_public,
                preshared_key: None,
                allowed_ips: ManagedSlice::Owned(vec![
                    AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0),
                    AllowedIp::v6(Ipv6Addr::UNSPECIFIED, 0),
                ]),
                persistent_keepalive: None,
            },
        )
        .unwrap();
        Tunnel::new(SoftwareCrypto, local, ManagedSlice::Owned(vec![peer]))
    }

    fn make_ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn test_rng_is_seeded_and_chunk_stable() {
        let mut zero_seed = TestRng::new(0);
        let mut one_seed = TestRng::new(1);
        let mut from_zero = [0u8; 13];
        let mut from_one = [0u8; 13];
        zero_seed.fill_bytes(&mut from_zero);
        one_seed.fill_bytes(&mut from_one);
        assert_eq!(from_zero, from_one, "seed 0 is remapped to 1");
        assert!(from_zero.iter().any(|&b| b != 0));

        let mut other = TestRng::new(2);
        let mut from_two = [0u8; 13];
        other.fill_bytes(&mut from_two);
        assert_ne!(from_zero, from_two);

        // The same seed replays the same stream for partial 8-byte chunks.
        let mut replay = TestRng::new(1);
        let mut long = [0u8; 16];
        replay.fill_bytes(&mut long);
        assert_eq!(from_zero, long[..13]);
    }

    #[test]
    fn socket_addresses_encode_as_ip_then_port() {
        let mut out = [0u8; 18];

        let v4 = SocketAddr::from(([192, 168, 1, 10], 51820));
        let encoded = encode_socket_addr(v4, &mut out);
        assert_eq!(encoded, &[192, 168, 1, 10, 0xCA, 0x6C]);

        let v6_addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let encoded = encode_socket_addr(SocketAddr::from((v6_addr, 51820)), &mut out);
        assert_eq!(encoded.len(), 18);
        assert_eq!(&encoded[..16], &v6_addr.octets());
        assert_eq!(&encoded[16..], &[0xCA, 0x6C]);
    }

    #[test]
    fn now_tai64n_uses_the_current_unix_time() {
        let now = now_tai64n();
        assert_ne!(now, Tai64n::ZERO);
        // The TAI64 label for any current Unix time starts with 0x40.
        assert_eq!(now.as_bytes()[0], 0x40);
    }

    #[test]
    fn udp_nodes_complete_a_handshake_and_exchange_packets() {
        let mut node_a = UdpNode::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            make_tunnel([0x11; 32], [0x22; 32]),
            1,
        )
        .unwrap();
        let mut node_b = UdpNode::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            make_tunnel([0x22; 32], [0x11; 32]),
            2,
        )
        .unwrap();
        for node in [&node_a, &node_b] {
            node.socket.set_read_timeout(Some(StdDuration::from_secs(2))).unwrap();
        }

        node_a.peer_endpoints[0] = Some(node_b.local_addr().unwrap());
        node_b.peer_endpoints[0] = Some(node_a.local_addr().unwrap());
        // Force the cookie exchange so both outstanding reply kinds are exercised.
        node_b.tunnel.set_under_load(true);

        let mut rx = [0u8; 2048];

        // 1. B answers the first initiation with a CookieReply.
        node_a.initiate_handshake(0).unwrap();
        assert!(node_b.recv_one(&mut rx).unwrap().unwrap().is_none());

        // 2. A consumes the CookieReply (nothing to forward).
        assert!(node_a.recv_one(&mut rx).unwrap().unwrap().is_none());

        // 3. A retransmits with MAC2 and B answers with a Handshake Response.
        // (B never recorded the first initiation's timestamp, so no clock advance is needed.)
        node_a.initiate_handshake(0).unwrap();
        assert!(node_b.recv_one(&mut rx).unwrap().unwrap().is_none());

        // 4. A consumes the response and sends the confirmation keepalive.
        assert!(node_a.recv_one(&mut rx).unwrap().unwrap().is_none());

        // 5. B consumes the keepalive and confirms its session.
        assert!(node_b.recv_one(&mut rx).unwrap().unwrap().is_none());
        assert!(node_b.tunnel.peers()[0].has_active_session(node_b.now()));

        // 6. IPv4 traffic flows in both directions.
        let ping = make_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            b"ping over udp loopback",
        );
        node_a.send_ip(&ping).unwrap();
        assert_eq!(node_b.recv_one(&mut rx).unwrap().unwrap().unwrap(), ping);

        let pong = make_ipv4(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            b"pong over udp loopback",
        );
        node_b.send_ip(&pong).unwrap();
        assert_eq!(node_a.recv_one(&mut rx).unwrap().unwrap().unwrap(), pong);

        // 7. Malformed datagrams surface as tunnel errors rather than panics.
        let raw = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        raw.send_to(&[4u8, 0, 0], node_a.local_addr().unwrap()).unwrap();
        assert_eq!(node_a.recv_one(&mut rx).unwrap(), Err(TunnelError::Wire(WireError::TooShort)));
    }
}
