//! Interoperability tests against `wireguard-go`.
//!
//! These tests spawn the Go harness in `wireguard-go/main.go`, which runs the
//! real `golang.zx2c4.com/wireguard/device` implementation with a userspace TUN
//! backed by stdin/stdout. Set `WG_GO_HARNESS` to the harness binary to run
//! them; without it the tests are skipped so `cargo test` needs no Go toolchain.
//!
//! Build the harness with:
//!
//! ```sh
//! cd crates/wg-interop/wireguard-go && go build -o /tmp/wg-go-harness .
//! WG_GO_HARNESS=/tmp/wg-go-harness cargo test -p wg-interop --test interop_wireguard_go
//! ```

use std::fmt::Write as _;
use std::io::BufRead;
use std::io::BufReader;
use std::io::Read;
use std::io::Write;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::ChildStdin;
use std::process::ChildStdout;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration as StdDuration;

use wg_interop::TestRng;
use wg_interop::UdpNode;
use wg_interop::encode_socket_addr;
use wg_proto::AllowedIp;
use wg_proto::Crypto;
use wg_proto::DecapResult;
use wg_proto::EncapResult;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::PeerConfig;
use wg_proto::PublicKey;
use wg_proto::SecretKey;
use wg_proto::SoftwareCrypto;
use wg_proto::Tunnel;

const HARNESS_ENV: &str = "WG_GO_HARNESS";
const IO_TIMEOUT: StdDuration = StdDuration::from_secs(10);

fn harness_path() -> Option<PathBuf> {
    match std::env::var_os(HARNESS_ENV) {
        Some(path) if !path.is_empty() => Some(PathBuf::from(path)),
        _ => {
            eprintln!("skipping wireguard-go interop test: {HARNESS_ENV} is not set");
            None
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to a String cannot fail");
    }
    out
}

struct WgGoConfig {
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    peer_endpoint: SocketAddr,
    persistent_keepalive: Option<u16>,
}

/// A running `wireguard-go` device with its userspace TUN attached to pipes.
struct WgGoHarness {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    udp_addr: SocketAddr,
}

impl WgGoHarness {
    fn spawn(harness: &Path, config: &WgGoConfig) -> Self {
        let mut command = Command::new(harness);
        command
            .arg("--private-key")
            .arg(hex(&config.private_key))
            .arg("--peer-public-key")
            .arg(hex(&config.peer_public_key))
            .arg("--peer-endpoint")
            .arg(config.peer_endpoint.to_string())
            .arg("--listen-port")
            .arg("0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(psk) = config.preshared_key {
            command.arg("--preshared-key").arg(hex(&psk));
        }
        if let Some(keepalive) = config.persistent_keepalive {
            command.arg("--persistent-keepalive").arg(keepalive.to_string());
        }

        let mut child = command
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", harness.display()));
        let stdin = child.stdin.take().expect("harness stdin is piped");
        let stdout = child.stdout.take().expect("harness stdout is piped");
        let mut stdout = BufReader::new(stdout);

        let mut ready = String::new();
        stdout.read_line(&mut ready).expect("failed to read harness READY line");
        let port = ready
            .trim()
            .strip_prefix("READY ")
            .unwrap_or_else(|| panic!("unexpected harness output: {ready:?}"))
            .parse::<u16>()
            .expect("harness reported an invalid UDP port");

        Self { child, stdin, stdout, udp_addr: SocketAddr::from(([127, 0, 0, 1], port)) }
    }

    /// Hands an inner IP packet to wireguard-go, which encrypts and sends it.
    fn send_inner(&mut self, packet: &[u8]) {
        self.stdin.write_all(&(packet.len() as u32).to_be_bytes()).unwrap();
        self.stdin.write_all(packet).unwrap();
        self.stdin.flush().unwrap();
    }

    /// Returns the next inner IP packet decrypted by wireguard-go.
    fn recv_inner(&mut self) -> Vec<u8> {
        let mut len = [0u8; 4];
        self.stdout.read_exact(&mut len).expect("failed to read inner packet length");
        let mut packet = vec![0u8; u32::from_be_bytes(len) as usize];
        self.stdout.read_exact(&mut packet).expect("failed to read inner packet");
        packet
    }
}

impl Drop for WgGoHarness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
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

fn make_ipv6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let payload_len = payload.len() as u16;
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}

fn build_tunnel(
    local_private: [u8; 32],
    peer_public: [u8; 32],
    psk: Option<[u8; 32]>,
) -> Tunnel<'static, SoftwareCrypto> {
    let mut crypto = SoftwareCrypto;
    let local = SecretKey::from(local_private);
    let peer = Peer::new(
        &mut crypto,
        &local,
        PeerConfig {
            public_key: PublicKey(peer_public),
            preshared_key: psk.map(SecretKey::from),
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

fn bind_node(tunnel: Tunnel<'static, SoftwareCrypto>, seed: u64) -> UdpNode<'static> {
    let node = UdpNode::bind(SocketAddr::from(([127, 0, 0, 1], 0)), tunnel, seed).unwrap();
    node.socket.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    node
}

fn spawn_harness(
    harness: &Path,
    node: &mut UdpNode<'_>,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    psk: Option<[u8; 32]>,
) -> WgGoHarness {
    let go = WgGoHarness::spawn(
        harness,
        &WgGoConfig {
            private_key,
            peer_public_key,
            preshared_key: psk,
            peer_endpoint: node.local_addr().unwrap(),
            persistent_keepalive: None,
        },
    );
    node.peer_endpoints[0] = Some(go.udp_addr);
    go
}

/// Receives datagrams until an inner IP packet arrives, skipping keepalives.
fn recv_inner_packet(node: &mut UdpNode<'_>, rx: &mut [u8]) -> Vec<u8> {
    for _ in 0..8 {
        if let Some(packet) = node.recv_one(rx).unwrap().unwrap() {
            return packet;
        }
    }
    panic!("wireguard-go did not deliver an inner packet");
}

/// Decapsulates one datagram and returns the raw result, forwarding any reply.
fn recv_decap(node: &mut UdpNode<'_>, rx: &mut [u8]) -> DecapResult {
    let (n, src) = node.socket.recv_from(rx).unwrap();
    let mut addr = [0u8; 18];
    let src_slice = encode_socket_addr(src, &mut addr);
    let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
    let mut rng = TestRng::new(1);
    let now = node.now();
    let result = node
        .tunnel
        .decapsulate_in_place(&mut rx[..n], src_slice, now, &mut rng, &mut reply)
        .unwrap();
    if let DecapResult::SendReply { len, .. } = result {
        node.socket.send_to(&reply[..len], src).unwrap();
    }
    result
}

fn exchange_data(node: &mut UdpNode<'_>, go: &mut WgGoHarness, rx: &mut [u8]) {
    // Exercise 16-byte padding boundaries and IPv4 total-length stripping.
    for size in [1usize, 7, 15, 16, 17, 63, 250, 1000] {
        let payload: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(31)).collect();

        let ip4 = make_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), &payload);
        assert!(matches!(node.send_ip(&ip4).unwrap(), EncapResult::SendPacket { .. }));
        assert_eq!(go.recv_inner(), ip4);

        let ip4_reply = make_ipv4(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1), &payload);
        go.send_inner(&ip4_reply);
        assert_eq!(recv_inner_packet(node, rx), ip4_reply);
    }

    let ip6 = make_ipv6(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        b"embedded ipv6 over wireguard",
    );
    assert!(matches!(node.send_ip(&ip6).unwrap(), EncapResult::SendPacket { .. }));
    assert_eq!(go.recv_inner(), ip6);

    let ip6_reply = make_ipv6(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        b"embedded ipv6 reply over wireguard",
    );
    go.send_inner(&ip6_reply);
    assert_eq!(recv_inner_packet(node, rx), ip6_reply);
}

#[test]
fn wg_proto_initiates_to_wireguard_go() {
    let Some(harness) = harness_path() else { return };

    for psk in [None, Some([0xa5u8; 32])] {
        let wg_private = [0x11u8; 32];
        let go_private = [0x22u8; 32];
        let wg_public = SoftwareCrypto.public_key(&wg_private);
        let go_public = SoftwareCrypto.public_key(&go_private);

        let mut node = bind_node(build_tunnel(wg_private, go_public, psk), 42);
        let mut go = spawn_harness(&harness, &mut node, go_private, wg_public, psk);

        let mut rx = [0u8; 2048];
        node.initiate_handshake(0).unwrap();
        // The response is consumed and a key-confirmation keepalive is sent back.
        assert!(node.recv_one(&mut rx).unwrap().unwrap().is_none());

        exchange_data(&mut node, &mut go, &mut rx);
    }
}

#[test]
fn wireguard_go_initiates_to_wg_proto() {
    let Some(harness) = harness_path() else { return };

    for psk in [None, Some([0x5au8; 32])] {
        let wg_private = [0x33u8; 32];
        let go_private = [0x44u8; 32];
        let wg_public = SoftwareCrypto.public_key(&wg_private);
        let go_public = SoftwareCrypto.public_key(&go_private);

        let mut node = bind_node(build_tunnel(wg_private, go_public, psk), 77);
        let mut go = spawn_harness(&harness, &mut node, go_private, wg_public, psk);

        let mut rx = [0u8; 2048];
        let first = make_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            b"wireguard-go initiates",
        );
        // Staging an inner packet makes wireguard-go initiate the handshake.
        go.send_inner(&first);
        // wg-proto answers the initiation with a handshake response.
        assert!(node.recv_one(&mut rx).unwrap().unwrap().is_none());
        // wireguard-go then sends the staged packet (possibly after a keepalive).
        assert_eq!(recv_inner_packet(&mut node, &mut rx), first);

        exchange_data(&mut node, &mut go, &mut rx);
    }
}

#[test]
fn wireguard_go_retries_with_cookie_after_cookie_reply() {
    let Some(harness) = harness_path() else { return };

    let wg_private = [0x55u8; 32];
    let go_private = [0x66u8; 32];
    let wg_public = SoftwareCrypto.public_key(&wg_private);
    let go_public = SoftwareCrypto.public_key(&go_private);

    let mut node = bind_node(build_tunnel(wg_private, go_public, None), 123);
    let mut go = spawn_harness(&harness, &mut node, go_private, wg_public, None);

    // Force wg-proto to demand a MAC2 cookie from the first initiation.
    node.tunnel.set_under_load(true);

    let mut rx = [0u8; 2048];
    let msg = make_ipv4(Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2), b"cookie retry");
    go.send_inner(&msg);

    // The first initiation is answered with a CookieReply instead of a response.
    assert!(node.recv_one(&mut rx).unwrap().unwrap().is_none());
    // wireguard-go retries after RekeyTimeout (5 s) with MAC2; wg-proto responds.
    assert!(node.recv_one(&mut rx).unwrap().unwrap().is_none());
    // The staged packet follows the completed handshake.
    assert_eq!(recv_inner_packet(&mut node, &mut rx), msg);
}

#[test]
fn wireguard_go_keepalive_is_accepted_by_wg_proto() {
    let Some(harness) = harness_path() else { return };

    let wg_private = [0x99u8; 32];
    let go_private = [0xaau8; 32];
    let wg_public = SoftwareCrypto.public_key(&wg_private);
    let go_public = SoftwareCrypto.public_key(&go_private);

    let mut node = bind_node(build_tunnel(wg_private, go_public, None), 321);
    let go = WgGoHarness::spawn(
        &harness,
        &WgGoConfig {
            private_key: go_private,
            peer_public_key: wg_public,
            preshared_key: None,
            peer_endpoint: node.local_addr().unwrap(),
            persistent_keepalive: Some(1),
        },
    );
    node.peer_endpoints[0] = Some(go.udp_addr);
    let mut go = go;

    let mut rx = [0u8; 2048];
    // Persistent keepalive makes wireguard-go initiate immediately.
    assert!(node.recv_one(&mut rx).unwrap().unwrap().is_none());
    // The staged keepalive confirms the session and must decrypt cleanly.
    assert_eq!(recv_decap(&mut node, &mut rx), DecapResult::Keepalive { peer_idx: 0 });

    exchange_data(&mut node, &mut go, &mut rx);
}
