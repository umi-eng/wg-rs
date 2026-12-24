//! Userspace `xarxa` + `wg-xarxa` example.
//!
//! Modes:
//! - `std-xarxa` (default): self-contained loopback demo between two `xarxa` WireGuard nodes.
//! - `std-xarxa server <listen_addr> <local_priv_hex> <peer_pub_hex>`: UDP echo server on inner `10.0.0.1:7777`.
//! - `std-xarxa client <peer_addr> <local_priv_hex> <peer_pub_hex>`: sends messages from `10.0.0.2` to `10.0.0.1:7777`.

use std::env;
use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::UdpSocket;
use std::thread;
use std::time::Duration as StdDuration;
use std::time::Instant as StdInstant;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;
use wg_proto::AllowedIp;
use wg_proto::Crypto;
use wg_proto::Instant as WgInstant;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::PeerConfig;
use wg_proto::PublicKey;
use wg_proto::SecretKey;
use wg_proto::SoftwareCrypto;
use wg_proto::Tai64n;
use wg_proto::Tunnel;
use wg_xarxa::DEFAULT_MTU;
use wg_xarxa::DEFAULT_OUTER_HEADROOM;
use wg_xarxa::SystemRandom;
use wg_xarxa::WgDriver;
use wg_xarxa::WgQueues;
use wg_xarxa::buf_size;
use xarxa::Stack;
use xarxa::StaticPool;
use xarxa::udp::SendError;
use xarxa::udp::UdpHandle;
use xarxa::wire::IpAddr;
use xarxa::wire::IpCidr;
use xarxa::wire::ListenSocketAddr;
use xarxa::wire::SocketAddr as XarxaSocketAddr;

/// Pool buffer size: inner MTU + WireGuard transport overhead + outer headroom.
const BUF_SIZE: usize = buf_size(DEFAULT_MTU, DEFAULT_OUTER_HEADROOM);

fn now_tai64n() -> Tai64n {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos())
}

fn parse_key_32(s: &str) -> Result<[u8; 32], String> {
    let s = s.trim();
    if let Ok(key) = const_base::Config::B64.decode::<32>(s.as_bytes()) {
        return Ok(key);
    }
    if let Ok(key) = const_base::Config::HEX.decode::<32>(s.as_bytes()) {
        return Ok(key);
    }
    Err(format!("expected a 32-byte base64 or 64-char hex key, got {} chars", s.len()))
}

struct Node {
    stack: Stack<'static>,
    inner_udp: UdpHandle,
    outer: UdpSocket,
    queues: &'static WgQueues,
    epoch: StdInstant,
}

impl Node {
    fn new(
        listen_addr: SocketAddr,
        inner_ip: Ipv4Addr,
        inner_port: u16,
        local_priv: [u8; 32],
        peer_pub: [u8; 32],
        peer_endpoint: Option<SocketAddr>,
    ) -> Self {
        let mut crypto = SoftwareCrypto;
        let secret = SecretKey::from(local_priv);
        let peer = Peer::new(
            &mut crypto,
            &secret,
            PeerConfig {
                public_key: PublicKey(peer_pub),
                preshared_key: None,
                allowed_ips: ManagedSlice::Owned(vec![AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)]),
                persistent_keepalive: None,
            },
        )
        .expect("valid peer key");

        let tunnel: Tunnel<'static, SoftwareCrypto> =
            Tunnel::new(SoftwareCrypto, secret, ManagedSlice::Owned(vec![peer]));
        let endpoints = ManagedSlice::Owned(vec![peer_endpoint]);
        let queues: &'static WgQueues = Box::leak(Box::new(WgQueues::new()));
        let driver = WgDriver::new(tunnel, endpoints, SystemRandom, queues);

        let pool = Box::leak(Box::new(StaticPool::<BUF_SIZE, 32>::new()));
        let seed =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        let mut stack = Stack::new(pool, seed);

        let wg_iface = stack.add_iface(Box::new(driver)).expect("add WireGuard interface");
        stack
            .iface(wg_iface)
            .set_ip_addrs([IpCidr::new(IpAddr::from(inner_ip), 24)])
            .expect("set inner IP address");

        let inner_udp = stack.add_udp_socket().expect("add inner UDP socket");
        stack
            .udp_socket(inner_udp)
            .bind(inner_port, ListenSocketAddr::UNSPECIFIED)
            .expect("bind inner UDP socket");

        let outer = UdpSocket::bind(listen_addr).expect("bind outer UDP socket");
        outer.set_nonblocking(true).unwrap();

        Self { stack, inner_udp, outer, queues, epoch: StdInstant::now() }
    }

    fn now(&self) -> WgInstant {
        WgInstant::from_millis(self.epoch.elapsed().as_millis() as u64)
    }

    /// Pumps outer UDP -> WireGuard -> xarxa -> WireGuard -> outer UDP.
    ///
    /// Handshakes and timers are driven by `WgDriver` inside `Stack::poll`.
    fn step(&mut self) {
        let now = self.now();
        self.queues.set_time(now, now_tai64n());

        // 1. Feed outer WireGuard datagrams into the driver.
        self.drain_outer();

        // 2. Poll the stack: decrypt ingress, deliver inner packets, encrypt
        //    egress, and run WireGuard timers.
        let xarxa_now = xarxa::time::Instant::from_millis(self.epoch.elapsed().as_millis() as u32);
        self.stack.poll(xarxa_now);

        // 3. Send encrypted packets and control replies over the outer socket.
        self.drain_egress();
    }

    fn drain_outer(&mut self) {
        loop {
            let Some(buf) = self.stack.udp_socket(self.inner_udp).alloc_buf() else { break };
            let mut buf = buf.into_driver_buf();
            buf.reserve(0);
            match self.outer.recv_from(buf.storage_mut()) {
                Ok((n, src)) => {
                    buf.set_len(n);
                    if self.queues.push_ingress(buf, src).is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("outer recv error: {e}");
                    break;
                }
            }
        }
    }

    fn drain_egress(&mut self) {
        while let Some(egress) = self.queues.take_egress() {
            if let Err(e) = self.outer.send_to(&egress.buf, egress.dst) {
                eprintln!("outer send error: {e}");
            }
        }
    }

    fn send_inner(&mut self, data: &[u8], dst: Ipv4Addr, port: u16) -> Result<(), SendError> {
        self.stack.udp_socket(self.inner_udp).send_slice(data, (IpAddr::from(dst), port))
    }

    fn recv_inner(&mut self) -> Option<(Vec<u8>, XarxaSocketAddr)> {
        let pkt = self.stack.udp_socket(self.inner_udp).recv().ok()?;
        Some((pkt.buf[..].to_vec(), pkt.meta.remote_addr))
    }

    /// Echoes every queued inner UDP datagram back to its sender, zero-copy.
    fn echo_all(&mut self) {
        loop {
            let pkt = match self.stack.udp_socket(self.inner_udp).recv() {
                Ok(pkt) => pkt,
                Err(_) => break,
            };
            println!(
                "Echoing {} bytes from {}: {:?}",
                pkt.buf.len(),
                pkt.meta.remote_addr,
                String::from_utf8_lossy(&pkt.buf)
            );
            let meta = pkt.meta;
            if let Err((e, _)) = self.stack.udp_socket(self.inner_udp).send_buf(pkt.buf, meta) {
                eprintln!("echo send error: {e}");
            }
        }
    }
}

fn run_loopback() {
    let mut crypto = SoftwareCrypto;
    let priv_server = [0x11u8; 32];
    let priv_client = [0x22u8; 32];
    let pub_server = crypto.public_key(&priv_server);
    let pub_client = crypto.public_key(&priv_client);

    let mut server = Node::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 0, 0, 1),
        7777,
        priv_server,
        pub_client,
        None,
    );
    let server_outer = server.outer.local_addr().unwrap();

    let mut client = Node::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Ipv4Addr::new(10, 0, 0, 2),
        8888,
        priv_client,
        pub_server,
        Some(server_outer),
    );

    println!("Loopback xarxa + WireGuard demo (server outer UDP {server_outer})");

    let server_inner = Ipv4Addr::new(10, 0, 0, 1);
    for i in 1..=3 {
        let msg = format!("hello over xarxa+wireguard #{i}");
        let mut got_reply = false;
        for attempt in 0..100u32 {
            // The first send triggers the handshake and is consumed by it, so
            // retry until the tunnel is up and the echo comes back.
            if attempt.is_multiple_of(20) {
                let _ = client.send_inner(msg.as_bytes(), server_inner, 7777);
            }
            client.step();
            server.step();
            server.echo_all();
            server.step();
            client.step();
            while let Some((data, meta)) = client.recv_inner() {
                if data == msg.as_bytes() {
                    println!(
                        "Client received echo from {}: {:?}",
                        meta,
                        String::from_utf8_lossy(&data)
                    );
                    got_reply = true;
                }
            }
            if got_reply {
                break;
            }
            thread::sleep(StdDuration::from_millis(2));
        }
        assert!(got_reply, "timed out waiting for echo #{i}");
    }
    println!("All xarxa + WireGuard messages echoed successfully.");
}

fn run_server(listen_addr: SocketAddr, local_priv: [u8; 32], peer_pub: [u8; 32]) {
    let mut node =
        Node::new(listen_addr, Ipv4Addr::new(10, 0, 0, 1), 7777, local_priv, peer_pub, None);
    println!(
        "WireGuard xarxa echo server listening on {} (inner 10.0.0.1:7777)",
        node.outer.local_addr().unwrap()
    );
    loop {
        node.step();
        node.echo_all();
        node.step();
        thread::sleep(StdDuration::from_millis(2));
    }
}

fn run_client(peer_addr: SocketAddr, local_priv: [u8; 32], peer_pub: [u8; 32]) {
    let mut node = Node::new(
        SocketAddr::from(([0, 0, 0, 0], 0)),
        Ipv4Addr::new(10, 0, 0, 2),
        8888,
        local_priv,
        peer_pub,
        Some(peer_addr),
    );
    println!("Connecting to WireGuard peer {peer_addr}...");
    let mut attempt = 0u32;
    loop {
        if attempt.is_multiple_of(20) {
            let _ = node.send_inner(b"ping from std-xarxa", Ipv4Addr::new(10, 0, 0, 1), 7777);
        }
        attempt += 1;
        node.step();
        if let Some((data, meta)) = node.recv_inner() {
            println!("Received reply from {}: {:?}", meta, String::from_utf8_lossy(&data));
            break;
        }
        thread::sleep(StdDuration::from_millis(5));
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        None | Some("loopback") => run_loopback(),
        Some("server") if args.len() == 5 => {
            let addr: SocketAddr = args[2].parse().expect("valid listen SocketAddr");
            let priv_k = parse_key_32(&args[3]).expect("valid base64 or hex private key");
            let peer_k = parse_key_32(&args[4]).expect("valid base64 or hex peer public key");
            run_server(addr, priv_k, peer_k);
        }
        Some("client") if args.len() == 5 => {
            let addr: SocketAddr = args[2].parse().expect("valid peer SocketAddr");
            let priv_k = parse_key_32(&args[3]).expect("valid base64 or hex private key");
            let peer_k = parse_key_32(&args[4]).expect("valid base64 or hex peer public key");
            run_client(addr, priv_k, peer_k);
        }
        _ => {
            eprintln!("Usage:");
            eprintln!("  std-xarxa [loopback]");
            eprintln!("  std-xarxa server <listen_ip:port> <local_priv_hex> <peer_pub_hex>");
            eprintln!("  std-xarxa client <peer_ip:port> <local_priv_hex> <peer_pub_hex>");
            std::process::exit(1);
        }
    }
}
