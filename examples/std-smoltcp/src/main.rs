//! Userspace `smoltcp` + `wg-smoltcp` example.
//!
//! Modes:
//! - `std-smoltcp` (default): self-contained loopback demo between two `smoltcp` WireGuard nodes.
//! - `std-smoltcp server <listen_addr> <local_priv_hex> <peer_pub_hex>`: UDP echo server on inner `10.0.0.1:7777`.
//! - `std-smoltcp client <peer_addr> <local_priv_hex> <peer_pub_hex>`: sends messages from `10.0.0.2` to `10.0.0.1:7777`.

use smoltcp::iface::Config;
use smoltcp::iface::Interface;
use smoltcp::iface::SocketSet;
use smoltcp::socket::udp;
use smoltcp::socket::udp::PacketBuffer;
use smoltcp::socket::udp::PacketMetadata;
use smoltcp::wire::HardwareAddress;
use smoltcp::wire::IpAddress;
use smoltcp::wire::IpCidr;
use smoltcp::wire::Ipv4Address;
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
use wg_proto::HANDSHAKE_INIT_SIZE;
use wg_proto::HANDSHAKE_RESP_SIZE;
use wg_proto::Instant as WgInstant;
use wg_proto::ManagedSlice;
use wg_proto::Peer;
use wg_proto::PeerConfig;
use wg_proto::PublicKey;
use wg_proto::Random;
use wg_proto::SecretKey;
use wg_proto::SoftwareCrypto;
use wg_proto::Tai64n;
use wg_proto::Tunnel;
use wg_smoltcp::IngestResult;
use wg_smoltcp::WgDevice;
use wg_smoltcp::to_smoltcp_instant;

struct SimpleRng(u64);

impl SimpleRng {
    fn from_time() -> Self {
        let nanos =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        Self(nanos | 1)
    }
}

impl Random for SimpleRng {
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

fn now_tai64n() -> Tai64n {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    Tai64n::from_unix(dur.as_secs(), dur.subsec_nanos())
}

fn parse_hex_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|e| format!("invalid hex at byte {i}: {e}"))?;
    }
    Ok(out)
}

fn encode_addr(addr: SocketAddr, buf: &mut [u8; 18]) -> &[u8] {
    match addr {
        SocketAddr::V4(v4) => {
            buf[..4].copy_from_slice(&v4.ip().octets());
            buf[4..6].copy_from_slice(&v4.port().to_be_bytes());
            &buf[..6]
        }
        SocketAddr::V6(v6) => {
            buf[..16].copy_from_slice(&v6.ip().octets());
            buf[16..18].copy_from_slice(&v6.port().to_be_bytes());
            &buf[..18]
        }
    }
}

struct Node {
    device: WgDevice<'static, SoftwareCrypto>,
    iface: Interface,
    sockets: SocketSet<'static>,
    udp_handle: smoltcp::iface::SocketHandle,
    outer: UdpSocket,
    peer_endpoint: Option<SocketAddr>,
    epoch: StdInstant,
    rng: SimpleRng,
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

        let tunnel = Tunnel::new(SoftwareCrypto, secret, ManagedSlice::Owned(vec![peer]));
        let mut device = WgDevice::new(tunnel);

        let epoch = StdInstant::now();
        let config = Config::new(HardwareAddress::Ip);
        let mut iface =
            Interface::new(config, &mut device, to_smoltcp_instant(WgInstant::from_millis(0)));
        iface.update_ip_addrs(|addrs| {
            let o = inner_ip.octets();
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])), 24))
                .unwrap();
        });

        let rx_buf = PacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0; 2048]);
        let tx_buf = PacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0; 2048]);
        let mut udp_sock = udp::Socket::new(rx_buf, tx_buf);
        udp_sock.bind(inner_port).unwrap();

        let mut sockets = SocketSet::new(vec![]);
        let udp_handle = sockets.add(udp_sock);

        let outer = UdpSocket::bind(listen_addr).expect("bind outer UDP socket");
        outer.set_nonblocking(true).unwrap();

        Self {
            device,
            iface,
            sockets,
            udp_handle,
            outer,
            peer_endpoint,
            epoch,
            rng: SimpleRng::from_time(),
        }
    }

    fn now(&self) -> WgInstant {
        WgInstant::from_millis(self.epoch.elapsed().as_millis() as u64)
    }

    /// Pumps outer UDP RX -> WireGuard -> smoltcp -> WireGuard -> outer UDP TX, plus timers.
    fn step(&mut self) {
        let now = self.now();
        let mut reply_buf = [0u8; HANDSHAKE_RESP_SIZE];
        let mut addr_buf = [0u8; 18];

        // 1. Drain one outer UDP datagram if available and RX slot is free.
        if !self.device.has_rx_packet() {
            match self.outer.recv_from(self.device.rx_buf_mut()) {
                Ok((n, src)) => {
                    let src_bytes = encode_addr(src, &mut addr_buf);
                    if let Ok(res) =
                        self.device.ingest_rx_buf(n, src_bytes, now, &mut self.rng, &mut reply_buf)
                    {
                        match res {
                            IngestResult::SendReply { peer_idx, len } => {
                                if peer_idx.is_some() {
                                    self.peer_endpoint = Some(src);
                                }
                                let _ = self.outer.send_to(&reply_buf[..len], src);
                            }
                            IngestResult::PacketReady { .. } | IngestResult::Keepalive { .. } => {
                                self.peer_endpoint = Some(src);
                            }
                            IngestResult::Done => {}
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => eprintln!("outer recv error: {e}"),
            }
        }

        // 2. Poll smoltcp inner IP stack.
        self.iface.poll(to_smoltcp_instant(now), &mut self.device, &mut self.sockets);

        // 3. Flush encrypted TX packet if smoltcp emitted one.
        if let Some((_peer_idx, pkt)) = self.device.take_tx()
            && let Some(ep) = self.peer_endpoint
        {
            let _ = self.outer.send_to(pkt, ep);
        }

        // 4. Initiate handshake if smoltcp tried to send without an active session.
        if let Some(peer_idx) = self.device.take_handshake_needed()
            && let Some(ep) = self.peer_endpoint
        {
            let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
            if let Ok(len) = self.device.tunnel_mut().initiate_handshake(
                peer_idx,
                now,
                now_tai64n(),
                &mut self.rng,
                &mut init_buf,
            ) {
                let _ = self.outer.send_to(&init_buf[..len], ep);
            }
        }

        // 5. Drive WireGuard timers (retransmits, keepalives, rekeys).
        let mut timer_buf = [0u8; HANDSHAKE_INIT_SIZE];
        if let Ok(Some((_peer_idx, len))) =
            self.device.poll_timers(now, now_tai64n(), &mut self.rng, &mut timer_buf)
            && let Some(ep) = self.peer_endpoint
        {
            let _ = self.outer.send_to(&timer_buf[..len], ep);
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

    println!("Loopback smoltcp + WireGuard demo (server outer UDP {server_outer})");

    // Initiate handshake from client.
    let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
    let now = client.now();
    let len = client
        .device
        .tunnel_mut()
        .initiate_handshake(0, now, now_tai64n(), &mut client.rng, &mut init_buf)
        .unwrap();
    client.outer.send_to(&init_buf[..len], server_outer).unwrap();

    // Drive handshake to completion.
    for _ in 0..20 {
        server.step();
        client.step();
        if client.device.tunnel().peers()[0].has_active_session(client.now())
            && server.device.tunnel().peers()[0].has_active_session(server.now())
        {
            break;
        }
        thread::sleep(StdDuration::from_millis(5));
    }
    println!("WireGuard handshake complete.");

    // Send 3 UDP messages through smoltcp over the WireGuard tunnel.
    for i in 1..=3 {
        let msg = format!("hello over smoltcp+wireguard #{i}");
        {
            let sock = client.sockets.get_mut::<udp::Socket>(client.udp_handle);
            sock.send_slice(msg.as_bytes(), (IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 7777))
                .unwrap();
        }

        let mut got_reply = false;
        for _ in 0..40 {
            client.step();
            server.step();

            // Server echoes any received inner UDP packet.
            let srv_sock = server.sockets.get_mut::<udp::Socket>(server.udp_handle);
            if let Ok((data, meta)) = srv_sock.recv() {
                let copy = data.to_vec();
                let _ = srv_sock.send_slice(&copy, meta.endpoint);
            }

            client.step();
            let cli_sock = client.sockets.get_mut::<udp::Socket>(client.udp_handle);
            if let Ok((data, meta)) = cli_sock.recv() {
                println!(
                    "Client received echo from {}: {:?}",
                    meta.endpoint,
                    String::from_utf8_lossy(data)
                );
                assert_eq!(data, msg.as_bytes());
                got_reply = true;
                break;
            }
            thread::sleep(StdDuration::from_millis(2));
        }
        assert!(got_reply, "timed out waiting for echo #{i}");
    }
    println!("All smoltcp + WireGuard messages echoed successfully.");
}

fn run_server(listen_addr: SocketAddr, local_priv: [u8; 32], peer_pub: [u8; 32]) {
    let mut node =
        Node::new(listen_addr, Ipv4Addr::new(10, 0, 0, 1), 7777, local_priv, peer_pub, None);
    println!(
        "WireGuard smoltcp echo server listening on {} (inner 10.0.0.1:7777)",
        node.outer.local_addr().unwrap()
    );
    loop {
        node.step();
        let sock = node.sockets.get_mut::<udp::Socket>(node.udp_handle);
        if let Ok((data, meta)) = sock.recv() {
            println!(
                "Echoing {} bytes from {}: {:?}",
                data.len(),
                meta.endpoint,
                String::from_utf8_lossy(data)
            );
            let copy = data.to_vec();
            let _ = sock.send_slice(&copy, meta.endpoint);
        }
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
    let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
    let now = node.now();
    let len = node
        .device
        .tunnel_mut()
        .initiate_handshake(0, now, now_tai64n(), &mut node.rng, &mut init_buf)
        .unwrap();
    node.outer.send_to(&init_buf[..len], peer_addr).unwrap();

    println!("Connecting to WireGuard peer {peer_addr}...");
    let mut sent = false;
    loop {
        node.step();
        if !sent && node.device.tunnel().peers()[0].has_active_session(node.now()) {
            let sock = node.sockets.get_mut::<udp::Socket>(node.udp_handle);
            let _ = sock.send_slice(
                b"ping from std-smoltcp",
                (IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)), 7777),
            );
            sent = true;
            println!("Handshake complete; sent UDP ping to 10.0.0.1:7777");
        }
        let sock = node.sockets.get_mut::<udp::Socket>(node.udp_handle);
        if let Ok((data, meta)) = sock.recv() {
            println!("Received reply from {}: {:?}", meta.endpoint, String::from_utf8_lossy(data));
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
            let priv_k = parse_hex_32(&args[3]).expect("valid 64-char hex private key");
            let peer_k = parse_hex_32(&args[4]).expect("valid 64-char hex peer public key");
            run_server(addr, priv_k, peer_k);
        }
        Some("client") if args.len() == 5 => {
            let addr: SocketAddr = args[2].parse().expect("valid peer SocketAddr");
            let priv_k = parse_hex_32(&args[3]).expect("valid 64-char hex private key");
            let peer_k = parse_hex_32(&args[4]).expect("valid 64-char hex peer public key");
            run_client(addr, priv_k, peer_k);
        }
        _ => {
            eprintln!("Usage:");
            eprintln!("  std-smoltcp [loopback]");
            eprintln!("  std-smoltcp server <listen_ip:port> <local_priv_hex> <peer_pub_hex>");
            eprintln!("  std-smoltcp client <peer_ip:port> <local_priv_hex> <peer_pub_hex>");
            std::process::exit(1);
        }
    }
}
