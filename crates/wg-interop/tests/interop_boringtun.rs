use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey as BoringPub, StaticSecret as BoringSecret},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::Duration as StdDuration,
};
use wg_interop::{TestRng, UdpNode, now_tai64n};
use wg_proto::{
    AllowedIp, Crypto, DecapResult, EncapResult, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE, Instant,
    ManagedSlice, Peer, PeerConfig, PublicKey, SecretKey, SoftwareCrypto, TRANSPORT_OVERHEAD,
    Tunnel, transport_packet_len,
};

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

fn build_pair(
    priv_wg: [u8; 32],
    priv_bt: [u8; 32],
    psk: Option<[u8; 32]>,
) -> (Tunnel<'static, SoftwareCrypto>, Tunn) {
    let mut crypto = SoftwareCrypto;
    let wg_secret = SecretKey::from(priv_wg);
    let wg_pub = PublicKey(crypto.public_key(&priv_wg));

    let bt_secret = BoringSecret::from(priv_bt);
    let bt_pub = BoringPub::from(&bt_secret);

    let peer = Peer::new(
        &mut crypto,
        &wg_secret,
        PeerConfig {
            public_key: PublicKey(bt_pub.to_bytes()),
            preshared_key: psk.map(SecretKey::from),
            allowed_ips: ManagedSlice::Owned(vec![
                AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0),
                AllowedIp::v6(Ipv6Addr::UNSPECIFIED, 0),
            ]),
            persistent_keepalive: None,
        },
    )
    .unwrap();

    let wg_tunnel = Tunnel::new(SoftwareCrypto, wg_secret, ManagedSlice::Owned(vec![peer]));
    let bt_tunnel = Tunn::new(
        bt_secret,
        BoringPub::from(*wg_pub.as_bytes()),
        psk,
        None,
        1,
        None,
    );

    (wg_tunnel, bt_tunnel)
}

fn run_bidirectional_data_check(
    wg: &mut Tunnel<'_, SoftwareCrypto>,
    bt: &mut Tunn,
    rng: &mut TestRng,
    now: Instant,
) {
    let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
    let mut bt_out = [0u8; 2048];

    // Various payload lengths to exercise 16-byte padding boundaries and IPv4/IPv6 length stripping.
    for size in [1usize, 7, 15, 16, 17, 63, 250] {
        let payload: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(31)).collect();
        let ip4 = make_ipv4(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            &payload,
        );

        // wg-proto -> boringtun
        let mut wire = vec![0u8; transport_packet_len(ip4.len())];
        let EncapResult::SendPacket { len, .. } = wg.encapsulate(&ip4, &mut wire, now).unwrap()
        else {
            panic!("expected encrypted packet from wg-proto");
        };
        match bt.decapsulate(None, &wire[..len], &mut bt_out) {
            TunnResult::WriteToTunnelV4(decoded, _) => assert_eq!(decoded, ip4.as_slice()),
            other => panic!("unexpected boringtun result: {other:?}"),
        }

        // boringtun -> wg-proto
        let ip4_reply = make_ipv4(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            &payload,
        );
        let encrypted = match bt.encapsulate(&ip4_reply, &mut bt_out) {
            TunnResult::WriteToNetwork(data) => data.to_vec(),
            other => panic!("unexpected boringtun encap: {other:?}"),
        };
        let mut rx = encrypted;
        match wg
            .decapsulate_in_place(&mut rx, b"bt", now, rng, &mut reply)
            .unwrap()
        {
            DecapResult::InnerPacket { offset, len, .. } => {
                assert_eq!(&rx[offset..offset + len], ip4_reply.as_slice());
            }
            other => panic!("unexpected wg-proto decap: {other:?}"),
        }
    }

    // IPv6 roundtrip both ways.
    let ip6 = make_ipv6(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        b"embedded ipv6 over wireguard",
    );
    let mut wire6 = vec![0u8; transport_packet_len(ip6.len())];
    let EncapResult::SendPacket { len, .. } = wg.encapsulate(&ip6, &mut wire6, now).unwrap() else {
        panic!("expected encrypted IPv6 packet");
    };
    match bt.decapsulate(None, &wire6[..len], &mut bt_out) {
        TunnResult::WriteToTunnelV6(decoded, _) => assert_eq!(decoded, ip6.as_slice()),
        other => panic!("unexpected boringtun v6 result: {other:?}"),
    }

    let encrypted6 = match bt.encapsulate(&ip6, &mut bt_out) {
        TunnResult::WriteToNetwork(data) => data.to_vec(),
        other => panic!("unexpected boringtun v6 encap: {other:?}"),
    };
    let mut rx6 = encrypted6;
    match wg
        .decapsulate_in_place(&mut rx6, b"bt", now, rng, &mut reply)
        .unwrap()
    {
        DecapResult::InnerPacket { offset, len, .. } => {
            assert_eq!(&rx6[offset..offset + len], ip6.as_slice());
        }
        other => panic!("unexpected wg-proto v6 decap: {other:?}"),
    }
}

#[test]
fn wg_proto_initiates_to_boringtun_with_and_without_psk() {
    for psk in [None, Some([0xa5u8; 32])] {
        let (mut wg, mut bt) = build_pair([0x11; 32], [0x22; 32], psk);
        let mut rng = TestRng::new(42);
        let now = Instant::from_secs(1);

        // 1. wg-proto creates Handshake Initiation.
        let mut init = [0u8; HANDSHAKE_INIT_SIZE];
        wg.initiate_handshake(0, now, now_tai64n(), &mut rng, &mut init)
            .unwrap();

        // 2. boringtun consumes Initiation and returns Handshake Response.
        let mut bt_out = [0u8; 256];
        let mut resp = match bt.decapsulate(None, &init, &mut bt_out) {
            TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            other => panic!("boringtun failed initiation: {other:?}"),
        };
        assert_eq!(resp.len(), HANDSHAKE_RESP_SIZE);

        // 3. wg-proto consumes Response and produces key-confirmation keepalive.
        let mut confirm = [0u8; HANDSHAKE_RESP_SIZE];
        let DecapResult::SendReply { len, .. } = wg
            .decapsulate_in_place(&mut resp, b"bt", now, &mut rng, &mut confirm)
            .unwrap()
        else {
            panic!("expected key-confirmation reply");
        };
        assert_eq!(len, TRANSPORT_OVERHEAD);

        // 4. boringtun consumes keepalive and promotes session.
        assert!(matches!(
            bt.decapsulate(None, &confirm[..len], &mut bt_out),
            TunnResult::Done
        ));

        run_bidirectional_data_check(&mut wg, &mut bt, &mut rng, now);
    }
}

#[test]
fn boringtun_initiates_to_wg_proto_with_and_without_psk() {
    for psk in [None, Some([0x5au8; 32])] {
        let (mut wg, mut bt) = build_pair([0x33; 32], [0x44; 32], psk);
        let mut rng = TestRng::new(77);
        let now = Instant::from_secs(1);

        // 1. boringtun creates Handshake Initiation.
        let mut bt_out = [0u8; 256];
        let mut init = match bt.format_handshake_initiation(&mut bt_out, true) {
            TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            other => panic!("boringtun init failed: {other:?}"),
        };
        assert_eq!(init.len(), HANDSHAKE_INIT_SIZE);

        // 2. wg-proto consumes Initiation and returns Handshake Response.
        let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
        let DecapResult::SendReply { len, .. } = wg
            .decapsulate_in_place(&mut init, b"bt", now, &mut rng, &mut resp)
            .unwrap()
        else {
            panic!("wg-proto did not emit HandshakeResponse");
        };
        assert_eq!(len, HANDSHAKE_RESP_SIZE);

        // 3. boringtun consumes Response and produces key-confirmation keepalive.
        let mut confirm = match bt.decapsulate(None, &resp[..len], &mut bt_out) {
            TunnResult::WriteToNetwork(bytes) => bytes.to_vec(),
            other => panic!("boringtun failed response: {other:?}"),
        };
        assert_eq!(confirm.len(), TRANSPORT_OVERHEAD);

        // 4. wg-proto consumes keepalive and confirms responder session.
        let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
        let res = wg
            .decapsulate_in_place(&mut confirm, b"bt", now, &mut rng, &mut unused)
            .unwrap();
        assert_eq!(res, DecapResult::Keepalive { peer_idx: 0 });

        run_bidirectional_data_check(&mut wg, &mut bt, &mut rng, now);
    }
}

#[test]
fn loopback_udp_interop_with_boringtun() {
    let (wg_tun, mut bt) = build_pair([0x55; 32], [0x66; 32], Some([0x77; 32]));

    let mut wg_node = UdpNode::bind(SocketAddr::from(([127, 0, 0, 1], 0)), wg_tun, 123).unwrap();
    let bt_sock = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    bt_sock
        .set_read_timeout(Some(StdDuration::from_secs(2)))
        .unwrap();
    wg_node
        .socket
        .set_read_timeout(Some(StdDuration::from_secs(2)))
        .unwrap();

    let wg_addr = wg_node.local_addr().unwrap();
    let bt_addr = bt_sock.local_addr().unwrap();
    wg_node.peer_endpoints[0] = Some(bt_addr);

    // 1. wg_node sends Handshake Initiation over loopback UDP.
    wg_node.initiate_handshake(0).unwrap();

    // 2. boringtun receives Initiation over UDP and sends Response back.
    let mut rx = [0u8; 2048];
    let mut bt_out = [0u8; 2048];
    let (n, src) = bt_sock.recv_from(&mut rx).unwrap();
    assert_eq!(src, wg_addr);
    let TunnResult::WriteToNetwork(resp) =
        bt.decapsulate(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), &rx[..n], &mut bt_out)
    else {
        panic!("expected boringtun handshake response");
    };
    bt_sock.send_to(resp, wg_addr).unwrap();

    // 3. wg_node receives Response and automatically sends key-confirmation keepalive.
    assert!(wg_node.recv_one(&mut rx).unwrap().unwrap().is_none());

    // 4. boringtun receives keepalive.
    let (n, _) = bt_sock.recv_from(&mut rx).unwrap();
    assert!(matches!(
        bt.decapsulate(None, &rx[..n], &mut bt_out),
        TunnResult::Done
    ));

    // 5. Exchange real encrypted IPv4 packets over loopback UDP.
    let msg = make_ipv4(
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        b"ping over udp loopback",
    );
    wg_node.send_ip(&msg).unwrap();

    let (n, _) = bt_sock.recv_from(&mut rx).unwrap();
    match bt.decapsulate(None, &rx[..n], &mut bt_out) {
        TunnResult::WriteToTunnelV4(decoded, _) => assert_eq!(decoded, msg.as_slice()),
        other => panic!("unexpected boringtun UDP decap: {other:?}"),
    }

    let pong = make_ipv4(
        Ipv4Addr::new(10, 1, 0, 2),
        Ipv4Addr::new(10, 1, 0, 1),
        b"pong over udp loopback",
    );
    let TunnResult::WriteToNetwork(wire) = bt.encapsulate(&pong, &mut bt_out) else {
        panic!("expected boringtun UDP encap");
    };
    bt_sock.send_to(wire, wg_addr).unwrap();

    let received = wg_node.recv_one(&mut rx).unwrap().unwrap().unwrap();
    assert_eq!(received, pong);
}
