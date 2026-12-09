#![cfg(feature = "software-crypto")]

use core::net::{Ipv4Addr, Ipv6Addr};
use wg_proto::{
    AllowedIp, Crypto, DecapResult, Duration, EncapResult, HANDSHAKE_INIT_SIZE,
    HANDSHAKE_RESP_SIZE, Instant, ManagedSlice, Peer, PeerConfig, PublicKey, Random, SecretKey,
    SoftwareCrypto, TRANSPORT_HEADER_SIZE, TRANSPORT_OVERHEAD, Tai64n, TimerAction, Tunnel,
    TunnelError, session::SessionError, transport_packet_len,
};

struct DeterministicRng(u64);

impl Random for DeterministicRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (self.0 >> 33) as u8;
        }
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

#[test]
fn borrowed_slice_tunnel_handshake_and_in_place_transport() {
    let mut crypto = SoftwareCrypto;
    let priv_a = SecretKey::from([0x11; 32]);
    let priv_b = SecretKey::from([0x22; 32]);
    let pub_a = PublicKey(crypto.public_key(priv_a.as_bytes()));
    let pub_b = PublicKey(crypto.public_key(priv_b.as_bytes()));
    let psk = SecretKey::from([0x99; 32]);

    let mut allowed_a = [
        AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 2), 32),
        AllowedIp::v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 128),
    ];
    let mut allowed_b = [
        AllowedIp::v4(Ipv4Addr::new(10, 0, 0, 1), 32),
        AllowedIp::v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 128),
    ];

    let mut peers_a = [Peer::new(
        &mut crypto,
        &priv_a,
        PeerConfig {
            public_key: pub_b,
            preshared_key: Some(psk.clone()),
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_a),
            persistent_keepalive: None,
        },
    )
    .unwrap()];

    let mut peers_b = [Peer::new(
        &mut crypto,
        &priv_b,
        PeerConfig {
            public_key: pub_a,
            preshared_key: Some(psk),
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_b),
            persistent_keepalive: None,
        },
    )
    .unwrap()];

    let mut tun_a: Tunnel<'_, SoftwareCrypto, 4> =
        Tunnel::new(SoftwareCrypto, priv_a, ManagedSlice::Borrowed(&mut peers_a));
    let mut tun_b: Tunnel<'_, SoftwareCrypto, 4> =
        Tunnel::new(SoftwareCrypto, priv_b, ManagedSlice::Borrowed(&mut peers_b));

    let mut rng_a = DeterministicRng(1);
    let mut rng_b = DeterministicRng(2);
    let t0 = Instant::from_secs(10);

    // 1. A initiates handshake.
    let mut init_buf = [0u8; HANDSHAKE_INIT_SIZE];
    let init_len = tun_a
        .initiate_handshake(
            0,
            t0,
            Tai64n::from_unix(1_700_000_000, 1),
            &mut rng_a,
            &mut init_buf,
        )
        .unwrap();
    assert_eq!(init_len, HANDSHAKE_INIT_SIZE);

    // 2. B processes initiation and emits response.
    let mut resp_buf = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_b
        .decapsulate_in_place(&mut init_buf, b"peerA", t0, &mut rng_b, &mut resp_buf)
        .unwrap();
    assert_eq!(
        res,
        DecapResult::SendReply {
            peer_idx: Some(0),
            len: HANDSHAKE_RESP_SIZE,
        }
    );

    // 3. A processes response and emits 32-byte key-confirmation keepalive.
    let mut confirm_buf = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_a
        .decapsulate_in_place(&mut resp_buf, b"peerB", t0, &mut rng_a, &mut confirm_buf)
        .unwrap();
    assert_eq!(
        res,
        DecapResult::SendReply {
            peer_idx: Some(0),
            len: TRANSPORT_OVERHEAD,
        }
    );

    // 4. B processes keepalive and promotes `next` -> `current`.
    let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_b
        .decapsulate_in_place(
            &mut confirm_buf[..TRANSPORT_OVERHEAD],
            b"peerA",
            t0,
            &mut rng_b,
            &mut unused,
        )
        .unwrap();
    assert_eq!(res, DecapResult::Keepalive { peer_idx: 0 });
    assert!(tun_b.peers()[0].has_active_session(t0));

    // 5. Bidirectional IPv4 and IPv6 packets, encrypted and decrypted in place.
    let v4 = make_ipv4(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 2),
        b"hello embedded wg",
    );
    let mut wire = vec![0u8; transport_packet_len(v4.len())];
    wire[TRANSPORT_HEADER_SIZE..TRANSPORT_HEADER_SIZE + v4.len()].copy_from_slice(&v4);
    let EncapResult::SendPacket { len, .. } =
        tun_a.encapsulate_in_place(&mut wire, v4.len(), t0).unwrap()
    else {
        panic!("expected SendPacket");
    };
    let wire_copy = wire[..len].to_vec();

    let DecapResult::InnerPacket {
        offset,
        len: out_len,
        ..
    } = tun_b
        .decapsulate_in_place(&mut wire[..len], b"peerA", t0, &mut rng_b, &mut unused)
        .unwrap()
    else {
        panic!("expected InnerPacket");
    };
    assert_eq!(&wire[offset..offset + out_len], v4.as_slice());

    // Replay of the exact same wire packet must be rejected.
    let mut replay_buf = wire_copy;
    let err = tun_b
        .decapsulate_in_place(&mut replay_buf, b"peerA", t0, &mut rng_b, &mut unused)
        .unwrap_err();
    assert_eq!(err, TunnelError::Session(SessionError::Replay));

    // IPv6 from B -> A.
    let v6 = make_ipv6(
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
        b"ipv6 payload!",
    );
    let mut wire6 = vec![0u8; transport_packet_len(v6.len())];
    let EncapResult::SendPacket { len, .. } = tun_b.encapsulate(&v6, &mut wire6, t0).unwrap()
    else {
        panic!("expected SendPacket");
    };
    let DecapResult::InnerPacket {
        offset,
        len: out_len,
        ..
    } = tun_a
        .decapsulate_in_place(&mut wire6[..len], b"peerB", t0, &mut rng_a, &mut unused)
        .unwrap()
    else {
        panic!("expected InnerPacket");
    };
    assert_eq!(&wire6[offset..offset + out_len], v6.as_slice());

    // Disallowed source IP is rejected after decryption.
    let spoofed = make_ipv4(
        Ipv4Addr::new(10, 0, 0, 99),
        Ipv4Addr::new(10, 0, 0, 2),
        b"spoof",
    );
    let mut wire_spoof = vec![0u8; transport_packet_len(spoofed.len())];
    let EncapResult::SendPacket { len, .. } =
        tun_a.encapsulate(&spoofed, &mut wire_spoof, t0).unwrap()
    else {
        panic!("expected SendPacket");
    };
    let err = tun_b
        .decapsulate_in_place(
            &mut wire_spoof[..len],
            b"peerA",
            t0,
            &mut rng_b,
            &mut unused,
        )
        .unwrap_err();
    assert_eq!(err, TunnelError::DisallowedSourceIp);
}

#[test]
fn cookie_reply_under_load_and_retry() {
    let mut crypto = SoftwareCrypto;
    let priv_a = SecretKey::from([0x31; 32]);
    let priv_b = SecretKey::from([0x32; 32]);
    let pub_a = PublicKey(crypto.public_key(priv_a.as_bytes()));
    let pub_b = PublicKey(crypto.public_key(priv_b.as_bytes()));

    let mut allowed_a = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
    let mut allowed_b = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
    let mut peers_a = [Peer::new(
        &mut crypto,
        &priv_a,
        PeerConfig {
            public_key: pub_b,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_a),
            persistent_keepalive: None,
        },
    )
    .unwrap()];
    let mut peers_b = [Peer::new(
        &mut crypto,
        &priv_b,
        PeerConfig {
            public_key: pub_a,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed_b),
            persistent_keepalive: None,
        },
    )
    .unwrap()];

    let mut tun_a: Tunnel<'_, _> =
        Tunnel::new(SoftwareCrypto, priv_a, ManagedSlice::Borrowed(&mut peers_a));
    let mut tun_b: Tunnel<'_, _> =
        Tunnel::new(SoftwareCrypto, priv_b, ManagedSlice::Borrowed(&mut peers_b));
    tun_b.set_under_load(true);

    let mut rng_a = DeterministicRng(10);
    let mut rng_b = DeterministicRng(20);
    let t0 = Instant::from_secs(1);

    // First initiation has zero MAC2 -> B replies with 64-byte CookieReply.
    let mut init1 = [0u8; HANDSHAKE_INIT_SIZE];
    tun_a
        .initiate_handshake(
            0,
            t0,
            Tai64n::from_unix(1_700_000_000, 1),
            &mut rng_a,
            &mut init1,
        )
        .unwrap();
    let mut cookie_reply = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_b
        .decapsulate_in_place(
            &mut init1,
            b"1.2.3.4:51820",
            t0,
            &mut rng_b,
            &mut cookie_reply,
        )
        .unwrap();
    assert_eq!(
        res,
        DecapResult::SendReply {
            peer_idx: None,
            len: wg_proto::COOKIE_REPLY_SIZE,
        }
    );

    // A consumes CookieReply and stores cookie.
    let mut unused = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_a
        .decapsulate_in_place(
            &mut cookie_reply[..wg_proto::COOKIE_REPLY_SIZE],
            b"5.6.7.8:51820",
            t0,
            &mut rng_a,
            &mut unused,
        )
        .unwrap();
    assert_eq!(res, DecapResult::Done);

    // Second initiation includes valid MAC2 -> B accepts and replies with HandshakeResponse.
    let mut init2 = [0u8; HANDSHAKE_INIT_SIZE];
    let t1 = Instant::from_secs(2);
    tun_a
        .initiate_handshake(
            0,
            t1,
            Tai64n::from_unix(1_700_000_001, 1),
            &mut rng_a,
            &mut init2,
        )
        .unwrap();
    let mut resp = [0u8; HANDSHAKE_RESP_SIZE];
    let res = tun_b
        .decapsulate_in_place(&mut init2, b"1.2.3.4:51820", t1, &mut rng_b, &mut resp)
        .unwrap();
    assert_eq!(
        res,
        DecapResult::SendReply {
            peer_idx: Some(0),
            len: HANDSHAKE_RESP_SIZE,
        }
    );
}

#[test]
fn timers_drive_retransmit_and_rekey() {
    let mut crypto = SoftwareCrypto;
    let priv_a = SecretKey::from([0x41; 32]);
    let priv_b = SecretKey::from([0x42; 32]);
    let pub_b = PublicKey(crypto.public_key(priv_b.as_bytes()));

    let mut allowed = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
    let mut peers = [Peer::new(
        &mut crypto,
        &priv_a,
        PeerConfig {
            public_key: pub_b,
            preshared_key: None,
            allowed_ips: ManagedSlice::Borrowed(&mut allowed),
            persistent_keepalive: Some(Duration::from_secs(25)),
        },
    )
    .unwrap()];

    let mut tun: Tunnel<'_, _> =
        Tunnel::new(SoftwareCrypto, priv_a, ManagedSlice::Borrowed(&mut peers));
    let mut rng = DeterministicRng(99);
    let t0 = Instant::from_secs(100);

    // Persistent keepalive triggers handshake initiation when no session exists.
    let ev = tun.poll_timers(t0).unwrap();
    assert_eq!(ev.action, TimerAction::SendHandshakeInitiation);

    let mut init = [0u8; HANDSHAKE_INIT_SIZE];
    tun.initiate_handshake(
        0,
        t0,
        Tai64n::from_unix(1_700_000_000, 0),
        &mut rng,
        &mut init,
    )
    .unwrap();

    // Next deadline should be t0 + 5s (REKEY_TIMEOUT).
    assert_eq!(tun.next_deadline(), Some(Instant::from_secs(105)));
    assert!(tun.poll_timers(Instant::from_secs(104)).is_none());
    assert_eq!(
        tun.poll_timers(Instant::from_secs(105)).unwrap().action,
        TimerAction::SendHandshakeInitiation
    );

    // After 90s without response, ZeroKeys fires.
    assert_eq!(
        tun.poll_timers(Instant::from_secs(190)).unwrap().action,
        TimerAction::ZeroKeys
    );
}
