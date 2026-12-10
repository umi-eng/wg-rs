//! On-device cost of the WireGuard primitives, reported over defmt.

use core::hint::black_box;
use embassy_time::Instant;
use wg_proto::{
    Crypto, Instant as WgInstant, PublicKey, SecretKey, SoftwareCrypto, TRANSPORT_OVERHEAD, Tai64n,
    cookie::CookieState, noise::create_initiation, padded_len, session::Session,
    wire::HandshakeInitiation,
};

const KEY_A: [u8; 32] = [0x55; 32];
const KEY_B: [u8; 32] = [0x66; 32];

fn report(label: &str, iters: u64, nanos: u64) {
    defmt::info!(
        "{=str}: {=u64} ns/op ({=u64} iters)",
        label,
        nanos / iters.max(1),
        iters
    );
}

fn bench(label: &str, iters: u64, mut f: impl FnMut()) {
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    report(label, iters, start.elapsed().as_nanos());
}

pub fn run() {
    let mut crypto = SoftwareCrypto;
    let mut buf = [0x5au8; 1400];

    let key = SecretKey::from([0x11; 32]);
    let remote = PublicKey(crypto.public_key(&[0x22; 32]));
    let peer_pub = PublicKey::from(KEY_B);
    let shared = crypto.dh(key.as_bytes(), remote.as_bytes()).unwrap();
    let nonce = [0u8; 12];
    let _ = crypto.aead_encrypt_in_place(&shared, &nonce, &[], &mut buf[..1280]);

    defmt::info!("--- WireGuard primitive cost ---");
    bench("blake2s-256/128B", 2_000, || {
        black_box(crypto.blake2s_256(&[&buf[..128]]));
    });
    bench("blake2s-mac128/148B", 2_000, || {
        black_box(crypto.blake2s_mac_128(&buf[..32], &[&buf[..148]]));
    });
    bench("chacha20poly1305 enc 128B", 2_000, || {
        black_box(crypto.aead_encrypt_in_place(&shared, &nonce, &[], &mut buf[..128]));
    });
    bench("chacha20poly1305 enc 1280B", 500, || {
        black_box(crypto.aead_encrypt_in_place(&shared, &nonce, &[], &mut buf[..1280]));
    });
    bench("x25519 dh", 10, || {
        black_box(crypto.dh(key.as_bytes(), remote.as_bytes()).unwrap());
    });

    // Full transport packet, as used per inner IP packet. Decryption costs the same
    // ChaCha20 + Poly1305 work, so the round trip below doubles as decap cost.
    let mut session =
        Session::<4>::new(1, 2, [0x33; 32], [0x44; 32], WgInstant::from_secs(0), true);
    let mut wire = [0u8; TRANSPORT_OVERHEAD + padded_len(1200)];
    bench("session encap 84B", 1_000, || {
        session
            .encrypt_in_place(&mut crypto, &mut wire, 84, WgInstant::from_secs(1))
            .unwrap();
        black_box(wire[0]);
    });
    session = Session::<4>::new(1, 2, [0x33; 32], [0x44; 32], WgInstant::from_secs(0), true);
    bench("session encap 1200B", 500, || {
        session
            .encrypt_in_place(&mut crypto, &mut wire, 1200, WgInstant::from_secs(1))
            .unwrap();
        black_box(wire[0]);
    });
    session = Session::<4>::new(1, 2, [0x33; 32], [0x44; 32], WgInstant::from_secs(0), true);
    bench("session encap+decap 1200B", 250, || {
        session
            .encrypt_in_place(&mut crypto, &mut wire, 1200, WgInstant::from_secs(1))
            .unwrap();
        let _ = session.decrypt_in_place(&mut crypto, &mut wire, WgInstant::from_secs(1));
        black_box(wire[0]);
    });

    // Handshake initiation: 2 X25519 + 3 KDF chains + 2 AEAD + 2 MAC1/MAC2.
    let mut cookie = CookieState::new();
    let local_pub = PublicKey(crypto.public_key(&KEY_A));
    let static_dh = crypto.dh(&KEY_A, &KEY_B).unwrap_or([0u8; 32]);
    let mac1_key = crypto.blake2s_256(&[b"mac1----", &KEY_B]);
    let mut init_buf = [0u8; 148];
    let mut rng = crate::HardwareRng(embassy_rp::clocks::RoscRng);
    bench("handshake initiation", 10, || {
        let init = HandshakeInitiation::from_bytes_mut(&mut init_buf).unwrap();
        let _ = create_initiation(
            &mut crypto,
            &mut rng,
            &local_pub,
            &peer_pub,
            &static_dh,
            &mac1_key,
            &mut cookie,
            1,
            Tai64n::from_unix(1_700_000_000, 0),
            WgInstant::from_secs(1),
            init,
        );
        black_box(init_buf[0]);
    });

    defmt::info!("--- benchmark complete ---");
}
