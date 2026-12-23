# wg-rs

`no_std`, zero-copy WireGuard wire protocol implementation in Rust for embedded devices, designed for integration with `smoltcp` and `xarxa`.

## Quick Start

`Tunnel` is a sans-I/O protocol engine: you move UDP payloads in and out, and it
handles the handshake, encryption, routing, and timers. `SoftwareCrypto` is used
here; swap in any `Crypto` implementation for hardware offload. `rng` is any
`Random` implementation backed by a CSPRNG.

```rust
use core::net::Ipv4Addr;
use wg_proto::{
    AllowedIp, DecapResult, EncapResult, HANDSHAKE_INIT_SIZE, HANDSHAKE_RESP_SIZE,
    ManagedSlice, Peer, PeerConfig, PublicKey, SecretKey, SoftwareCrypto, Tai64n, Tunnel,
    transport_packet_len,
};

let mut crypto = SoftwareCrypto;
let local_secret = SecretKey::from(local_private_bytes);
let mut allowed_ips = [AllowedIp::v4(Ipv4Addr::UNSPECIFIED, 0)];
let peer = Peer::new(
    &mut crypto,
    &local_secret,
    PeerConfig {
        public_key: PublicKey(peer_public_bytes),
        preshared_key: None,
        allowed_ips: ManagedSlice::Borrowed(&mut allowed_ips),
        persistent_keepalive: None,
    },
)?;
let mut peers = [peer];
let mut tunnel = Tunnel::new(crypto, local_secret, ManagedSlice::Borrowed(&mut peers));

// Handshake: send an initiation, then feed the response back in.
let mut initiation = [0u8; HANDSHAKE_INIT_SIZE];
tunnel.initiate_handshake(0, now, Tai64n::from_unix(secs, nanos), &mut rng, &mut initiation)?;
// ... send `initiation` over UDP and receive `response` ...
let mut reply = [0u8; HANDSHAKE_RESP_SIZE];
if let DecapResult::SendReply { len, .. } =
    tunnel.decapsulate_in_place(&mut response, src_addr, now, &mut rng, &mut reply)?
{
    // send reply[..len] back to the peer
}

// Encrypt an outbound IP packet (16 B header + padding + 16 B tag).
let mut buf = [0u8; 1500];
assert!(buf.len() >= transport_packet_len(ip_packet.len()));
match tunnel.encapsulate(&ip_packet, &mut buf, now)? {
    EncapResult::SendPacket { len, .. } => { /* send buf[..len] */ }
    EncapResult::NeedsHandshake { .. } => { /* initiate a handshake first */ }
}

// Decrypt an inbound UDP payload in place.
match tunnel.decapsulate_in_place(&mut udp_payload, src_addr, now, &mut rng, &mut reply)? {
    DecapResult::InnerPacket { offset, len, .. } => {
        // deliver udp_payload[offset..offset + len] to the inner stack
    }
    DecapResult::SendReply { len, .. } => { /* send reply[..len] */ }
    _ => {}
}

// Drive protocol timers (rekey, keepalive, dead-peer detection).
// Act on each event and loop until `None` to drain all due peers.
while let Some(event) = tunnel.poll_timers(now) {
    // handle event.action for event.peer_idx
}
```

`src_addr` is an opaque encoding of the remote UDP endpoint (IP + port) used
for cookie MAC2. See [`docs/integration.md`](docs/integration.md) for the full
buffer-layout and event-loop details.

## Workspace Layout

- `crates/wg-proto`: Core `#![no_std]`, `#![forbid(unsafe_code)]` WireGuard protocol implementation:
  - Wire packet layouts via `zerocopy` (`HandshakeInitiation`, `HandshakeResponse`, `CookieReply`, `TransportHeader`)
  - Noise_IKpsk2 handshake, MAC1/MAC2 DoS cookies, RFC 6479 anti-replay, AllowedIPs routing, key rotation, and protocol timers
  - Zero-copy in-place transport encryption/decryption
  - `managed::ManagedSlice` peer and AllowedIP storage (no allocator required)
  - Pluggable `Crypto` trait (`&mut self` for MCU hardware peripheral drivers) with optional `software-crypto` backend
- `crates/wg-xarxa`: `no_std` `xarxa` `Driver` adapter with zero-copy in-place encryption and decryption
- `crates/wg-interop`: Userspace `std` UDP mock runner and interoperability tests against `boringtun` and `wireguard-go`
- `docs/integration.md`: Integration concept for `xarxa` and `smoltcp`
- `docs/publishing.md`: Release process for publishing `wg-proto`, `wg-smoltcp`, and `wg-xarxa` to crates.io via Trusted Publishing

## Features (`wg-proto`)

- `software-crypto` (default): Pure-Rust `no_std` backend (`chacha20poly1305`, `blake2`, `x25519-dalek`). Disable with `--no-default-features` when supplying a hardware `Crypto` backend (leaving only `zerocopy`, `managed`, `subtle`, `zeroize`).
- `precomputed-tables`: Enables `x25519-dalek` precomputed tables for faster basepoint multiplication at the cost of flash space.
- `alloc` / `std`: Enables owned `ManagedSlice` variants.

## DoS mitigation

`Tunnel` verifies MAC1 on every handshake and enables MAC2 cookie verification
automatically after more than 8 valid-MAC1 handshakes in one second. Call
`Tunnel::set_under_load(true)` when the platform detects pressure earlier (for
example, a full handshake queue), and `Tunnel::is_under_load(now)` to observe
the current state.

Automatic detection counts valid-MAC1 handshakes because MAC2 is only checked
once cookie mode is active. Since MAC1 is derived from public keys, an attacker
can force cookie mode with a burst of valid-MAC1 packets. That costs legitimate
peers an extra cookie round-trip, but it prevents unauthenticated packets from
forcing expensive Curve25519 work. Platforms that can observe queue pressure
should use `set_under_load` to trigger mitigation before the automatic threshold.

## Verification

```sh
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check -p wg-proto --target thumbv7em-none-eabihf
cargo check -p wg-proto --target thumbv6m-none-eabi --no-default-features
cargo check -p wg-xarxa --target thumbv7em-none-eabihf
cargo check -p wg-xarxa --target thumbv6m-none-eabi --no-default-features
```

CI (`.github/workflows/ci.yml`) enforces formatting, runs the workspace tests, checks the
embedded `no_std` targets, and runs clippy on both stable and the workspace MSRV
(`rust-version` in `Cargo.toml`), including the `no_std` `--no-default-features` configuration.
The release workflow runs the same checks before publishing.

### Interoperability tests

`crates/wg-interop/tests/interop_boringtun.rs` exercises the protocol against the
`boringtun` Rust implementation in-process. It runs as part of `cargo test --workspace`.

`crates/wg-interop/tests/interop_wireguard_go.rs` drives the real `wireguard-go`
device implementation over loopback UDP. It needs a small Go harness, which is
built separately so the normal Rust test suite does not require a Go toolchain:

```sh
(cd crates/wg-interop/wireguard-go && go build -o /tmp/wg-go-harness .)
WG_GO_HARNESS=/tmp/wg-go-harness cargo test -p wg-interop --test interop_wireguard_go
```

The harness pins `wireguard-go` in `crates/wg-interop/wireguard-go/go.mod`; bump
that version (and regenerate `go.sum` with `go mod tidy`) to test against a newer
upstream. CI runs both suites: the `test` job runs the workspace tests (including
`boringtun`), and the `interop-wireguard-go` job builds the harness and runs the
`wireguard-go` tests.

`cargo audit` (`.github/workflows/audit.yml`) runs on every push and pull request, auditing the
workspace lockfile and the embedded example's lockfile. It also runs weekly on a schedule, so a
dependency that already ships in a release is flagged when a new advisory is published against it.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.
