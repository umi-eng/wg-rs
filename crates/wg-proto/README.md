# wg-proto

`no_std`, zero-copy WireGuard wire protocol implementation in Rust for embedded
devices.

`wg-proto` is a sans-I/O protocol engine: it owns no sockets, clock, or packet
pool. You hand it UDP payload slices, a timestamp, and random bytes; it returns
encrypted packets, decrypted inner IP packets, and timer actions.

- `#![no_std]` and `#![forbid(unsafe_code)]`; peers and AllowedIPs live in
  caller-owned `managed::ManagedSlice` storage, so no allocator is required (the
  `alloc`/`std` features provide owned variants)
- WireGuard packet layouts via `zerocopy`; transport encryption and decryption
  happen in place over the buffer you already have
- Noise_IKpsk2 handshake, MAC1/MAC2 DoS cookies, RFC 6479 anti-replay, AllowedIPs
  routing, key rotation, and protocol timers
- Pluggable `Crypto` trait (`&mut self`, so MCU crypto peripherals fit) with an
  optional pure-Rust `software-crypto` backend

## Usage

```rust
use wg_proto::{ManagedSlice, Peer, SecretKey, SoftwareCrypto, Tunnel};

// Static private key, normally loaded from secure storage.
let private = SecretKey::from_bytes([0u8; 32]);

// Peers live in caller-owned storage; add them with `Peer::new` and `PeerConfig`.
let peers: ManagedSlice<'_, Peer<'_>> = ManagedSlice::Borrowed(&mut []);
let mut tunnel = Tunnel::new(SoftwareCrypto, private, peers);
```

The surrounding stack drives it:

- **Randomness:** the `Random` implementation must be a CSPRNG; it supplies
  ephemeral X25519 keys, sender indices, and cookie secrets. `try_fill_bytes`
  reports source failures so callers can fail closed.
- **Outbound:** place the inner IP packet at `buf[TRANSPORT_HEADER_SIZE..]` and
  call `encapsulate_in_place`; `EncapResult::NeedsHandshake` means the peer has
  no live session yet.
- **Inbound:** call `decapsulate_in_place` on the UDP payload with the source
  endpoint bytes; `DecapResult::InnerPacket { offset, len, .. }` locates the
  decrypted packet, and `DecapResult::SendReply` means send `reply_buf[..len]`
  back.
- **Timers:** call `poll_timers` at `next_deadline` to emit handshake
  initiations and keepalives.

See the [integration guide](https://github.com/umi-eng/wg-rs/blob/main/docs/integration.md)
for buffer layout and a `smoltcp`/`xarxa` integration walkthrough, or use the
[`wg-smoltcp`](https://crates.io/crates/wg-smoltcp) adapter directly.

## Features

- `software-crypto` (default): pure-Rust `no_std` backend. Disable it with
  `default-features = false` when supplying a hardware `Crypto` backend.
- `precomputed-tables`: faster basepoint multiplication at the cost of flash.
- `alloc` / `std`: owned `ManagedSlice` variants.

Rust 1.88 or newer. Licensed under MIT or Apache-2.0.
