# wg-rs

`no_std`, zero-copy WireGuard wire protocol implementation in Rust for embedded devices, designed for integration with `smoltcp` and `xarxa`.

## Workspace Layout

- `crates/wg-proto`: Core `#![no_std]`, `#![forbid(unsafe_code)]` WireGuard protocol implementation:
  - Wire packet layouts via `zerocopy` (`HandshakeInitiation`, `HandshakeResponse`, `CookieReply`, `TransportHeader`)
  - Noise_IKpsk2 handshake, MAC1/MAC2 DoS cookies, RFC 6479 anti-replay, AllowedIPs routing, key rotation, and protocol timers
  - Zero-copy in-place transport encryption/decryption
  - `managed::ManagedSlice` peer and AllowedIP storage (no allocator required)
  - Pluggable `Crypto` trait (`&mut self` for MCU hardware peripheral drivers) with optional `software-crypto` backend
- `crates/wg-interop`: Userspace `std` UDP mock runner and interoperability tests against `boringtun`
- `docs/integration.md`: Integration concept for `xarxa` and `smoltcp`
- `docs/publishing.md`: Checklist for publishing `wg-proto` and `wg-smoltcp` to crates.io

## Features (`wg-proto`)

- `software-crypto` (default): Pure-Rust `no_std` backend (`chacha20poly1305`, `blake2`, `x25519-dalek`). Disable with `--no-default-features` when supplying a hardware `Crypto` backend (leaving only `zerocopy`, `managed`, `subtle`, `zeroize`).
- `precomputed-tables`: Enables `x25519-dalek` precomputed tables for faster basepoint multiplication at the cost of flash space.
- `alloc` / `std`: Enables owned `ManagedSlice` variants.

## DoS mitigation

`Tunnel` verifies MAC1 on every handshake and enables MAC2 cookie verification
automatically after more than 8 handshakes in one second. Call
`Tunnel::set_under_load(true)` when the platform detects pressure earlier (for
example, a full handshake queue), and `Tunnel::is_under_load(now)` to observe
the current state.

## Verification

```sh
cargo test --workspace
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo check -p wg-proto --target thumbv7em-none-eabihf
cargo check -p wg-proto --target thumbv6m-none-eabi --no-default-features
```

CI (`.github/workflows/ci.yml`) enforces formatting and runs clippy on both stable and the
workspace MSRV (`rust-version` in `Cargo.toml`), including the `no_std`
`--no-default-features` configuration.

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
