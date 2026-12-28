# Changelog

Notable changes are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `Tunnel::has_active_session(peer_idx, now)` for querying peer session state without exposing the session pool.
- `TunnelError::SessionPoolFull` for when the shared session pool has no free slot.
- `Display` and `core::error::Error` implementations for all error types.
- `Peer::public_key()` accessor.
- `RoutingError::InvalidHeaderLength` variant.
- Documentation for the public API, enforced with `#![warn(missing_docs)]`.
- `defmt` feature deriving `defmt::Format` on public protocol types.

### Changed

- Active transport sessions are pooled in a shared `ManagedSlice` owned by `Tunnel` instead of embedding three `Session`s in every `Peer`. `Peer` now stores small `SessionSlot` handles for `current`, `previous`, and `next`, so memory scales with active sessions rather than configured peers.
- `Tunnel::new` now takes a fourth argument for the shared session pool: `ManagedSlice<'a, Option<Session<REPLAY_WORDS>>>`.
- Default `REPLAY_WORDS` reduced from 128 to 16 (960-bit replay window, 136 B per session), saving 896 B per session. Use `128` to match wireguard-go on gateways/servers.
- `Peer` no longer stores precomputed static DH, MAC1, or cookie keys; they are derived on demand, saving 96 bytes per peer. `Peer::new` no longer takes a crypto backend or local private key and is infallible.
- `Peer::public_key` is now private; use `Peer::public_key()`.
- `PeerTimers::on_data_sent` no longer takes an `is_keepalive` parameter.
- Expired `previous` and `next` sessions are pruned and their expiry is included in `next_deadline`.
- Documented the under-load cookie DoS tradeoff.

### Fixed

- Reject IPv4 packets with an IHL below 5 or a total length shorter than the header.
- Request a rekey instead of failing when a session expires or its nonce is exhausted.

## [0.1.0] - 2026-12-13

### Added

- Initial release.

[Unreleased]: https://github.com/umi-eng/wg-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/umi-eng/wg-rs/releases/tag/v0.1.0
