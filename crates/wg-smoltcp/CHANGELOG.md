# Changelog

Notable changes are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Documentation for the public API, enforced with `#![warn(missing_docs)]`.
- Integration tests covering `smoltcp` interface polling.
- `defmt` feature forwarding to `wg-proto/defmt` and deriving `defmt::Format` on `IngestResult`.

### Changed

- Updated tests for the `wg-proto` `Tunnel::new` session pool argument.
- Default `WgDevice` `REPLAY_WORDS` reduced from 128 to 16.
- Updated tests for the `wg-proto` `Peer::new` API change.
- `take_tx_error` and `take_handshake_needed` now return queued entries instead of only the last one.
- `Device::receive` refuses ingress while a TX packet is staged.
- `TxToken::consume` panics if the packet exceeds the staging buffer instead of dropping it.
- `to_smoltcp_instant` and `from_smoltcp_instant` convert via microseconds with saturation.

### Fixed

- Prevent a reply from overwriting a staged outbound packet.
- Avoid truncation and overflow in instant conversions.

## [0.1.0] - 2026-12-13

### Added

- Initial release.

[Unreleased]: https://github.com/umi-eng/wg-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/umi-eng/wg-rs/releases/tag/v0.1.0
