# Changelog

Notable changes are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial release: `xarxa` `Driver` adapter for `wg-proto` with zero-copy in-place encryption and decryption.
- Shared `WgQueues` for ingress/egress buffers, time, endpoint updates, and under-load control.
- `SystemRandom` behind the `std` feature.
- `defmt` feature forwarding to `wg-proto/defmt`.

### Changed

- Updated tests for the `wg-proto` `Tunnel::new` session pool argument.
- Default `WgDriver` `REPLAY_WORDS` reduced from 128 to 16.
- Updated tests and documentation for the `wg-proto` `Peer::new` API change.

## [0.1.0] - 2026-12-19

### Added

- Initial release.

[Unreleased]: https://github.com/umi-eng/wg-rs/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/umi-eng/wg-rs/releases/tag/v0.1.0
