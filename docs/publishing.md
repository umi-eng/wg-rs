# Publishing to crates.io

`wg-proto` and `wg-smoltcp` publish in that order: `wg-smoltcp` depends on a
published `wg-proto`, so `cargo package -p wg-smoltcp` cannot succeed until
`wg-proto` is on the registry.

```sh
cargo publish -p wg-proto --locked
# wait for the index update, then:
cargo publish -p wg-smoltcp --locked
git tag -a v0.1.0 -m "wg-proto 0.1.0, wg-smoltcp 0.1.0"
git push origin v0.1.0
```

Publish from a clean commit; uploaded versions are immutable.

## Before

- Verify the crates.io account email, enable 2FA, and add the crate owners.
- Prefer Trusted Publishing over a stored token; if a token is needed, keep it
  in a `CARGO_REGISTRY_TOKEN` secret.
- Keep the `version` in `[workspace.dependencies]` in step with
  `crates/wg-proto/Cargo.toml`.
- Check `wg-proto` and `wg-smoltcp` are still unclaimed on crates.io.

## After

- Confirm docs.rs builds both crates and both crates.io pages render correctly.
- Smoke-test consumption: `cargo new /tmp/wg-smoke && cd /tmp/wg-smoke && cargo add wg-proto wg-smoltcp && cargo check`
- Add a CI `cargo package --workspace --locked` job; it only passes once
  `wg-proto` is live.
