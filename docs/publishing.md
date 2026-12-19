# Publishing to crates.io

`wg-proto`, `wg-smoltcp`, and `wg-xarxa` are published by the `Publish` workflow
(`.github/workflows/publish.yml`) when a `v*` tag is pushed. The workflow uses
[crates.io Trusted Publishing][trusted-publishing], so no long-lived crates.io
API token is stored in the repository.

[trusted-publishing]: https://crates.io/docs/trusted-publishing

## One-time bootstrap

crates.io only allows Trusted Publishing to be configured for a crate that
already exists, so the first release of each crate must be published once with an
API token. Before doing this, verify the crates.io account email, enable 2FA, add
the crate owners, and check that `wg-proto`, `wg-smoltcp`, and `wg-xarxa` are still unclaimed.
Run `cargo login` with a crates.io API token, then:

```sh
cargo publish -p wg-proto --locked
# wait for the index update, then:
cargo publish -p wg-smoltcp --locked
cargo publish -p wg-xarxa --locked
```

Then, on crates.io, open each crate's **Settings → Trusted Publishing** and add a
GitHub publisher with:

- Repository owner: `umi-eng`
- Repository name: `wg-rs`
- Workflow filename: `publish.yml`
- Environment: leave blank (or `release` if you add the optional environment
  below)

After both crates have a trusted publisher, remove any local API token and do not
add `CARGO_REGISTRY_TOKEN` to the repository secrets.

## Releasing

All three crates are versioned in lockstep: a release tag publishes all of them,
so bump all versions even if only one crate changed.

1. Bump `version` in `crates/wg-proto/Cargo.toml`, `crates/wg-smoltcp/Cargo.toml`,
   `crates/wg-xarxa/Cargo.toml`, and the `wg-proto` entry in
   `[workspace.dependencies]` together.
2. Run `cargo check` so `Cargo.lock` picks up the new versions, then commit the
   version bump and lockfile. Publish from a clean commit; uploaded versions are
   immutable.
3. Tag and push:

   ```sh
   git tag -a v0.1.0 -m "wg-proto 0.1.0, wg-smoltcp 0.1.0, wg-xarxa 0.1.0"
   git push origin v0.1.0
   ```

The workflow verifies that the tag (without the leading `v`) matches all crate
versions, runs the same checks as CI (formatting, workspace tests, `no_std`
target checks, `wireguard-go` interop, and clippy), exchanges the GitHub OIDC
token for a short-lived crates.io token, and runs:

```sh
cargo publish --workspace --locked
```

`cargo publish --workspace` skips `publish = false` packages (`wg-interop` and
`std-smoltcp`) and publishes in dependency order, waiting for `wg-proto` to
appear in the index before publishing `wg-smoltcp` and `wg-xarxa`.

## Optional: protected environment

For an approval gate, create a GitHub environment named `release` with required
reviewers, add `environment: release` to the `publish` job, and set the same
environment name in each crate's Trusted Publishing configuration.

## After

- Confirm docs.rs builds all three crates and all crates.io pages render correctly.
- Smoke-test consumption: `cargo new /tmp/wg-smoke && cd /tmp/wg-smoke && cargo add wg-proto wg-smoltcp wg-xarxa && cargo check`
