# Publishing to crates.io

Checklist for the first upload of `wg-proto` and `wg-smoltcp`. The packaging work
is done; what remains is release mechanics and account setup.

## Crates in scope

| Crate | Status |
| --- | --- |
| `wg-proto` | `cargo publish --dry-run` passes |
| `wg-smoltcp` | packages once `wg-proto 0.1.0` is on crates.io |
| `wg-interop`, `std-smoltcp`, `pico2w-embassy` | excluded (`publish = false`) |

Both crate names were still unclaimed on crates.io when this list was written;
re-check immediately before publishing.

## 1. Packaging state

- `wg-smoltcp` depends on `wg-proto` through the workspace dependency, which now
  carries both `path` and `version`. Cargo strips `path` on publish and resolves
  the version from the registry, so this was required; keep the version in step
  with `crates/wg-proto/Cargo.toml` on every bump.
- Both crates inherit `repository` from `[workspace.package]`, so `cargo package`
  no longer warns about missing `documentation`/`homepage`/`repository`.
- Each crate ships its own `README.md`, `LICENSE-APACHE`, and `LICENSE-MIT`; the
  READMEs use absolute links into the repo because files outside the package are
  not included.
- `keywords`/`categories` are set per crate, and `[package.metadata.docs.rs]`
  enables `all-features` so the `alloc`/`std`/`precomputed-tables` APIs appear on
  docs.rs.

The duplicated license files can drift from the root copies; a CI `diff` check
would catch that.

## 2. Publish sequence

`wg-proto 0.1.0` must exist on crates.io *before* `wg-smoltcp` can be packaged or
dry-run: `cargo package -p wg-smoltcp` fails with `no matching package named
wg-proto found` until then. `--no-verify` and a `[patch.crates-io]` entry do not
bypass this.

```sh
cargo publish -p wg-proto --locked
# wait for index propagation (usually seconds, can be minutes)
cargo publish -p wg-smoltcp --locked
git tag -a v0.1.0 -m "wg-proto 0.1.0, wg-smoltcp 0.1.0"
git push origin v0.1.0
```

`cargo publish` rejects a dirty tree, so commit the metadata changes and publish
from a release commit. Version numbers are immutable after upload; a mistake
needs a yank plus a new patch release.

Version 0.1.0 is not yet on crates.io, so both crates publish at that version. If
`wg-proto 0.1.0` is published and then needs a fix, bump to 0.1.1 and update the
`version` in `[workspace.dependencies]` before packaging `wg-smoltcp`.

## 3. Account and credentials

- Verify the crates.io account email and enable 2FA; an unverified account
  cannot publish.
- Add crates.io owners (org account / maintainers) around the first upload,
  while the uploader still has access.
- Prefer crates.io Trusted Publishing (OIDC from GitHub Actions) over a stored
  token. If a token is unavoidable, keep it in a `CARGO_REGISTRY_TOKEN`
  repository secret and never commit it.

## 4. CI follow-ups

- Add a packaging job so a future manifest edit cannot break publishing:

  ```sh
  cargo package --workspace --locked
  ```

  It only passes in full once `wg-proto` is on crates.io.
- Add a tag-triggered release workflow that runs the gates below and publishes
  both crates in order.

## 5. Post-publish checks

- docs.rs builds for both crates; confirm the feature-gated APIs render and that
  `wg-smoltcp`'s links resolve.
- Open both crates.io pages: README, license, repository link, keywords, and
  categories are correct.
- Smoke-test consumption from an empty project:

  ```sh
  cargo new /tmp/wg-smoke && cd /tmp/wg-smoke
  cargo add wg-proto wg-smoltcp
  cargo check
  ```

## 6. Decisions to settle

- Whether the two crates version in lockstep and what `0.x` compatibility means
  for the public API.
- Whether a `CHANGELOG.md` is required for the first release (there is none).
- Yank policy for broken releases.
