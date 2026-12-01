# Contributing to keyp

Thanks for your interest! Bug reports, ideas and pull requests are all welcome.

## Reporting bugs

[Open an issue](https://github.com/dwarl/keyp/issues/new/choose) with your OS, the keyp version on
both sides, what you did, and what happened. `keyp doctor` output helps a lot with connection
problems. Security problems go through [`SECURITY.md`](SECURITY.md), not issues.

## Building

You need Rust stable. The desktop app also needs Node.js and the
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) for your OS.

```sh
cargo build --workspace
cargo test --workspace

# desktop app
cd gui && npm ci && npm run tauri dev
```

To try a transfer against the hosted servers from a source build, point it at them first:

```sh
export KEYP_RELAY_URL=keyp.dwarl.com:7824 KEYP_DISCOVERY_URL=keyp.dwarl.com:8443
```

## Pull requests

- Keep a PR to one change, and open an issue first for anything large (protocol changes in
  particular: both sides and the servers have to agree on them).
- CI must pass. Run the same checks locally:

  ```sh
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
  ```

- Add a test for a bug fix or a new behavior.
- Add a line under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) for user-visible changes.
- Code, comments and commit messages are in English.

By contributing you agree that your contribution is licensed under the project's dual
MIT / Apache-2.0 license.
