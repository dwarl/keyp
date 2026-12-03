<p align="center">
  <img src="gui/src-tauri/icons/128x128@2x.png" width="112" alt="keyp icon">
</p>

<h1 align="center">keyp</h1>

<p align="center">
  <b>Send files to any computer with a short code.</b><br>
  No account, no IP address, no port forwarding. End-to-end encrypted, peer-to-peer when possible.
</p>

<p align="center">
  <a href="https://github.com/dwarl/keyp/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/dwarl/keyp?sort=semver"></a>
  <a href="https://github.com/dwarl/keyp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dwarl/keyp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT or Apache-2.0" src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue"></a>
</p>

<p align="center">
  <a href="https://github.com/dwarl/keyp/releases/latest"><b>Download</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security">Security</a> ·
  <a href="USAGE.md">CLI reference</a>
</p>

<p align="center">
  <img src=".github/media/demo.gif" alt="Sending a folder with keyp send --code and receiving it with keyp recv on another terminal" width="900">
</p>

<p align="center">
  <img src=".github/media/app-send.png" alt="keyp desktop app: drop files to send" width="300">
  &nbsp;&nbsp;
  <img src=".github/media/app-code.png" alt="keyp desktop app: the code to tell the receiver" width="300">
</p>

## Quick start

**Desktop app** (macOS, Windows, Linux): download it from the
[latest release](https://github.com/dwarl/keyp/releases/latest), drop in files, and tell the other
person the code it shows. They open keyp → Receive and type it in.

| macOS | Windows | Linux |
|-------|---------|-------|
| `keyp-desktop-<version>-macos-universal.dmg` (signed and notarized) | `keyp-desktop-<version>-windows-x86_64-setup.exe` | `.AppImage` or `.deb` |

**Command line:**

```sh
keyp send ./photos --code       # prints a code, e.g. 632-brook-beard
keyp recv 632-brook-beard       # on the other computer
```

The app and the command line work with each other. Nothing to configure: release builds use the
hosted beta servers. Full command reference: [`USAGE.md`](USAGE.md).

## Why keyp

- **Works between any two networks.** Home Wi-Fi, office, mobile hotspot, behind NAT on both
  sides: the transfer starts through a relay and switches to a direct peer-to-peer path as soon
  as hole punching succeeds. keyp shows which path it is using.
- **Both sides are authenticated.** The receiver verifies the sender's identity against the code
  or key, and the sender releases nothing until the receiver proves it holds the secret.
  Optional contacts let you recognize people you send to often.
- **Verified, all-or-nothing transfers.** Every file is BLAKE3-verified as it arrives and only
  moved into place when everything checks out. An interrupted transfer can be resumed: only the
  missing parts are sent again.
- **Files and whole folders**, large ones included (tested with a 113 GB transfer).
- **A real desktop app and a CLI**, built from the same Rust core.
- **Your own servers if you want.** The relay and discovery servers are in this repo and run from
  one Docker image ([`deploy/README.md`](deploy/README.md)).

## How it works

```mermaid
sequenceDiagram
    participant A as Sender
    participant D as Discovery server
    participant R as Relay server
    participant B as Receiver
    A->>D: publish a signed record for the code / key
    A->>R: open a session
    B->>D: look up the code (SPAKE2) or key
    B->>R: join the session
    A-->>B: QUIC handshake through the relay (end-to-end encrypted, sender identity pinned)
    A-->>B: exchange addresses, punch through both NATs
    A->>B: the transfer moves to the direct path once it opens (relay stays as fallback)
```

keyp is built from scratch in Rust on [QUIC](https://github.com/quinn-rs/quinn): its own
discovery server, relay server, NAT traversal (an ICE-like hole-punching layer under QUIC) and
file protocol. The servers only introduce the two peers and forward encrypted packets when a
direct path is not possible.

<details>
<summary>Crates in this workspace</summary>

| Crate | Responsibility |
|---|---|
| `crates/identity` | Ed25519 node identity, fingerprints, QUIC certificate generation |
| `crates/wire` | Protocol messages (control / signaling / relay), serialization, versioning |
| `crates/magicsock` | Custom UDP layer under QUIC: relay routing + hole punching + path selection |
| `crates/transport` | `quinn` wiring over magicsock; reflexive-address discovery; connect/accept |
| `crates/core` | Session state machine; file protocol; chunking; BLAKE3 verified streaming |
| `crates/pake` | Short codes, SPAKE2 handshake, AEAD |
| `crates/discovery-server` | Binary: key/session → relay directory (signed records) |
| `crates/relay-server` | Binary: encrypted-packet forwarder + rendezvous + reflexive-address report |
| `crates/cli` | The `keyp` binary |
| `crates/observability` | Shared `tracing` setup |
| `crates/integration-tests` | End-to-end and negative-path tests |
| `gui/` | Desktop app (Tauri) |

</details>

## Compared with similar tools

| | keyp | [croc](https://github.com/schollz/croc) | [magic-wormhole](https://github.com/magic-wormhole/magic-wormhole) | [sendme](https://github.com/n0-computer/sendme) | [LocalSend](https://github.com/localsend/localsend) |
|---|---|---|---|---|---|
| Across the internet | yes | yes | yes | yes | same network only |
| Direct path through NAT, relay fallback | yes | yes | direct or relay | yes | n/a |
| Resumes interrupted transfers | yes | yes | not documented | yes | not documented |
| Official desktop app | macOS, Windows, Linux | CLI + web client | CLI (third-party apps) | CLI | desktop + mobile |
| The receiver uses | short code or key | code phrase | code | ticket | nearby-device list |
| Written in | Rust | Go | Python | Rust | Dart / Flutter |

All of them are good tools. The table is based on each project's README (December 2026);
corrections are welcome.

## Security

- **End-to-end encryption.** Data travels inside QUIC (TLS 1.3) between the two peers. The relay
  forwards packets it cannot read.
- **Short codes** are single-use, expire after 10 minutes and are protected by SPAKE2, so a
  guesser gets one try per code.
- **Keys (`kp_…`)** are one-time secrets: treat them like a password.
- **What the servers see:** the two peers' IP addresses, timing and the size of encrypted
  traffic. They never see file names or contents, and the hosted servers keep no logs of
  addresses or keys.
- **Release builds** are produced by GitHub Actions from this repository; the macOS app and CLI
  are signed and notarized, and every archive ships a SHA-256 checksum.

Found a vulnerability? Please report it privately: see [`SECURITY.md`](SECURITY.md).

## Install the command-line tool

Download the archive for your platform from the
[latest release](https://github.com/dwarl/keyp/releases/latest), verify it, and put `keyp` on your
`PATH`:

```sh
shasum -a 256 -c keyp-<version>-<platform>.tar.gz.sha256   # or: sha256sum -c
tar xzf keyp-<version>-<platform>.tar.gz
```

Archives: `linux-x86_64` (glibc; built on Ubuntu 22.04), `macos-arm64` (Apple silicon),
`macos-x86_64` (Intel), `windows-x86_64` (`.zip`). Each release lists direct download links.

From source (Rust stable):

```sh
cargo install --path crates/cli --locked
```

A build from source has no default servers: point it at the hosted ones or your own
(see [Configuring servers](USAGE.md#configuring-servers)).

## Status

keyp is in **public beta**. It works and is released regularly (see
[`CHANGELOG.md`](CHANGELOG.md)), but expect rough edges. Until 1.0, both sides need the same
minor version (currently **0.5**).

The hosted servers (`keyp.dwarl.com`) are free during the beta; running your own is always free.
Planned: Android, then iOS.

Bugs and ideas: [open an issue](https://github.com/dwarl/keyp/issues). Contributions are welcome,
see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your
option.
