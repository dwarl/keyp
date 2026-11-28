# Changelog

All notable changes to keyp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-11-28

### Breaking
- **Both sides need 0.4.** Protocol 3 and ticket v2: a 0.3.x peer cannot transfer with a 0.4 one
  (0.4 explains the mismatch; 0.3 may only say "invalid key" or "keyp 0.4 or newer is
  required"), and old `kp_` keys must be re-issued. The `kp_` key is
  longer because it now carries a per-send secret. Short codes are unchanged. Compatibility cannot
  be kept without reopening the hole below.

### Security
- **Receiver authentication (C1).** The sender used to serve the first peer to finish the
  handshake, so someone who saw the relay session id (or a malicious relay) could receive the
  file. Now the receiver must prove a random per-send secret (a MAC over a TLS exporter of that
  connection, so it cannot be replayed or relayed); the sender sends nothing until it checks out
  and otherwise closes the connection (fails closed). By key the secret is in the `kp_` key; by
  code it is inside the PAKE-sealed connection info.
- Direct mode (`--listen` / `--connect`) stays unauthenticated and is now marked so in the help.

### Added
- Hashing shows progress, and the transfer speed and remaining time are smoothed so they no longer
  jump around (CLI and desktop app).

### Changed
- Hashing before a send is about 9× faster (files are hashed in parallel chunks).
- A source file that changes while it is being sent stops the send with a clear message and exit
  code 2.
- macOS builds are signed and notarized.

### Fixed
- A connection that drops mid-transfer now says so clearly and how to resume, instead of a raw
  network error. Local failures (disk full, permissions) keep their own message.

## [0.3.2] - 2026-11-28

### Fixed
- **Fast transfers no longer die with "connection lost: timed out".** When the sender pushed data
  faster than its UDP socket could drain, macOS reported a full send buffer (ENOBUFS) and the
  connection was torn down on the sender's side; the receiver then timed out. Such send errors are
  now treated as ordinary packet loss, so QUIC slows down instead of failing.

### Added
- **Contacts.** After a transfer the receiver can prove its identity to the sender (a signature
  bound to that connection), and the sender can then save the receiver as a named contact. The
  `share_identity` setting (`ask`, `never` or `contacts`; default `ask`) and the `recv` flags
  `--share-identity` / `--no-share-identity` control it. Nothing is revealed without the
  receiver's consent, and a 0.3.x peer on either side still transfers normally (a new sender
  just waits up to 3 s for an old receiver).
- `keyp identity show | export <file> | import <file> [--force]` to print the fingerprint and to
  back up or move the identity key. Replacing a different identity needs `--force` and keeps a
  backup.
- The desktop app has a Contacts tab and asks after a transfer whether to share your identity.

## [0.3.0] - 2026-11-26

### Added
- **Desktop app** (`gui/`, Tauri) for macOS and Linux: send files and folders by short code,
  receive with an accept/decline screen, see whether the transfer is direct or relayed, and set the
  relay and discovery servers in Settings (saved to the same `config.toml` the CLI reads).
- `keyp_cli::session`: the transfer sessions (send by key or code, receive, direct mode) as a
  library API with progress events, shared by the CLI and the desktop app.

### Changed
- A transfer cancelled by one side reaches the other as a cancel, not a network error (exit code 3,
  as before). A cancelled `send` unpublishes its key right away instead of leaving it until expiry.
- A sender waiting for a code to be used polls the discovery server less often after the first
  30 seconds (500 ms, backing off to 5 s).
- Peer names shown to the user also have bidirectional-formatting characters removed.

### Fixed
- On Windows, peer paths using device names (`CON`, `NUL.txt`, `com1.tar.gz`, …) are refused up
  front instead of failing late.
- The relay path no longer allocates per datagram, and drops an oversized datagram instead of
  delivering it truncated.

## [0.2.0] - 2026-11-26

### Added
- **Folders and multiple files.** `keyp send` takes any number of files and directories. Everything
  is hashed before the key is shown, and received all or nothing.
- **Resume.** Running an interrupted transfer again sends only what is missing. Partial data is kept
  for a day.
- The accept prompt gives up after 10 minutes, and `send` stops waiting for a receiver after 10
  minutes.

### Changed
- **Breaking:** transfer protocol version 2. Both peers must run 0.2.0: 0.1.x cannot
  exchange files with it. The relay is unaffected.
- Keys and short codes are valid for 10 minutes (were 5 and about 2). **Redeploy the discovery
  server before upgrading clients:** an old server closes codes after 2 minutes and may reject the
  longer key records.
- A peer-supplied path that is unsafe now rejects the whole offer instead of being rewritten.

### Fixed
- A receiver that took more than 30 seconds to accept lost the connection.
- A receiver's refusal could reach the sender as a network error.

## [0.1.2] - 2026-06-18

### Fixed
- **`keyp doctor` now reads `config.toml`.** Previously it only looked at the `KEYP_*` environment
  variables, so after configuring endpoints in `config.toml` it reported them as "not set" while
  `send`/`recv` worked. It now resolves endpoints the same way (env wins over file) and shows the
  source of each value.

## [0.1.1] - 2026-06-18

### Fixed
- **Linux DNS resolution.** The Linux release binary now links against glibc instead of static musl.
  musl's resolver returned `EAI_AGAIN` when a DNS server answered the AAAA (IPv6) query for an
  IPv4-only host with `REFUSED`, which broke connecting on some networks.

### Changed
- **Faster transfers.** The QUIC transfer path now uses BBR congestion control and larger
  flow-control windows, keeping throughput up on lossy / higher-latency relayed paths (a client-only
  change — the relay and discovery servers are unaffected).

## [0.1.0] - 2026-06-17

First tagged release: a working secure 1:1 peer-to-peer file transfer CLI.

### Added
- **Transfer by key, without an IP.** `keyp send <path>` prints a `kp_…` key; `keyp recv <key>`
  receives the file. End-to-end encrypted over QUIC; integrity verified incrementally with BLAKE3.
- **Connect by short code (SPAKE2 PAKE).** `keyp send --code` hands out a speakable code like
  `7-guitar-revenge`; `keyp recv <code>` authenticates the sender via a PAKE over a discovery
  mailbox, defeating an active malicious server.
- **Own discovery + relay servers** and a custom UDP layer under QUIC (magicsock): relay routing,
  ICE-like NAT hole punching with a transparent relay→direct upgrade, and relay fallback for
  symmetric NATs.
- **Progress + exit codes.** A byte/speed/ETA progress bar; typed process exit codes
  (usage 2, network 3, verification 4, declined 5, not-found 6).
- **Logging + doctor.** `tracing`-based logging (silent on the client unless `KEYP_LOG`/`RUST_LOG`
  is set); `keyp doctor` checks env/connectivity and server wire-version compatibility.
- **Config + trust.** A `config.toml` for the relay/discovery endpoints (env overrides file); a
  receiver-side trust store (contacts with TOFU memory + a `strict` mode); `keyp trust …` and
  `keyp config show`.

### Security
- Post-review hardening campaign (F1–F5): wire protocol versioning, mailbox/relay capability tokens,
  directed AEAD keys, server availability under hostile handshakes, bounded reads, atomic verified
  receive, private-key file permissions, and sanitized terminal output.

[Unreleased]: https://github.com/dwarl/keyp/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/dwarl/keyp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/dwarl/keyp/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/dwarl/keyp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/dwarl/keyp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dwarl/keyp/releases/tag/v0.1.0
