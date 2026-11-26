# Changelog

All notable changes to keyp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/dwarl/keyp/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/dwarl/keyp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/dwarl/keyp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dwarl/keyp/releases/tag/v0.1.0
