# Changelog

All notable changes to keyp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Release downloads have readable names** (`keyp-<version>-linux-x86_64.tar.gz`,
  `keyp-<version>-macos-arm64.tar.gz`, `keyp-desktop-<version>-macos-universal.dmg`, ...), and
  each release lists direct download links for every platform.
- Release archives and the desktop app include `THIRD_PARTY_LICENSES.txt`: the license texts of
  every Rust crate they are built from. The command-line archives also include `LICENSE-MIT` and
  `LICENSE-APACHE`.

## [0.5.2] - 2026-12-01

Security update; please update. Same wire protocol as 0.5.0/0.5.1.

### Security
- **QUIC library updated (quinn-proto 0.11.14 → 0.11.19)** in `keyp`, the discovery server and
  the desktop app (the 0.5.1 desktop installers still had the old version). Fixes remote crashes (panic) and memory exhaustion a peer or any client of the
  discovery server could trigger: GHSA-4w2j-m93h-cj5j, GHSA-2hv7-gw8g-gpq5,
  GHSA-hmxj-32vh-65vr, GHSA-465w-v9q3-7j98, GHSA-53rm-773f-4q8c, GHSA-wppq-2f6r-wfvm.
  Redeploy the discovery server (the relay does not use QUIC or TLS and is unaffected).
- **TLS library updated (rustls 0.23.40 → 0.23.46, rustls-webpki 0.103.13 → 0.103.17)** in
  `keyp`, the discovery server and the desktop app.

### Changed
- Dependabot now watches both Rust lockfiles (the workspace and the desktop app's own
  `gui/src-tauri/Cargo.lock`), so dependency fixes reach the installers too.
- Release supply chain: Dependabot waits 7 days before proposing a new release of a dependency
  or action (security updates are not delayed), also watches the desktop app's npm tooling,
  and leaves semver-major bumps to manual updates; release builds install npm packages with
  `--ignore-scripts`.
- Minor/patch dependency updates (tokio 1.54, quinn 0.11.12, clap, blake3, postcard and
  others) and newer release-workflow actions (checkout 7, upload-artifact 7,
  download-artifact 8, action-gh-release 3).

## [0.5.1] - 2026-11-30

### Added
- **Works out of the box.** Release builds (desktop app and `keyp`) come with the hosted beta
  servers (`keyp.dwarl.com`) as defaults, so there is nothing to configure. Environment
  variables and `config.toml` / the app's settings still win; a build from source has no
  defaults. `keyp config show`, `keyp doctor` and the app's settings show `built-in` when the
  default is in use.
- Public beta README, MIT and Apache-2.0 license files.

## [0.5.0] - 2026-11-29

### Breaking
- **Relay protocol v4.** 0.4.x clients cannot use an updated relay (and 0.5.0 clients cannot use
  an old one): redeploy both servers and update every client. Keys, short codes and the transfer
  protocol are unchanged. A 0.5.0 relay answers an old client's Register with a version-mismatch
  frame, and `keyp doctor` reports "relay speaks vN, this keyp speaks v4".

### Security
- **Discovery stays up under hostile handshakes (S1).** The directory and short-code mailbox now
  accept handshakes concurrently: unvalidated sources get a QUIC Retry, at most 256 connections
  are served at once (at most 16 per network prefix), and a handshake that does not finish in 5 s
  is dropped. Before, one half-open handshake could stall the server for about 30 s.
- **The relay no longer trusts source addresses (S2, S11).** A session is created only after the
  client echoes a stateless return-routability cookie (valid 60-120 s), so spoofed packets can no
  longer fill the session table or reflect traffic at a victim. Registers are padded to 64 bytes
  and no reply is larger than the request.
- **Relay abuse is capped, not closed (S4, partial).** At most 64 sessions per network prefix
  (IPv4 /24, IPv6 /64); that is the real bound. A session also ends 24 h after creation, but that
  only forces a re-registration: session ids are chosen by the client, which can register a new
  one within seconds. A tunnel between two real addresses is still possible within the prefix
  limit, and spoofed traffic from a known slot address can keep a session alive until its 24 h
  are up.
- **A squatter can no longer kill a send (C1).** If a peer fails the receiver proof, the sender
  evicts it (the relay frees the slot and bans that `ip:port` for the session) and keeps waiting
  for the real receiver, up to 5 failures. The receiver re-registers every second until
  acknowledged. The sender handshakes connection attempts concurrently, each within 5 s, so extra
  connections a squatter opened cannot hold up the real receiver. The CLI and the app say "someone tried to connect without the right code or
  key; still waiting".
- **Discovery and mailbox memory is bounded (S3, S6).** `relay_addr` is at most 255 bytes and must
  be `host:port`; mailbox cells are 4 KiB, message bodies 1 KiB and requests 8 KiB; the per-prefix
  cell cap is keyed on the network prefix instead of the full address.
- **Short-code guessing is rate-limited (S5, mitigated).** Per network prefix and minute: Publish
  30, Claim 10, Open 20, failed Open 10 ("rate limited" beyond that). Nameplates are random in
  1..=999 instead of sequential. An attacker with many IPv6 /64 networks can still rotate
  prefixes; the 1-in-65,536 guess per open remains.
- **Server build and run hardening (S7).** Pinned base images, `cargo build --locked`, a
  `.dockerignore`, and hardened `docker run` flags in `deploy/`.

### Changed
- Server logs are quieter (S8): per-request failures are logged at debug level, the relay prints
  one counter line per minute, and no addresses are logged.
- A configured endpoint with a `scheme://` prefix is normalised to `host:port` before it is used
  or published.
- `keyp doctor` shows the relay protocol version when the relay is reachable
  (`relay reachable — v4`).

### Fixed
- Two keyp processes starting at once on a fresh config folder no longer race on creating the
  identity key: the key file is written in full and then linked into place, so both use the same
  key and neither can read a half-written file.

## [0.4.1] - 2026-11-29

### Compatibility
- 0.4.1 and 0.4.0 still transfer, but only via the relay; update both sides for a direct
  connection. Keys, short codes and the protocol are unchanged.

### Security
- **Sealed direct-path addresses.** The candidate lists exchanged through the relay to set up a
  direct connection are now encrypted end to end (ChaCha20-Poly1305, key derived from the per-send
  secret), so the relay can neither read nor inject addresses. There is no plaintext fallback: a
  0.4.0 peer's list is ignored and the transfer continues via the relay.
- **Safer received names and files (C3).** Names containing bidirectional, zero-width or other
  Unicode format characters are refused (the sender gets an error at send time); zero-width
  joiners used in emoji and some scripts remain allowed. Received files (and, on macOS, folders)
  are marked as downloaded from the internet (macOS quarantine, Windows Zone.Identifier), so the
  OS applies its usual first-open checks.
- **Fingerprint check before saving a contact (C4).** The full fingerprint is shown in groups
  with "Does it match? [y/N]" before a contact is saved. `keyp identity show` prints the grouped
  form, and every fingerprint input accepts it. A contact saved after a transfer uses the
  fingerprint seen in that transfer.
- **The app's file access is limited (C2).** keyp refuses to send its own config folder, or any
  folder containing it (such as the home folder). Endpoints are validated as `host:port` in
  `send`, `doctor` and the app's Settings and connection check (an optional `scheme://` prefix is
  still accepted and ignored). The app now keeps all file paths in Rust (pickers and drag-drop);
  the page never passes paths.

### Added
- The connection path is shown as Direct · LAN, Direct · Internet or Via relay (CLI:
  `path: direct · LAN` and so on). The chosen address is logged at debug level.

### Fixed
- Direct connections on the same network now work with a VPN active: host candidates are
  advertised from every IPv4 interface, so the VPN no longer hides the LAN address.
- After a refused or busy send, the app keeps the file selection; it is cleared only for files
  that were actually delivered.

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

[Unreleased]: https://github.com/dwarl/keyp/compare/v0.5.2...HEAD
[0.5.2]: https://github.com/dwarl/keyp/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/dwarl/keyp/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/dwarl/keyp/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/dwarl/keyp/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/dwarl/keyp/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/dwarl/keyp/compare/v0.3.0...v0.3.2
[0.3.0]: https://github.com/dwarl/keyp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/dwarl/keyp/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/dwarl/keyp/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/dwarl/keyp/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/dwarl/keyp/releases/tag/v0.1.0
