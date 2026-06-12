# keyp

Secure 1:1 peer-to-peer file transfer **by key, without entering an IP address**.

The goal: you run `keyp send <path>`, share the printed key, and the other side runs
`keyp recv <key>` to receive the file — encrypted end-to-end, over QUIC, with no IP address typed in.

Built from scratch in Rust on QUIC (`quinn`) with our own discovery server, relay server, NAT hole
punching, and file protocol. No `iroh`/`sendme` dependency.

## Status

Under active development, built in stages:

- **S0 — scaffold & CI** ✅
- **S1 — direct transport + file protocol** ✅ — encrypted, BLAKE3-verified file transfer between two
  peers over QUIC (connecting by address for now)
- **S2 — discovery + relay (connect by key, no IP)** ✅ *(code complete)* — own discovery + relay
  servers, a custom `AsyncUdpSocket` (magicsock) tunnelling QUIC through the relay, strict identity
  pinning from the key, and an end-to-end "transfer by key" test. Deploying the servers and the real
  two-NAT acceptance run are the remaining manual steps — see [`deploy/README.md`](deploy/README.md).
- **S3 — NAT hole punching** ✅ *(code complete)* — ICE-like connectivity checks over the relay,
  server-reflexive candidates, and a transparent relay→direct path upgrade (relay stays as the
  fallback for symmetric NATs). Proven in-repo against a faithful in-memory NAT simulator
  (full-cone → direct; symmetric → relayed); the real two-NAT acceptance run remains a manual step.
- **S4 — productization** *(in progress)* · **S5 — short codes + PAKE** ✅ *(code complete)* —
  speakable single-use codes (`7-guitar-revenge`) secured by SPAKE2; the mailbox rendezvous lives
  in the discovery server.

## Workspace layout

| Crate | Responsibility |
|---|---|
| `crates/identity` | Ed25519 node identity, fingerprints, QUIC certificate generation |
| `crates/wire` | Protocol messages (control / signaling / relay), serialization, versioning |
| `crates/magicsock` | Custom UDP layer under QUIC: relay routing + hole punching + path selection |
| `crates/transport` | `quinn` wiring over magicsock; reflexive-address discovery; connect/accept |
| `crates/core` | Session state machine; file protocol; chunking; BLAKE3 verified streaming |
| `crates/discovery-server` | Binary: key/session → address/relay directory (signed records) |
| `crates/relay-server` | Binary: encrypted-packet forwarder + rendezvous + reflexive-address report |
| `crates/cli` | The `keyp` binary: `send` / `recv` / `keygen` (`trust` / `doctor` planned for S4) |
| `crates/integration-tests` | End-to-end and negative-path tests |

## Build

```sh
cargo build --workspace
cargo test --workspace
```

## Usage (S2: connecting by key)

Point both peers at your discovery + relay servers (see [`deploy/README.md`](deploy/README.md) and
`.env.example`), then:

```sh
export KEYP_DISCOVERY_URL=your-vps.example.com:8443
export KEYP_RELAY_URL=your-vps.example.com:7824

# sender: prints a key like  kp_…  and serves one receiver through the relay
keyp send ./video.mp4

# receiver: knows only the key — no IP
keyp recv kp_…  --out ./downloads --yes
```

The receiver verifies the sender's identity cryptographically against the key (strict pinning), and
the file is BLAKE3-verified on arrival. The transfer starts over the relay (so it works behind any
NAT) and transparently upgrades to a direct peer-to-peer path when the NATs allow it, falling back
to the relay otherwise. `keyp` prints the current `path: relayed` / `path: direct` as it goes.

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Unexpected error |
| `2` | Usage error — bad arguments or missing `KEYP_*` configuration |
| `3` | Network error — relay/discovery/peer unreachable |
| `4` | Integrity check failed — received file did not match its hash |
| `5` | Transfer declined by the receiver |
| `6` | Key not found or expired |

### Usage (S5: connecting by short code)

The sender can hand out a short speakable code instead of a `kp_…` key. The code is single-use,
expires in ~2 minutes, and is secured by a PAKE (SPAKE2): an attacker who does not know the code
gets effectively one online guess, and the session secrets are revealed only to the peer that
proves knowledge of the code.

```sh
# sender — same KEYP_* environment as by-key mode
keyp send ./video.mp4 --code
# prints e.g.:  code: 7-guitar-revenge

# receiver — the positional argument auto-detects a short code vs a kp_ key
keyp recv 7-guitar-revenge --out ./downloads
```

### Usage (S1: direct, by address — dev/LAN)

```sh
keyp keygen                                    # create + print this machine's identity
keyp send ./video.mp4 --listen 0.0.0.0:4242    # sender
keyp recv --connect 203.0.113.10:4242 --out ./downloads   # receiver
```

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.
