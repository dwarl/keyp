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
- **S2 — discovery + relay (connect by key, no IP)** — next
- **S3 — NAT hole punching** · **S4 — productization** · **S5 — short codes + PAKE**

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
| `crates/cli` | The `keyp` binary: `send` / `recv` / `keygen` / `trust` / `doctor` |
| `crates/integration-tests` | End-to-end and negative-path tests |

## Build

```sh
cargo build --workspace
cargo test --workspace
```

## Usage (S1: connecting by address)

```sh
# create this machine's identity and print its fingerprint
keyp keygen

# sender: serve a file and wait for one receiver
keyp send ./video.mp4 --listen 0.0.0.0:4242

# receiver: connect, preview, and download (verifying the BLAKE3 hash)
keyp recv --connect 203.0.113.10:4242 --out ./downloads
```

The receiver prints the sender's fingerprint; compare it out-of-band to confirm the peer's identity.
Connecting by a single shared key (no IP) arrives in S2.

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.
