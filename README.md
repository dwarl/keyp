# keyp

Secure 1:1 peer-to-peer file transfer **by key, without entering an IP address**.

You run `keyp send <path>`, share the printed key (`kp_…`), and the other side runs
`keyp recv <key>` to receive the file — encrypted end-to-end, over QUIC.

Built from scratch in Rust on QUIC (`quinn`) with our own discovery server, relay server, NAT hole
punching, and file protocol. No `iroh`/`sendme` dependency.

## Status

Early development. See the staged roadmap in [`docs/ROADMAP.md`](docs/ROADMAP.md) and background
research in [`docs/research/`](docs/research/README.md).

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

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.
