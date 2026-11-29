# keyp

Secure 1:1 peer-to-peer file transfer **by key, without entering an IP address**.

The goal: you run `keyp send <path>`, share the printed key, and the other side runs
`keyp recv <key>` to receive the file — encrypted end-to-end, over QUIC, with no IP address typed in.

Built from scratch in Rust on QUIC (`quinn`) with our own discovery server, relay server, NAT hole
punching, and file protocol. No `iroh`/`sendme` dependency.

## Status

Working and released (see [Releases](https://github.com/dwarl/keyp/releases) and
[`CHANGELOG.md`](CHANGELOG.md)):

- Transfer by `kp_…` key or short code, end-to-end encrypted, BLAKE3-verified
- Own discovery + relay servers, NAT hole punching with relay fallback
- Progress bar, typed exit codes, `config.toml`, trust store, `keyp doctor`, logging

Not yet released: folder and multi-file transfer, resume of interrupted transfers (see the
changelog).

## Install

### Prebuilt binary

Download the archive for your platform from the
[Releases page](https://github.com/dwarl/keyp/releases), verify its checksum, and extract it:

| OS | Arch | Archive |
|----|------|---------|
| Linux | x86_64 | `keyp-<version>-x86_64-unknown-linux-gnu.tar.gz` |
| macOS | Apple Silicon | `keyp-<version>-aarch64-apple-darwin.tar.gz` |
| macOS | Intel | `keyp-<version>-x86_64-apple-darwin.tar.gz` |
| Windows | x86_64 | `keyp-<version>-x86_64-pc-windows-msvc.zip` |

```sh
# verify (each archive ships a matching .sha256)
shasum -a 256 -c <archive>.sha256   # or: sha256sum -c
tar xzf keyp-<version>-<target>.tar.gz
# move the `keyp` binary onto your PATH; on Unix it is already executable
```

The Linux build links against glibc (built on Ubuntu 22.04), so it runs on any modern glibc
distribution (Ubuntu, Debian, Fedora, …).

### From source

```sh
cargo build --release -p keyp     # → target/release/keyp
# or install onto your PATH:
cargo install --path crates/cli
```

### Configuring endpoints

`keyp` needs a relay and a discovery server. Set them via environment variables
(`KEYP_RELAY_URL`, `KEYP_DISCOVERY_URL`) or a `config.toml` (env wins over the file). Run
`keyp config show` to see the effective values and their source, and `keyp doctor` to check
connectivity. See [`deploy/README.md`](deploy/README.md) to run your own servers.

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
| `crates/cli` | The `keyp` binary: `send` / `recv` / `keygen` / `trust` / `config` / `doctor` |
| `crates/pake` | Short codes, SPAKE2 handshake, AEAD |
| `crates/observability` | Shared `tracing` setup |
| `crates/integration-tests` | End-to-end and negative-path tests |

## Build

```sh
cargo build --workspace
cargo test --workspace
```

## Usage: connecting by key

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
to the relay otherwise. `keyp` prints the current `path: relayed` / `path: direct · LAN` / `path: direct · internet` as it goes.

The receiver is authenticated too: the `kp_…` key carries a per-send secret (so it is longer than
before), and the sender sends nothing until the receiver proves it. Keep the key private; both
sides need keyp 0.4 or newer.

### Folders and several files

```sh
keyp send ./photos notes.txt
keyp recv kp_… --out ./downloads
```

The receiver sees the list before accepting. A transfer is all or nothing: files are staged in a
hidden `.keyp-part-…` directory and moved into place only after every hash verifies. Existing files
and folders are never overwritten or merged into. Symlinks and special files inside a folder are
skipped with a warning; permissions and timestamps are not preserved. Names starting with
`.keyp-part-` are reserved and not transferred.

### Resuming an interrupted transfer

Run both commands again (the key or code will be new) with the same `--out`. Only what is missing is
sent, and every file is still verified in full. Partial data waits in `.keyp-part-…` for a day;
after that the next `recv` into the same directory deletes it.

### Contacts

After a transfer, the receiver can show the sender who it is. The sender gets a fingerprint it
can verify (the proof is a signature tied to that one connection) and may save as a named contact.
The `share_identity` setting in `config.toml` decides what `recv` does:

| Value | Behavior |
|-------|----------|
| `ask` (default) | Ask after every transfer |
| `contacts` | Share without asking with senders you have named; ask for the rest |
| `never` | Never share, never ask |

```sh
keyp recv kp_… --share-identity      # share this time, no question
keyp recv kp_… --no-share-identity   # do not share, no question
keyp identity show                   # print this machine's fingerprint
keyp identity export backup.pem      # copy the secret key to a new file (keep it private)
keyp identity import backup.pem      # restore it; --force replaces a different identity (backed up)
keyp trust add alice <fingerprint>   # name a contact; also: keyp trust list | remove
```

Nothing about you is revealed unless you say yes (or set `contacts` and have named that sender).

### Waiting limits

`send` waits 10 minutes for a receiver, and the receiver has 10 minutes to answer `accept?`.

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

### Usage: connecting by short code

The sender can hand out a short speakable code instead of a `kp_…` key. The code is single-use,
expires in 10 minutes, and is secured by a PAKE (SPAKE2): an attacker who does not know the code
gets effectively one online guess, and the session secrets are revealed only to the peer that
proves knowledge of the code.

```sh
# sender — same KEYP_* environment as by-key mode
keyp send ./video.mp4 --code
# prints e.g.:  code: 7-guitar-revenge

# receiver — the positional argument auto-detects a short code vs a kp_ key
keyp recv 7-guitar-revenge --out ./downloads
```

### Usage: direct, by address (dev/LAN)

Direct mode is **UNAUTHENTICATED**: whoever can reach the listening address receives the files, and the receiving side does not
verify the sender either. Use it only on a trusted network.

```sh
keyp keygen                                    # create + print this machine's identity
keyp send ./video.mp4 --listen 0.0.0.0:4242    # sender
keyp recv --connect 203.0.113.10:4242 --out ./downloads   # receiver
```

## License

Dual-licensed under either of MIT or Apache-2.0, at your option.
