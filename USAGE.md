# Using keyp from the command line

The desktop app does all of this with buttons; this page is the reference for the `keyp` command.
Both sides need the same minor version of keyp (currently 0.5).

- [Configuring servers](#configuring-servers)
- [Send by short code](#send-by-short-code)
- [Send by key](#send-by-key)
- [Folders and several files](#folders-and-several-files)
- [Resuming an interrupted transfer](#resuming-an-interrupted-transfer)
- [Contacts](#contacts)
- [Waiting limits](#waiting-limits)
- [Exit codes](#exit-codes)
- [Direct mode, by address (dev/LAN)](#direct-mode-by-address-devlan)

## Configuring servers

`keyp` needs a relay and a discovery server. Release builds default to the hosted beta servers
(`keyp.dwarl.com`), so there is nothing to set up. To use others, set environment variables or a
`config.toml`: the environment wins over the file, and the file wins over the built-in default.

```sh
export KEYP_RELAY_URL=your-vps.example.com:7824
export KEYP_DISCOVERY_URL=your-vps.example.com:8443
```

or in `config.toml` (`keyp config show` prints where it lives):

```toml
relay_url = "your-vps.example.com:7824"
discovery_url = "your-vps.example.com:8443"
```

A build from source has no default. To give your own build one, set `KEYP_BUILTIN_RELAY_URL` /
`KEYP_BUILTIN_DISCOVERY_URL` at compile time. `keyp config show` prints the effective values and
where each comes from; `keyp doctor` checks that both servers are reachable. To run your own
servers, see [`deploy/README.md`](deploy/README.md).

## Send by short code

The sender hands out a short code you can read aloud. It is single-use, expires in 10 minutes,
and is protected by a PAKE (SPAKE2): an attacker who does not know the code gets effectively one
online guess, and the session secrets go only to the peer that proves it knows the code.

```sh
keyp send ./video.mp4 --code
# prints e.g.:  code: 7-guitar-revenge

keyp recv 7-guitar-revenge --out ./downloads
```

`recv` tells a short code from a `kp_…` key by itself.

## Send by key

```sh
keyp send ./video.mp4          # prints a key like  kp_…
keyp recv kp_… --out ./downloads
```

The key is a one-time secret: it carries the sender's identity and a per-send secret. The
receiver checks the sender's identity against the key (strict pinning), and the sender sends
nothing until the receiver has proved it holds the secret. Keep the key private and share it over
a channel you trust.

Every file is BLAKE3-verified on arrival. The transfer starts through the relay, so it works
behind any NAT, and moves to a direct peer-to-peer path when the NATs allow it. `keyp` shows the
current path: `relayed`, `direct · LAN` or `direct · internet`.

## Folders and several files

```sh
keyp send ./photos notes.txt
keyp recv kp_… --out ./downloads
```

The receiver sees the list before accepting. A transfer is all or nothing: files are staged in a
hidden `.keyp-part-…` directory and moved into place only after every hash verifies. Existing files
and folders are never overwritten or merged into. Symlinks and special files inside a folder are
skipped with a warning; permissions and timestamps are not preserved. Names starting with
`.keyp-part-` are reserved and not transferred.

## Resuming an interrupted transfer

Run both commands again (the key or code will be new) with the same `--out`. Only what is missing
is sent, and every file is still verified in full. Partial data waits in `.keyp-part-…` for a day;
after that the next `recv` into the same directory deletes it.

## Contacts

After a transfer, the receiver can show the sender who it is. The sender gets a fingerprint it can
verify (the proof is a signature tied to that one connection) and may save as a named contact.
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
`keyp recv --strict` (or `trust_mode = "strict"`) refuses senders you have not saved.

## Waiting limits

`send` waits 10 minutes for a receiver, and the receiver has 10 minutes to answer `accept?`.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | Unexpected error |
| `2` | Usage error: bad arguments or missing configuration |
| `3` | Network error: relay, discovery or peer unreachable |
| `4` | Integrity check failed: a received file did not match its hash |
| `5` | Transfer declined by the receiver |
| `6` | Key not found or expired |

## Direct mode, by address (dev/LAN)

Direct mode is **unauthenticated**: whoever can reach the listening address receives the files,
and the receiver does not verify the sender either. Use it only on a network you trust.

```sh
keyp keygen                                               # create + print this machine's identity
keyp send ./video.mp4 --listen 0.0.0.0:4242               # sender
keyp recv --connect 203.0.113.10:4242 --out ./downloads   # receiver
```
