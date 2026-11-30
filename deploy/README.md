# Deploying the keyp servers

keyp needs two small, stateless servers so peers can connect **by key, without an IP**:

- **relay** (`keyp-relay`, UDP **7824**) — forwards *encrypted* QUIC datagrams between the two peers
  registered under a session id. It never sees plaintext; end-to-end encryption is preserved.
- **discovery** (`keyp-discovery`, UDP **8443**) — a signed directory mapping a sender's
  (identity, session) to the relay it is reachable through. Records are signed by the sender's
  Ed25519 key, so the directory cannot forge or tamper with them.

Trust model: the servers are **honest-but-curious** — they cannot forge a sender's identity (the
receiver pins it from the key/code) nor read traffic (it is end-to-end QUIC-encrypted); a passive
server only observes metadata.

- **By short code (`keyp recv <code>`, S5):** the receiver IS authenticated — a SPAKE2 PAKE over the
  discovery mailbox means only the party that knows the code learns the session, so an *active*
  malicious server can no longer intercept the transfer.
- **By long key (`keyp recv kp_…`, S2):** the `kp_` ticket itself is the secret; an active server
  that learns it before the legitimate receiver could still race to intercept. Treat the key as a
  one-time secret. (This is the inherent by-key caveat; the by-code path closes it.)

Hardening since S2 (fix campaign F1–F5): a failed/hostile handshake no longer kills a server (B7),
the relay and reader survive transient socket errors (B23), discovery bounds half-open requests
(B24), relay slots are protected by per-registration **capability tokens** so an observer who
learns a session id cannot steal the slot (B22), and ICE reacts only to signaled candidates (B11).

Both speak QUIC, so the ports are **UDP**, not TCP.

> **Upgrading / redeploy — BREAKING.** The campaign shipped two incompatible wire changes:
> discovery endpoint framing **v2** (a `[tag, version]` prefix) and relay protocol **v3** (slot
> tokens). Old and new binaries cannot talk to each other, so **rebuild and redeploy both servers,
> and rebuild the client**, together. There is no rolling-upgrade path; a brief outage while you
> restart both services is expected (the directory is in-memory, so nothing is lost — senders
> republish on the next `keyp send`).

> **0.5.0 — BREAKING (relay protocol v4).** 0.4.x clients stop working against a 0.5.0 relay.
> Deploy in this order: (1) publish the 0.5.0 client releases, (2) redeploy both servers (build a
> new image tag, e.g. `keyp-servers:0.5.0`, keep the previous one for rollback, re-create both
> containers with the hardened flags below), (3) update the clients. Expect a brief outage while
> the containers are re-created; the directory is in-memory, so nothing is lost.

## Build

```sh
cargo build --release --locked -p keyp-relay-server -p keyp-discovery-server
# binaries: target/release/keyp-relay  and  target/release/keyp-discovery
```

## Option A — systemd (recommended for a VPS)

```sh
sudo cp target/release/keyp-relay target/release/keyp-discovery /usr/local/bin/
sudo cp deploy/keyp-relay.service deploy/keyp-discovery.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now keyp-relay keyp-discovery
# logs:
journalctl -u keyp-relay -f
journalctl -u keyp-discovery -f
```

Override the bind address by editing `Environment=KEYP_RELAY_BIND=…` /
`KEYP_DISCOVERY_BIND=…` in the unit files (defaults: `0.0.0.0:7824` and `0.0.0.0:8443`).

## Option B — Docker

```sh
docker build -f deploy/Dockerfile -t keyp-servers .
# hardened flags: read-only rootfs, no capabilities, resource limits, log rotation
HARDEN="--restart unless-stopped --user nobody --read-only --cap-drop=ALL \
  --security-opt no-new-privileges --memory=512m --pids-limit=256 \
  --log-opt max-size=10m --log-opt max-file=3"
docker run -d --name keyp-relay     $HARDEN -p 7824:7824/udp keyp-servers keyp-relay
docker run -d --name keyp-discovery $HARDEN -p 8443:8443/udp keyp-servers keyp-discovery
```

## From scratch on a fresh VPS (Docker, step by step)

A first deployment on a new Linux VPS (public IP, Docker installed). The image is a multi-stage
build, so the servers compile **inside** Docker — you do not cross-compile.

**1. Get the source onto the VPS.** The repo is private, so either rsync the working tree (no
git auth needed on the box) or clone with a deploy key / PAT:

```sh
# from your workstation, repo root — option A (rsync):
rsync -av --exclude target --exclude .git ./ youruser@YOUR_VPS:~/keyp/
# — or option B (on the VPS, needs a deploy key/PAT):
git clone git@github.com:dwarl/keyp.git ~/keyp
```

**2. Build the image (on the VPS):**

```sh
cd ~/keyp
docker build -f deploy/Dockerfile -t keyp-servers .
```

**3. Run both servers** (`--restart unless-stopped` survives reboots; state is in-memory; the other
flags harden the container):

```sh
HARDEN="--restart unless-stopped --user nobody --read-only --cap-drop=ALL \
  --security-opt no-new-privileges --memory=512m --pids-limit=256 \
  --log-opt max-size=10m --log-opt max-file=3"
docker run -d --name keyp-relay     $HARDEN -p 7824:7824/udp keyp-servers keyp-relay
docker run -d --name keyp-discovery $HARDEN -p 8443:8443/udp keyp-servers keyp-discovery
```

**4. Open the firewall** (see the Firewall section below) and the cloud security group (inbound
**UDP** 7824 + 8443).

**5. Verify:**

```sh
docker logs keyp-relay      # → keyp-relay listening on 0.0.0.0:7824
docker logs keyp-discovery  # → keyp-discovery listening on 0.0.0.0:8443
docker ps                   # both Up
```

**6. Point the clients** at `YOUR_VPS_HOST` (see "Point the clients" below), build the client from
the current `master` (`cargo build --release --locked -p keyp` → `target/release/keyp`) so it
speaks the current protocol (discovery framing v2 + relay v4), and run the acceptance test.

**Updating later:** `git pull` / re-rsync → `docker build … -t keyp-servers .` →
`docker rm -f keyp-relay keyp-discovery` → re-run step 3. (Across the breaking F1/F3 wire changes
you must rebuild the client too — see the Upgrading note above.)

## Firewall

Open both UDP ports to the world:

```sh
sudo ufw allow 7824/udp
sudo ufw allow 8443/udp
```

(Cloud security groups: add inbound **UDP** rules for 7824 and 8443.)

## Point the clients at your servers

On each peer (sender and receiver), set the endpoints — these are read from the environment, never
hardcoded. The value is `host:port`; a `scheme://` prefix is accepted and ignored (it's QUIC, not
HTTP):

```sh
export KEYP_DISCOVERY_URL=your-vps.example.com:8443
export KEYP_RELAY_URL=your-vps.example.com:7824
```

(See `.env.example` in the repo root.) Alternatively, put them in the client's `config.toml`
(`keyp config show` prints its path); environment variables take precedence over the file.

**Desktop app (`gui/`):** open **Settings** (the icon at the top right) and fill in *Relay* and *Discovery* with the
same `host:port` values — the app saves them to the same `config.toml` the CLI reads, so one setup
covers both. **Check** runs the same checks as `keyp doctor`. If `KEYP_RELAY_URL` /
`KEYP_DISCOVERY_URL` are set in the environment, they override the saved settings and the app says
so.

## Acceptance test (the S2 "done" criterion)

From two machines behind **different** NATs, with the servers running on your VPS:

```sh
# machine A (sender)
keyp send ./file.bin            # prints a key like  kp_…

# machine B (receiver) — knows only the key, no IP
keyp recv kp_…  --out ./downloads --yes
```

The file should transfer and verify (BLAKE3). The session always starts through the relay, so it
works behind any NAT, including symmetric; the peers then try to hole-punch a **direct** path and
move the data onto it when it succeeds (the CLI progress bar shows `direct` / `relayed`, the app
shows a *Direct · LAN* / *Direct · Internet* / *Via relay* pill). On the same LAN or behind friendly NATs the bytes go peer-to-peer
and the relay only carries the handshake; behind symmetric NATs they stay on the relay.

## Security & hardening (exposing UDP to the internet)

Both ports are reachable by anyone, so be clear about what is and isn't defended.

**Defended at the application layer** (hardened by the fix campaign, see `docs/decisions/01–05`):
- Garbage/malformed UDP is dropped (relay frame decode → `Drop`; non-QUIC packets ignored).
- A hostile or failed QUIC handshake no longer crashes the discovery server (B7); the relay loop
  and reader survive transient socket errors (B23).
- Slowloris is bounded: discovery has a 5 s per-request timeout + 30 s idle timeout + stream caps
  (B24).
- Discovery handshakes are bounded (0.5.0): unvalidated sources get a QUIC Retry, at most 1024
  pending connection attempts are buffered, at most 256 connections are served at once (at most 16
  per network prefix — IPv4 /24, IPv6 /64), and a handshake that does not finish in 5 s is
  dropped.
- Discovery rate limits per network prefix and minute (0.5.0): Publish 30, Claim 10, Open 20,
  failed Open 10; beyond that the request gets `rate limited`. Nameplates are random in 1..=999.
- Application state is capped and TTL-evicted: directory records (per-identity + total caps,
  `relay_addr` ≤ 255 bytes), mailbox cells (10 000 max, 8 active claims per network prefix, 4 KiB
  per cell, 1 KiB per message, 8 KiB per request, 600 s TTL), relay sessions (10 000 max, 64 live
  sessions per network prefix, 30 s slot TTL, 24 h lifetime). So a flood cannot grow memory
  without bound.
- The relay (plain UDP, protocol v4) creates a session only after the client echoes a stateless
  return-routability cookie, so blind source-IP spoofing cannot fill the session table. Registers
  are padded to 64 bytes and no relay reply is larger than the request, so the relay is **not** a
  reflection/amplification vector. Discovery is QUIC, whose anti-amplification + address
  validation (Retry) give the same property.
- Relay slots are protected by per-registration capability tokens (B22) — an observer who learns a
  session id cannot steal the slot or hijack the path. The sender can evict a peer that fails the
  receiver proof; that `ip:port` is banned for the session.

**NOT defended at the application layer — this is the operator's / provider's job:**
- **Volumetric DDoS** (a flood of junk UDP saturating the link or CPU). No application can stop an
  L3/L4 flood — rely on your cloud provider's DDoS protection.
- **Rate and bandwidth exhaustion.** The limits above are per network prefix; an attacker with
  many prefixes (easy with IPv6) can still burn CPU/bandwidth with valid-looking traffic. The
  relay has no byte metering: a tunnel between two real addresses stays possible within 64
  sessions per prefix (the 24 h lifetime only forces a re-registration; tracked as RS-3 / B38,
  deferred). Mitigate at the edge:
  - Cloud DDoS protection / rate limiting (most providers offer a basic tier — enable it).
  - OS packet rate-limiting per source, e.g. nftables/iptables `hashlimit` on UDP 7824/8443.
  - Monitoring + alerts on CPU/bandwidth so a flood is noticed.
- Keep the rest of the box minimal: only 7824 + 8443 open to the world, SSH key-only and locked
  down. The containers already run unprivileged (`USER nobody`; systemd uses `DynamicUser`).

**What a compromised or attacked server can and cannot reach:**
- **Cannot** read file contents — all peer↔peer traffic is end-to-end QUIC-encrypted and the relay
  forwards only opaque encrypted datagrams; the servers never see plaintext.
- **Cannot** steal client identities — Ed25519 private keys live on the clients, never on the
  servers (discovery even regenerates its own identity each boot; nothing persists, no database).
- **Can** affect **availability** (deny service) and observe **metadata** (which session ids talk,
  when, sizes). For the by-code path, even active interception is defeated by the PAKE; for the
  by-key path the `kp_` ticket is the secret. So the realistic threat on this address is
  denial-of-service, not data theft — which is why the hardening above focuses on availability.

## Notes

- The discovery server keeps records **in memory** with a TTL and caps (no database); restarting it
  drops published keys, which is fine — senders republish on each `keyp send`.
- The discovery server generates a fresh QUIC identity on each start; clients trust it on first use
  (discovery is not a confidentiality boundary). Pinning the servers is an S4 concern.
- Run both services close to your users (low RTT) — every session starts on the relay, and
  transfers that cannot get a direct path (symmetric NATs) stay on it, so relay bandwidth is the
  main cost of running the servers.
