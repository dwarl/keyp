# Deploying the keyp servers (S2)

keyp needs two small, stateless servers so peers can connect **by key, without an IP**:

- **relay** (`keyp-relay`, UDP **7824**) — forwards *encrypted* QUIC datagrams between the two peers
  registered under a session id. It never sees plaintext; end-to-end encryption is preserved.
- **discovery** (`keyp-discovery`, UDP **8443**) — a signed directory mapping a sender's
  (identity, session) to the relay it is reachable through. Records are signed by the sender's
  Ed25519 key, so the directory cannot forge or tamper with them.

Trust model (S2): the servers are **honest-but-curious** — they cannot forge a sender's identity
(the receiver pins it from the key) nor read passively (traffic is end-to-end QUIC-encrypted), and a
*passive* server only observes metadata. They are **not** a confidentiality boundary against an
*active* server: S2 does not authenticate the receiver, so the sender serves the file to whoever
first completes the QUIC handshake on the session. Since discovery learns the (identity, session,
relay) at publish — and the relay sees the session id on every frame — an active malicious server
can connect as the receiver and intercept the file. Closing that gap (receiver authentication / a
PAKE-derived session) is S5. See the design doc for the full threat model.

Both speak QUIC, so the ports are **UDP**, not TCP.

## Build

```sh
cargo build --release -p keyp-relay-server -p keyp-discovery-server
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
docker run -d --name keyp-relay     -p 7824:7824/udp keyp-servers keyp-relay
docker run -d --name keyp-discovery -p 8443:8443/udp keyp-servers keyp-discovery
```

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

(See `.env.example` in the repo root.)

## Acceptance test (the S2 "done" criterion)

From two machines behind **different** NATs, with the servers running on your VPS:

```sh
# machine A (sender)
keyp send ./file.bin            # prints a key like  kp_…

# machine B (receiver) — knows only the key, no IP
keyp recv kp_…  --out ./downloads --yes
```

The file should transfer and verify (BLAKE3). All traffic flows through the relay, so this works
behind any NAT, including symmetric. (Direct hole-punched paths are S3.)

## Notes

- The discovery server keeps records **in memory** with a TTL and caps (no database); restarting it
  drops published keys, which is fine — senders republish on each `keyp send`.
- The discovery server generates a fresh QUIC identity on each start; clients trust it on first use
  (discovery is not a confidentiality boundary). Pinning the servers is an S4 concern.
- Run both services close to your users (low RTT) — all bytes traverse the relay in S2.
