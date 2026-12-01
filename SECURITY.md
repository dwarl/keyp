# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them privately through
GitHub: [Security → Report a vulnerability](https://github.com/dwarl/keyp/security/advisories/new).

Include what you found, how to reproduce it, and which version you tested (`keyp --version`, or
the version of the desktop app you installed). You will get an answer within a few days. Fixes ship as a new
release; the advisory is published once users have had time to update.

## Supported versions

keyp is in public beta. Only the **latest release** gets security fixes; please update before
reporting.

## Scope

In scope: the `keyp` CLI, the desktop app, the relay and discovery servers in this repository,
the release workflow, and the hosted servers at `keyp.dwarl.com`.

Please do not run load or denial-of-service tests against the hosted servers. Run your own
servers for that (see [`deploy/README.md`](deploy/README.md)).

## Design notes

- Transfers are end-to-end encrypted with QUIC (TLS 1.3). The receiver pins the sender's identity
  from the `kp_…` key or the short code; the sender sends nothing until the receiver proves it
  holds the per-send secret (or the code, via SPAKE2).
- The relay forwards encrypted packets; the discovery server stores records signed by the sender.
  Both are treated as honest-but-curious: they see IP addresses, timing and traffic sizes, never
  file names or contents.
- `keyp send --listen` / `keyp recv --connect` (direct mode) is unauthenticated by design and
  meant for trusted networks only.
