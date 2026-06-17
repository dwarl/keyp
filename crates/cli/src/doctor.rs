//! `keyp doctor`: an ordered env + connectivity self-check.
//!
//! Each check yields a [`Status`]; network checks (discovery/relay) are bounded by
//! [`NET_CHECK_TIMEOUT`] so an unreachable server fails fast instead of hanging.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result};
use keyp_wire::discovery::{
    decode_response, encode_request, DiscoveryRequest, DiscoveryResponse, DISCOVERY_VERSION,
};
use keyp_wire::relay::{RegisterBody, RelayFrame, Role, RELAY_VERSION};

/// How long each network check waits for a server reply before declaring it unreachable.
pub const NET_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

const DISCOVERY_LIMIT: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ok,
    Fail(String),
    Skip(String),
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

impl Check {
    fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Check {
            name,
            status: Status::Ok,
            detail: detail.into(),
        }
    }
    fn fail(name: &'static str, reason: impl Into<String>) -> Self {
        Check {
            name,
            status: Status::Fail(reason.into()),
            detail: String::new(),
        }
    }
    fn skip(name: &'static str, reason: impl Into<String>) -> Self {
        Check {
            name,
            status: Status::Skip(reason.into()),
            detail: String::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub checks: Vec<Check>,
}

impl Report {
    /// True if any check failed (drives the non-zero exit code).
    pub fn failed(&self) -> bool {
        self.checks
            .iter()
            .any(|c| matches!(c.status, Status::Fail(_)))
    }

    /// Print the checklist + a summary line to stdout (this is doctor's UX, not diagnostics).
    pub fn print(&self) {
        for c in &self.checks {
            match &c.status {
                Status::Ok => println!("  ok   {} — {}", c.name, c.detail),
                Status::Fail(r) => println!("  FAIL {} — {}", c.name, r),
                Status::Skip(r) => println!("  skip {} — {}", c.name, r),
            }
        }
        if self.failed() {
            println!("doctor: some checks failed");
        } else {
            println!("doctor: all checks passed");
        }
    }
}

/// Check that an env var is set and non-empty; return its value for downstream checks.
fn check_env(name: &'static str) -> (Check, Option<String>) {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => (Check::ok(name, v.clone()), Some(v)),
        _ => (Check::fail(name, format!("{name} is not set")), None),
    }
}

/// Resolve a `host:port` (optionally `scheme://`-prefixed) to a socket address.
async fn resolve(url: &str) -> Result<SocketAddr> {
    let host_port = url.split_once("://").map(|(_, rest)| rest).unwrap_or(url);
    tokio::net::lookup_host(host_port)
        .await
        .with_context(|| format!("resolving {host_port}"))?
        .next()
        .with_context(|| format!("no address for {host_port}"))
}

/// Probe discovery with a `Resolve` of a random nonexistent key; a well-formed `NotFound` proves
/// the server is alive and framing-v2 compatible.
async fn check_discovery(addr: SocketAddr, timeout: Duration) -> Status {
    let mut fp = [0u8; 32];
    let mut sid = [0u8; 16];
    if getrandom::getrandom(&mut fp).is_err() || getrandom::getrandom(&mut sid).is_err() {
        return Status::Fail("could not generate a probe key".to_string());
    }
    let req = DiscoveryRequest::Resolve {
        id_fingerprint: fp,
        session_id: sid,
    };
    match tokio::time::timeout(timeout, discovery_probe(addr, req)).await {
        Ok(Ok(DiscoveryResponse::NotFound)) => Status::Ok,
        Ok(Ok(other)) => Status::Fail(format!("unexpected response: {other:?}")),
        Ok(Err(e)) => Status::Fail(format!("error: {e}")),
        Err(_) => Status::Fail(format!(
            "no response within {}s (server unreachable?)",
            timeout.as_secs().max(1)
        )),
    }
}

async fn discovery_probe(addr: SocketAddr, req: DiscoveryRequest) -> Result<DiscoveryResponse> {
    let connection = keyp_transport::connect(addr)
        .await
        .context("connecting to discovery")?;
    let (mut tx, mut rx) = connection.open_bi().await?;
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_DISCOVERY,
        DISCOVERY_VERSION,
        &encode_request(&req)?,
    ))
    .await?;
    tx.finish()?;
    let bytes = rx.read_to_end(DISCOVERY_LIMIT).await?;
    decode_response(&bytes)
}

/// Probe the relay with a `Register`; a `RegisterAck` proves it is alive and v3 compatible.
async fn check_relay(addr: SocketAddr, timeout: Duration) -> Status {
    match tokio::time::timeout(timeout, relay_probe(addr)).await {
        Ok(Ok(())) => Status::Ok,
        Ok(Err(e)) => Status::Fail(format!("error: {e}")),
        Err(_) => Status::Fail(format!(
            "no response within {}s (server unreachable?)",
            timeout.as_secs().max(1)
        )),
    }
}

async fn relay_probe(addr: SocketAddr) -> Result<()> {
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("valid v6 bind")
    } else {
        "0.0.0.0:0".parse().expect("valid v4 bind")
    };
    let socket = tokio::net::UdpSocket::bind(bind)
        .await
        .context("binding probe socket")?;
    let mut session_id = [0u8; 16];
    getrandom::getrandom(&mut session_id).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
    let register = RelayFrame::Register(RegisterBody {
        version: RELAY_VERSION,
        session_id,
        role: Role::A,
        token: None,
    })
    .encode()?;
    socket.send_to(&register, addr).await?;
    let mut buf = vec![0u8; DISCOVERY_LIMIT];
    loop {
        let (len, _src) = socket.recv_from(&mut buf).await?;
        if let Ok(RelayFrame::RegisterAck(_)) = RelayFrame::decode(&buf[..len]) {
            return Ok(());
        }
    }
}

/// Run the full checklist with the production timeout.
pub async fn run() -> Report {
    run_with_timeout(NET_CHECK_TIMEOUT).await
}

/// Run the full checklist with an explicit network timeout (the test seam).
pub async fn run_with_timeout(timeout: Duration) -> Report {
    let mut report = Report::default();

    // 1. identity
    match crate::identity_store::load_or_generate() {
        Ok(id) => report
            .checks
            .push(Check::ok("identity", id.fingerprint().to_string())),
        Err(e) => report
            .checks
            .push(Check::fail("identity", format!("{e:#}"))),
    }

    // 2-3. env
    let (disc_env, disc_url) = check_env("KEYP_DISCOVERY_URL");
    report.checks.push(disc_env);
    let (relay_env, relay_url) = check_env("KEYP_RELAY_URL");
    report.checks.push(relay_env);

    // 4 + 6. discovery: DNS then live probe
    let disc_addr = resolve_step(&mut report, "discovery", disc_url.as_deref()).await;
    match disc_addr {
        Some(addr) => {
            let s = check_discovery(addr, timeout).await;
            report.checks.push(Check {
                name: "discovery reachable",
                status: s,
                detail: String::new(),
            });
        }
        None => report
            .checks
            .push(Check::skip("discovery reachable", "no discovery address")),
    }

    // 5 + 7. relay: DNS then live probe
    let relay_addr = resolve_step(&mut report, "relay", relay_url.as_deref()).await;
    match relay_addr {
        Some(addr) => {
            let s = check_relay(addr, timeout).await;
            report.checks.push(Check {
                name: "relay reachable",
                status: s,
                detail: String::new(),
            });
        }
        None => report
            .checks
            .push(Check::skip("relay reachable", "no relay address")),
    }

    report
}

/// Push a `DNS <which>` check; on success return the resolved address, else push a skip-or-fail and
/// return None. A missing URL is a `Skip` (config absent); a present-but-unresolvable URL is a
/// `Fail`.
async fn resolve_step(
    report: &mut Report,
    which: &'static str,
    url: Option<&str>,
) -> Option<SocketAddr> {
    let name: &'static str = if which == "discovery" {
        "DNS discovery"
    } else {
        "DNS relay"
    };
    match url {
        None => {
            report.checks.push(Check::skip(name, "url not set"));
            None
        }
        Some(u) => match resolve(u).await {
            Ok(addr) => {
                report.checks.push(Check::ok(name, addr.to_string()));
                Some(addr)
            }
            Err(e) => {
                report.checks.push(Check::fail(name, format!("{e:#}")));
                None
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_failed_detects_fail() {
        let mut r = Report::default();
        r.checks.push(Check::ok("a", "x"));
        assert!(!r.failed());
        r.checks.push(Check::fail("b", "boom"));
        assert!(r.failed());
    }

    #[test]
    fn skip_does_not_fail_the_report() {
        let mut r = Report::default();
        r.checks.push(Check::skip("b", "env not set"));
        assert!(!r.failed());
    }

    #[tokio::test]
    async fn discovery_check_times_out_on_dead_port() {
        // 127.0.0.1:1 — nothing listens; QUIC has no TCP-style refusal, so this must hit the
        // timeout path rather than hang. Short timeout keeps the test fast.
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let status = check_discovery(addr, Duration::from_millis(200)).await;
        assert!(matches!(status, Status::Fail(_)), "got {status:?}");
    }

    #[tokio::test]
    async fn relay_check_times_out_on_dead_port() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let status = check_relay(addr, Duration::from_millis(200)).await;
        assert!(matches!(status, Status::Fail(_)), "got {status:?}");
    }
}
