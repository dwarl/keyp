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

/// Resolve an endpoint the way `keyp send`/`recv` do — env var wins, else `config.toml`, else the
/// built-in default, else a failed check. Pure (the values are passed in) so it is unit-testable;
/// the detail records the source so the output is self-explanatory.
fn check_endpoint(
    label: &'static str,
    env_name: &str,
    env_value: Option<String>,
    config_value: Option<String>,
    builtin_value: Option<&str>,
    source: &str,
) -> (Check, Option<String>) {
    let env_value = env_value.filter(|s| !s.is_empty());
    let config_value = config_value.filter(|s| !s.is_empty());
    let builtin_value = builtin_value.filter(|s| !s.is_empty());
    let (v, origin) = if let Some(v) = env_value {
        (v, format!("env {env_name}"))
    } else if let Some(v) = config_value {
        (v, source.to_string())
    } else if let Some(v) = builtin_value {
        (v.to_string(), "built-in".to_string())
    } else {
        return (
            Check::fail(label, format!("not set ({env_name} or {source})")),
            None,
        );
    };
    if let Err(e) = crate::config::validate_endpoint(&v) {
        return (Check::fail(label, format!("{origin}: {e}")), None);
    }
    let v = crate::config::strip_scheme(&v).to_string();
    (Check::ok(label, format!("{v} ({origin})")), Some(v))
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

/// Probe the relay with a `Register`, answering its cookie `Challenge`; a `RegisterAck` proves it
/// is alive and speaks this keyp's relay version.
async fn check_relay(addr: SocketAddr, timeout: Duration) -> Status {
    match tokio::time::timeout(timeout, relay_probe(addr)).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => Status::Fail(format!("error: {e}")),
        Err(_) => Status::Fail(format!(
            "no response within {}s (server unreachable?)",
            timeout.as_secs().max(1)
        )),
    }
}

async fn relay_probe(addr: SocketAddr) -> Result<Status> {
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
    let register = |cookie| {
        RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id,
            role: Role::A,
            token: None,
            cookie,
        })
        .encode()
    };
    socket.send_to(&register(None)?, addr).await?;
    let mut buf = vec![0u8; DISCOVERY_LIMIT];
    loop {
        let (len, _src) = socket.recv_from(&mut buf).await?;
        match RelayFrame::decode(&buf[..len]) {
            Ok(RelayFrame::RegisterAck(_)) => return Ok(Status::Ok),
            Ok(RelayFrame::Challenge {
                session_id: sid,
                cookie,
            }) if sid == session_id => {
                socket.send_to(&register(Some(cookie))?, addr).await?;
            }
            Ok(RelayFrame::VersionMismatch { server_version }) => {
                return Ok(Status::Fail(format!(
                    "relay speaks v{server_version}, this keyp speaks v{RELAY_VERSION}"
                )))
            }
            _ => {}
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

    // 2-3. endpoints (env wins over config.toml, matching `keyp send`/`recv`)
    let config = match crate::paths::config_dir().and_then(|d| crate::config::Config::load(&d)) {
        Ok(c) => c,
        Err(e) => {
            report.checks.push(Check::fail("config", format!("{e:#}")));
            crate::config::Config::default()
        }
    };
    report
        .checks
        .extend(endpoint_checks(config, "config.toml", env_var, timeout).await);
    report
}

/// The checks for `config`'s endpoints only, without reading or writing `config.toml`: for a
/// frontend testing settings it has not saved. `source` names where `config` came from.
/// Environment variables still win, as they would for a transfer.
pub async fn run_for(config: crate::config::Config, source: &str) -> Report {
    Report {
        checks: endpoint_checks(config, source, env_var, NET_CHECK_TIMEOUT).await,
    }
}

fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

async fn endpoint_checks(
    config: crate::config::Config,
    source: &str,
    env: impl Fn(&str) -> Option<String>,
    timeout: Duration,
) -> Vec<Check> {
    let mut report = Report::default();
    let (disc_check, disc_url) = check_endpoint(
        "discovery endpoint",
        "KEYP_DISCOVERY_URL",
        env("KEYP_DISCOVERY_URL"),
        config.discovery_url,
        crate::config::BUILTIN_DISCOVERY_URL,
        source,
    );
    report.checks.push(disc_check);
    let (relay_check, relay_url) = check_endpoint(
        "relay endpoint",
        "KEYP_RELAY_URL",
        env("KEYP_RELAY_URL"),
        config.relay_url,
        crate::config::BUILTIN_RELAY_URL,
        source,
    );
    report.checks.push(relay_check);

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
            let status = check_relay(addr, timeout).await;
            let detail = match status {
                Status::Ok => format!("v{RELAY_VERSION}"),
                _ => String::new(),
            };
            report.checks.push(Check {
                name: "relay reachable",
                status,
                detail,
            });
        }
        None => report
            .checks
            .push(Check::skip("relay reachable", "no relay address")),
    }

    report.checks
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

    #[test]
    fn check_endpoint_env_wins_over_config() {
        let (c, v) = check_endpoint(
            "ep",
            "X",
            Some("e:1".into()),
            Some("c:2".into()),
            None,
            "config.toml",
        );
        assert_eq!(c.status, Status::Ok);
        assert!(c.detail.contains("env X"));
        assert_eq!(v.as_deref(), Some("e:1"));
    }

    #[test]
    fn check_endpoint_falls_back_to_config() {
        let (c, v) = check_endpoint("ep", "X", None, Some("c:2".into()), None, "config.toml");
        assert_eq!(c.status, Status::Ok);
        assert!(c.detail.contains("config.toml"));
        assert_eq!(v.as_deref(), Some("c:2"));
    }

    #[test]
    fn check_endpoint_empty_env_falls_back_to_config() {
        let (_, v) = check_endpoint(
            "ep",
            "X",
            Some(String::new()),
            Some("c:2".into()),
            None,
            "x",
        );
        assert_eq!(v.as_deref(), Some("c:2"));
    }

    #[test]
    fn check_endpoint_malformed_fails_and_skips_probes() {
        let (c, v) = check_endpoint("ep", "X", Some("x/p".into()), None, None, "config.toml");
        assert!(matches!(&c.status, Status::Fail(m) if m.starts_with("env X:")));
        assert!(v.is_none());
        let (c, v) = check_endpoint("ep", "X", None, Some("nope".into()), None, "config.toml");
        assert!(matches!(&c.status, Status::Fail(m) if m.starts_with("config.toml:")));
        assert!(v.is_none());
    }

    #[test]
    fn check_endpoint_neither_fails() {
        let (c, v) = check_endpoint("ep", "X", None, None, None, "x");
        assert!(matches!(c.status, Status::Fail(_)));
        assert!(v.is_none());
        let (c, _) = check_endpoint("ep", "X", None, Some(String::new()), None, "x");
        assert!(
            matches!(c.status, Status::Fail(_)),
            "an empty value is unset"
        );
    }

    #[test]
    fn check_endpoint_uses_builtin_last_and_names_it() {
        let (c, v) = check_endpoint("ep", "X", None, None, Some("b:3"), "config.toml");
        assert_eq!(c.status, Status::Ok);
        assert_eq!(c.detail, "b:3 (built-in)");
        assert_eq!(v.as_deref(), Some("b:3"));
        let (_, v) = check_endpoint("ep", "X", None, Some("c:2".into()), Some("b:3"), "x");
        assert_eq!(v.as_deref(), Some("c:2"));
        let (c, _) = check_endpoint("ep", "X", None, None, Some(""), "x");
        assert!(
            matches!(c.status, Status::Fail(_)),
            "an empty built-in is unset"
        );
    }

    #[tokio::test]
    async fn endpoint_checks_use_the_given_config_and_name_its_source() {
        let config = crate::config::Config {
            relay_url: Some("127.0.0.1:1".into()),
            discovery_url: Some("127.0.0.1:1".into()),
            ..Default::default()
        };

        let checks =
            endpoint_checks(config, "settings", |_| None, Duration::from_millis(100)).await;

        let detail = |name| {
            checks
                .iter()
                .find(|c| c.name == name)
                .map(|c| c.detail.clone())
        };
        assert_eq!(
            detail("relay endpoint").as_deref(),
            Some("127.0.0.1:1 (settings)")
        );
        assert_eq!(
            detail("discovery endpoint").as_deref(),
            Some("127.0.0.1:1 (settings)")
        );
        assert!(checks.iter().all(|c| c.name != "identity"));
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
    async fn relay_version_mismatch_is_reported() {
        let fake = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = fake.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (_, src) = fake.recv_from(&mut buf).await.unwrap();
            let reply = RelayFrame::VersionMismatch { server_version: 3 }
                .encode()
                .unwrap();
            fake.send_to(&reply, src).await.unwrap();
        });

        let status = check_relay(addr, Duration::from_secs(3)).await;
        assert_eq!(
            status,
            Status::Fail("relay speaks v3, this keyp speaks v4".to_string())
        );
    }

    #[tokio::test]
    async fn relay_check_times_out_on_dead_port() {
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let status = check_relay(addr, Duration::from_millis(200)).await;
        assert!(matches!(status, Status::Fail(_)), "got {status:?}");
    }
}
