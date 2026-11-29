//! Candidate gathering. Host candidates are the primary local IP (found by connecting a throwaway
//! UDP socket to a known address and reading its local_addr) followed by the IPv4 addresses of the
//! other network interfaces. The server-reflexive candidate is added separately when the relay
//! reports it (see `ice.rs`).

use std::net::{Ipv4Addr, SocketAddr};

use keyp_wire::ice::{Candidate, CandidateKind};

/// Max host candidates; the peer accepts 16 in total and the srflx one is added on top.
const MAX_HOST_CANDIDATES: usize = 8;

/// Pick the host IPs to advertise: `primary` first, then usable `others`, deduplicated and capped.
/// Link-local (169.254/16) addresses are dropped only when a non-link-local address exists.
pub(crate) fn select_host_ips(primary: Option<Ipv4Addr>, others: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    // The primary is trusted as-is (a loopback relay in tests yields a loopback primary); the
    // usability filter applies only to enumerated interfaces.
    let primary = primary.filter(|ip| !ip.is_unspecified());
    let usable = |ip: &Ipv4Addr| {
        !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
    };
    let mut all: Vec<Ipv4Addr> = Vec::new();
    for ip in primary
        .into_iter()
        .chain(others.iter().copied().filter(usable))
    {
        if !all.contains(&ip) {
            all.push(ip);
        }
    }
    if all.iter().any(|ip| !ip.is_link_local()) {
        all.retain(|ip| !ip.is_link_local());
    }
    all.truncate(MAX_HOST_CANDIDATES);
    all
}

/// Discover host candidates: the primary local IP (the one the OS would use to reach `relay_addr`)
/// plus the other interface IPv4s, each paired with our bound QUIC `local_port`. Returns empty if
/// discovery fails (we degrade to srflx).
pub fn gather_host_candidates(relay_addr: SocketAddr, local_port: u16) -> Vec<Candidate> {
    let primary = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|probe| probe.connect(relay_addr).and_then(|()| probe.local_addr()))
        .ok()
        .and_then(|local| match local.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        });
    let others: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
        .collect();
    select_host_ips(primary, &others)
        .into_iter()
        .map(|ip| {
            Candidate::new(
                CandidateKind::Host,
                SocketAddr::new(ip.into(), local_port).into(),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gathers_loopback_host_candidate_when_relay_is_loopback() {
        let relay: SocketAddr = "127.0.0.1:7824".parse().unwrap();
        let cands = gather_host_candidates(relay, 5555);
        let addr: SocketAddr = cands[0].addr.into();
        assert_eq!(addr.port(), 5555);
        assert!(
            addr.ip().is_loopback(),
            "reaching a loopback relay yields a loopback host ip"
        );
        assert_eq!(cands[0].kind, CandidateKind::Host);
    }

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn primary_first_then_others() {
        let got = select_host_ips(Some(ip("192.168.1.5")), &[ip("10.0.0.2"), ip("172.16.0.3")]);
        assert_eq!(got, [ip("192.168.1.5"), ip("10.0.0.2"), ip("172.16.0.3")]);
    }

    #[test]
    fn dedupes_primary_in_others() {
        let got = select_host_ips(
            Some(ip("192.168.1.5")),
            &[ip("10.0.0.2"), ip("192.168.1.5")],
        );
        assert_eq!(got, [ip("192.168.1.5"), ip("10.0.0.2")]);
    }

    #[test]
    fn caps_at_eight() {
        let others: Vec<Ipv4Addr> = (1..=20).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        let got = select_host_ips(Some(ip("192.168.1.5")), &others);
        assert_eq!(got.len(), 8);
        assert_eq!(got[0], ip("192.168.1.5"));
    }

    #[test]
    fn skips_loopback_unspecified_multicast_broadcast() {
        let others = [
            ip("127.0.0.1"),
            ip("0.0.0.0"),
            ip("224.0.0.1"),
            ip("255.255.255.255"),
            ip("10.0.0.2"),
        ];
        assert_eq!(select_host_ips(None, &others), [ip("10.0.0.2")]);
    }

    #[test]
    fn link_local_dropped_when_other_exists() {
        let got = select_host_ips(
            Some(ip("169.254.1.2")),
            &[ip("192.168.1.5"), ip("169.254.9.9")],
        );
        assert_eq!(got, [ip("192.168.1.5")]);
    }

    #[test]
    fn link_local_kept_when_alone() {
        assert_eq!(
            select_host_ips(None, &[ip("169.254.1.2")]),
            [ip("169.254.1.2")]
        );
    }

    #[test]
    fn vpn_primary_keeps_lan_secondary() {
        let got = select_host_ips(Some(ip("100.101.1.1")), &[ip("192.168.1.5")]);
        assert_eq!(got, [ip("100.101.1.1"), ip("192.168.1.5")]);
    }

    #[test]
    fn no_primary_uses_others() {
        assert_eq!(select_host_ips(None, &[ip("10.0.0.2")]), [ip("10.0.0.2")]);
    }
}
