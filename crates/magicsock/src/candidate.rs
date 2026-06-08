//! Candidate gathering. Host candidates come from the primary local IP discovered by the classic
//! "connect a throwaway UDP socket to a known address, read its local_addr" trick (std-only, no
//! interface-enumeration crate). The server-reflexive candidate is added separately when the relay
//! reports it (see `ice.rs`).

use std::net::SocketAddr;

use keyp_wire::ice::{Candidate, CandidateKind};

/// Discover host candidates: the primary local IP (the one the OS would use to reach `relay_addr`)
/// paired with our bound QUIC `local_port`. Returns empty if discovery fails (we degrade to srflx).
pub fn gather_host_candidates(relay_addr: SocketAddr, local_port: u16) -> Vec<Candidate> {
    let mut out = Vec::new();
    if let Ok(probe) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if probe.connect(relay_addr).is_ok() {
            if let Ok(local) = probe.local_addr() {
                let host = SocketAddr::new(local.ip(), local_port);
                out.push(Candidate::new(CandidateKind::Host, host.into()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gathers_loopback_host_candidate_when_relay_is_loopback() {
        let relay: SocketAddr = "127.0.0.1:7824".parse().unwrap();
        let cands = gather_host_candidates(relay, 5555);
        assert_eq!(cands.len(), 1);
        let addr: SocketAddr = cands[0].addr.into();
        assert_eq!(addr.port(), 5555);
        assert!(
            addr.ip().is_loopback(),
            "reaching a loopback relay yields a loopback host ip"
        );
        assert_eq!(cands[0].kind, CandidateKind::Host);
    }
}
