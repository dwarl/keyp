//! ICE-like NAT-traversal message types: candidates exchanged via the relay `Signal` frame, and the
//! connectivity-check `Probe` sent peer-to-peer on the direct path. See spec §5 and §7.

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::WireAddr;

/// How a candidate address was learned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CandidateKind {
    /// A local interface address (highest preference).
    Host,
    /// An address observed by the relay (our public mapping).
    ServerReflexive,
}

/// ICE-style priority for a candidate of the given `kind` (single component, single local pref).
///
/// `priority = (type_pref << 24) | (local_pref << 8) | (256 - component_id)`, component_id = 1.
pub fn priority(kind: CandidateKind) -> u32 {
    let type_pref: u32 = match kind {
        CandidateKind::Host => 126,
        CandidateKind::ServerReflexive => 100,
    };
    let local_pref: u32 = 65535;
    let component_id: u32 = 1;
    (type_pref << 24) | (local_pref << 8) | (256 - component_id)
}

/// One traversal candidate: an address plus how it was learned and its priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    pub kind: CandidateKind,
    pub addr: WireAddr,
    pub priority: u32,
}

impl Candidate {
    /// Build a candidate, computing its priority from `kind`.
    pub fn new(kind: CandidateKind, addr: WireAddr) -> Self {
        Self {
            kind,
            addr,
            priority: priority(kind),
        }
    }
}

/// A peer's full candidate set for a session, carried opaque inside a relay `Signal` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateList {
    pub session_id: [u8; 16],
    pub candidates: Vec<Candidate>,
}

/// A connectivity-check probe sent peer-to-peer on the direct path. `Ping` and `Pong` share this
/// shape; the 1-byte direct-path tag (defined in magicsock) distinguishes them. `tx_id` is echoed
/// by the responder; `nominate` is set by the controlling agent to select a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    pub tx_id: u64,
    pub nominate: bool,
}

/// Serialize a candidate list (the `Signal` payload).
pub fn encode_candidate_list(list: &CandidateList) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(list)?)
}

/// Deserialize a candidate list from a `Signal` payload.
pub fn decode_candidate_list(bytes: &[u8]) -> Result<CandidateList> {
    Ok(postcard::from_bytes(bytes)?)
}

/// Serialize a probe (the body after the 1-byte direct-path tag).
pub fn encode_probe(probe: &Probe) -> Result<Vec<u8>> {
    Ok(postcard::to_allocvec(probe)?)
}

/// Deserialize a probe body.
pub fn decode_probe(bytes: &[u8]) -> Result<Probe> {
    Ok(postcard::from_bytes(bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> WireAddr {
        s.parse::<std::net::SocketAddr>().unwrap().into()
    }

    #[test]
    fn host_outranks_server_reflexive() {
        assert!(priority(CandidateKind::Host) > priority(CandidateKind::ServerReflexive));
    }

    #[test]
    fn candidate_new_sets_priority_from_kind() {
        let c = Candidate::new(CandidateKind::Host, v4("127.0.0.1:5000"));
        assert_eq!(c.priority, priority(CandidateKind::Host));
    }

    #[test]
    fn candidate_list_round_trips() {
        let list = CandidateList {
            session_id: [9u8; 16],
            candidates: vec![
                Candidate::new(CandidateKind::Host, v4("192.168.1.5:6000")),
                Candidate::new(CandidateKind::ServerReflexive, v4("203.0.113.9:7000")),
            ],
        };
        let bytes = encode_candidate_list(&list).unwrap();
        assert_eq!(decode_candidate_list(&bytes).unwrap(), list);
    }

    #[test]
    fn probe_round_trips() {
        let p = Probe {
            tx_id: 0xdead_beef_0000_0001,
            nominate: true,
        };
        assert_eq!(decode_probe(&encode_probe(&p).unwrap()).unwrap(), p);
    }

    #[test]
    fn decoding_garbage_candidate_list_fails() {
        assert!(decode_candidate_list(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }
}
