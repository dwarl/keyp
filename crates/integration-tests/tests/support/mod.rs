//! In-memory virtual NAT network for hole-punch integration tests. Deterministic and synchronous:
//! a packet sent by a `VirtualSocket` is translated by its NAT and delivered through the shared
//! `VirtualNet` to the destination node, all on the calling thread. The only real async is the
//! peer inbound queue (an mpsc the magicsock reader polls).
//!
//! See the Phase-5 Task-2 plan for the faithfulness argument (cone vs symmetric).
#![allow(dead_code)] // harness items are used selectively across test files

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use keyp_magicsock::DatagramSocket;
use keyp_relay_server::Relay;
use keyp_wire::ice::{Candidate, CandidateKind};
use tokio::sync::mpsc;

/// How a NAT allocates external ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mapping {
    /// Endpoint-independent: one external port reused for every destination (cone).
    Independent,
    /// Address-dependent: a fresh external port per destination (symmetric).
    PerDestination,
}

/// How a NAT filters inbound packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filtering {
    /// Endpoint-independent: accept inbound from anyone to a mapped port (full cone).
    Independent,
    /// Address-dependent: accept inbound only from a destination the peer has sent to (restricted /
    /// symmetric).
    AddressDependent,
}

/// Common NAT flavours.
impl Mapping {
    pub fn full_cone() -> (Mapping, Filtering) {
        (Mapping::Independent, Filtering::Independent)
    }
    pub fn symmetric() -> (Mapping, Filtering) {
        (Mapping::PerDestination, Filtering::AddressDependent)
    }
}

/// A node that can receive a datagram on the virtual net. `deliver` may call back into the net
/// (e.g. the relay forwards). The net lock is NOT held while `deliver` runs.
pub trait Node: Send + Sync {
    fn deliver(&self, net: &VirtualNet, src: SocketAddr, dst: SocketAddr, payload: Vec<u8>);
}

/// The shared switch: routes by public destination address.
#[derive(Default)]
pub struct VirtualNet {
    nodes: Mutex<HashMap<SocketAddr, Arc<dyn Node>>>,
}

impl std::fmt::Debug for VirtualNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.nodes.lock().unwrap().len();
        f.debug_struct("VirtualNet")
            .field("node_count", &count)
            .finish()
    }
}

impl VirtualNet {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register a node at a public address.
    pub fn register(&self, addr: SocketAddr, node: Arc<dyn Node>) {
        self.nodes.lock().unwrap().insert(addr, node);
    }

    /// Deliver `payload` from `src` to public `dst`. Unknown destinations are dropped (models an
    /// unreachable address — e.g. a host candidate on another LAN).
    pub fn send(&self, src: SocketAddr, dst: SocketAddr, payload: Vec<u8>) {
        // Clone out the node before calling deliver so the nodes lock is not held during delivery.
        // This prevents deadlocks when deliver calls back into send (e.g. relay forwarding).
        let node = self.nodes.lock().unwrap().get(&dst).cloned();
        if let Some(node) = node {
            node.deliver(self, src, dst, payload);
        }
    }
}

/// The relay node: runs the real keyp relay routing core over the virtual net.
pub struct RelayNode {
    public: SocketAddr,
    relay: Mutex<Relay>,
}

impl RelayNode {
    pub fn new(public: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            public,
            relay: Mutex::new(Relay::new()),
        })
    }
}

impl Node for RelayNode {
    fn deliver(&self, net: &VirtualNet, src: SocketAddr, _dst: SocketAddr, payload: Vec<u8>) {
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let action = self
            .relay
            .lock()
            .unwrap()
            .handle(src, &payload, Instant::now(), unix_secs);
        if let keyp_relay_server::Action::Forward { to, bytes } = action {
            net.send(self.public, to, bytes);
        }
    }
}

/// One NAT mapping entry.
#[derive(Debug, Clone)]
struct MapEntry {
    external: SocketAddr,
    /// Destinations the internal peer has sent to (for address-dependent filtering).
    sent_to: Vec<SocketAddr>,
}

/// A NAT serving exactly one internal peer.
pub struct Nat {
    external_ip: std::net::IpAddr,
    mapping: Mapping,
    filtering: Filtering,
    next_port: Mutex<u16>,
    /// Keyed by destination for PerDestination, or by a single sentinel for Independent.
    entries: Mutex<HashMap<SocketAddr, MapEntry>>,
    /// Internal peer's inbound queue (delivered after inbound translation).
    peer_inbox: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    /// Reverse lookup: external addr -> the dest key that owns it (so inbound finds the entry).
    external_owner: Mutex<HashMap<SocketAddr, SocketAddr>>,
}

/// Sentinel destination key for endpoint-independent mapping (one entry for all dests).
fn cone_key() -> SocketAddr {
    "0.0.0.0:0".parse().unwrap()
}

impl Nat {
    /// Create a NAT. `external_ip` is this NAT's public IP; `first_port` the first external port.
    pub fn new(
        external_ip: std::net::IpAddr,
        first_port: u16,
        mapping: Mapping,
        filtering: Filtering,
        peer_inbox: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            external_ip,
            mapping,
            filtering,
            next_port: Mutex::new(first_port),
            entries: Mutex::new(HashMap::new()),
            external_owner: Mutex::new(HashMap::new()),
            peer_inbox,
        })
    }

    /// Map an outbound to `dst`, allocating/reusing an external address and recording the
    /// destination for filtering. Registers the external addr on the net and returns it.
    fn outbound_external(self: &Arc<Self>, net: &Arc<VirtualNet>, dst: SocketAddr) -> SocketAddr {
        let key = match self.mapping {
            Mapping::Independent => cone_key(),
            Mapping::PerDestination => dst,
        };
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&key) {
            if !entry.sent_to.contains(&dst) {
                entry.sent_to.push(dst);
            }
            return entry.external;
        }
        // Allocate a new external port and register it on the net (pointing at this NAT).
        let port = {
            let mut p = self.next_port.lock().unwrap();
            let port = *p;
            *p += 1;
            port
        };
        let external = SocketAddr::new(self.external_ip, port);
        entries.insert(
            key,
            MapEntry {
                external,
                sent_to: vec![dst],
            },
        );
        self.external_owner.lock().unwrap().insert(external, key);
        net.register(external, self.clone() as Arc<dyn Node>);
        external
    }

    /// Send an internal peer's datagram out through this NAT.
    pub fn send_out(self: &Arc<Self>, net: &Arc<VirtualNet>, dst: SocketAddr, payload: Vec<u8>) {
        let external = self.outbound_external(net, dst);
        net.send(external, dst, payload);
    }

    /// Return the external address allocated for `dst` (honoring the mapping policy).
    /// Panics if no mapping exists yet — test-only accessor.
    pub fn external_for(&self, dst: SocketAddr) -> SocketAddr {
        let key = match self.mapping {
            Mapping::Independent => cone_key(),
            Mapping::PerDestination => dst,
        };
        self.entries
            .lock()
            .unwrap()
            .get(&key)
            .expect("no NAT mapping for dst")
            .external
    }
}

impl Node for Nat {
    /// Inbound to one of our external addresses: apply filtering, then deliver to the internal peer.
    fn deliver(&self, _net: &VirtualNet, src: SocketAddr, dst: SocketAddr, payload: Vec<u8>) {
        let key = match self.external_owner.lock().unwrap().get(&dst) {
            Some(k) => *k,
            None => return, // no such mapping
        };
        let allowed = match self.filtering {
            Filtering::Independent => true,
            Filtering::AddressDependent => self
                .entries
                .lock()
                .unwrap()
                .get(&key)
                .map(|e| e.sent_to.contains(&src))
                .unwrap_or(false),
        };
        if allowed {
            // The peer sees the real remote public source.
            let _ = self.peer_inbox.send((src, payload));
        }
    }
}

impl std::fmt::Debug for Nat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nat")
            .field("external_ip", &self.external_ip)
            .field("mapping", &self.mapping)
            .field("filtering", &self.filtering)
            .finish()
    }
}

/// A `DatagramSocket` for a peer sitting behind `nat`. Outbound goes through the NAT; inbound is
/// the NAT-translated queue. `internal` is the peer's (unroutable-across-NATs) LAN address.
#[derive(Debug)]
pub struct VirtualSocket {
    internal: SocketAddr,
    net: Arc<VirtualNet>,
    nat: Arc<Nat>,
    inbox: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
}

impl DatagramSocket for VirtualSocket {
    fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.nat.send_out(&self.net, target, buf.to_vec());
        Ok(buf.len())
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut inbox = self.inbox.lock().unwrap();
        match inbox.poll_recv(cx) {
            Poll::Ready(Some((src, payload))) => {
                let n = payload.len().min(buf.len());
                buf[..n].copy_from_slice(&payload[..n]);
                Poll::Ready(Ok((n, src)))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual net closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.internal)
    }

    fn host_candidates(&self) -> Vec<Candidate> {
        // The peer's LAN address — advertised but unroutable across different NATs.
        vec![Candidate::new(CandidateKind::Host, self.internal.into())]
    }
}

/// Builder that wires a relay + NAT'd peers onto one `VirtualNet`.
pub struct Harness {
    pub net: Arc<VirtualNet>,
    pub relay_addr: SocketAddr,
    next_nat_ip: u8,
}

impl Harness {
    pub fn new() -> Self {
        let net = VirtualNet::new();
        let relay_addr: SocketAddr = "100.0.0.1:7824".parse().unwrap();
        net.register(relay_addr, RelayNode::new(relay_addr));
        Self {
            net,
            relay_addr,
            next_nat_ip: 1,
        }
    }

    /// Create a peer behind a NAT of the given (mapping, filtering). Returns a `VirtualSocket`
    /// ready to hand to `MagicSocket::connect_via_relay_on`.
    pub fn peer(&mut self, mapping: Mapping, filtering: Filtering) -> Arc<VirtualSocket> {
        let nat_ip: std::net::IpAddr = format!("200.0.0.{}", self.next_nat_ip).parse().unwrap();
        let internal: SocketAddr = format!("10.0.{}.2:50000", self.next_nat_ip)
            .parse()
            .unwrap();
        self.next_nat_ip += 1;

        let (tx, rx) = mpsc::unbounded_channel();
        let nat = Nat::new(nat_ip, 40000, mapping, filtering, tx);
        Arc::new(VirtualSocket {
            internal,
            net: self.net.clone(),
            nat,
            inbox: Mutex::new(rx),
        })
    }
}
