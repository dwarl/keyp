//! Unit tests for the virtual NAT mapping/filtering semantics (the harness used by the hole-punch
//! integration tests). Pure in-memory, no magicsock.

mod support;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use support::{Filtering, Mapping, Nat, Node, VirtualNet};
use tokio::sync::mpsc;

/// A sink node that records what it receives (stands in for a remote peer/relay).
struct Sink {
    got: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
}
impl Sink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            got: Mutex::new(Vec::new()),
        })
    }
}
impl Node for Sink {
    fn deliver(&self, _net: &VirtualNet, src: SocketAddr, _dst: SocketAddr, payload: Vec<u8>) {
        self.got.lock().unwrap().push((src, payload));
    }
}

fn nat(
    mapping: Mapping,
    filtering: Filtering,
) -> (Arc<Nat>, mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (
        Nat::new("200.0.0.1".parse().unwrap(), 40000, mapping, filtering, tx),
        rx,
    )
}

/// Helper to read back the external addr a NAT allocated for a destination (test-only).
fn n_external_for(n: &Nat, dst: SocketAddr) -> SocketAddr {
    n.external_for(dst)
}

#[test]
fn cone_nat_reuses_one_external_port_for_all_destinations() {
    let net = VirtualNet::new();
    let dst1: SocketAddr = "100.0.0.1:7824".parse().unwrap();
    let dst2: SocketAddr = "100.0.0.2:9000".parse().unwrap();
    let s1 = Sink::new();
    let s2 = Sink::new();
    net.register(dst1, s1.clone());
    net.register(dst2, s2.clone());

    let (n, _rx) = nat(Mapping::Independent, Filtering::Independent);
    n.send_out(&net, dst1, b"a".to_vec());
    n.send_out(&net, dst2, b"b".to_vec());

    let src1 = s1.got.lock().unwrap()[0].0;
    let src2 = s2.got.lock().unwrap()[0].0;
    assert_eq!(
        src1, src2,
        "cone NAT uses the same external addr for both destinations"
    );
}

#[test]
fn symmetric_nat_uses_a_new_port_per_destination() {
    let net = VirtualNet::new();
    let dst1: SocketAddr = "100.0.0.1:7824".parse().unwrap();
    let dst2: SocketAddr = "100.0.0.2:9000".parse().unwrap();
    let s1 = Sink::new();
    let s2 = Sink::new();
    net.register(dst1, s1.clone());
    net.register(dst2, s2.clone());

    let (n, _rx) = nat(Mapping::PerDestination, Filtering::AddressDependent);
    n.send_out(&net, dst1, b"a".to_vec());
    n.send_out(&net, dst2, b"b".to_vec());

    let src1 = s1.got.lock().unwrap()[0].0;
    let src2 = s2.got.lock().unwrap()[0].0;
    assert_ne!(
        src1, src2,
        "symmetric NAT uses a different external addr per destination"
    );
}

#[test]
fn address_dependent_filtering_drops_an_unsolicited_inbound() {
    let net = VirtualNet::new();
    let relay: SocketAddr = "100.0.0.1:7824".parse().unwrap();
    net.register(relay, Sink::new());

    let (n, mut rx) = nat(Mapping::PerDestination, Filtering::AddressDependent);
    // The peer sends to the relay, creating a mapping whose external addr we can learn.
    n.send_out(&net, relay, b"hi".to_vec());
    let external = n_external_for(&n, relay);

    // An unsolicited stranger sends to that external addr -> must be dropped (peer never sent to it).
    let stranger: SocketAddr = "203.0.113.9:1111".parse().unwrap();
    n.deliver(&net, stranger, external, b"intrude".to_vec());
    assert!(
        rx.try_recv().is_err(),
        "address-dependent filtering must drop unsolicited inbound"
    );

    // The relay (a destination the peer sent to) is allowed through.
    n.deliver(&net, relay, external, b"reply".to_vec());
    assert!(
        rx.try_recv().is_ok(),
        "inbound from a sent-to destination is allowed"
    );
}
