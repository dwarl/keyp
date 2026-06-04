//! keyp relay server.
//!
//! Forwards encrypted QUIC packets between two peers registered under the same session id, acts as
//! the rendezvous point, and reports peers' reflexive (external) addresses for hole punching. It
//! never sees plaintext. Skeleton for the S0 scaffold; implementation lands in S2 (forwarding) and
//! S3 (reflexive-address reporting).

fn main() {
    println!("keyp-relay {} (skeleton)", env!("CARGO_PKG_VERSION"));
}
