//! keyp discovery server.
//!
//! Maps a sender's key/session to the relay and session id needed to reach them, storing records
//! signed by the sender's Ed25519 key. Skeleton for the S0 scaffold; implementation lands in S2.

fn main() {
    println!("keyp-discovery {} (skeleton)", env!("CARGO_PKG_VERSION"));
}
