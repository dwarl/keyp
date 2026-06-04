//! Ed25519 node identity, peer fingerprints, and QUIC certificate generation.
//!
//! A node's identity is an Ed25519 keypair; its public key is the node id, and the QUIC TLS
//! certificate is bound to that key so a peer's identity is verified cryptographically.
//!
//! Skeleton crate for the S0 scaffold; implementation lands in stage S1.
