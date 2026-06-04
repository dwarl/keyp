//! Protocol message types and their serialization, shared by client and servers.
//!
//! Covers control messages (handshake, transfer offer, accept/reject), signaling messages
//! (rendezvous, candidate exchange), and relay framing. Messages are versioned so incompatible
//! changes are detected explicitly.
//!
//! Skeleton crate for the S0 scaffold; implementation lands in stage S1.
