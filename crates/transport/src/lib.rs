//! QUIC transport wiring built on `quinn`, layered over the magicsock.
//!
//! Sets up endpoints, establishes connections (sender = QUIC server, receiver = QUIC client),
//! and provides reflexive-address discovery used for hole punching.
//!
//! Skeleton crate for the S0 scaffold; implementation lands in stage S1.
