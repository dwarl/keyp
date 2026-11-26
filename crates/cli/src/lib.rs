//! Library surface of the keyp CLI: transfer sessions ([`session`]), the by-code rendezvous
//! client, config, identity and trust store. Shared by the `keyp` binary, the integration tests,
//! and any other frontend.

pub mod config;
pub mod doctor;
pub mod identity_store;
pub mod mailbox;
pub mod paths;
pub mod session;
pub mod trust;
