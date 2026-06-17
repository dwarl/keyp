//! Library surface of the keyp CLI: the by-code rendezvous client (mailbox + PAKE handshake),
//! shared between the `keyp` binary and the integration tests.

pub mod doctor;
pub mod identity_store;
pub mod mailbox;
