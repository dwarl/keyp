//! Transfer orchestration: the session state machine and the file protocol.
//!
//! Drives a transfer through its phases (offer → accept/reject → transfer → verify → complete),
//! streams file contents in chunks, and verifies integrity incrementally with BLAKE3 verified
//! streaming.
//!
//! Skeleton crate for the S0 scaffold; implementation lands in stage S1.
