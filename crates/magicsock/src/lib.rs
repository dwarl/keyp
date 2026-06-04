//! Custom UDP layer that sits underneath QUIC (via `quinn`'s `AsyncUdpSocket`).
//!
//! Decides how each QUIC packet is actually delivered: through the relay (stage S2) or directly
//! after a successful hole punch (stage S3), switching paths transparently to QUIC. The relay only
//! ever forwards encrypted packets, so end-to-end encryption is preserved.
//!
//! Skeleton crate for the S0 scaffold; implementation lands in stage S2.
