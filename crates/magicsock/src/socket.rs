//! The datagram-socket seam. `MagicSocket` talks to the network only through `DatagramSocket`, so
//! tests can inject a NAT-simulating socket. The methods are poll-based (like
//! `quinn::AsyncUdpSocket`) so `dyn DatagramSocket` works without an async-trait dependency.

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use crate::candidate::gather_host_candidates;

/// The minimal datagram interface `MagicSocket` needs. Implemented by the real UDP socket in
/// production and by a virtual NAT-aware socket in tests.
pub trait DatagramSocket: std::fmt::Debug + Send + Sync {
    /// Best-effort non-blocking send. `WouldBlock` is an acceptable transient failure for our
    /// control/keepalive/check traffic (it is retransmitted).
    fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    /// Poll for one received datagram into `buf`, returning its length and source address.
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>>;
    /// Poll for send readiness (drives quinn's write-readiness poller).
    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    /// The local bound address.
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// Host (local-interface) candidates this socket would advertise.
    fn host_candidates(&self) -> Vec<keyp_wire::ice::Candidate>;
}

/// Production `DatagramSocket` over a real `tokio::net::UdpSocket`.
#[derive(Debug)]
pub struct UdpDatagramSocket {
    inner: UdpSocket,
}

impl UdpDatagramSocket {
    pub fn new(inner: UdpSocket) -> Self {
        Self { inner }
    }
}

/// A routable address used only to make the OS pick the egress interface for host-IP discovery.
/// No packet is sent to it (UDP `connect` just selects a route). TEST-NET-1 (RFC 5737).
const DISCOVERY_ADDR: &str = "192.0.2.1:9";

impl DatagramSocket for UdpDatagramSocket {
    fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        self.inner.try_send_to(buf, target)
    }

    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(usize, SocketAddr)>> {
        let mut read_buf = ReadBuf::new(buf);
        match self.inner.poll_recv_from(cx, &mut read_buf) {
            Poll::Ready(Ok(addr)) => Poll::Ready(Ok((read_buf.filled().len(), addr))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_send_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.poll_send_ready(cx)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn host_candidates(&self) -> Vec<keyp_wire::ice::Candidate> {
        let port = match self.inner.local_addr() {
            Ok(a) => a.port(),
            Err(_) => return Vec::new(),
        };
        let discovery: SocketAddr = DISCOVERY_ADDR.parse().expect("valid discovery addr");
        gather_host_candidates(discovery, port)
    }
}
