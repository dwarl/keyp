//! Relay-client `AsyncUdpSocket`: tunnels QUIC packets to the peer through the relay.
//!
//! Each outgoing QUIC datagram is wrapped in a `RelayFrame::Data` and sent to the relay; incoming
//! `Data` frames are unwrapped and presented to quinn as if they came from a single fixed peer
//! address ([`SYNTHETIC_PEER_ADDR`]). The relay only ever forwards encrypted bytes, so end-to-end
//! QUIC encryption is preserved. A background task re-registers the session slot every
//! [`KEEPALIVE_INTERVAL`] so the relay (and the NAT mapping to it) stays warm.
//!
//! The synthetic-address indirection is the seam for stage S3: a direct (hole-punched) path can
//! later replace the relay underneath without quinn ever seeing a path migration.
//!
//! ## Reader architecture
//!
//! There is exactly **one** socket reader: the `reader` background task. It demuxes every incoming
//! datagram:
//! - relay `Data` / direct `Data` → pushed into `quic_rx` so `poll_recv` can deliver to quinn
//! - relay `RegisterAck` / `Signal` → pushed into `inbound_tx` for the ICE task
//!
//! `poll_recv` drains `quic_rx` (a channel) instead of reading the socket directly. This keeps
//! the ownership model clean: one reader, multiple consumers.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use keyp_wire::relay::{
    decode_data, encode_data, RegisterBody, RelayFrame, Role, DATA_HEADER_LEN, RELAY_VERSION,
};

use crate::direct::{decode as decode_direct, DirectFrame, DATA_HEADER_LEN as DIRECT_HEADER_LEN};
use crate::ice::{run_ice, IceState, InboundSignal};
use crate::signal::SignalKey;
use crate::socket::UdpDatagramSocket;

mod candidate;
mod checks;
mod direct;
mod ice;
mod signal;
mod socket;

pub use socket::DatagramSocket;

/// Fixed, non-routable address quinn associates with the single relayed peer. It is a local
/// fiction (TEST-NET-1, RFC 5737) and is never put on the wire.
pub const SYNTHETIC_PEER_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1));

/// How often the session slot is re-registered with the relay.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Bounded queue of decoded QUIC datagrams awaiting quinn. When full, new datagrams are dropped —
/// exactly what plain UDP would do in the kernel; QUIC absorbs the loss. An unbounded queue would
/// convert a datagram flood into unbounded heap growth.
const QUIC_QUEUE: usize = 512;

/// Bounded queue of inbound ICE/relay signals awaiting the ICE task (same drop-on-full rationale).
const SIGNAL_QUEUE: usize = 256;

/// End the reader task only after this many recv failures in a row — a transient socket error
/// must not permanently kill the connection's receive path (quinn would see `BrokenPipe`).
const MAX_CONSECUTIVE_RECV_ERRORS: usize = 100;

/// Largest datagram the reader accepts (max UDP payload).
const MAX_DATAGRAM: usize = 65535;

/// Size of each receive slab; inbound QUIC datagrams are handed out as views into it.
const RECV_SLAB: usize = 256 * 1024;

/// A `quinn::AsyncUdpSocket` that routes QUIC traffic through a relay and runs ICE underneath.
#[derive(Debug)]
pub struct MagicSocket {
    socket: Arc<dyn DatagramSocket>,
    relay_addr: SocketAddr,
    session_id: [u8; 16],
    state: Arc<Mutex<IceState>>,
    /// Set to `Some(peer_addr)` once a direct path is nominated; read by `try_send`.
    active_direct: Arc<Mutex<Option<SocketAddr>>>,
    /// Decoded QUIC payloads ready for `poll_recv` to hand to quinn.
    /// The `Mutex` is never actually contended — it exists only because `Receiver` is
    /// `!Sync` and quinn calls `poll_recv` through a shared `&self` reference.
    quic_rx: Mutex<mpsc::Receiver<Bytes>>,
    // Kept alive so the ICE task's inbound_rx doesn't see a disconnected channel on drop.
    #[allow(dead_code)]
    inbound_tx: mpsc::Sender<InboundSignal>,
    keepalive: tokio::task::JoinHandle<()>,
    reader: tokio::task::JoinHandle<()>,
    ice_task: tokio::task::JoinHandle<()>,
}

impl Drop for MagicSocket {
    fn drop(&mut self) {
        self.keepalive.abort();
        self.reader.abort();
        self.ice_task.abort();
    }
}

impl MagicSocket {
    /// Bind a real UDP socket, then connect via the relay over it. `signal_secret` is the
    /// per-send secret both peers share; candidate lists are sealed with a key derived from it.
    pub async fn connect_via_relay(
        relay_addr: SocketAddr,
        session_id: [u8; 16],
        role: Role,
        signal_secret: &[u8; 32],
    ) -> Result<Arc<Self>> {
        let std_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        std_socket.set_nonblocking(true)?;
        let socket: Arc<dyn DatagramSocket> =
            Arc::new(UdpDatagramSocket::new(UdpSocket::from_std(std_socket)?));
        Self::connect_via_relay_on(socket, relay_addr, session_id, role, signal_secret).await
    }

    /// Connect via the relay over an externally-provided datagram socket (e.g. a NAT simulator).
    pub async fn connect_via_relay_on(
        socket: Arc<dyn DatagramSocket>,
        relay_addr: SocketAddr,
        session_id: [u8; 16],
        role: Role,
        signal_secret: &[u8; 32],
    ) -> Result<Arc<Self>> {
        let register = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id,
            role,
            token: None,
        })
        .encode()?;
        // Wait for the socket to be writable, then send the initial registration.
        // The keepalive task re-registers on the interval; try_send_to is used there because by
        // that point the socket's writable readiness has already been observed.
        std::future::poll_fn(|cx| socket.poll_send_ready(cx)).await?;
        let _ = socket.try_send_to(&register, relay_addr);

        // The slot token from the relay's ack; every re-registration must echo it (relay v3).
        let relay_token: Arc<Mutex<Option<[u8; 16]>>> = Arc::new(Mutex::new(None));

        let keepalive_socket = socket.clone();
        let keepalive_token = relay_token.clone();
        let keepalive = tokio::spawn(async move {
            let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
            interval.tick().await; // consume the immediate first tick; we just registered
            loop {
                interval.tick().await;
                let token = *keepalive_token.lock().expect("relay token mutex poisoned");
                let body = RegisterBody {
                    version: RELAY_VERSION,
                    session_id,
                    role,
                    token,
                };
                if let Ok(frame) = RelayFrame::Register(body).encode() {
                    let _ = keepalive_socket.try_send_to(&frame, relay_addr);
                }
            }
        });

        let state = Arc::new(Mutex::new(IceState::default()));
        let active_direct = Arc::new(Mutex::new(None::<SocketAddr>));
        let (inbound_tx, inbound_rx) = mpsc::channel::<InboundSignal>(SIGNAL_QUEUE);
        let (quic_tx, quic_rx) = mpsc::channel::<Bytes>(QUIC_QUEUE);

        let reader_socket = socket.clone();
        let reader_inbound_tx = inbound_tx.clone();
        let reader_token = relay_token.clone();
        let reader = tokio::spawn(async move {
            let mut slab = RecvSlab::new();
            let mut consecutive_errors = 0usize;
            loop {
                let res =
                    std::future::poll_fn(|cx| reader_socket.poll_recv_from(cx, slab.recv_buf()))
                        .await;
                let (len, src) = match res {
                    Ok(ok) => {
                        consecutive_errors = 0;
                        ok
                    }
                    Err(_) => {
                        consecutive_errors += 1;
                        if consecutive_errors >= MAX_CONSECUTIVE_RECV_ERRORS {
                            break;
                        }
                        continue;
                    }
                };

                // QUIC data (the hot path) is passed on as a view into the slab: no copy, no
                // allocation. Control frames are decoded in place and the slab region is reused.
                if src == relay_addr {
                    if decode_data(slab.filled(len)).is_some() {
                        let _ = quic_tx.try_send(slab.take(len).slice(DATA_HEADER_LEN..));
                        continue;
                    }
                    match RelayFrame::decode(slab.filled(len)) {
                        Ok(RelayFrame::RegisterAck(ack)) => {
                            *reader_token.lock().expect("relay token mutex poisoned") =
                                Some(ack.token);
                            let _ = reader_inbound_tx
                                .try_send(InboundSignal::Reflexive(ack.observed.into()));
                        }
                        Ok(RelayFrame::Signal { payload, .. }) => {
                            let _ = reader_inbound_tx.try_send(InboundSignal::Signal(payload));
                        }
                        _ => {}
                    }
                } else {
                    if crate::direct::is_data(slab.filled(len)) {
                        let _ = quic_tx.try_send(slab.take(len).slice(DIRECT_HEADER_LEN..));
                        continue;
                    }
                    match decode_direct(slab.filled(len)) {
                        Ok(DirectFrame::Ping(body)) => {
                            let _ =
                                reader_inbound_tx.try_send(InboundSignal::Ping { from: src, body });
                        }
                        Ok(DirectFrame::Pong(body)) => {
                            let _ =
                                reader_inbound_tx.try_send(InboundSignal::Pong { from: src, body });
                        }
                        Ok(DirectFrame::Data(_)) | Err(_) => {}
                    }
                }
            }
        });

        let ice_socket = socket.clone();
        let ice_state = state.clone();
        let ice_active = active_direct.clone();
        let ice_task = tokio::spawn(run_ice(
            ice_socket,
            relay_addr,
            session_id,
            role,
            SignalKey::derive(signal_secret),
            ice_state,
            ice_active,
            inbound_rx,
        ));

        Ok(Arc::new(Self {
            socket,
            relay_addr,
            session_id,
            state,
            active_direct,
            quic_rx: Mutex::new(quic_rx),
            inbound_tx,
            keepalive,
            reader,
            ice_task,
        }))
    }
}

impl MagicSocket {
    /// The peer candidates received so far (for tests / Phase-4 path selection).
    pub fn remote_candidates(&self) -> Vec<keyp_wire::ice::Candidate> {
        self.state
            .lock()
            .expect("ice state mutex poisoned")
            .remote
            .clone()
    }

    /// The currently nominated direct peer address, if any (for tests / diagnostics).
    pub fn active_direct(&self) -> Option<SocketAddr> {
        *self
            .active_direct
            .lock()
            .expect("active_direct mutex poisoned")
    }
}

impl AsyncUdpSocket for MagicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MagicPoller {
            socket: self.socket.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        // quinn calls this from its driver: never panic here. A poisoned lock is recovered — the
        // guarded Option<SocketAddr> is valid regardless of what a panicked holder was doing.
        let target = *self.active_direct.lock().unwrap_or_else(|e| e.into_inner());
        match target {
            Some(addr) => {
                let frame = crate::direct::encode_data(transmit.contents);
                absorb_send_error(self.socket.try_send_to(&frame, addr))
            }
            None => {
                // Datagrams in flight when the path flips direct<->relay are lost by design:
                // QUIC treats that as ordinary packet loss and retransmits.
                let frame = encode_data(&self.session_id, transmit.contents);
                absorb_send_error(self.socket.try_send_to(&frame, self.relay_addr))
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Driver path — recover a poisoned lock rather than panic (see try_send).
        let mut rx = self.quic_rx.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            match rx.poll_recv(cx) {
                Poll::Ready(Some(payload)) => match deliver_to_quinn(&payload, bufs, meta) {
                    Some(n) => return Poll::Ready(Ok(n)),
                    None => tracing::debug!(
                        len = payload.len(),
                        buf = bufs[0].len(),
                        "dropping inbound datagram larger than quinn's receive buffer"
                    ),
                },
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "reader task exited",
                    )))
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// Copy a QUIC payload into quinn's receive buffer, presenting it as coming from the synthetic peer.
/// Returns `None` (nothing written) if it does not fit: a truncated QUIC packet must be dropped,
/// never delivered.
fn deliver_to_quinn(
    payload: &[u8],
    bufs: &mut [io::IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> Option<usize> {
    let n = payload.len();
    bufs[0].get_mut(..n)?.copy_from_slice(payload);
    meta[0] = RecvMeta {
        addr: SYNTHETIC_PEER_ADDR,
        len: n,
        stride: n,
        ecn: None,
        dst_ip: None,
    };
    Some(1)
}

/// The reader's receive buffer. Datagrams are received straight into a slab and detached as
/// `Bytes` views, so no per-datagram allocation or copy happens; a fresh slab is allocated only
/// once the current one is used up (the old one is freed when its last view is dropped).
struct RecvSlab {
    buf: BytesMut,
}

impl RecvSlab {
    fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// A `MAX_DATAGRAM`-byte writable region for the next datagram. Idempotent between `take`s.
    fn recv_buf(&mut self) -> &mut [u8] {
        if self.buf.capacity() < MAX_DATAGRAM {
            self.buf = BytesMut::with_capacity(RECV_SLAB);
        }
        // Only zero-fills bytes not initialized yet (after a `take`, that's the taken length).
        self.buf.resize(MAX_DATAGRAM, 0);
        &mut self.buf[..]
    }

    /// The first `len` bytes just received, borrowed (region is reused on the next receive).
    fn filled(&self, len: usize) -> &[u8] {
        &self.buf[..len]
    }

    /// Detach the first `len` bytes just received as an immutable view into the slab.
    fn take(&mut self, len: usize) -> Bytes {
        self.buf.split_to(len).freeze()
    }
}

/// Write-readiness poller for [`MagicSocket`]'s underlying UDP socket.
#[derive(Debug)]
struct MagicPoller {
    socket: Arc<dyn DatagramSocket>,
}

impl UdpPoller for MagicPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

/// Map a UDP send result to what quinn expects from `try_send`.
///
/// quinn treats every error other than `WouldBlock` as fatal and kills the connection. But macOS
/// reports a full socket send buffer as ENOBUFS, and routes can fail transiently; those must be
/// plain packet loss, which QUIC recovers from and slows down for. This mirrors `quinn-udp`.
fn absorb_send_error(result: io::Result<usize>) -> io::Result<()> {
    match result {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(e),
        Err(e) => {
            tracing::debug!(error = %e, "UDP send failed; dropping the datagram");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_wire::relay::RegisterAckBody;
    use std::collections::HashMap;
    use std::time::Duration;

    #[test]
    fn send_success_is_ok() {
        assert!(absorb_send_error(Ok(42)).is_ok());
    }

    #[test]
    fn would_block_is_passed_to_quinn() {
        let err = absorb_send_error(Err(io::ErrorKind::WouldBlock.into())).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn full_send_buffer_is_packet_loss_not_fatal() {
        // ENOBUFS: 55 on macOS/BSD, 105 on Linux. quinn treats any non-WouldBlock error as fatal.
        for code in [55, 105] {
            assert!(absorb_send_error(Err(io::Error::from_raw_os_error(code))).is_ok());
        }
    }

    #[test]
    fn transient_route_errors_are_packet_loss() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
        ] {
            assert!(absorb_send_error(Err(kind.into())).is_ok());
        }
    }

    /// A minimal in-process relay: pairs peers by session id, sends `RegisterAck` (with a fixed
    /// token — tokens are not enforced here) on Register, and forwards `Data` and `Signal`
    /// frames to the other registered peer(s).
    async fn spawn_test_relay() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut peers: HashMap<[u8; 16], Vec<SocketAddr>> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            loop {
                let (len, src) = socket.recv_from(&mut buf).await.unwrap();
                match RelayFrame::decode(&buf[..len]) {
                    Ok(RelayFrame::Register(body)) => {
                        let slots = peers.entry(body.session_id).or_default();
                        if !slots.contains(&src) {
                            slots.push(src);
                        }
                        if let Ok(bytes) = RelayFrame::RegisterAck(RegisterAckBody {
                            token: [7u8; 16],
                            observed: src.into(),
                        })
                        .encode()
                        {
                            let _ = socket.send_to(&bytes, src).await;
                        }
                    }
                    Ok(RelayFrame::Data { session_id, .. }) => {
                        if let Some(slots) = peers.get(&session_id) {
                            for &peer in slots {
                                if peer != src {
                                    let _ = socket.send_to(&buf[..len], peer).await;
                                }
                            }
                        }
                    }
                    Ok(RelayFrame::Signal { session_id, .. }) => {
                        if let Some(slots) = peers.get(&session_id) {
                            for &peer in slots {
                                if peer != src {
                                    let _ = socket.send_to(&buf[..len], peer).await;
                                }
                            }
                        }
                    }
                    Ok(RelayFrame::RegisterAck(_)) | Err(_) => {}
                }
            }
        });
        addr
    }

    fn fresh_meta() -> [RecvMeta; 1] {
        [RecvMeta::default()]
    }

    #[test]
    fn deliver_copies_a_fitting_datagram() {
        let mut storage = [0u8; 8];
        let mut bufs = [io::IoSliceMut::new(&mut storage)];
        let mut meta = fresh_meta();
        assert_eq!(deliver_to_quinn(&[1, 2, 3], &mut bufs, &mut meta), Some(1));
        assert_eq!(meta[0].len, 3);
        assert_eq!(meta[0].stride, 3);
        assert_eq!(meta[0].addr, SYNTHETIC_PEER_ADDR);
        assert_eq!(&storage[..3], &[1, 2, 3]);
    }

    #[test]
    fn deliver_drops_an_oversized_datagram_instead_of_truncating() {
        let mut storage = [0u8; 4];
        let mut bufs = [io::IoSliceMut::new(&mut storage)];
        let mut meta = fresh_meta();
        assert_eq!(deliver_to_quinn(&[9; 5], &mut bufs, &mut meta), None);
        assert_eq!(
            meta[0].len, 0,
            "meta must not describe a truncated datagram"
        );
        assert_eq!(storage, [0u8; 4], "quinn's buffer must be untouched");
    }

    #[test]
    fn recv_slab_hands_out_independent_datagrams_across_rollover() {
        let mut slab = RecvSlab::new();
        let mut taken = Vec::new();
        // Enough max-size datagrams to exhaust several slabs.
        for i in 0..(3 * RECV_SLAB / MAX_DATAGRAM + 2) {
            let buf = slab.recv_buf();
            assert_eq!(buf.len(), MAX_DATAGRAM);
            let len = if i % 2 == 0 { MAX_DATAGRAM } else { 1200 };
            buf[..len].fill(i as u8);
            taken.push((i as u8, len, slab.take(len)));
        }
        for (fill, len, bytes) in taken {
            assert_eq!(bytes.len(), len);
            assert!(
                bytes.iter().all(|&b| b == fill),
                "datagram {fill} corrupted"
            );
        }
    }

    #[tokio::test]
    async fn quic_handshake_and_echo_through_the_relay() {
        let relay = spawn_test_relay().await;
        let session_id = [42u8; 16];
        let identity = keyp_identity::Identity::generate().unwrap();
        let pin = identity.id_fingerprint();

        // Sender = QUIC server (role A); receiver = QUIC client (role B).
        let sender_sock = MagicSocket::connect_via_relay(relay, session_id, Role::A, &[9u8; 32])
            .await
            .unwrap();
        let receiver_sock = MagicSocket::connect_via_relay(relay, session_id, Role::B, &[9u8; 32])
            .await
            .unwrap();

        // Let both registrations reach the relay before the handshake starts.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let server = keyp_transport::Server::bind_on(sender_sock, &identity).unwrap();
        let server_task = tokio::spawn(async move {
            let conn = server.accept().await.unwrap();
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let data = recv.read_to_end(1024).await.unwrap();
            send.write_all(&data).await.unwrap();
            send.finish().unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let exchange = async {
            let conn = keyp_transport::connect_on(receiver_sock, SYNTHETIC_PEER_ADDR, pin)
                .await
                .unwrap();
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            send.write_all(b"relayed").await.unwrap();
            send.finish().unwrap();
            recv.read_to_end(1024).await.unwrap()
        };

        let echoed = tokio::time::timeout(Duration::from_secs(15), exchange)
            .await
            .expect("relayed handshake + echo timed out");
        assert_eq!(echoed, b"relayed");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn peers_upgrade_to_a_direct_path_on_loopback() {
        let relay = spawn_test_relay().await;
        let session_id = [88u8; 16];

        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A, &[9u8; 32])
            .await
            .unwrap();
        let b = MagicSocket::connect_via_relay(relay, session_id, Role::B, &[9u8; 32])
            .await
            .unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if a.active_direct().is_some() && b.active_direct().is_some() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "peers did not upgrade to a direct path in time"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(a.active_direct().is_some());
        assert!(b.active_direct().is_some());
    }

    #[tokio::test]
    async fn peers_exchange_candidate_lists_through_the_relay() {
        let relay = spawn_test_relay().await;
        let session_id = [77u8; 16];

        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A, &[9u8; 32])
            .await
            .unwrap();
        let b = MagicSocket::connect_via_relay(relay, session_id, Role::B, &[9u8; 32])
            .await
            .unwrap();

        // Poll until both peers have learned each other's candidates (bounded).
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            if !a.remote_candidates().is_empty() && !b.remote_candidates().is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "candidate exchange did not complete within the timeout"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(!a.remote_candidates().is_empty());
        assert!(!b.remote_candidates().is_empty());
    }
}
