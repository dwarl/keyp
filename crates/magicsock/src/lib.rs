//! Relay-client `AsyncUdpSocket`: tunnels QUIC packets to the peer through the relay.
//!
//! Each outgoing QUIC datagram is wrapped in a `RelayFrame::Data` and sent to the relay; incoming
//! `Data` frames are unwrapped and presented to quinn as if they came from a single fixed peer
//! address ([`SYNTHETIC_PEER_ADDR`]). The relay only ever forwards encrypted bytes, so end-to-end
//! QUIC encryption is preserved. A background task registers the session slot (answering the
//! relay's cookie `Challenge`), re-sends every [`REGISTER_RETRY_INTERVAL`] until acknowledged,
//! then re-registers every [`KEEPALIVE_INTERVAL`] so the relay (and the NAT mapping to it) stays
//! warm.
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
//! - relay `Challenge` → stored cookie, registrar woken to re-send at once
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
use tokio::sync::{mpsc, Notify};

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

/// How often the session slot is re-registered with the relay once acknowledged.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// How often a Register is re-sent while the relay has not acknowledged the slot.
pub const REGISTER_RETRY_INTERVAL: Duration = Duration::from_secs(1);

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
    role: Role,
    registration: Arc<Mutex<Registration>>,
    state: Arc<Mutex<IceState>>,
    /// Set to `Some(peer_addr)` once a direct path is nominated; read by `try_send`.
    active_direct: Arc<Mutex<Option<SocketAddr>>>,
    /// Decoded QUIC payloads ready for `poll_recv` to hand to quinn.
    /// The `Mutex` is never actually contended — it exists only because `Receiver` is
    /// `!Sync` and quinn calls `poll_recv` through a shared `&self` reference.
    quic_rx: Mutex<mpsc::Receiver<Bytes>>,
    inbound_tx: mpsc::Sender<InboundSignal>,
    registrar: tokio::task::JoinHandle<()>,
    reader: tokio::task::JoinHandle<()>,
    ice_task: tokio::task::JoinHandle<()>,
}

impl Drop for MagicSocket {
    fn drop(&mut self) {
        self.registrar.abort();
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
        let registration = Arc::new(Mutex::new(Registration::default()));
        let kick = Arc::new(Notify::new());
        // Wait for the socket to be writable, then send the first Register. Later sends use
        // try_send_to: by then the socket's writable readiness has already been observed.
        std::future::poll_fn(|cx| socket.poll_send_ready(cx)).await?;
        send_register(&*socket, relay_addr, session_id, role, &registration);

        let registrar_socket = socket.clone();
        let registrar_state = registration.clone();
        let registrar_kick = kick.clone();
        let registrar = tokio::spawn(async move {
            let mut last_sent = tokio::time::Instant::now();
            loop {
                let acked = lock(&registrar_state).acked;
                let interval = if acked {
                    KEEPALIVE_INTERVAL
                } else {
                    REGISTER_RETRY_INTERVAL
                };
                let kicked = tokio::select! {
                    _ = tokio::time::sleep_until(last_sent + interval) => false,
                    _ = registrar_kick.notified() => true,
                };
                // An ack that arrived while waiting stretches the wait to the keepalive interval.
                if kicked || lock(&registrar_state).acked == acked {
                    send_register(
                        &*registrar_socket,
                        relay_addr,
                        session_id,
                        role,
                        &registrar_state,
                    );
                    last_sent = tokio::time::Instant::now();
                }
            }
        });

        let state = Arc::new(Mutex::new(IceState::default()));
        let active_direct = Arc::new(Mutex::new(None::<SocketAddr>));
        let (inbound_tx, inbound_rx) = mpsc::channel::<InboundSignal>(SIGNAL_QUEUE);
        let (quic_tx, quic_rx) = mpsc::channel::<Bytes>(QUIC_QUEUE);

        let reader_socket = socket.clone();
        let reader_inbound_tx = inbound_tx.clone();
        let reader_registration = registration.clone();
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
                            {
                                let mut reg = lock(&reader_registration);
                                reg.token = Some(ack.token);
                                reg.acked = true;
                            }
                            let _ = reader_inbound_tx
                                .try_send(InboundSignal::Reflexive(ack.observed.into()));
                        }
                        Ok(RelayFrame::Signal { payload, .. }) => {
                            let _ = reader_inbound_tx.try_send(InboundSignal::Signal(payload));
                        }
                        // No or a stale cookie (epoch rolled, relay restarted): the slot needs a
                        // fresh Register with this cookie, now and every second until acked.
                        Ok(RelayFrame::Challenge {
                            session_id: sid,
                            cookie,
                        }) if sid == session_id => {
                            {
                                let mut reg = lock(&reader_registration);
                                reg.cookie = Some(cookie);
                                reg.acked = false;
                            }
                            kick.notify_one();
                        }
                        Ok(RelayFrame::VersionMismatch { server_version }) => {
                            tracing::debug!(
                                server_version,
                                "relay speaks another protocol version"
                            );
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
            role,
            registration,
            state,
            active_direct,
            quic_rx: Mutex::new(quic_rx),
            inbound_tx,
            registrar,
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

    /// Role A only (a no-op for role B): ask the relay to free slot B and ban its address, and
    /// forget that peer's candidates and direct path so the next receiver can pair.
    pub fn evict_peer(&self) {
        if self.role != Role::A {
            return;
        }
        self.state
            .lock()
            .expect("ice state mutex poisoned")
            .remote
            .clear();
        *self
            .active_direct
            .lock()
            .expect("active_direct mutex poisoned") = None;

        let evict = lock(&self.registration).token.and_then(|token| {
            RelayFrame::Evict {
                session_id: self.session_id,
                token,
            }
            .encode()
            .ok()
        });
        let (inbound_tx, socket, relay_addr) = (
            self.inbound_tx.clone(),
            self.socket.clone(),
            self.relay_addr,
        );
        tokio::spawn(async move {
            // Queued behind everything the old peer sent; the relay hands slot B to a new peer
            // only after the Evict below, so nothing from that peer is queued before the reset.
            let _ = inbound_tx.send(InboundSignal::Reset).await;
            if let Some(evict) = evict {
                let _ = socket.try_send_to(&evict, relay_addr);
            }
        });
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

/// The relay registration state, shared by the registrar task and the reader.
#[derive(Debug, Default)]
struct Registration {
    /// Slot token from the last `RegisterAck`; echoed on every re-registration.
    token: Option<[u8; 16]>,
    /// Cookie from the last `Challenge`; echoed on every Register.
    cookie: Option<[u8; 16]>,
    /// The relay acknowledged the slot; a `Challenge` clears it.
    acked: bool,
}

fn lock(registration: &Mutex<Registration>) -> std::sync::MutexGuard<'_, Registration> {
    registration
        .lock()
        .expect("relay registration mutex poisoned")
}

fn send_register(
    socket: &dyn DatagramSocket,
    relay_addr: SocketAddr,
    session_id: [u8; 16],
    role: Role,
    registration: &Mutex<Registration>,
) {
    let (token, cookie) = {
        let reg = lock(registration);
        (reg.token, reg.cookie)
    };
    let frame = RelayFrame::Register(RegisterBody {
        version: RELAY_VERSION,
        session_id,
        role,
        token,
        cookie,
    });
    if let Ok(bytes) = frame.encode() {
        let _ = socket.try_send_to(&bytes, relay_addr);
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

    #[derive(Debug, Clone, Copy)]
    struct TestSlot {
        addr: SocketAddr,
        token: [u8; 16],
    }

    #[derive(Debug, Default)]
    struct TestSession {
        a: Option<TestSlot>,
        b: Option<TestSlot>,
        bans: Vec<SocketAddr>,
    }

    /// The cookie the test relay hands `src` (a fixed function of the source address).
    fn test_cookie(src: SocketAddr) -> [u8; 16] {
        let mut cookie = [0xC0; 16];
        cookie[..2].copy_from_slice(&src.port().to_be_bytes());
        cookie
    }

    /// A minimal in-process v4 relay: challenges a Register without the right cookie, keeps one
    /// A and one B slot per session (re-register needs the same address or the slot token),
    /// forwards `Data` and `Signal` to the other slot, and honours `Evict` carrying slot A's
    /// token by freeing slot B and banning its address.
    async fn spawn_test_relay() -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut sessions: HashMap<[u8; 16], TestSession> = HashMap::new();
            let mut buf = vec![0u8; 65535];
            loop {
                let (len, src) = socket.recv_from(&mut buf).await.unwrap();
                let reply = match RelayFrame::decode(&buf[..len]) {
                    Ok(RelayFrame::Register(body)) if body.cookie != Some(test_cookie(src)) => {
                        Some(RelayFrame::Challenge {
                            session_id: body.session_id,
                            cookie: test_cookie(src),
                        })
                    }
                    Ok(RelayFrame::Register(body)) => {
                        let session = sessions.entry(body.session_id).or_default();
                        let banned = body.role == Role::B && session.bans.contains(&src);
                        let slot = match body.role {
                            Role::A => &mut session.a,
                            Role::B => &mut session.b,
                        };
                        let token = match *slot {
                            None => {
                                let mut t = [body.role as u8 + 1; 16];
                                t[..2].copy_from_slice(&src.port().to_be_bytes());
                                Some(t)
                            }
                            Some(s) if s.addr == src || body.token == Some(s.token) => {
                                Some(s.token)
                            }
                            Some(_) => None,
                        };
                        match token {
                            Some(token) if !banned => {
                                *slot = Some(TestSlot { addr: src, token });
                                Some(RelayFrame::RegisterAck(RegisterAckBody {
                                    token,
                                    observed: src.into(),
                                }))
                            }
                            _ => None,
                        }
                    }
                    Ok(RelayFrame::Data { session_id, .. })
                    | Ok(RelayFrame::Signal { session_id, .. }) => {
                        let other = sessions.get(&session_id).and_then(|s| match (s.a, s.b) {
                            (Some(a), Some(b)) if a.addr == src => Some(b.addr),
                            (Some(a), Some(b)) if b.addr == src => Some(a.addr),
                            _ => None,
                        });
                        if let Some(peer) = other {
                            let _ = socket.send_to(&buf[..len], peer).await;
                        }
                        None
                    }
                    Ok(RelayFrame::Evict { session_id, token }) => {
                        if let Some(s) = sessions.get_mut(&session_id) {
                            if s.a.is_some_and(|a| a.token == token) {
                                if let Some(b) = s.b.take() {
                                    s.bans.push(b.addr);
                                }
                            }
                        }
                        None
                    }
                    Ok(_) | Err(_) => None,
                };
                if let Some(bytes) = reply.and_then(|f| f.encode().ok()) {
                    let _ = socket.send_to(&bytes, src).await;
                }
            }
        });
        addr
    }

    /// A Register the scripted relay received, with its paused-clock time.
    #[derive(Debug)]
    struct SeenRegister {
        at: tokio::time::Instant,
        token: Option<[u8; 16]>,
        cookie: Option<[u8; 16]>,
    }

    /// What the scripted relay saw and did.
    #[derive(Debug, Default)]
    struct RelayLog {
        registers: Vec<SeenRegister>,
        acks: Vec<tokio::time::Instant>,
        /// The cookie epoch; bumping it makes every earlier cookie stale.
        epoch: u8,
        /// Silently drop this many more Registers carrying this cookie.
        drop: Option<(Option<[u8; 16]>, usize)>,
    }

    fn scripted_cookie(epoch: u8) -> [u8; 16] {
        [0xE0 | epoch; 16]
    }

    /// A relay behind the `DatagramSocket` seam: it answers a Register synchronously inside
    /// `try_send_to`, so registration timing can be tested on a paused clock.
    #[derive(Debug)]
    struct ScriptedRelay {
        addr: SocketAddr,
        log: Mutex<RelayLog>,
        inbox_tx: mpsc::UnboundedSender<(SocketAddr, Vec<u8>)>,
        inbox: Mutex<mpsc::UnboundedReceiver<(SocketAddr, Vec<u8>)>>,
    }

    impl ScriptedRelay {
        fn new() -> Arc<Self> {
            let (inbox_tx, inbox) = mpsc::unbounded_channel();
            Arc::new(Self {
                addr: "100.0.0.1:7824".parse().unwrap(),
                log: Mutex::new(RelayLog::default()),
                inbox_tx,
                inbox: Mutex::new(inbox),
            })
        }

        fn log(&self) -> std::sync::MutexGuard<'_, RelayLog> {
            self.log.lock().unwrap()
        }

        fn cookies(&self) -> Vec<Option<[u8; 16]>> {
            self.log().registers.iter().map(|r| r.cookie).collect()
        }
    }

    impl DatagramSocket for ScriptedRelay {
        fn try_send_to(&self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
            let Ok(RelayFrame::Register(body)) = RelayFrame::decode(buf) else {
                return Ok(buf.len());
            };
            if target != self.addr {
                return Ok(buf.len());
            }
            let mut log = self.log();
            log.registers.push(SeenRegister {
                at: tokio::time::Instant::now(),
                token: body.token,
                cookie: body.cookie,
            });
            if let Some((cookie, n)) = log.drop.as_mut() {
                if *cookie == body.cookie && *n > 0 {
                    *n -= 1;
                    return Ok(buf.len());
                }
            }
            let current = scripted_cookie(log.epoch);
            let reply = if body.cookie == Some(current) {
                log.acks.push(tokio::time::Instant::now());
                RelayFrame::RegisterAck(RegisterAckBody {
                    token: [7u8; 16],
                    observed: self.local_addr().unwrap().into(),
                })
            } else {
                RelayFrame::Challenge {
                    session_id: body.session_id,
                    cookie: current,
                }
            };
            let _ = self.inbox_tx.send((self.addr, reply.encode().unwrap()));
            Ok(buf.len())
        }

        fn poll_recv_from(
            &self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<(usize, SocketAddr)>> {
            match self.inbox.lock().unwrap().poll_recv(cx) {
                Poll::Ready(Some((src, bytes))) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Poll::Ready(Ok((bytes.len(), src)))
                }
                Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                Poll::Pending => Poll::Pending,
            }
        }

        fn poll_send_ready(&self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok("10.0.0.2:5000".parse().unwrap())
        }

        fn host_candidates(&self) -> Vec<keyp_wire::ice::Candidate> {
            Vec::new()
        }
    }

    async fn connect_scripted(relay: &Arc<ScriptedRelay>) -> Arc<MagicSocket> {
        MagicSocket::connect_via_relay_on(relay.clone(), relay.addr, [3u8; 16], Role::A, &[9; 32])
            .await
            .unwrap()
    }

    const IMMEDIATE: Duration = Duration::from_millis(100);

    #[tokio::test(start_paused = true)]
    async fn register_follows_challenge() {
        let relay = ScriptedRelay::new();
        let _sock = connect_scripted(&relay).await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(relay.cookies(), vec![None, Some(scripted_cookie(0))]);
        let log = relay.log();
        assert_eq!(log.acks.len(), 1);
        assert!(
            log.registers[1].at - log.registers[0].at < IMMEDIATE,
            "the cookie is echoed right after the Challenge"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn register_resends_every_second_until_acked() {
        let relay = ScriptedRelay::new();
        relay.log().drop = Some((None, 2));
        let start = tokio::time::Instant::now();
        let _sock = connect_scripted(&relay).await;
        tokio::time::sleep(Duration::from_secs(15)).await;

        let log = relay.log();
        let at: Vec<Duration> = log.registers.iter().map(|r| r.at - start).collect();
        // Two dropped, a third challenged, the echo acked, then one 10 s keepalive.
        assert_eq!(at.len(), 5, "registers at {at:?}");
        for pair in at[..3].windows(2) {
            let gap = pair[1] - pair[0];
            assert!(
                gap >= Duration::from_millis(900) && gap <= Duration::from_millis(1100),
                "un-acked Registers are re-sent every second: {at:?}"
            );
        }
        assert!(
            log.acks[0] - start <= Duration::from_secs(3),
            "acked by ~3 s"
        );
        let keepalive = at[4] - (log.acks[0] - start);
        assert!(
            keepalive >= KEEPALIVE_INTERVAL - IMMEDIATE,
            "after the ack only the 10 s keepalive runs: {at:?}"
        );
        assert_eq!(log.registers[4].cookie, Some(scripted_cookie(0)));
        assert_eq!(
            log.registers[4].token,
            Some([7u8; 16]),
            "keepalive carries the token"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rechallenge_after_epoch_roll() {
        let relay = ScriptedRelay::new();
        let _sock = connect_scripted(&relay).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(relay.log().acks.len(), 1);

        // The relay's epoch rolls (or it restarted): the next keepalive's cookie is stale. Drop
        // the first echo of the new cookie to show the 1 s re-sends resume until acked again.
        {
            let mut log = relay.log();
            log.epoch = 1;
            log.drop = Some((Some(scripted_cookie(1)), 1));
        }
        tokio::time::sleep(Duration::from_secs(KEEPALIVE_INTERVAL.as_secs() + 2)).await;

        let (old, new) = (Some(scripted_cookie(0)), Some(scripted_cookie(1)));
        assert_eq!(relay.cookies(), vec![None, old, old, new, new]);
        let log = relay.log();
        let r = &log.registers;
        assert!(
            r[3].at - r[2].at < IMMEDIATE,
            "the new cookie is sent at once"
        );
        let resend = r[4].at - r[3].at;
        assert!(
            resend >= Duration::from_millis(900) && resend <= Duration::from_millis(1100),
            "the dropped echo is re-sent after 1 s, got {resend:?}"
        );
        assert_eq!(log.acks.len(), 2, "re-acked with the new cookie");
    }

    async fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + timeout;
        while !cond() {
            assert!(std::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn evict_peer_resets_ice_and_lets_new_peer_pair() {
        let relay = spawn_test_relay().await;
        let session_id = [55u8; 16];
        let secret = [9u8; 32];

        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A, &secret)
            .await
            .unwrap();
        let first = MagicSocket::connect_via_relay(relay, session_id, Role::B, &secret)
            .await
            .unwrap();
        wait_until("A pairs with the first B", Duration::from_secs(5), || {
            a.active_direct().is_some() && first.active_direct().is_some()
        })
        .await;

        a.evict_peer();
        wait_until("A forgets the first B", Duration::from_secs(2), || {
            a.remote_candidates().is_empty() && a.active_direct().is_none()
        })
        .await;

        let second = MagicSocket::connect_via_relay(relay, session_id, Role::B, &secret)
            .await
            .unwrap();
        let second_port = second.local_addr().unwrap().port();
        wait_until("A pairs with the second B", Duration::from_secs(5), || {
            a.active_direct().is_some_and(|d| d.port() == second_port)
                && second.active_direct().is_some()
        })
        .await;
        assert!(
            a.remote_candidates()
                .iter()
                .all(|c| SocketAddr::from(c.addr).port() == second_port),
            "only the new peer's candidates remain"
        );
    }

    #[tokio::test]
    async fn evict_peer_is_a_no_op_for_role_b() {
        let relay = spawn_test_relay().await;
        let session_id = [56u8; 16];
        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A, &[9; 32])
            .await
            .unwrap();
        let b = MagicSocket::connect_via_relay(relay, session_id, Role::B, &[9; 32])
            .await
            .unwrap();
        wait_until("peers pair", Duration::from_secs(5), || {
            a.active_direct().is_some() && b.active_direct().is_some()
        })
        .await;

        b.evict_peer();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(b.active_direct().is_some() && !b.remote_candidates().is_empty());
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
