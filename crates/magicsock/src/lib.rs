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
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use keyp_wire::relay::{RegisterBody, RelayFrame, Role, RELAY_VERSION};

use crate::direct::{decode as decode_direct, DirectFrame};
use crate::ice::{run_ice, IceState, InboundSignal};
use crate::socket::UdpDatagramSocket;

mod candidate;
mod checks;
mod direct;
mod ice;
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
    quic_rx: Mutex<mpsc::Receiver<Vec<u8>>>,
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
    /// Bind a real UDP socket, then connect via the relay over it.
    pub async fn connect_via_relay(
        relay_addr: SocketAddr,
        session_id: [u8; 16],
        role: Role,
    ) -> Result<Arc<Self>> {
        let std_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        std_socket.set_nonblocking(true)?;
        let socket: Arc<dyn DatagramSocket> =
            Arc::new(UdpDatagramSocket::new(UdpSocket::from_std(std_socket)?));
        Self::connect_via_relay_on(socket, relay_addr, session_id, role).await
    }

    /// Connect via the relay over an externally-provided datagram socket (e.g. a NAT simulator).
    pub async fn connect_via_relay_on(
        socket: Arc<dyn DatagramSocket>,
        relay_addr: SocketAddr,
        session_id: [u8; 16],
        role: Role,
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
        let controlling = matches!(role, Role::B);
        let (inbound_tx, inbound_rx) = mpsc::channel::<InboundSignal>(SIGNAL_QUEUE);
        let (quic_tx, quic_rx) = mpsc::channel::<Vec<u8>>(QUIC_QUEUE);

        let reader_socket = socket.clone();
        let reader_inbound_tx = inbound_tx.clone();
        let reader_token = relay_token.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            let mut consecutive_errors = 0usize;
            loop {
                let res =
                    std::future::poll_fn(|cx| reader_socket.poll_recv_from(cx, &mut buf)).await;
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
                let data = &buf[..len];

                if src == relay_addr {
                    match RelayFrame::decode(data) {
                        Ok(RelayFrame::Data { payload, .. }) => {
                            let _ = quic_tx.try_send(payload);
                        }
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
                    match decode_direct(data) {
                        Ok(DirectFrame::Data(payload)) => {
                            let _ = quic_tx.try_send(payload);
                        }
                        Ok(DirectFrame::Ping(body)) => {
                            let _ =
                                reader_inbound_tx.try_send(InboundSignal::Ping { from: src, body });
                        }
                        Ok(DirectFrame::Pong(body)) => {
                            let _ =
                                reader_inbound_tx.try_send(InboundSignal::Pong { from: src, body });
                        }
                        Err(_) => {}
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
            controlling,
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
                self.socket.try_send_to(&frame, addr).map(|_| ())
            }
            None => {
                // Datagrams in flight when the path flips direct<->relay are lost by design:
                // QUIC treats that as ordinary packet loss and retransmits.
                let frame = RelayFrame::Data {
                    session_id: self.session_id,
                    payload: transmit.contents.to_vec(),
                }
                .encode()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                self.socket.try_send_to(&frame, self.relay_addr).map(|_| ())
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
        match rx.poll_recv(cx) {
            Poll::Ready(Some(payload)) => Poll::Ready(Ok(deliver_to_quinn(&payload, bufs, meta))),
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "reader task exited",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// Copy a QUIC payload into quinn's receive buffer, presenting it as coming from the synthetic peer.
fn deliver_to_quinn(
    payload: &[u8],
    bufs: &mut [io::IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> usize {
    let n = payload.len().min(bufs[0].len());
    bufs[0][..n].copy_from_slice(&payload[..n]);
    meta[0] = RecvMeta {
        addr: SYNTHETIC_PEER_ADDR,
        len: n,
        stride: n,
        ecn: None,
        dst_ip: None,
    };
    1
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

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_wire::relay::RegisterAckBody;
    use std::collections::HashMap;
    use std::time::Duration;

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

    #[tokio::test]
    async fn quic_handshake_and_echo_through_the_relay() {
        let relay = spawn_test_relay().await;
        let session_id = [42u8; 16];
        let identity = keyp_identity::Identity::generate().unwrap();
        let pin = identity.id_fingerprint();

        // Sender = QUIC server (role A); receiver = QUIC client (role B).
        let sender_sock = MagicSocket::connect_via_relay(relay, session_id, Role::A)
            .await
            .unwrap();
        let receiver_sock = MagicSocket::connect_via_relay(relay, session_id, Role::B)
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

        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A)
            .await
            .unwrap();
        let b = MagicSocket::connect_via_relay(relay, session_id, Role::B)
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

        let a = MagicSocket::connect_via_relay(relay, session_id, Role::A)
            .await
            .unwrap();
        let b = MagicSocket::connect_via_relay(relay, session_id, Role::B)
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
