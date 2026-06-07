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

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Duration;

use anyhow::Result;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

use keyp_wire::relay::{RegisterBody, RelayFrame, Role, RELAY_VERSION};

/// Fixed, non-routable address quinn associates with the single relayed peer. It is a local
/// fiction (TEST-NET-1, RFC 5737) and is never put on the wire.
pub const SYNTHETIC_PEER_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1));

/// How often the session slot is re-registered with the relay.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// A `quinn::AsyncUdpSocket` that routes all QUIC traffic through a relay by session id.
#[derive(Debug)]
pub struct MagicSocket {
    socket: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    session_id: [u8; 16],
    keepalive: tokio::task::JoinHandle<()>,
}

impl Drop for MagicSocket {
    fn drop(&mut self) {
        self.keepalive.abort();
    }
}

impl MagicSocket {
    /// Bind a local UDP socket, register `session_id`/`role` with the relay, and start keepalive.
    pub async fn connect_via_relay(
        relay_addr: SocketAddr,
        session_id: [u8; 16],
        role: Role,
    ) -> Result<Arc<Self>> {
        let std_socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        std_socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(std_socket)?);

        let register = RelayFrame::Register(RegisterBody {
            version: RELAY_VERSION,
            session_id,
            role,
        })
        .encode()?;

        socket.send_to(&register, relay_addr).await?;

        let keepalive_socket = socket.clone();
        let keepalive = tokio::spawn(async move {
            let mut interval = tokio::time::interval(KEEPALIVE_INTERVAL);
            interval.tick().await; // consume the immediate first tick; we just registered
            loop {
                interval.tick().await;
                let _ = keepalive_socket.send_to(&register, relay_addr).await;
            }
        });

        Ok(Arc::new(Self {
            socket,
            relay_addr,
            session_id,
            keepalive,
        }))
    }
}

impl AsyncUdpSocket for MagicSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(MagicPoller {
            socket: self.socket.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let frame = RelayFrame::Data {
            session_id: self.session_id,
            payload: transmit.contents.to_vec(),
        }
        .encode()
        .expect("relay Data frame always encodes");
        self.socket.try_send_to(&frame, self.relay_addr).map(|_| ())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut scratch = [0u8; 65535];
        loop {
            let mut read_buf = ReadBuf::new(&mut scratch);
            ready!(self.socket.poll_recv_from(cx, &mut read_buf))?;
            if let Ok(RelayFrame::Data { payload, .. }) = RelayFrame::decode(read_buf.filled()) {
                let n = payload.len().min(bufs[0].len());
                let dst = &mut bufs[0];
                dst[..n].copy_from_slice(&payload[..n]);
                meta[0] = RecvMeta {
                    addr: SYNTHETIC_PEER_ADDR,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                return Poll::Ready(Ok(1));
            }
            // Not a Data frame (a relay never sends us anything else) — poll again.
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

/// Write-readiness poller for [`MagicSocket`]'s underlying UDP socket.
#[derive(Debug)]
struct MagicPoller {
    socket: Arc<UdpSocket>,
}

impl UdpPoller for MagicPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::time::Duration;

    /// A minimal in-process relay: pairs peers by session id and forwards `Data` frames to the
    /// other registered peer(s). Enough to drive the end-to-end proof.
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
                    Err(_) => {}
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
}
