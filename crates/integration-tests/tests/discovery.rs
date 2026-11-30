//! Discovery keeps serving while handshakes stall: a client whose handshake never completes must
//! not hold up the accept loop for anyone else.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keyp_identity::Identity;
use keyp_transport::{connect, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, DiscoveryRequest, DiscoveryResponse,
    Record, SignedRecord, DISCOVERY_VERSION,
};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Generous bound for one honest publish + resolve round trip.
const ROUND_TRIP_BOUND: Duration = Duration::from_secs(2);

fn start_discovery() -> SocketAddr {
    let identity = Identity::generate().unwrap();
    let server = Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(server).await;
    });
    addr
}

async fn discovery_request(addr: SocketAddr, request: DiscoveryRequest) -> DiscoveryResponse {
    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_DISCOVERY,
        DISCOVERY_VERSION,
        &encode_request(&request).unwrap(),
    ))
    .await
    .unwrap();
    tx.finish().unwrap();
    let bytes = rx.read_to_end(64 * 1024).await.unwrap();
    decode_response(&bytes).unwrap()
}

/// Publish a fresh record and resolve it back, all within [`ROUND_TRIP_BOUND`].
async fn assert_round_trip(addr: SocketAddr) {
    let sender = Identity::generate().unwrap();
    let session_id = [7u8; 16];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = Record {
        id_fingerprint: sender.id_fingerprint(),
        session_id,
        relay_addr: "127.0.0.1:9".to_string(),
        issued_at: now,
        expires_at: now + 300,
    };
    let signed = SignedRecord {
        sig: sender.sign(&record_signing_bytes(&record)).unwrap(),
        signing_key: sender.verifying_key(),
        record: record.clone(),
    };
    tokio::time::timeout(ROUND_TRIP_BOUND, async {
        assert_eq!(
            discovery_request(addr, DiscoveryRequest::Publish { record: signed }).await,
            DiscoveryResponse::PublishOk
        );
        match discovery_request(
            addr,
            DiscoveryRequest::Resolve {
                id_fingerprint: sender.id_fingerprint(),
                session_id,
            },
        )
        .await
        {
            DiscoveryResponse::Resolved { record: got } => assert_eq!(got.record, record),
            other => panic!("resolve failed: {other:?}"),
        }
    })
    .await
    .expect("discovery round trip did not finish within 2 s while a handshake was stalled");
}

/// What a [`stalling_proxy`] has done so far.
#[derive(Debug, PartialEq, Eq)]
enum ProxyEvent {
    /// A client datagram was forwarded to the server.
    ToServer,
    /// A server Retry packet was forwarded to the client.
    RetryToClient,
}

/// QUIC v1 long header with packet type Retry (form + fixed bit + type 0b11).
fn is_retry(packet: &[u8]) -> bool {
    packet.first().is_some_and(|b| b & 0xF0 == 0xF0)
}

/// A UDP proxy that forwards every client datagram to `server` but drops what the server sends
/// back, so the client's handshake never completes. With `pass_retry`, a server Retry still
/// reaches the client: the client then re-sends a validated Initial and the server holds a
/// half-open handshake for it.
async fn stalling_proxy(
    server: SocketAddr,
    pass_retry: bool,
) -> (SocketAddr, mpsc::UnboundedReceiver<ProxyEvent>) {
    let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let back = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    back.connect(server).await.unwrap();
    let addr = front.local_addr().unwrap();
    let (events, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut client = None;
        let mut up = vec![0u8; 65536];
        let mut down = vec![0u8; 65536];
        loop {
            tokio::select! {
                r = front.recv_from(&mut up) => {
                    let Ok((n, from)) = r else { return };
                    client = Some(from);
                    let _ = back.send(&up[..n]).await;
                    let _ = events.send(ProxyEvent::ToServer);
                }
                r = back.recv(&mut down) => {
                    let Ok(n) = r else { return };
                    if let (true, Some(client)) = (pass_retry && is_retry(&down[..n]), client) {
                        let _ = front.send_to(&down[..n], client).await;
                        let _ = events.send(ProxyEvent::RetryToClient);
                    }
                }
            }
        }
    });
    (addr, rx)
}

/// Start a QUIC client whose handshake with `server` stalls behind a [`stalling_proxy`], and
/// return once its packets have reached the server (after the Retry exchange with `pass_retry`).
async fn start_stalled_client(server: SocketAddr, pass_retry: bool) {
    let (proxy, mut events) = stalling_proxy(server, pass_retry).await;
    tokio::spawn(async move {
        let _ = connect(proxy).await;
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        assert_eq!(events.recv().await, Some(ProxyEvent::ToServer));
        if pass_retry {
            while events.recv().await != Some(ProxyEvent::RetryToClient) {}
            assert_eq!(events.recv().await, Some(ProxyEvent::ToServer));
        }
    })
    .await
    .expect("stalled client's packets never reached the server (or no Retry was sent)");
}

#[tokio::test]
async fn stalled_initial_does_not_block_discovery() {
    let addr = start_discovery();
    start_stalled_client(addr, false).await;
    assert_round_trip(addr).await;
}

#[tokio::test]
async fn validated_stalled_handshake_does_not_block_discovery() {
    let addr = start_discovery();
    start_stalled_client(addr, true).await;
    assert_round_trip(addr).await;
}

#[tokio::test]
async fn many_stalled_initials_do_not_block_discovery() {
    let addr = start_discovery();
    for i in 0..20 {
        let (proxy, mut events) = stalling_proxy(addr, i % 2 == 1).await;
        tokio::spawn(async move {
            let _ = connect(proxy).await;
        });
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("stalled client's Initial never reached the server");
    }
    assert_round_trip(addr).await;
}

#[tokio::test]
async fn request_over_8k_rejected() {
    let addr = start_discovery();
    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    let body = vec![0u8; 9 * 1024];
    let _ = tx
        .write_all(&keyp_wire::frame(
            keyp_wire::TAG_DISCOVERY,
            DISCOVERY_VERSION,
            &body,
        ))
        .await;
    let _ = tx.finish();
    assert!(rx.read_to_end(64 * 1024).await.is_err());
    assert_round_trip(addr).await;
}

#[tokio::test]
async fn per_prefix_connection_cap_refuses_the_17th_until_handshakes_time_out() {
    let addr = start_discovery();
    for _ in 0..16 {
        start_stalled_client(addr, true).await;
    }
    let refused = tokio::time::timeout(Duration::from_secs(2), connect(addr)).await;
    assert!(
        !matches!(refused, Ok(Ok(_))),
        "17th connection from one prefix was accepted"
    );
    // The stalled handshakes time out after 5 s, freeing the prefix.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_round_trip(addr).await;
}
