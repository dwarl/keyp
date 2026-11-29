//! End-to-end: a file transfers by key through in-process relay + discovery servers, exercising
//! magicsock, strict pinning, the discovery protocol, and the verified file protocol together.

use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use keyp_core::{prepare, receive_files, send_files, Offer, ReceiveResult};
use keyp_identity::Identity;
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect, connect_on, Server};
use keyp_wire::discovery::{
    decode_response, encode_request, record_signing_bytes, DiscoveryRequest, DiscoveryResponse,
    Record, SignedRecord, DISCOVERY_VERSION,
};
use keyp_wire::relay::Role;
use tokio::net::UdpSocket;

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

#[tokio::test]
async fn file_transfers_by_key_through_relay_and_discovery() {
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_relay_server::run(relay_socket).await;
    });

    let discovery_identity = Identity::generate().unwrap();
    let discovery_server =
        Server::bind_public("127.0.0.1:0".parse().unwrap(), &discovery_identity).unwrap();
    let discovery_addr = discovery_server.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(discovery_server).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    let contents: Vec<u8> = (0..4096u32).map(|i| i as u8).collect();
    std::fs::write(&src, &contents).unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let sender = Identity::generate().unwrap();
    let pin = sender.id_fingerprint();
    let session_id = [123u8; 16];
    let magic_a = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A, &[9u8; 32])
        .await
        .unwrap();
    let server = Server::bind_on(magic_a, &sender).unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = Record {
        id_fingerprint: sender.id_fingerprint(),
        session_id,
        relay_addr: relay_addr.to_string(),
        issued_at: now,
        expires_at: now + 300,
    };
    let signed = SignedRecord {
        sig: sender.sign(&record_signing_bytes(&record)).unwrap(),
        signing_key: sender.verifying_key(),
        record,
    };
    assert_eq!(
        discovery_request(discovery_addr, DiscoveryRequest::Publish { record: signed }).await,
        DiscoveryResponse::PublishOk
    );

    let send_src = src.clone();
    let sender_task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap();
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        let source = prepare(&[send_src]).await.unwrap();
        send_files(&mut tx, &mut rx, &source, |_| {}).await.unwrap();
        conn.close();
        server.wait_idle().await;
    });

    let out = out_dir.clone();
    let received_path = tokio::time::timeout(Duration::from_secs(20), async move {
        let resolved = match discovery_request(
            discovery_addr,
            DiscoveryRequest::Resolve {
                id_fingerprint: pin,
                session_id,
            },
        )
        .await
        {
            DiscoveryResponse::Resolved { record } => record,
            other => panic!("resolve failed: {other:?}"),
        };
        let resolved_relay: SocketAddr = resolved.record.relay_addr.parse().unwrap();
        let magic_b =
            MagicSocket::connect_via_relay(resolved_relay, session_id, Role::B, &[9u8; 32])
                .await
                .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let conn = connect_on(magic_b, SYNTHETIC_PEER_ADDR, pin).await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let accept = |_offer: &Offer, _present: u64| true;
        let path = match receive_files(&mut tx, &mut rx, &out, accept, |_| {})
            .await
            .unwrap()
        {
            ReceiveResult::Completed { mut paths, .. } => paths.remove(0),
            ReceiveResult::HashMismatch { .. } => panic!("unexpected hash mismatch"),
            ReceiveResult::Rejected => panic!("transfer was unexpectedly rejected"),
        };
        // Await the sender's graceful close so our Complete ack is delivered before teardown (B10).
        conn.closed().await;
        path
    })
    .await
    .expect("by-key transfer timed out");

    sender_task.await.unwrap();
    assert_eq!(std::fs::read(&received_path).unwrap(), contents);
}
