//! End-to-end NAT traversal over the in-memory virtual NAT network (see `tests/support`):
//! full-cone peers punch a direct path and transfer a file over it; symmetric peers cannot punch,
//! fall back to the relay, and still transfer the file. Proves "direct when possible, relay
//! otherwise, transfer never drops".

mod support;

use std::sync::Arc;
use std::time::Duration;

use keyp_core::{receive_file, send_file, ReceiveResult};
use keyp_identity::Identity;
use keyp_magicsock::{DatagramSocket, MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect_on, Server};
use keyp_wire::relay::Role;
use keyp_wire::FileEntry;

use support::{Harness, Mapping};

/// Drive a full file transfer from sender (QUIC server, Role::A) to receiver (QUIC client, Role::B)
/// over two magicsockets, returning the received bytes. Asserts BLAKE3 verification.
async fn transfer(
    magic_a: Arc<MagicSocket>,
    magic_b: Arc<MagicSocket>,
    sender: Identity,
    pin: [u8; 32],
) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    let contents: Vec<u8> = (0..8192u32).map(|i| i as u8).collect();
    std::fs::write(&src, &contents).unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let server = Server::bind_on(magic_a, &sender).unwrap();
    let send_src = src.clone();
    let sender_task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap();
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        send_file(&mut tx, &mut rx, &send_src, |_| {})
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let out = out_dir.clone();
    let received = tokio::time::timeout(Duration::from_secs(30), async move {
        let conn = connect_on(magic_b, SYNTHETIC_PEER_ADDR, pin).await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let accept = |_offer: &FileEntry| true;
        let path = match receive_file(&mut tx, &mut rx, &out, accept, |_| {})
            .await
            .unwrap()
        {
            ReceiveResult::Completed { path, verified, .. } => {
                assert!(verified, "BLAKE3 verification failed");
                path
            }
            ReceiveResult::Rejected => panic!("transfer was unexpectedly rejected"),
        };
        // Keep the connection + ack stream alive so the sender reads Complete before drop.
        (path, conn, tx, rx)
    })
    .await
    .expect("transfer timed out");

    let (path, _conn, _tx, _rx) = received;
    sender_task.await.unwrap();
    let got = std::fs::read(&path).unwrap();
    assert_eq!(got, contents, "received file must match the source");
    got
}

/// Wait (bounded) until both magicsockets report a nominated direct path.
async fn wait_for_direct(a: &Arc<MagicSocket>, b: &Arc<MagicSocket>) -> bool {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if a.active_direct().is_some() && b.active_direct().is_some() {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn full_cone_peers_punch_a_direct_path_and_transfer() {
    let mut h = Harness::new();
    let relay = h.relay_addr;
    let (map, filt) = Mapping::full_cone();
    let sock_a: Arc<dyn DatagramSocket> = h.peer(map, filt);
    let sock_b: Arc<dyn DatagramSocket> = h.peer(map, filt);

    let sender = Identity::generate().unwrap();
    let pin = sender.id_fingerprint();
    let session_id = [201u8; 16];

    let magic_a = MagicSocket::connect_via_relay_on(sock_a, relay, session_id, Role::A)
        .await
        .unwrap();
    let magic_b = MagicSocket::connect_via_relay_on(sock_b, relay, session_id, Role::B)
        .await
        .unwrap();

    // The punch should succeed through two full-cone NATs.
    assert!(
        wait_for_direct(&magic_a, &magic_b).await,
        "full-cone peers should upgrade to a direct path"
    );

    // Transfer over the (now direct) path.
    transfer(magic_a.clone(), magic_b.clone(), sender, pin).await;
    assert!(
        magic_a.active_direct().is_some() && magic_b.active_direct().is_some(),
        "the direct path should still be active after the transfer"
    );
}

#[tokio::test]
async fn symmetric_peers_fall_back_to_the_relay_and_still_transfer() {
    let mut h = Harness::new();
    let relay = h.relay_addr;
    let (map, filt) = Mapping::symmetric();
    let sock_a: Arc<dyn DatagramSocket> = h.peer(map, filt);
    let sock_b: Arc<dyn DatagramSocket> = h.peer(map, filt);

    let sender = Identity::generate().unwrap();
    let pin = sender.id_fingerprint();
    let session_id = [202u8; 16];

    let magic_a = MagicSocket::connect_via_relay_on(sock_a, relay, session_id, Role::A)
        .await
        .unwrap();
    let magic_b = MagicSocket::connect_via_relay_on(sock_b, relay, session_id, Role::B)
        .await
        .unwrap();

    // Give the punch ample time to (fail to) converge.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        magic_a.active_direct().is_none() && magic_b.active_direct().is_none(),
        "symmetric NATs cannot be punched — peers must stay on the relay"
    );

    // The transfer still completes, over the relay.
    transfer(magic_a.clone(), magic_b.clone(), sender, pin).await;
    assert!(
        magic_a.active_direct().is_none(),
        "still no direct path after a relayed transfer between symmetric NATs"
    );
}
