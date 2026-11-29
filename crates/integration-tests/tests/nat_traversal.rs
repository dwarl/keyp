//! End-to-end NAT traversal over the in-memory virtual NAT network (see `tests/support`):
//! full-cone peers punch a direct path and transfer a file over it; symmetric peers cannot punch,
//! fall back to the relay, and still transfer the file. Proves "direct when possible, relay
//! otherwise, transfer never drops".

mod support;

use std::sync::Arc;
use std::time::Duration;

use keyp_core::{prepare, receive_files, send_files, Offer, ReceiveResult};
use keyp_identity::Identity;
use keyp_magicsock::{DatagramSocket, MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect_on, Server};
use keyp_wire::relay::Role;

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
        let source = prepare(&[send_src]).await.unwrap();
        send_files(&mut tx, &mut rx, &source, |_| {}).await.unwrap();
        conn.close();
        server.wait_idle().await;
    });

    let out = out_dir.clone();
    let path = tokio::time::timeout(Duration::from_secs(30), async move {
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
    .expect("transfer timed out");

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

    let magic_a = MagicSocket::connect_via_relay_on(sock_a, relay, session_id, Role::A, &[9u8; 32])
        .await
        .unwrap();
    let magic_b = MagicSocket::connect_via_relay_on(sock_b, relay, session_id, Role::B, &[9u8; 32])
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

    let magic_a = MagicSocket::connect_via_relay_on(sock_a, relay, session_id, Role::A, &[9u8; 32])
        .await
        .unwrap();
    let magic_b = MagicSocket::connect_via_relay_on(sock_b, relay, session_id, Role::B, &[9u8; 32])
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

/// Peers holding different secrets cannot open each other's sealed candidate lists: no direct
/// path, even through punchable NATs, but the transfer still completes over the relay. Rejection of
/// plaintext lists is unit-tested in `signal.rs`.
#[tokio::test]
async fn mismatched_secrets_stay_on_relay_and_transfer() {
    let mut h = Harness::new();
    let relay = h.relay_addr;
    let (map, filt) = Mapping::full_cone();
    let sock_a: Arc<dyn DatagramSocket> = h.peer(map, filt);
    let sock_b: Arc<dyn DatagramSocket> = h.peer(map, filt);

    let sender = Identity::generate().unwrap();
    let pin = sender.id_fingerprint();
    let session_id = [203u8; 16];

    let magic_a = MagicSocket::connect_via_relay_on(sock_a, relay, session_id, Role::A, &[9u8; 32])
        .await
        .unwrap();
    let magic_b = MagicSocket::connect_via_relay_on(sock_b, relay, session_id, Role::B, &[8u8; 32])
        .await
        .unwrap();

    let until = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < until {
        assert!(
            magic_a.active_direct().is_none() && magic_b.active_direct().is_none(),
            "peers with different secrets must not find a direct path"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(magic_a.remote_candidates().is_empty() && magic_b.remote_candidates().is_empty());

    transfer(magic_a.clone(), magic_b.clone(), sender, pin).await;
    assert!(magic_a.active_direct().is_none() && magic_b.active_direct().is_none());
}
