//! Smoke tests for the by-code rendezvous: the full PAKE handshake delivers `ConnectInfo`
//! through a real discovery-server QUIC serve loop, a wrong code fails on BOTH sides
//! without the connection info ever being sealed, and a file transfers end-to-end by code.

use std::net::SocketAddr;
use std::time::Duration;

use keyp_cli::mailbox::{receiver_handshake, sender_claim};
use keyp_core::{receive_file, send_file, ReceiveResult};
use keyp_identity::Identity;
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_pake::Code;
use keyp_transport::{connect_on, Server};
use keyp_wire::mailbox::ConnectInfo;
use keyp_wire::relay::Role;
use keyp_wire::FileEntry;
use tokio::net::UdpSocket;

fn start_server() -> SocketAddr {
    let identity = Identity::generate().unwrap();
    let server = Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(server).await;
    });
    addr
}

fn sample_info() -> ConnectInfo {
    ConnectInfo {
        id_fingerprint: [7u8; 32],
        session_id: [9u8; 16],
        relay_addr: "relay.example.com:7824".to_string(),
    }
}

#[tokio::test]
async fn by_code_handshake_delivers_connect_info() {
    let addr = start_server();

    let handshake = sender_claim(addr).await.unwrap();
    let code = Code::parse(&handshake.code.to_string()).unwrap();
    let info = sample_info();

    let sender = tokio::spawn(async move { handshake.finish(&sample_info()).await });
    let received = receiver_handshake(addr, &code).await.unwrap();

    sender.await.unwrap().unwrap();
    assert_eq!(received, info);
}

#[tokio::test]
async fn wrong_code_fails_on_both_sides_before_connect_info_is_sealed() {
    let addr = start_server();

    let handshake = sender_claim(addr).await.unwrap();
    // Same nameplate (so the cell opens), wrong words (so the PAKE password differs).
    let wrong = Code::parse(&format!("{}-wrong-words", handshake.code.nameplate)).unwrap();

    let sender = tokio::spawn(async move { handshake.finish(&sample_info()).await });
    let receiver_result = receiver_handshake(addr, &wrong).await;

    // The receiver fails key confirmation against the sender's tag…
    assert!(
        receiver_result.is_err(),
        "wrong code must not yield connect info"
    );
    // …and the sender fails against the receiver's tag, so it never seals the connect info.
    let sender_result = sender.await.unwrap();
    assert!(
        sender_result.is_err(),
        "sender must abort on a wrong-code receiver"
    );
}

#[tokio::test]
async fn file_transfers_by_code_through_relay_and_discovery() {
    let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_relay_server::run(relay_socket).await;
    });

    let discovery_addr = start_server();

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    let contents: Vec<u8> = (0..4096u32).map(|i| i as u8).collect();
    std::fs::write(&src, &contents).unwrap();
    let out_dir = dir.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let sender = Identity::generate().unwrap();
    let pin = sender.id_fingerprint();
    let session_id = [42u8; 16];
    let magic_a = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A)
        .await
        .unwrap();
    let server = Server::bind_on(magic_a, &sender).unwrap();

    // Rendezvous: the sender claims a cell and the receiver joins with the printed code — the
    // exact string a user would relay by voice.
    let handshake = sender_claim(discovery_addr).await.unwrap();
    let code = Code::parse(&handshake.code.to_string()).unwrap();

    let info = ConnectInfo {
        id_fingerprint: pin,
        session_id,
        relay_addr: relay_addr.to_string(),
    };
    let send_src = src.clone();
    let sender_task = tokio::spawn(async move {
        handshake.finish(&info).await.unwrap();
        let conn = server.accept().await.unwrap();
        let (mut tx, mut rx) = conn.accept_bi().await.unwrap();
        send_file(&mut tx, &mut rx, &send_src, |_| {})
            .await
            .unwrap();
        // Hold the endpoint open so the Complete ack is delivered before teardown (BUGS B10).
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let out = out_dir.clone();
    let received = tokio::time::timeout(Duration::from_secs(30), async move {
        let info = receiver_handshake(discovery_addr, &code).await.unwrap();
        let resolved_relay: SocketAddr = info.relay_addr.parse().unwrap();
        let magic_b = MagicSocket::connect_via_relay(resolved_relay, info.session_id, Role::B)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let conn = connect_on(magic_b, SYNTHETIC_PEER_ADDR, info.id_fingerprint)
            .await
            .unwrap();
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
        // Keep the receiver's connection and ack stream alive past this block so the sender reads
        // the Complete ack before the stream is dropped (a dropped unfinished stream resets) —
        // BUGS B10, same convention as by_key.rs until fix-F4 removes it.
        (path, conn, tx, rx)
    })
    .await
    .expect("by-code transfer timed out");

    let (received_path, _conn, _tx, _rx) = received;
    sender_task.await.unwrap();
    assert_eq!(std::fs::read(&received_path).unwrap(), contents);
}
