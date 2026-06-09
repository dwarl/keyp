//! End-to-end transfer over a real QUIC loopback connection, exercising transport + core together.

use std::time::Duration;

use keyp_core::{receive_file, send_file, ReceiveResult};
use keyp_identity::Identity;
use keyp_transport::{connect, Server};

#[tokio::test]
async fn direct_transfer_over_quic_is_verified() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    // ~200 KiB so the transfer spans several 64 KiB chunks.
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &data).unwrap();
    let out = dir.path().join("out");
    std::fs::create_dir(&out).unwrap();

    let identity = Identity::generate().unwrap();
    let expected_fingerprint = identity.fingerprint();
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr = server.local_addr().unwrap();

    let sender = tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        let (mut tx, mut rx) = connection.accept_bi().await.unwrap();
        send_file(&mut tx, &mut rx, &src, |_| {}).await.unwrap();
        // Hold the endpoint open until the receiver has finished reading.
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let connection = connect(addr).await.unwrap();
    assert_eq!(
        connection.peer_fingerprint().as_deref(),
        Some(expected_fingerprint.as_str()),
        "receiver should see the sender's identity fingerprint",
    );

    let (mut tx, mut rx) = connection.open_bi().await.unwrap();
    let result = receive_file(&mut tx, &mut rx, &out, |_| true, |_| {})
        .await
        .unwrap();
    sender.await.unwrap();

    match result {
        ReceiveResult::Completed {
            offer,
            path,
            verified,
        } => {
            assert!(verified, "hash should match");
            assert_eq!(offer.name, "payload.bin");
            assert_eq!(offer.size, data.len() as u64);
            assert_eq!(std::fs::read(&path).unwrap(), data);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}
