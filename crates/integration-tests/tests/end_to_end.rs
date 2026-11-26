//! End-to-end transfer over a real QUIC loopback connection, exercising transport + core together.

use keyp_core::{prepare, receive_files, send_files, ReceiveResult};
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

    let source = prepare(&[src]).await.unwrap();

    let identity = Identity::generate().unwrap();
    let expected_fingerprint = identity.fingerprint();
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr = server.local_addr().unwrap();

    let sender = tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        let (mut tx, mut rx) = connection.accept_bi().await.unwrap();
        send_files(&mut tx, &mut rx, &source, |_| {}).await.unwrap();
        connection.close();
        server.wait_idle().await;
    });

    let connection = connect(addr).await.unwrap();
    assert_eq!(
        connection.peer_fingerprint().as_deref(),
        Some(expected_fingerprint.as_str()),
        "receiver should see the sender's identity fingerprint",
    );

    let (mut tx, mut rx) = connection.open_bi().await.unwrap();
    let result = receive_files(&mut tx, &mut rx, &out, |_, _| true, |_| {})
        .await
        .unwrap();
    // Await the sender's graceful close so our Complete ack is delivered before teardown (B10).
    connection.closed().await;
    sender.await.unwrap();

    match result {
        ReceiveResult::Completed { offer, paths } => {
            assert_eq!(offer.files[0].name, "payload.bin");
            assert_eq!(offer.total_size(), data.len() as u64);
            assert_eq!(std::fs::read(&paths[0]).unwrap(), data);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
}
