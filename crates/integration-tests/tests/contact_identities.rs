//! The post-transfer identity exchange with sender and receiver in separate identity
//! directories. A test binary of its own: the directory is a process-wide variable, switched
//! between the two sides here, so the tests take turns.

use std::path::Path;
use std::time::Duration;

use keyp_cli::config::Config;
use keyp_cli::session::{self, TransferEvent};
use keyp_core::{prepare, SendOutcome};
use keyp_identity::Identity;
use keyp_transport::Server;
use tokio::sync::mpsc::unbounded_channel;
use tokio::sync::Mutex;

static ENV: Mutex<()> = Mutex::const_new(());

fn use_identity_dir(dir: &Path) {
    std::env::set_var("KEYP_CONFIG_DIR", dir);
}

async fn servers() -> Config {
    std::env::remove_var("KEYP_RELAY_URL");
    std::env::remove_var("KEYP_DISCOVERY_URL");
    let relay_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_socket.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_relay_server::run(relay_socket).await;
    });
    let identity = Identity::generate().unwrap();
    let discovery = Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let discovery_addr = discovery.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(discovery).await;
    });
    Config {
        relay_url: Some(relay_addr.to_string()),
        discovery_url: Some(discovery_addr.to_string()),
        ..Config::default()
    }
}

/// Send by key with the identity in `sender_dir`, receive with the one in `receiver_dir`, and
/// return the sender's fingerprint and the `Recipient` it saw.
async fn transfer(
    sender_dir: &Path,
    receiver_dir: &Path,
    share: bool,
) -> ([u8; 32], Option<[u8; 32]>) {
    let config = servers().await;
    let work = tempfile::tempdir().unwrap();
    let path = work.path().join("a.txt");
    std::fs::write(&path, b"hello").unwrap();
    let source = prepare(&[path]).await.unwrap();
    let out = work.path().join("out");
    std::fs::create_dir_all(&out).unwrap();

    // The sender loads its identity when the session starts, before handing out the key.
    use_identity_dir(sender_dir);
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_key(&source, &sender_config, tx).await });
    let key = loop {
        match events.recv().await.expect("the sender stopped early") {
            TransferEvent::Key(key) => break key,
            _ => continue,
        }
    };

    use_identity_dir(receiver_dir);
    let info = session::locate_by_key(&key, &config).await.unwrap();
    let (rtx, _rrx) = unbounded_channel();
    let received = tokio::time::timeout(
        Duration::from_secs(20),
        session::receive(&info, &out, |_, _| true, |_| share, |_| {}, rtx),
    )
    .await
    .expect("the receive must finish");
    assert!(received.is_ok(), "got {received:?}");
    let sent = tokio::time::timeout(Duration::from_secs(20), sender)
        .await
        .expect("the sender must finish")
        .unwrap();
    assert!(matches!(sent, Ok(SendOutcome::Completed)), "got {sent:?}");

    let mut recipient = None;
    while let Ok(event) = events.try_recv() {
        if let TransferEvent::Recipient(r) = event {
            recipient = r;
        }
    }
    (info.id_fingerprint, recipient)
}

fn fingerprint_in(dir: &Path) -> [u8; 32] {
    Identity::load(&dir.join("identity.pem"))
        .unwrap()
        .id_fingerprint()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sender_sees_the_receivers_own_identity() {
    let _env = ENV.lock().await;
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let (sender_fp, recipient) = transfer(a.path(), b.path(), true).await;

    let receiver_fp = fingerprint_in(b.path());
    assert_eq!(sender_fp, fingerprint_in(a.path()));
    assert_ne!(receiver_fp, sender_fp);
    assert_eq!(recipient, Some(receiver_fp));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receiver_that_does_not_share_creates_no_identity() {
    let _env = ENV.lock().await;
    let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let (_, recipient) = transfer(a.path(), b.path(), false).await;

    assert_eq!(recipient, None);
    assert!(!b.path().join("identity.pem").exists());
}
