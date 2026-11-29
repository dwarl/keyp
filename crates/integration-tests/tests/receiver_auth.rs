//! Receiver authentication against real relay and discovery servers: the sender sends nothing
//! until the receiver proves the per-send secret, and a failed proof ends the send.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use keyp_cli::config::Config;
use keyp_cli::receiver_auth::AUTH_FAILED;
use keyp_cli::session::{self, SessionError, TransferEvent};
use keyp_core::{prepare, ReceiveResult, SendOutcome, Source};
use keyp_identity::Identity;
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{connect_on, Connection, Server};
use keyp_wire::mailbox::ConnectInfo;
use keyp_wire::relay::Role;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio::task::JoinHandle;

const PAYLOAD: &[u8] = b"secret file contents";

fn use_test_identity() {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| tempfile::tempdir().unwrap().keep());
    std::env::set_var("KEYP_CONFIG_DIR", dir);
    std::env::remove_var("KEYP_RELAY_URL");
    std::env::remove_var("KEYP_DISCOVERY_URL");
}

async fn servers() -> Config {
    use_test_identity();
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

async fn source(dir: &tempfile::TempDir) -> Source {
    let path = dir.path().join("note.txt");
    std::fs::write(&path, PAYLOAD).unwrap();
    prepare(&[path]).await.unwrap()
}

fn out_dir(dir: &tempfile::TempDir) -> PathBuf {
    let out = dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    out
}

type Sender = JoinHandle<Result<SendOutcome, SessionError>>;

/// Start a send (by code or by key) and return it with its event stream and the key/code.
async fn start_send(
    config: &Config,
    by_code: bool,
    dir: &tempfile::TempDir,
) -> (Sender, UnboundedReceiver<TransferEvent>, String) {
    let source = source(dir).await;
    let (tx, mut events) = unbounded_channel();
    let config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender = tokio::spawn(async move {
        if by_code {
            session::send_by_code(&source, &config, tx).await
        } else {
            session::send_by_key(&source, &config, tx).await
        }
    });
    let handle = loop {
        match events.recv().await.expect("the sender stopped early") {
            TransferEvent::Code(c) | TransferEvent::Key(c) => break c,
            _ => {}
        }
    };
    (sender, events, handle)
}

async fn locate(handle: &str, config: &Config) -> ConnectInfo {
    if handle.starts_with("kp_") {
        session::locate_by_key(handle, config).await.unwrap()
    } else {
        session::locate_by_code(handle, config).await.unwrap()
    }
}

/// A receiver that connects with the right pin but never sends a proof.
async fn raw_connect(info: &ConnectInfo) -> Connection {
    let relay: SocketAddr = info.relay_addr.parse().unwrap();
    let magic = MagicSocket::connect_via_relay(relay, info.session_id, Role::B, &info.auth_secret)
        .await
        .unwrap();
    connect_on(magic, SYNTHETIC_PEER_ADDR, info.id_fingerprint)
        .await
        .unwrap()
}

async fn sender_result(sender: Sender) -> Result<SendOutcome, SessionError> {
    tokio::time::timeout(Duration::from_secs(20), sender)
        .await
        .expect("the sender must finish")
        .unwrap()
}

fn drain(events: &mut UnboundedReceiver<TransferEvent>) -> Vec<TransferEvent> {
    let mut all = Vec::new();
    while let Ok(e) = events.try_recv() {
        all.push(e);
    }
    all
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_key_and_by_code_still_transfer() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut events, handle) = start_send(&config, by_code, &dir).await;
        let info = locate(&handle, &config).await;
        let out = out_dir(&dir);
        let (rtx, _rrx) = unbounded_channel();
        let result = session::receive(&info, &out, |_, _| true, |_| false, |_| {}, rtx).await;
        assert!(
            matches!(result, Ok(ReceiveResult::Completed { .. })),
            "by_code={by_code}: {result:?}"
        );
        assert_eq!(std::fs::read(out.join("note.txt")).unwrap(), PAYLOAD);
        let sent = sender_result(sender).await;
        assert!(matches!(sent, Ok(SendOutcome::Completed)), "{sent:?}");
        assert!(
            drain(&mut events).contains(&TransferEvent::ReceiverAuthenticated),
            "by_code={by_code}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_proof_receiver_gets_nothing() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut events, key) = start_send(&config, by_code, &dir).await;
        let info = locate(&key, &config).await;

        let conn = raw_connect(&info).await;
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        let _ = tx.write_all(b"\0\0\0\0").await;
        let got = rx.read_to_end(1 << 20).await;
        assert!(
            got.as_ref().map_or(true, |b| b.is_empty()),
            "received {got:?}"
        );
        conn.closed().await;
        assert!(conn.closed_by_peer_with(AUTH_FAILED));

        let sent = sender_result(sender).await;
        assert!(
            matches!(sent, Err(SessionError::ReceiverNotAuthenticated)),
            "{sent:?}"
        );
        assert!(!drain(&mut events).contains(&TransferEvent::ReceiverAuthenticated));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_secret_receiver_gets_nothing() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, _events, handle) = start_send(&config, by_code, &dir).await;
        let mut info = locate(&handle, &config).await;
        info.auth_secret[0] ^= 1;

        let out = out_dir(&dir);
        let (rtx, _rrx) = unbounded_channel();
        let result = session::receive(&info, &out, |_, _| true, |_| false, |_| {}, rtx).await;
        let err = result.expect_err("a wrong secret must not receive");
        assert!(
            err.to_string()
                .contains("the sender rejected this connection (wrong or outdated key/code)"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);

        let sent = sender_result(sender).await;
        assert!(
            matches!(sent, Err(SessionError::ReceiverNotAuthenticated)),
            "{sent:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_connection_fails_send_within_auth_wait() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let (sender, _events, key) = start_send(&config, false, &dir).await;
    let info = locate(&key, &config).await;

    let start = Instant::now();
    let _conn = raw_connect(&info).await;
    let sent = sender_result(sender).await;
    assert!(
        start.elapsed() < Duration::from_secs(9),
        "{:?}",
        start.elapsed()
    );
    assert!(
        matches!(sent, Err(SessionError::ReceiverNotAuthenticated)),
        "{sent:?}"
    );
    assert_eq!(
        SessionError::ReceiverNotAuthenticated.to_string(),
        "another device (or a keyp older than 0.4) tried to receive this and failed \
             authentication; nothing was sent. \
         Run send again for a new key/code."
    );
}
