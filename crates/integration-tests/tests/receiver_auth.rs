//! Receiver authentication against real relay and discovery servers: the sender sends nothing
//! until the receiver proves the per-send secret. A peer that fails the proof is evicted and the
//! sender keeps waiting, up to `MAX_REJECTED_PEERS` failures per send.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use keyp_cli::config::Config;
use keyp_cli::receiver_auth::{self, AUTH_FAILED};
use keyp_cli::session::{self, SessionError, TransferEvent};
use keyp_core::{prepare, ReceiveResult, SendOutcome, Source};
use keyp_identity::Identity;
use keyp_magicsock::{MagicSocket, SYNTHETIC_PEER_ADDR};
use keyp_transport::{client_endpoint_on, connect_on, Connection, Server};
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

/// Collect events until the sender reports a rejected peer; panics after `within`.
async fn until_rejected(
    events: &mut UnboundedReceiver<TransferEvent>,
    within: Duration,
) -> Vec<TransferEvent> {
    let mut seen = Vec::new();
    let wait = async {
        while let Some(e) = events.recv().await {
            let done = e == TransferEvent::RejectedPeer;
            seen.push(e);
            if done {
                return;
            }
        }
        panic!("the sender stopped without reporting a rejected peer");
    };
    tokio::time::timeout(within, wait)
        .await
        .expect("the sender must report the rejected peer");
    seen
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

        let seen = until_rejected(&mut events, Duration::from_secs(10)).await;
        assert!(!seen.contains(&TransferEvent::ReceiverAuthenticated));
        assert!(!sender.is_finished(), "the sender keeps waiting");
        sender.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_secret_receiver_gets_nothing() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut events, handle) = start_send(&config, by_code, &dir).await;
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

        until_rejected(&mut events, Duration::from_secs(10)).await;
        assert!(!sender.is_finished(), "the sender keeps waiting");
        sender.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_connection_is_rejected_within_auth_wait() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let (sender, mut events, key) = start_send(&config, false, &dir).await;
    let info = locate(&key, &config).await;

    let start = Instant::now();
    let conn = raw_connect(&info).await;
    until_rejected(&mut events, Duration::from_secs(9)).await;
    assert!(
        start.elapsed() < Duration::from_secs(9),
        "{:?}",
        start.elapsed()
    );
    conn.closed().await;
    assert!(conn.closed_by_peer_with(AUTH_FAILED));
    assert!(!sender.is_finished(), "the sender keeps waiting");
    sender.abort();
    assert_eq!(
        SessionError::ReceiverNotAuthenticated.to_string(),
        "another device (or a keyp older than 0.4) tried to receive this and failed \
             authentication; nothing was sent. \
         Run send again for a new key/code."
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn squatter_then_real_receiver_completes() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut events, handle) = start_send(&config, by_code, &dir).await;
        let info = locate(&handle, &config).await;

        // The squatter takes slot B with the session id but does not know the secret.
        let squatter = raw_connect(&info).await;
        let out = out_dir(&dir);
        let real_info = info.clone();
        let real_out = out.clone();
        let receiver = tokio::spawn(async move {
            let (rtx, _rrx) = unbounded_channel();
            session::receive(&real_info, &real_out, |_, _| true, |_| false, |_| {}, rtx).await
        });
        // Let the real receiver start re-registering while slot B is taken.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        receiver_auth::prove(&squatter, &[0xAA; 32]).await.unwrap();
        squatter.closed().await;
        assert!(squatter.closed_by_peer_with(AUTH_FAILED));

        let received = tokio::time::timeout(Duration::from_secs(40), receiver)
            .await
            .expect("the real receiver must finish")
            .unwrap();
        assert!(
            matches!(received, Ok(ReceiveResult::Completed { .. })),
            "by_code={by_code}: {received:?}"
        );
        assert_eq!(std::fs::read(out.join("note.txt")).unwrap(), PAYLOAD);
        let sent = sender_result(sender).await;
        assert!(matches!(sent, Ok(SendOutcome::Completed)), "{sent:?}");
        let seen = drain(&mut events);
        let rejected = seen
            .iter()
            .filter(|e| **e == TransferEvent::RejectedPeer)
            .count();
        assert_eq!(rejected, 1, "by_code={by_code}: {seen:?}");
        assert!(seen.contains(&TransferEvent::ReceiverAuthenticated));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn squatter_with_two_connections_does_not_stall_the_real_receiver() {
    let config = servers().await;
    for by_code in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (sender, mut events, handle) = start_send(&config, by_code, &dir).await;
        let info = locate(&handle, &config).await;

        // One squatter, two QUIC connections over its single relay slot.
        let relay: SocketAddr = info.relay_addr.parse().unwrap();
        let magic =
            MagicSocket::connect_via_relay(relay, info.session_id, Role::B, &info.auth_secret)
                .await
                .unwrap();
        let endpoint = client_endpoint_on(magic, info.id_fingerprint).unwrap();
        let first = endpoint.connect(SYNTHETIC_PEER_ADDR, "keyp").unwrap();
        let second = endpoint.connect(SYNTHETIC_PEER_ADDR, "keyp").unwrap();
        tokio::pin!(first, second);
        let squatter = tokio::select! {
            c = &mut first => c,
            c = &mut second => c,
        };
        let squatter = Connection::from(squatter.unwrap());

        let out = out_dir(&dir);
        let real_info = info.clone();
        let real_out = out.clone();
        let receiver = tokio::spawn(async move {
            let (rtx, _rrx) = unbounded_channel();
            session::receive(&real_info, &real_out, |_, _| true, |_| false, |_| {}, rtx).await
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let start = Instant::now();
        receiver_auth::prove(&squatter, &[0xAA; 32]).await.unwrap();
        squatter.closed().await;
        assert!(squatter.closed_by_peer_with(AUTH_FAILED));

        let received = tokio::time::timeout(Duration::from_secs(15), receiver)
            .await
            .unwrap_or_else(|_| {
                panic!("by_code={by_code}: the real receiver is stalled behind the squatter")
            })
            .unwrap();
        assert!(
            matches!(received, Ok(ReceiveResult::Completed { .. })),
            "by_code={by_code}: {received:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(15));
        assert_eq!(std::fs::read(out.join("note.txt")).unwrap(), PAYLOAD);
        let sent = sender_result(sender).await;
        assert!(matches!(sent, Ok(SendOutcome::Completed)), "{sent:?}");
        let seen = drain(&mut events);
        let rejected = seen
            .iter()
            .filter(|e| **e == TransferEvent::RejectedPeer)
            .count();
        assert_eq!(rejected, 1, "by_code={by_code}: {seen:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_rejected_peers_end_the_send() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let (sender, mut events, key) = start_send(&config, false, &dir).await;
    let info = locate(&key, &config).await;

    for i in 0..session::MAX_REJECTED_PEERS {
        assert!(!sender.is_finished(), "ended before rejection {}", i + 1);
        let squatter = tokio::time::timeout(Duration::from_secs(30), raw_connect(&info))
            .await
            .unwrap_or_else(|_| panic!("squatter {} must reach the sender", i + 1));
        receiver_auth::prove(&squatter, &[0xAA; 32]).await.unwrap();
        squatter.closed().await;
        assert!(
            squatter.closed_by_peer_with(AUTH_FAILED),
            "squatter {}",
            i + 1
        );
    }

    let sent = sender_result(sender).await;
    assert!(
        matches!(sent, Err(SessionError::ReceiverNotAuthenticated)),
        "{sent:?}"
    );
    let seen = drain(&mut events);
    let rejected = seen
        .iter()
        .filter(|e| **e == TransferEvent::RejectedPeer)
        .count();
    // The last failure ends the send instead of reporting "still waiting".
    assert_eq!(rejected, session::MAX_REJECTED_PEERS - 1, "{seen:?}");
    assert_eq!(session::MAX_REJECTED_PEERS, 5);

    // A sixth peer is never served: nobody answers its handshake.
    let relay: SocketAddr = info.relay_addr.parse().unwrap();
    let magic = MagicSocket::connect_via_relay(relay, info.session_id, Role::B, &info.auth_secret)
        .await
        .unwrap();
    let sixth = tokio::time::timeout(
        Duration::from_secs(5),
        connect_on(magic, SYNTHETIC_PEER_ADDR, info.id_fingerprint),
    )
    .await;
    assert!(!matches!(sixth, Ok(Ok(_))), "a sixth peer was served");
}
