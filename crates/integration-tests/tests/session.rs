//! `keyp_cli::session` against real relay and discovery servers: what the peer sees when a
//! transfer is abandoned, that a dropped `send_by_key` still unpublishes its key, and that the
//! receiver learns the outcome before waiting for the sender's close.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use keyp_cli::config::Config;
use keyp_cli::session::{self, PathKind, SessionError, TransferEvent};
use keyp_core::{prepare, send_files, ReceiveResult, Source};
use keyp_identity::Identity;
use keyp_transport::Server;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// One identity directory for the whole test binary (it is a process-wide variable).
fn use_test_identity() {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| tempfile::tempdir().unwrap().keep());
    std::env::set_var("KEYP_CONFIG_DIR", dir);
    // The servers below are per test; an endpoint from the environment would win over them.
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

/// A source big enough that a transfer is still running when the first progress arrives.
async fn big_source(dir: &tempfile::TempDir) -> Source {
    let path = dir.path().join("big.bin");
    std::fs::write(&path, vec![5u8; 48 * 1024 * 1024]).unwrap();
    prepare(&[path]).await.unwrap()
}

fn out_dir(dir: &tempfile::TempDir) -> PathBuf {
    let out = dir.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    out
}

async fn next_code(events: &mut UnboundedReceiver<TransferEvent>) -> String {
    loop {
        match events
            .recv()
            .await
            .expect("the sender stopped before its code")
        {
            TransferEvent::Code(code) => return code,
            TransferEvent::Key(key) => return key,
            _ => {}
        }
    }
}

/// Run `receive` until the first bytes arrive, then drop it, as a frontend's cancel does.
async fn receive_then_abandon(info: &keyp_wire::mailbox::ConnectInfo, out: &std::path::Path) {
    let (tx, mut rx) = unbounded_channel();
    let receive = session::receive(info, out, |_, _| true, |_| false, |_| {}, tx);
    tokio::pin!(receive);
    loop {
        tokio::select! {
            result = &mut receive => panic!("the transfer ended before it was abandoned: {result:?}"),
            Some(event) = rx.recv() => if matches!(event, TransferEvent::Progress(n) if n > 0) {
                return;
            },
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sender_sees_a_receiver_cancel_as_a_cancel() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let source = big_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_code(&source, &sender_config, tx).await });
    let code = next_code(&mut events).await;

    let info = session::locate_by_code(&code, &config).await.unwrap();
    receive_then_abandon(&info, &out_dir(&dir)).await;

    let result = tokio::time::timeout(Duration::from_secs(10), sender)
        .await
        .expect("the sender must notice the cancel promptly")
        .unwrap();
    assert!(
        matches!(result, Err(SessionError::Cancelled)),
        "got {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_receiver_sees_a_sender_cancel_as_a_cancel() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let source = big_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_code(&source, &sender_config, tx).await });
    let code = next_code(&mut events).await;

    let info = session::locate_by_code(&code, &config).await.unwrap();
    let (rtx, mut rx) = unbounded_channel();
    let out = out_dir(&dir);
    let receive = session::receive(&info, &out, |_, _| true, |_| false, |_| {}, rtx);
    tokio::pin!(receive);
    let mut sender = Some(sender);
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                result = &mut receive => break result,
                Some(event) = rx.recv() => {
                    if matches!(event, TransferEvent::Progress(n) if n > 0) {
                        if let Some(task) = sender.take() {
                            task.abort();
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("the receiver must notice the cancel promptly");
    assert!(
        matches!(result, Err(SessionError::Cancelled)),
        "got {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_receiver_sees_a_sender_cancel_as_a_cancel() {
    use_test_identity();
    let dir = tempfile::tempdir().unwrap();
    let source = big_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender = tokio::spawn(async move {
        session::send_direct(&source, "127.0.0.1:0".parse().unwrap(), tx).await
    });
    let addr = loop {
        if let Some(TransferEvent::Listening { addr, .. }) = events.recv().await {
            break addr;
        }
    };
    let (rtx, mut rx) = unbounded_channel();
    let out = out_dir(&dir);
    let receive = session::receive_direct(addr, &out, |_, _| true, |_| {}, rtx);
    tokio::pin!(receive);
    let mut sender = Some(sender);
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            tokio::select! {
                result = &mut receive => break result,
                Some(event) = rx.recv() => {
                    if matches!(event, TransferEvent::Progress(n) if n > 0) {
                        if let Some(task) = sender.take() {
                            task.abort();
                        }
                    }
                }
            }
        }
    })
    .await
    .expect("the receiver must notice the cancel promptly");
    assert!(
        matches!(result, Err(SessionError::Cancelled)),
        "got {result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_send_by_key_unpublishes_its_key() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.txt");
    std::fs::write(&path, b"hi").unwrap();
    let source = prepare(&[path]).await.unwrap();
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_key(&source, &sender_config, tx).await });
    let key = next_code(&mut events).await;
    session::locate_by_key(&key, &config)
        .await
        .expect("the key is published while the sender waits");

    sender.abort();
    let _ = sender.await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match session::locate_by_key(&key, &config).await {
            Err(SessionError::NotFound) => break,
            Ok(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await
            }
            other => panic!("the key should have been unpublished, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_receiver_learns_the_outcome_before_the_sender_closes() {
    use_test_identity();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.txt");
    std::fs::write(&path, b"hello").unwrap();
    let source = prepare(&[path]).await.unwrap();

    let identity = Identity::generate().unwrap();
    let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    // A sender that holds the connection open after the transfer until told to close.
    let sender = tokio::spawn(async move {
        let connection = server.accept().await.unwrap();
        let (mut tx, mut rx) = connection.accept_bi().await.unwrap();
        send_files(&mut tx, &mut rx, &source, |_| {}).await.unwrap();
        let _ = close_rx.await;
        connection.close();
        server.wait_idle().await;
    });

    let (outcome_tx, outcome_rx) = tokio::sync::oneshot::channel();
    let (events, _rx) = unbounded_channel();
    let out = out_dir(&dir);
    let receive = tokio::spawn(async move {
        session::receive_direct(
            addr,
            &out,
            |_, _| true,
            move |result| {
                let _ = outcome_tx.send(matches!(result, Ok(ReceiveResult::Completed { .. })));
            },
            events,
        )
        .await
    });

    let completed = tokio::time::timeout(Duration::from_secs(5), outcome_rx)
        .await
        .expect("the outcome must be reported before the sender closes")
        .unwrap();
    assert!(completed);
    assert!(
        !receive.is_finished(),
        "still waiting for the sender's close"
    );

    close_tx.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(5), receive)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Ok(ReceiveResult::Completed { .. })));
    sender.await.unwrap();
}

/// Small source for the identity-exchange tests.
async fn small_source(dir: &tempfile::TempDir) -> Source {
    let path = dir.path().join("a.txt");
    std::fs::write(&path, b"hello").unwrap();
    prepare(&[path]).await.unwrap()
}

/// Send by key or code, receive with `share`, and return the sender's result and events.
async fn exchange(
    by_code: bool,
    accept: bool,
    share: impl FnOnce(&[u8; 32]) -> bool,
) -> (
    Result<keyp_core::SendOutcome, SessionError>,
    Vec<TransferEvent>,
) {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let source = small_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender = tokio::spawn(async move {
        if by_code {
            session::send_by_code(&source, &sender_config, tx).await
        } else {
            session::send_by_key(&source, &sender_config, tx).await
        }
    });
    let code = next_code(&mut events).await;
    let info = if by_code {
        session::locate_by_code(&code, &config).await.unwrap()
    } else {
        session::locate_by_key(&code, &config).await.unwrap()
    };
    let (rtx, _rrx) = unbounded_channel();
    let out = out_dir(&dir);
    let received = tokio::time::timeout(
        Duration::from_secs(20),
        session::receive(&info, &out, |_, _| accept, share, |_| {}, rtx),
    )
    .await
    .expect("the receive must finish");
    assert!(received.is_ok(), "got {received:?}");
    let result = tokio::time::timeout(Duration::from_secs(20), sender)
        .await
        .expect("the sender must finish")
        .unwrap();
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    (result, seen)
}

fn own_fingerprint() -> [u8; 32] {
    keyp_cli::identity_store::load_or_generate()
        .unwrap()
        .id_fingerprint()
}

fn recipient(events: &[TransferEvent]) -> Option<Option<[u8; 32]>> {
    events.iter().find_map(|e| match e {
        TransferEvent::Recipient(r) => Some(*r),
        _ => None,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_key_receiver_shares() {
    let (result, events) = exchange(false, true, |_| true).await;
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Completed)));
    assert!(events.contains(&TransferEvent::Delivered));
    assert_eq!(recipient(&events), Some(Some(own_fingerprint())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_key_receiver_declines() {
    let (result, events) = exchange(false, true, |_| false).await;
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Completed)));
    assert_eq!(recipient(&events), Some(None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_code_receiver_shares() {
    let (result, events) = exchange(true, true, |_| true).await;
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Completed)));
    assert_eq!(recipient(&events), Some(Some(own_fingerprint())));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declined_offer_has_no_exchange() {
    let asked = std::sync::atomic::AtomicBool::new(false);
    let (result, events) = exchange(false, false, |_| {
        asked.store(true, std::sync::atomic::Ordering::SeqCst);
        true
    })
    .await;
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Declined)));
    assert!(!asked.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!events.contains(&TransferEvent::Delivered));
    assert_eq!(recipient(&events), None);
}

/// Both sides derive the signal key from the same per-send secret, so the sealed candidate lists
/// open and a by-code session upgrades to a direct path on loopback.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_code_session_upgrades_to_direct() {
    let config = servers().await;
    let dir = tempfile::tempdir().unwrap();
    let source = small_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_code(&source, &sender_config, tx).await });
    let code = next_code(&mut events).await;
    let info = session::locate_by_code(&code, &config).await.unwrap();

    // Hold the offer until the direct path shows up, so the transfer cannot finish first.
    let (direct_tx, direct_rx) = std::sync::mpsc::channel::<()>();
    let (rtx, mut rx) = unbounded_channel();
    let out = out_dir(&dir);
    let receive = tokio::spawn(async move {
        let decide = move |_: &_, _| {
            tokio::task::block_in_place(|| direct_rx.recv_timeout(Duration::from_secs(10)).is_ok())
        };
        session::receive(&info, &out, decide, |_| false, |_| {}, rtx).await
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(event) = rx.recv().await {
            if event
                == (TransferEvent::Path {
                    kind: PathKind::DirectLan,
                })
            {
                return;
            }
        }
        panic!("the receive ended without a direct path");
    })
    .await
    .expect("no direct path within 10 s");
    direct_tx.send(()).unwrap();

    let received = tokio::time::timeout(Duration::from_secs(20), receive)
        .await
        .expect("the receive must finish")
        .unwrap();
    assert!(
        matches!(received, Ok(ReceiveResult::Completed { .. })),
        "got {received:?}"
    );
    let sent = tokio::time::timeout(Duration::from_secs(20), sender)
        .await
        .expect("the sender must finish")
        .unwrap();
    assert!(
        matches!(sent, Ok(keyp_core::SendOutcome::Completed)),
        "{sent:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_receiver_never_shares() {
    use_test_identity();
    let dir = tempfile::tempdir().unwrap();
    let source = small_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender = tokio::spawn(async move {
        session::send_direct(&source, "127.0.0.1:0".parse().unwrap(), tx).await
    });
    let addr = loop {
        if let Some(TransferEvent::Listening { addr, .. }) = events.recv().await {
            break addr;
        }
    };
    let (rtx, _rrx) = unbounded_channel();
    let out = out_dir(&dir);
    let start = std::time::Instant::now();
    let received = session::receive_direct(addr, &out, |_, _| true, |_| {}, rtx).await;
    assert!(received.is_ok(), "got {received:?}");
    let result = sender.await.unwrap();
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Completed)));
    // An explicit decline, not the 3 s wait for a stream that never comes.
    assert!(start.elapsed() < Duration::from_secs(3));
    let mut seen = Vec::new();
    while let Ok(event) = events.try_recv() {
        seen.push(event);
    }
    assert_eq!(recipient(&seen), Some(None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn by_key_works_with_scheme_prefixed_endpoints() {
    let plain = servers().await;
    let config = Config {
        relay_url: plain.relay_url.as_ref().map(|u| format!("quic://{u}")),
        discovery_url: plain.discovery_url.as_ref().map(|u| format!("http://{u}")),
        ..Config::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let source = small_source(&dir).await;
    let (tx, mut events) = unbounded_channel();
    let sender_config = Config {
        relay_url: config.relay_url.clone(),
        discovery_url: config.discovery_url.clone(),
        ..Config::default()
    };
    let sender =
        tokio::spawn(async move { session::send_by_key(&source, &sender_config, tx).await });
    let key = next_code(&mut events).await;
    let info = session::locate_by_key(&key, &config).await.unwrap();
    assert_eq!(Some(&info.relay_addr), plain.relay_url.as_ref());
    let (rtx, _rrx) = unbounded_channel();
    let out = out_dir(&dir);
    let received = tokio::time::timeout(
        Duration::from_secs(20),
        session::receive(&info, &out, |_, _| true, |_| false, |_| {}, rtx),
    )
    .await
    .expect("the receive must finish");
    assert!(received.is_ok(), "got {received:?}");
    let result = tokio::time::timeout(Duration::from_secs(20), sender)
        .await
        .expect("the sender must finish")
        .unwrap();
    assert!(matches!(result, Ok(keyp_core::SendOutcome::Completed)));
}
