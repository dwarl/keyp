//! A relay restart mid-session (new cookie secret, empty slot table) must not need the user: both
//! peers get a fresh Challenge on their next Register, answer it, and traffic flows again.

use std::future::poll_fn;
use std::io::IoSliceMut;
use std::time::{Duration, Instant};

use keyp_magicsock::{MagicSocket, KEEPALIVE_INTERVAL, SYNTHETIC_PEER_ADDR};
use keyp_wire::relay::Role;
use quinn::udp::{RecvMeta, Transmit};
use quinn::AsyncUdpSocket;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

fn start_relay(socket: UdpSocket) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _ = keyp_relay_server::run(socket).await;
    })
}

/// Keep sending a datagram from `from` until `to` receives it through the relay.
async fn relayed(from: &MagicSocket, to: &MagicSocket, within: Duration) -> bool {
    let probe = b"relay restart probe";
    let attempt = async {
        loop {
            let _ = from.try_send(&Transmit {
                destination: SYNTHETIC_PEER_ADDR,
                ecn: None,
                contents: probe,
                segment_size: None,
                src_ip: None,
            });
            let mut storage = [0u8; 2048];
            let mut meta = [RecvMeta::default()];
            let received = tokio::time::timeout(
                Duration::from_millis(200),
                poll_fn(|cx| to.poll_recv(cx, &mut [IoSliceMut::new(&mut storage)], &mut meta)),
            )
            .await;
            if let Ok(Ok(_)) = received {
                if &storage[..meta[0].len] == probe {
                    return;
                }
            }
        }
    };
    tokio::time::timeout(within, attempt).await.is_ok()
}

#[tokio::test]
async fn relay_restart_reregisters_both_peers() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = socket.local_addr().unwrap();
    let relay = start_relay(socket);

    // Different signal secrets: the candidate lists stay unreadable, so the peers never punch a
    // direct path and every datagram has to go through the relay.
    let session_id = [21u8; 16];
    let a = MagicSocket::connect_via_relay(relay_addr, session_id, Role::A, &[1; 32])
        .await
        .unwrap();
    let b = MagicSocket::connect_via_relay(relay_addr, session_id, Role::B, &[2; 32])
        .await
        .unwrap();
    assert!(
        relayed(&a, &b, Duration::from_secs(5)).await,
        "before the restart"
    );
    assert!(
        relayed(&b, &a, Duration::from_secs(5)).await,
        "before the restart"
    );

    relay.abort();
    let _ = relay.await;
    let _restarted = start_relay(UdpSocket::bind(relay_addr).await.unwrap());
    let restart = Instant::now();

    // The peers learn of the restart from the Challenge to their next keepalive Register.
    let budget = KEEPALIVE_INTERVAL + Duration::from_secs(5);
    assert!(
        relayed(&a, &b, budget).await,
        "A -> B did not resume within {budget:?} of the restart"
    );
    assert!(
        relayed(&b, &a, Duration::from_secs(5)).await,
        "B -> A did not resume after the restart"
    );
    assert!(
        a.active_direct().is_none() && b.active_direct().is_none(),
        "the traffic above must have gone through the relay"
    );
    eprintln!(
        "both peers re-registered {:?} after the restart",
        restart.elapsed()
    );
}
