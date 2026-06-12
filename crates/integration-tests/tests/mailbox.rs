//! Smoke test: the mailbox protocol (claim/open/add/fetch) works end-to-end through the real
//! discovery-server QUIC serve loop, exercising the protocol-tag dispatch and the Mailbox state
//! machine together. Also checks that an unknown tag and an unsupported mailbox version are
//! rejected. (Full by-code PAKE transfer is Phase 5.)

use std::net::SocketAddr;
use std::time::Duration;

use keyp_identity::Identity;
use keyp_transport::{connect, Server};
use keyp_wire::mailbox::{
    decode_response, encode_request, MailboxRequest, MailboxResponse, Slot, MAILBOX_VERSION,
};

async fn mailbox_request(addr: SocketAddr, request: MailboxRequest) -> MailboxResponse {
    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_MAILBOX,
        MAILBOX_VERSION,
        &encode_request(&request).unwrap(),
    ))
    .await
    .unwrap();
    tx.finish().unwrap();
    let bytes = rx.read_to_end(64 * 1024).await.unwrap();
    decode_response(&bytes).unwrap()
}

fn start_server() -> SocketAddr {
    let identity = Identity::generate().unwrap();
    let server = Server::bind_public("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = keyp_discovery_server::run(server).await;
    });
    addr
}

#[tokio::test]
async fn mailbox_claim_open_add_fetch_through_server() {
    let addr = start_server();

    // Claim: sender allocates a nameplate and receives slot A's token.
    let (nameplate, token_a) = match mailbox_request(addr, MailboxRequest::Claim).await {
        MailboxResponse::Claimed { nameplate, token } => (nameplate, token),
        other => panic!("expected Claimed, got {other:?}"),
    };

    // Open: receiver joins the cell and receives slot B's token.
    let token_b = match mailbox_request(addr, MailboxRequest::Open { nameplate }).await {
        MailboxResponse::Opened { token } => token,
        other => panic!("expected Opened, got {other:?}"),
    };

    // Add: sender appends a message (slot A → readable by B).
    assert_eq!(
        mailbox_request(
            addr,
            MailboxRequest::Add {
                nameplate,
                slot: Slot::A,
                token: token_a,
                body: vec![9, 8, 7],
            }
        )
        .await,
        MailboxResponse::Added
    );

    // A third party that guessed the nameplate but lacks the token is rejected.
    assert!(matches!(
        mailbox_request(
            addr,
            MailboxRequest::Fetch {
                nameplate,
                slot: Slot::B,
                token: [0u8; 16],
            }
        )
        .await,
        MailboxResponse::Error { .. }
    ));

    // Fetch: receiver reads the message from slot A with its real token.
    assert_eq!(
        mailbox_request(
            addr,
            MailboxRequest::Fetch {
                nameplate,
                slot: Slot::B,
                token: token_b,
            }
        )
        .await,
        MailboxResponse::Messages {
            bodies: vec![vec![9, 8, 7]],
        }
    );
}

#[tokio::test]
async fn mismatched_mailbox_version_gets_a_protocol_error() {
    let addr = start_server();

    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    // Valid tag, unsupported version, valid Claim payload.
    tx.write_all(&keyp_wire::frame(
        keyp_wire::TAG_MAILBOX,
        99,
        &encode_request(&MailboxRequest::Claim).unwrap(),
    ))
    .await
    .unwrap();
    tx.finish().unwrap();
    let bytes = rx.read_to_end(64 * 1024).await.unwrap();
    match decode_response(&bytes).unwrap() {
        MailboxResponse::Error { message } => {
            assert!(message.contains("version"), "got: {message}");
        }
        other => panic!("expected Error, got {other:?}"),
    }
}

#[tokio::test]
async fn unknown_protocol_tag_is_rejected() {
    let addr = start_server();

    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();

    // Build a frame manually with an unknown tag (0xFF) + junk payload.
    // We cannot use keyp_wire::frame because it debug_asserts on known tags.
    let mut bytes = vec![0xFFu8];
    bytes.extend_from_slice(b"junk");
    tx.write_all(&bytes).await.unwrap();
    tx.finish().unwrap();

    // The server bails on the unknown tag and drops the connection. Depending on quinn timing
    // this surfaces as either a read error or an empty/undecipherable response.
    match rx.read_to_end(64 * 1024).await {
        Err(_) => {
            // Server closed the connection with a reset — correct.
        }
        Ok(response_bytes) => {
            // The connection was closed cleanly before sending anything; the response must be
            // empty or fail to decode as a valid MailboxResponse.
            assert!(
                response_bytes.is_empty() || decode_response(&response_bytes).is_err(),
                "server should not return a valid response for an unknown tag"
            );
        }
    }
}

#[tokio::test]
async fn half_open_request_is_cut_by_the_serve_timeout() {
    let addr = start_server();

    let conn = connect(addr).await.unwrap();
    let (mut tx, mut rx) = conn.open_bi().await.unwrap();
    // One byte, never finished: a slowloris client.
    tx.write_all(&[keyp_wire::TAG_MAILBOX]).await.unwrap();

    // The server must cut the request at SERVE_TIMEOUT (5 s) instead of parking forever.
    let read = tokio::time::timeout(Duration::from_secs(8), rx.read_to_end(64 * 1024)).await;
    match read {
        Ok(Ok(bytes)) => assert!(
            bytes.is_empty(),
            "no valid response may arrive for a half-open request"
        ),
        Ok(Err(_)) => {} // stream/connection reset by the server — also fine
        Err(_) => panic!("server did not cut a half-open request within the serve timeout"),
    }
}
