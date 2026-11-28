//! Connection-bound identity proof used when a receiver shares its identity with the sender.

use std::time::Duration;

use anyhow::{bail, Result};
use keyp_identity::{fingerprint_from_ed25519_key, verify_signature, Identity};
use keyp_transport::Connection;
use keyp_wire::contact::{decode_contact, encode_contact, proof_message, ContactMessage};
use tokio::time::timeout;

use crate::config::ShareIdentity;
use crate::trust::TrustStore;

/// How long the sender waits for the receiver to open the contact stream.
pub const OPEN_WAIT: Duration = Duration::from_secs(3);
/// How long the sender waits for the receiver's decision after `Pending`.
pub const ANSWER_WAIT: Duration = Duration::from_secs(60);
/// How long the receiver's prompt waits: short of [`ANSWER_WAIT`], so a last-moment yes still
/// reaches the sender.
pub const PROMPT_WAIT: Duration = Duration::from_secs(ANSWER_WAIT.as_secs() - 5);
const MAX_MESSAGE: usize = 1024;
/// How long the receiver watches for an old sender's close before asking.
const CLOSE_GRACE: Duration = Duration::from_millis(500);
/// Upper bound on waiting for the sender to acknowledge a finished stream.
const STOPPED_WAIT: Duration = Duration::from_secs(10);

/// Sign the connection `binding` with `identity`, producing a `Share` message.
pub fn make_proof(identity: &Identity, binding: &[u8; 32]) -> Result<ContactMessage> {
    Ok(ContactMessage::Share {
        verifying_key: identity.verifying_key(),
        signature: identity.sign(&proof_message(binding))?,
    })
}

/// The sharer's fingerprint, only if `msg` is a `Share` whose signature is valid for `binding`.
pub fn verify_proof(msg: &ContactMessage, binding: &[u8; 32]) -> Option<[u8; 32]> {
    let ContactMessage::Share {
        verifying_key,
        signature,
    } = msg
    else {
        return None;
    };
    verify_signature(verifying_key, &proof_message(binding), signature)
        .then(|| fingerprint_from_ed25519_key(verifying_key))
}

async fn write_msg(send: &mut quinn::SendStream, msg: &ContactMessage) -> Result<()> {
    let bytes = encode_contact(msg)?;
    let len = u16::try_from(bytes.len())?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(&bytes).await?;
    Ok(())
}

async fn read_msg(recv: &mut quinn::RecvStream) -> Result<ContactMessage> {
    let mut len = [0u8; 2];
    recv.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len > MAX_MESSAGE {
        bail!("contact message too large: {len}");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    decode_contact(&buf)
}

/// How a receiver's offer to share its identity ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// Nothing was shared: declined, or the sender was gone before the question (e.g. 0.3.x).
    NotShared,
    /// The proof was delivered.
    Shared,
    /// The receiver chose to share, but the sender no longer waited for it.
    Undelivered,
}

async fn send_answer(send: &mut quinn::SendStream, answer: &ContactMessage) -> Result<()> {
    write_msg(send, answer).await?;
    send.finish()?;
    // Keep the connection alive until the sender has the answer; a lost connection means it
    // did not get it.
    if let Ok(Err(e)) = timeout(STOPPED_WAIT, send.stopped()).await {
        bail!("answer not delivered: {e}");
    }
    Ok(())
}

/// Offer our identity to the sender after a transfer. `decide` returns the identity to prove, or
/// `None` to decline; it is not called if the sender has already closed. It may block; a blocking
/// closure must use `tokio::task::block_in_place`, as the CLI prompt in `main.rs` does.
pub async fn receiver_exchange(
    connection: &Connection,
    decide: impl FnOnce() -> Option<Identity>,
) -> Exchange {
    let mut send = match connection.open_uni().await {
        Ok(send) => send,
        Err(e) => {
            tracing::debug!("contact exchange skipped: {e:#}");
            return Exchange::NotShared;
        }
    };
    if let Err(e) = write_msg(&mut send, &ContactMessage::Pending).await {
        tracing::debug!("contact exchange skipped: {e:#}");
        return Exchange::NotShared;
    }
    // A 0.3.x sender closes right after the transfer: give its close a moment to arrive, so the
    // user is not asked a question nobody waits for.
    if timeout(CLOSE_GRACE, connection.closed()).await.is_ok() {
        return Exchange::NotShared;
    }
    let Some(identity) = decide() else {
        let _ = send_answer(&mut send, &ContactMessage::Decline).await;
        return Exchange::NotShared;
    };
    let proof = connection
        .identity_binding()
        .and_then(|binding| make_proof(&identity, &binding));
    let result = match proof {
        Ok(proof) => send_answer(&mut send, &proof).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(()) => Exchange::Shared,
        Err(e) => {
            tracing::debug!("identity proof not delivered: {e:#}");
            Exchange::Undelivered
        }
    }
}

/// Tell the sender up front that no identity will be shared.
pub async fn receiver_decline(connection: &Connection) {
    let result = async {
        let mut send = connection.open_uni().await?;
        write_msg(&mut send, &ContactMessage::Decline).await?;
        send.finish()?;
        let _ = timeout(STOPPED_WAIT, send.stopped()).await;
        anyhow::Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::debug!("contact decline skipped: {e:#}");
    }
}

/// Wait for the receiver's identity proof; `None` if declined, absent, late or invalid.
pub async fn sender_exchange(connection: &Connection) -> Option<[u8; 32]> {
    sender_exchange_with(connection, OPEN_WAIT, ANSWER_WAIT).await
}

async fn sender_exchange_with(
    connection: &Connection,
    open_wait: Duration,
    answer_wait: Duration,
) -> Option<[u8; 32]> {
    let mut recv = timeout(open_wait, connection.accept_uni())
        .await
        .ok()?
        .ok()?;
    let mut msg = timeout(open_wait, read_msg(&mut recv)).await.ok()?.ok()?;
    if msg == ContactMessage::Pending {
        msg = timeout(answer_wait, read_msg(&mut recv)).await.ok()?.ok()?;
    }
    let binding = connection.identity_binding().ok()?;
    let fingerprint = verify_proof(&msg, &binding);
    if fingerprint.is_none() && matches!(msg, ContactMessage::Share { .. }) {
        tracing::warn!("receiver sent an invalid identity proof");
    }
    fingerprint
}

/// Per-invocation flag override of the `share_identity` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareOverride {
    Share,
    Decline,
}

/// Decide whether to prove our identity to the sender. `ask` is only called when undecided.
pub fn should_share(
    setting: ShareIdentity,
    over: Option<ShareOverride>,
    store: &TrustStore,
    sender: &[u8; 32],
    ask: impl FnOnce() -> bool,
) -> bool {
    if let Some(over) = over {
        return over == ShareOverride::Share;
    }
    match setting {
        ShareIdentity::Never => false,
        ShareIdentity::Contacts if store.is_named_contact(sender) => true,
        _ => ask(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_transport::{connect, Server};
    use std::time::Instant;

    fn no_ask() -> bool {
        panic!("must not ask")
    }

    #[test]
    fn override_wins() {
        let s = TrustStore::default();
        let fp = [1; 32];
        assert!(should_share(
            ShareIdentity::Never,
            Some(ShareOverride::Share),
            &s,
            &fp,
            no_ask
        ));
        assert!(!should_share(
            ShareIdentity::Ask,
            Some(ShareOverride::Decline),
            &s,
            &fp,
            no_ask
        ));
    }

    #[test]
    fn never_never_asks() {
        let s = TrustStore::default();
        assert!(!should_share(
            ShareIdentity::Never,
            None,
            &s,
            &[1; 32],
            no_ask
        ));
    }

    #[test]
    fn contacts_shares_with_named_without_asking() {
        let mut s = TrustStore::default();
        s.add("alice", [1; 32], 1).unwrap();
        assert!(should_share(
            ShareIdentity::Contacts,
            None,
            &s,
            &[1; 32],
            no_ask
        ));
    }

    #[test]
    fn contacts_asks_for_unnamed_and_unknown() {
        let mut s = TrustStore::default();
        s.record_tofu([2; 32], 1);
        assert!(should_share(
            ShareIdentity::Contacts,
            None,
            &s,
            &[2; 32],
            || true
        ));
        assert!(!should_share(
            ShareIdentity::Contacts,
            None,
            &s,
            &[3; 32],
            || false
        ));
    }

    #[test]
    fn ask_mode_uses_answer() {
        let s = TrustStore::default();
        assert!(should_share(ShareIdentity::Ask, None, &s, &[1; 32], || {
            true
        }));
        assert!(!should_share(
            ShareIdentity::Ask,
            None,
            &s,
            &[1; 32],
            || false
        ));
    }

    async fn pair() -> (Connection, Connection, Server) {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let (accepted, client) = tokio::join!(server.accept(), connect(addr));
        // (sender, receiver): the server side plays the sender.
        (accepted.unwrap(), client.unwrap(), server)
    }

    #[tokio::test]
    async fn share_reaches_sender() {
        let (sender, receiver, _server) = pair().await;
        let id = Identity::generate().unwrap();
        let expected = id.id_fingerprint();
        let (got, outcome) = tokio::join!(
            sender_exchange(&sender),
            receiver_exchange(&receiver, || Some(id))
        );
        assert_eq!(got, Some(expected));
        assert_eq!(outcome, Exchange::Shared);
    }

    #[tokio::test]
    async fn decline_reaches_sender() {
        let (sender, receiver, _server) = pair().await;
        let start = Instant::now();
        let (got, outcome) = tokio::join!(
            sender_exchange(&sender),
            receiver_exchange(&receiver, || None)
        );
        assert_eq!(got, None);
        assert_eq!(outcome, Exchange::NotShared);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn receiver_decline_reaches_sender() {
        let (sender, receiver, _server) = pair().await;
        let (got, ()) = tokio::join!(sender_exchange(&sender), receiver_decline(&receiver));
        assert_eq!(got, None);
    }

    // Real time with the production OPEN_WAIT: quinn's I/O makes paused time unreliable.
    #[tokio::test]
    async fn sender_gives_up_quickly_without_stream() {
        let (sender, _receiver, _server) = pair().await;
        let start = Instant::now();
        assert_eq!(sender_exchange(&sender).await, None);
        let took = start.elapsed();
        assert!(
            took >= OPEN_WAIT && took < Duration::from_secs(4),
            "{took:?}"
        );
    }

    // The answer wait is shortened: the 60 s production value is the same code path.
    #[tokio::test]
    async fn pending_then_timeout() {
        let (sender, receiver, _server) = pair().await;
        let mut send = receiver.open_uni().await.unwrap();
        write_msg(&mut send, &ContactMessage::Pending)
            .await
            .unwrap();
        let start = Instant::now();
        let got = sender_exchange_with(&sender, OPEN_WAIT, Duration::from_millis(300)).await;
        assert_eq!(got, None);
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn receiver_survives_closed_connection() {
        let (sender, receiver, _server) = pair().await;
        sender.close();
        timeout(Duration::from_secs(5), async {
            receiver_exchange(&receiver, || Some(Identity::generate().unwrap())).await;
            receiver_decline(&receiver).await;
        })
        .await
        .expect("receiver must not hang on a closed connection");
    }

    #[tokio::test]
    async fn a_closed_sender_is_not_asked_about() {
        let (sender, receiver, _server) = pair().await;
        // The close is still in flight, as when a 0.3.x sender closes right after the transfer.
        sender.close();
        let outcome = receiver_exchange(&receiver, || panic!("must not ask")).await;
        assert_eq!(outcome, Exchange::NotShared);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_late_yes_is_reported_undelivered() {
        let (sender, receiver, server) = pair().await;
        let id = Identity::generate().unwrap();
        let sender_side = tokio::spawn(async move {
            let got = sender_exchange_with(&sender, OPEN_WAIT, CLOSE_GRACE * 2).await;
            sender.close();
            server.wait_idle().await;
            got
        });
        let outcome = receiver_exchange(&receiver, || {
            // The user answers after the sender gave up and closed.
            tokio::task::block_in_place(|| std::thread::sleep(CLOSE_GRACE * 4));
            Some(id)
        })
        .await;
        assert_eq!(sender_side.await.unwrap(), None);
        assert_eq!(outcome, Exchange::Undelivered);
    }

    #[test]
    fn the_prompt_gives_up_before_the_sender() {
        assert!(PROMPT_WAIT < ANSWER_WAIT);
    }

    #[tokio::test]
    async fn proof_for_other_binding_is_rejected_over_the_wire() {
        let (sender, receiver, _server) = pair().await;
        let id = Identity::generate().unwrap();
        let mut send = receiver.open_uni().await.unwrap();
        write_msg(&mut send, &make_proof(&id, &[7; 32]).unwrap())
            .await
            .unwrap();
        send.finish().unwrap();
        assert_eq!(sender_exchange(&sender).await, None);
    }

    #[tokio::test]
    async fn oversized_message_is_rejected() {
        let (sender, receiver, _server) = pair().await;
        let mut send = receiver.open_uni().await.unwrap();
        send.write_all(&u16::MAX.to_be_bytes()).await.unwrap();
        assert_eq!(sender_exchange(&sender).await, None);
    }

    #[test]
    fn valid_proof_verifies() {
        let id = Identity::generate().unwrap();
        let proof = make_proof(&id, &[1; 32]).unwrap();
        assert_eq!(verify_proof(&proof, &[1; 32]), Some(id.id_fingerprint()));
    }

    #[test]
    fn proof_from_other_connection_is_rejected() {
        let id = Identity::generate().unwrap();
        let proof = make_proof(&id, &[1; 32]).unwrap();
        assert_eq!(verify_proof(&proof, &[2; 32]), None);
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let id = Identity::generate().unwrap();
        let ContactMessage::Share {
            verifying_key,
            mut signature,
        } = make_proof(&id, &[1; 32]).unwrap()
        else {
            panic!("expected Share");
        };
        signature[0] ^= 1;
        let bad = ContactMessage::Share {
            verifying_key,
            signature,
        };
        assert_eq!(verify_proof(&bad, &[1; 32]), None);
    }

    #[test]
    fn decline_and_pending_verify_to_none() {
        assert_eq!(verify_proof(&ContactMessage::Decline, &[1; 32]), None);
        assert_eq!(verify_proof(&ContactMessage::Pending, &[1; 32]), None);
    }
}
