//! Receiver authentication: after the handshake the receiver proves it knows the per-send secret
//! by sending a MAC over a TLS exporter value of this connection.

use std::time::Duration;

use anyhow::Result;
use keyp_transport::Connection;
use tokio::time::timeout;

/// Frame version byte.
pub const AUTH_VERSION: u8 = 1;
/// How long the sender waits for the auth stream and its 33 bytes.
pub const AUTH_WAIT: Duration = Duration::from_secs(5);
/// Application close code the sender uses when the proof is missing or wrong.
pub const AUTH_FAILED: u32 = 0x4B01;

const EXPORTER_LABEL: &[u8] = b"EXPORTER-keyp-receiver-auth-v1";
const TAG_DOMAIN: &[u8] = b"keyp receiver auth v1\0";
const FRAME_LEN: usize = 1 + 32;

/// MAC of this connection's `binding` under the per-send `secret`.
pub fn tag(secret: &[u8; 32], binding: &[u8; 32]) -> blake3::Hash {
    let mut msg = Vec::with_capacity(TAG_DOMAIN.len() + 32);
    msg.extend_from_slice(TAG_DOMAIN);
    msg.extend_from_slice(binding);
    blake3::keyed_hash(secret, &msg)
}

/// Receiver side: send the proof on a fresh uni stream.
pub async fn prove(conn: &Connection, secret: &[u8; 32]) -> Result<()> {
    let binding = conn.exporter(EXPORTER_LABEL)?;
    let mut frame = [0u8; FRAME_LEN];
    frame[0] = AUTH_VERSION;
    frame[1..].copy_from_slice(tag(secret, &binding).as_bytes());
    let mut send = conn.open_uni().await?;
    send.write_all(&frame).await?;
    send.finish()?;
    Ok(())
}

/// Sender side: `true` only if a valid proof for `secret` arrives within [`AUTH_WAIT`].
pub async fn verify(conn: &Connection, secret: &[u8; 32]) -> bool {
    timeout(AUTH_WAIT, read_and_check(conn, secret))
        .await
        .unwrap_or(false)
}

async fn read_and_check(conn: &Connection, secret: &[u8; 32]) -> bool {
    let Ok(binding) = conn.exporter(EXPORTER_LABEL) else {
        return false;
    };
    let Ok(mut recv) = conn.accept_uni().await else {
        return false;
    };
    let mut frame = [0u8; FRAME_LEN];
    if recv.read_exact(&mut frame).await.is_err() || frame[0] != AUTH_VERSION {
        return false;
    }
    let mut got = [0u8; 32];
    got.copy_from_slice(&frame[1..]);
    // `blake3::Hash` equality is constant time.
    blake3::Hash::from(got) == tag(secret, &binding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyp_identity::Identity;
    use keyp_transport::{connect, Server};
    use std::time::Instant;

    const SECRET: [u8; 32] = [7; 32];

    /// (sender-side conn, receiver-side conn, server kept alive)
    async fn pair() -> (Connection, Connection, Server) {
        let identity = Identity::generate().unwrap();
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &identity).unwrap();
        let addr = server.local_addr().unwrap();
        let accept = tokio::spawn(async move { (server.accept().await.unwrap(), server) });
        let receiver = connect(addr).await.unwrap();
        let (sender, server) = accept.await.unwrap();
        (sender, receiver, server)
    }

    async fn send_raw(conn: &Connection, bytes: &[u8]) {
        let mut s = conn.open_uni().await.unwrap();
        s.write_all(bytes).await.unwrap();
        s.finish().unwrap();
    }

    #[tokio::test]
    async fn exporter_labels_differ() {
        let (sender, _receiver, _s) = pair().await;
        assert_ne!(
            sender.identity_binding().unwrap(),
            sender.exporter(EXPORTER_LABEL).unwrap()
        );
    }

    #[tokio::test]
    async fn valid_proof_verifies() {
        let (sender, receiver, _s) = pair().await;
        prove(&receiver, &SECRET).await.unwrap();
        assert!(verify(&sender, &SECRET).await);
    }

    #[tokio::test]
    async fn wrong_secret_is_rejected() {
        let (sender, receiver, _s) = pair().await;
        prove(&receiver, &[8; 32]).await.unwrap();
        assert!(!verify(&sender, &SECRET).await);
    }

    #[tokio::test]
    async fn tag_from_other_connection_is_rejected() {
        let (sender, receiver, _s) = pair().await;
        let (_other_sender, other_receiver, _s2) = pair().await;
        let foreign = tag(&SECRET, &other_receiver.exporter(EXPORTER_LABEL).unwrap());
        let mut frame = vec![AUTH_VERSION];
        frame.extend_from_slice(foreign.as_bytes());
        send_raw(&receiver, &frame).await;
        assert!(!verify(&sender, &SECRET).await);
    }

    #[tokio::test]
    async fn wrong_version_byte_is_rejected() {
        let (sender, receiver, _s) = pair().await;
        let binding = receiver.exporter(EXPORTER_LABEL).unwrap();
        let mut frame = vec![AUTH_VERSION + 1];
        frame.extend_from_slice(tag(&SECRET, &binding).as_bytes());
        send_raw(&receiver, &frame).await;
        assert!(!verify(&sender, &SECRET).await);
    }

    #[tokio::test]
    async fn short_frame_is_rejected() {
        let (sender, receiver, _s) = pair().await;
        send_raw(&receiver, &[AUTH_VERSION; 10]).await;
        assert!(!verify(&sender, &SECRET).await);
    }

    #[tokio::test]
    async fn missing_stream_times_out() {
        let (sender, _receiver, _s) = pair().await;
        let start = Instant::now();
        assert!(!verify(&sender, &SECRET).await);
        assert!(start.elapsed() < AUTH_WAIT + Duration::from_secs(3));
    }
}
