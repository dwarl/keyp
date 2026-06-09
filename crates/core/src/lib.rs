//! Transfer orchestration: the file protocol that runs over a pair of byte streams.
//!
//! The protocol is transport-agnostic — it works over any async read/write pair, so it is tested
//! here with in-memory pipes and driven over QUIC streams by the CLI. A receiver sends `Hello`, the
//! sender replies with an `Offer`, the receiver accepts or rejects, then the file is streamed and
//! verified with BLAKE3.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use keyp_wire::{decode, encode, is_compatible, ControlMessage, FileEntry, PROTOCOL_VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const CHUNK: usize = 64 * 1024;

/// The result of a send: whether the receiver accepted and the file was transferred, or declined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Completed,
    Declined,
}

/// Outcome of [`receive_file`].
#[derive(Debug)]
pub enum ReceiveResult {
    /// The receiver declined the offer; no file was written.
    Rejected,
    /// The transfer ran to completion.
    Completed {
        offer: FileEntry,
        path: PathBuf,
        /// Whether the received bytes matched the offered BLAKE3 hash.
        verified: bool,
    },
}

/// Send `path` to the peer over the given stream pair (sender side).
///
/// `send` carries bytes to the peer; `recv` carries bytes from the peer.
/// `on_progress` is called after each chunk with the cumulative bytes sent so far.
pub async fn send_file<S, R>(
    send: &mut S,
    recv: &mut R,
    path: &Path,
    mut on_progress: impl FnMut(u64),
) -> Result<SendOutcome>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    match read_message(recv).await? {
        ControlMessage::Hello { protocol_version } if is_compatible(protocol_version) => {}
        ControlMessage::Hello { protocol_version } => {
            let message = format!("incompatible protocol version {protocol_version}");
            let _ = write_message(send, &ControlMessage::Error { message }).await;
            bail!("peer protocol version {protocol_version} is incompatible");
        }
        other => bail!("expected Hello, got {other:?}"),
    }

    let entry = file_metadata(path).await?;
    write_message(send, &ControlMessage::Offer { entry }).await?;

    match read_message(recv).await? {
        ControlMessage::Accept => {}
        ControlMessage::Reject { .. } => return Ok(SendOutcome::Declined),
        other => bail!("expected Accept or Reject, got {other:?}"),
    }

    let mut file = tokio::fs::File::open(path).await?;
    let mut buf = vec![0u8; CHUNK];
    let mut sent = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        send.write_all(&buf[..n]).await?;
        sent += n as u64;
        on_progress(sent);
    }
    send.flush().await?;

    match read_message(recv).await? {
        ControlMessage::Complete => Ok(SendOutcome::Completed),
        ControlMessage::Error { message } => bail!("receiver reported: {message}"),
        other => bail!("expected Complete, got {other:?}"),
    }
}

/// Receive a file into `out_dir` (receiver side).
///
/// `decide` is shown the offer and returns whether to accept it.
/// `on_progress` is called after each chunk with the cumulative bytes received so far.
pub async fn receive_file<S, R, F>(
    send: &mut S,
    recv: &mut R,
    out_dir: &Path,
    decide: F,
    on_progress: impl FnMut(u64),
) -> Result<ReceiveResult>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnOnce(&FileEntry) -> bool,
{
    write_message(
        send,
        &ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;

    let entry = match read_message(recv).await? {
        ControlMessage::Offer { entry } => entry,
        ControlMessage::Error { message } => bail!("sender error: {message}"),
        other => bail!("expected Offer, got {other:?}"),
    };

    if !decide(&entry) {
        write_message(
            send,
            &ControlMessage::Reject {
                reason: "declined by receiver".to_string(),
            },
        )
        .await?;
        return Ok(ReceiveResult::Rejected);
    }
    write_message(send, &ControlMessage::Accept).await?;

    let path = out_dir.join(safe_file_name(&entry.name));
    let verified = receive_bytes(recv, &path, entry.size, &entry.hash, on_progress).await?;

    let ack = if verified {
        ControlMessage::Complete
    } else {
        ControlMessage::Error {
            message: "hash mismatch".to_string(),
        }
    };
    write_message(send, &ack).await?;

    Ok(ReceiveResult::Completed {
        offer: entry,
        path,
        verified,
    })
}

/// Stream exactly `size` bytes from `recv` into `path`, hashing as we go; returns whether the hash
/// matched `expected`. `on_progress` is called after each chunk with cumulative bytes received.
async fn receive_bytes<R>(
    recv: &mut R,
    path: &Path,
    size: u64,
    expected: &[u8; 32],
    mut on_progress: impl FnMut(u64),
) -> Result<bool>
where
    R: AsyncRead + Unpin,
{
    let mut file = tokio::fs::File::create(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut remaining = size;

    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = recv.read(&mut buf[..want]).await?;
        if n == 0 {
            bail!(
                "connection closed after {} of {size} bytes",
                size - remaining
            );
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n]).await?;
        remaining -= n as u64;
        on_progress(size - remaining);
    }
    file.flush().await?;

    Ok(hasher.finalize().as_bytes() == expected)
}

/// Read a file fully to compute its name, size, and BLAKE3 hash for the offer.
async fn file_metadata(path: &Path) -> Result<FileEntry> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("source path has no file name")?
        .to_string();

    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }

    Ok(FileEntry {
        name,
        size,
        hash: *hasher.finalize().as_bytes(),
    })
}

/// Reduce a peer-supplied name to a bare file name, preventing path traversal.
fn safe_file_name(name: &str) -> String {
    Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download")
        .to_string()
}

/// Write a length-prefixed control message.
async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, message: &ControlMessage) -> Result<()> {
    let bytes = encode(message)?;
    let len = u32::try_from(bytes.len()).context("message too large")?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// Read a length-prefixed control message.
async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<ControlMessage> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let mut bytes = vec![0u8; u32::from_le_bytes(len) as usize];
    r.read_exact(&mut bytes).await?;
    decode(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn transfers_a_file_and_verifies_its_hash() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("hello.txt");
        let contents = b"hello keyp \x00\x01\x02 this is the payload".to_vec();
        std::fs::write(&src, &contents).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let (peer_a, peer_b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(peer_a);
        let (mut b_rd, mut b_wr) = tokio::io::split(peer_b);

        let sender = tokio::spawn(async move {
            send_file(&mut a_wr, &mut a_rd, &src, |_| {}).await.unwrap();
        });
        let result = receive_file(&mut b_wr, &mut b_rd, &out, |_offer| true, |_| {})
            .await
            .unwrap();
        sender.await.unwrap();

        match result {
            ReceiveResult::Completed {
                offer,
                path,
                verified,
            } => {
                assert!(verified);
                assert_eq!(offer.name, "hello.txt");
                assert_eq!(offer.size, contents.len() as u64);
                assert_eq!(std::fs::read(&path).unwrap(), contents);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn receiver_can_reject_an_offer() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("file.bin");
        std::fs::write(&src, b"payload").unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let (peer_a, peer_b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(peer_a);
        let (mut b_rd, mut b_wr) = tokio::io::split(peer_b);

        let sender =
            tokio::spawn(async move { send_file(&mut a_wr, &mut a_rd, &src, |_| {}).await });
        let result = receive_file(&mut b_wr, &mut b_rd, &out, |_offer| false, |_| {})
            .await
            .unwrap();
        // The sender returns Ok(Declined) — no error — when the receiver declines.
        assert_eq!(sender.await.unwrap().unwrap(), SendOutcome::Declined);

        assert!(matches!(result, ReceiveResult::Rejected));
    }

    #[tokio::test]
    async fn progress_is_monotonic_and_totals_the_file_size() {
        use std::sync::{Arc, Mutex};
        use tokio::io::duplex;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("f.bin");
        let contents: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
        std::fs::write(&src, &contents).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();

        let (mut s_send, mut r_recv) = duplex(64 * 1024);
        let (mut r_send, mut s_recv) = duplex(64 * 1024);

        let sent = Arc::new(Mutex::new(Vec::<u64>::new()));
        let recvd = Arc::new(Mutex::new(Vec::<u64>::new()));
        let sent_cb = sent.clone();
        let recvd_cb = recvd.clone();

        let send_src = src.clone();
        let sender = tokio::spawn(async move {
            send_file(&mut s_send, &mut s_recv, &send_src, move |n| {
                sent_cb.lock().unwrap().push(n)
            })
            .await
            .unwrap();
        });
        let receiver = tokio::spawn(async move {
            let res = receive_file(
                &mut r_send,
                &mut r_recv,
                &out,
                |_e| true,
                move |n| recvd_cb.lock().unwrap().push(n),
            )
            .await
            .unwrap();
            matches!(res, ReceiveResult::Completed { verified: true, .. })
        });

        sender.await.unwrap();
        assert!(receiver.await.unwrap(), "transfer must complete and verify");

        for series in [sent.lock().unwrap().clone(), recvd.lock().unwrap().clone()] {
            assert!(
                !series.is_empty(),
                "progress must be reported at least once"
            );
            assert!(
                series.windows(2).all(|w| w[0] <= w[1]),
                "progress must be monotonic"
            );
            assert_eq!(
                *series.last().unwrap(),
                contents.len() as u64,
                "final == file size"
            );
        }
    }
}
