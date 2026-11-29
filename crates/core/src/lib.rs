//! Transfer orchestration: the file protocol that runs over a pair of byte streams.
//!
//! The protocol is transport-agnostic — it works over any async read/write pair, so it is tested
//! here with in-memory pipes and driven over QUIC streams by the CLI. A receiver sends `Hello`, the
//! sender replies with an `Offer` followed by one message per entry, the receiver accepts or
//! rejects, then the files are streamed back to back and each is verified with BLAKE3. A transfer
//! is all or nothing: files land in a staging directory and are moved into place only once every
//! hash has verified. That directory survives failures, and the receiver's accept says how much of
//! each file it already holds, so a later attempt sends only the rest.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use keyp_wire::{decode, encode, is_compatible, ControlMessage, PROTOCOL_VERSION};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

mod download_mark;
mod manifest;
pub use manifest::{prepare, prepare_with_progress, Offer, Source};
mod staging;
use manifest::{validate_path, MAX_ENTRIES, MAX_PATH_BYTES};
pub use staging::staging_dir;
use staging::Staging;

/// A transfer-protocol failure, typed so the CLI can map it to a precise exit code.
#[derive(thiserror::Error, Debug)]
pub enum CoreError {
    /// A stream or local-file I/O error (mid-transfer this is, to a script, a network failure).
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// A malformed or unexpected control message from the peer.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// The peer sent an explicit `Error` control message.
    #[error("the peer reported an error: {0}")]
    PeerReported(String),
    /// The peer announced an incompatible protocol version.
    #[error("{}", incompatible_version_message(*.0))]
    IncompatibleVersion(u16),
    /// The destination file already exists; we refuse to overwrite it.
    #[error("destination file already exists: {0}")]
    DestinationExists(PathBuf),
    /// Another receive of the same offer is using this staging directory.
    #[error("another keyp is receiving into {0}")]
    Busy(PathBuf),
    /// The staging directory holds something an earlier receive could not have written.
    #[error("unexpected content in {0}; remove it and try again")]
    UnsafeStaging(PathBuf),
    /// A source file changed while it was being sent.
    #[error("source file changed during send: {0}")]
    SourceChanged(PathBuf),
    /// The files were saved, but the final confirmation did not reach the sender.
    #[error("the files were saved, but the sender may not have seen the confirmation: {0}")]
    NotConfirmed(io::Error),
    /// A local source cannot be offered (missing, unreadable, unsupported name, too many files).
    #[error("{0}")]
    Source(String),
}

type CoreResult<T> = std::result::Result<T, CoreError>;

const CHUNK: usize = 64 * 1024;

/// Upper bound on a single control message. They are tiny (`Offer` is the largest); a
/// peer-supplied 4-byte length must not be trusted to size an allocation (B9).
const MAX_CONTROL_MESSAGE: usize = 64 * 1024;

/// The result of a send: whether the receiver accepted and the file was transferred, or declined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendOutcome {
    Completed,
    Declined,
}

/// Outcome of [`receive_files`].
#[derive(Debug)]
pub enum ReceiveResult {
    /// The receiver declined the offer; no file was written.
    Rejected,
    /// The transfer ran to completion and the BLAKE3 hash verified; the file is at `path`.
    Completed { offer: Offer, paths: Vec<PathBuf> },
    /// The bytes of `name` did not match its offered hash; mismatching files were discarded.
    HashMismatch { offer: Offer, name: String },
}

/// Send a prepared [`Source`] to the peer over the given stream pair (sender side).
///
/// `send` carries bytes to the peer; `recv` carries bytes from the peer.
/// `on_progress` is called after each chunk with the cumulative bytes sent across all files.
pub async fn send_files<S, R>(
    send: &mut S,
    recv: &mut R,
    source: &Source,
    mut on_progress: impl FnMut(u64),
) -> CoreResult<SendOutcome>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    match read_message(recv).await? {
        ControlMessage::Hello { protocol_version } if is_compatible(protocol_version) => {}
        ControlMessage::Hello { protocol_version } => {
            // Neutral copy: the peer may be the newer side.
            let message = incompatible_peer_message(protocol_version);
            let _ = write_message(send, &ControlMessage::Error { message }).await;
            return Err(CoreError::IncompatibleVersion(protocol_version));
        }
        other => {
            return Err(CoreError::Protocol(format!(
                "expected Hello, got {other:?}"
            )))
        }
    }

    let offer = &source.offer;
    // Both counts are bounded by MAX_ENTRIES in `prepare`.
    write_message(
        send,
        &ControlMessage::Offer {
            files: offer.files.len() as u32,
            dirs: offer.dirs.len() as u32,
        },
    )
    .await?;
    for path in &offer.dirs {
        write_message(send, &ControlMessage::Dir { path: path.clone() }).await?;
    }
    for entry in &offer.files {
        let entry = entry.clone();
        write_message(send, &ControlMessage::File { entry }).await?;
    }

    let partial = match read_message(recv).await? {
        ControlMessage::Accept { partial } => partial as usize,
        ControlMessage::Reject { .. } => return Ok(SendOutcome::Declined),
        other => {
            return Err(CoreError::Protocol(format!(
                "expected Accept or Reject, got {other:?}"
            )))
        }
    };
    let offsets = read_offsets(recv, offer, partial).await?;

    let mut buf = vec![0u8; CHUNK];
    let mut sent: u64 = offsets.iter().sum();
    on_progress(sent);
    for ((entry, path), offset) in offer.files.iter().zip(&source.paths).zip(offsets) {
        // Stream exactly up to `size` (the offered hash is the contract): a file that grew is sent
        // only that far; a file that shrank trips the early-EOF guard below instead of leaving
        // both peers waiting forever. Returning drops the stream, which the receiver sees as EOF.
        let mut remaining = entry.size - offset;
        if remaining == 0 {
            continue;
        }
        let mut file = tokio::fs::File::open(path).await?;
        file.seek(io::SeekFrom::Start(offset)).await?;
        while remaining > 0 {
            let want = remaining.min(buf.len() as u64) as usize;
            let n = file.read(&mut buf[..want]).await?;
            if n == 0 {
                return Err(CoreError::SourceChanged(path.clone()));
            }
            send.write_all(&buf[..n]).await?;
            sent += n as u64;
            remaining -= n as u64;
            on_progress(sent);
        }
    }
    send.flush().await?;

    match read_message(recv).await? {
        ControlMessage::Complete => Ok(SendOutcome::Completed),
        ControlMessage::Error { message } => Err(CoreError::PeerReported(message)),
        other => Err(CoreError::Protocol(format!(
            "expected Complete, got {other:?}"
        ))),
    }
}

/// Read the receiver's `partial` [`ControlMessage::Have`] messages into a per-file offset list.
async fn read_offsets<R: AsyncRead + Unpin>(
    recv: &mut R,
    offer: &Offer,
    partial: usize,
) -> CoreResult<Vec<u64>> {
    let bad = || CoreError::Protocol("bad resume offset".to_string());
    if partial > offer.files.len() {
        return Err(bad());
    }
    let mut offsets = vec![None; offer.files.len()];
    for _ in 0..partial {
        let ControlMessage::Have { index, bytes } = read_message(recv).await? else {
            return Err(bad());
        };
        let index = index as usize;
        let size = offer.files.get(index).ok_or_else(bad)?.size;
        if bytes > size || offsets[index].replace(bytes).is_some() {
            return Err(bad());
        }
    }
    Ok(offsets.into_iter().map(|o| o.unwrap_or(0)).collect())
}

/// Receive an offer into `out_dir` (receiver side).
///
/// `decide` is shown the offer, and how many of its bytes appear to be here from an earlier
/// attempt, and returns whether to accept it.
/// `on_progress` is called after each chunk with the cumulative bytes held across all files.
pub async fn receive_files<S, R, F>(
    send: &mut S,
    recv: &mut R,
    out_dir: &Path,
    decide: F,
    on_progress: impl FnMut(u64),
) -> CoreResult<ReceiveResult>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
    F: FnOnce(&Offer, u64) -> bool,
{
    write_message(
        send,
        &ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        },
    )
    .await?;

    let offer = read_offer(recv).await?;
    staging::expire(out_dir);

    if !decide(&offer, staging::apparently_present(out_dir, &offer)) {
        write_message(
            send,
            &ControlMessage::Reject {
                reason: "declined by receiver".to_string(),
            },
        )
        .await?;
        return Ok(ReceiveResult::Rejected);
    }

    let (staging, offsets) = match open_staging(out_dir, &offer).await {
        Ok(opened) => opened,
        Err(e) => {
            // Tell the sender before accepting any bytes.
            let reason = "the receiver cannot store the files".to_string();
            let _ = write_message(send, &ControlMessage::Reject { reason }).await;
            return Err(e);
        }
    };
    receive_into(send, recv, out_dir, staging, offsets, offer, on_progress).await
}

/// Check the destination, then lock and lay out the staging directory.
async fn open_staging(out_dir: &Path, offer: &Offer) -> CoreResult<(Staging, Vec<u64>)> {
    // Never clobber or merge.
    if let Some(taken) = existing_destination(out_dir, offer) {
        return Err(CoreError::DestinationExists(taken));
    }
    let staging = Staging::open(out_dir, offer)?;
    match staging.lay_out(offer).await {
        Ok(offsets) => Ok((staging, offsets)),
        Err(e) => {
            // A name collision can never succeed on this filesystem, so nothing is worth keeping.
            if matches!(e, CoreError::Protocol(_)) {
                staging.discard();
            }
            Err(e)
        }
    }
}

/// Read the manifest, refusing implausible sizes and any path that is unsafe or repeated.
async fn read_offer<R: AsyncRead + Unpin>(recv: &mut R) -> CoreResult<Offer> {
    let (files, dirs) = match read_message(recv).await? {
        ControlMessage::Offer { files, dirs } => (files as usize, dirs as usize),
        ControlMessage::Error { message } => return Err(CoreError::PeerReported(message)),
        other => {
            return Err(CoreError::Protocol(format!(
                "expected Offer, got {other:?}"
            )))
        }
    };
    if files.saturating_add(dirs) > MAX_ENTRIES {
        return Err(CoreError::Protocol(
            "offer has too many entries".to_string(),
        ));
    }

    let mut offer = Offer::default();
    let mut seen = HashSet::new();
    let mut path_bytes = 0usize;
    let mut total = 0u64;
    for index in 0..dirs + files {
        let path = match read_message(recv).await? {
            ControlMessage::Dir { path } if index < dirs => {
                offer.dirs.push(path.clone());
                path
            }
            ControlMessage::File { entry } if index >= dirs => {
                total = total
                    .checked_add(entry.size)
                    .ok_or_else(|| CoreError::Protocol("offer size overflows".to_string()))?;
                let path = entry.name.clone();
                offer.files.push(entry);
                path
            }
            other => {
                return Err(CoreError::Protocol(format!(
                    "unexpected message in the offer: {other:?}"
                )))
            }
        };
        path_bytes += path.len();
        if path_bytes > MAX_PATH_BYTES || !validate_path(&path) || !seen.insert(path) {
            return Err(CoreError::Protocol(
                "offer contains an unsafe or repeated path".to_string(),
            ));
        }
    }
    Ok(offer)
}

/// The first top-level name of `offer` already taken in `out_dir` (dangling symlinks count).
fn existing_destination(out_dir: &Path, offer: &Offer) -> Option<PathBuf> {
    offer
        .top_level()
        .into_iter()
        .map(|name| out_dir.join(name))
        .find(|path| path.symlink_metadata().is_ok())
}

/// Accept the offer, stream what is missing into `staging`, and move it all into `out_dir` if
/// every file verifies. On any failure the staged data stays for a later attempt.
async fn receive_into<S, R>(
    send: &mut S,
    recv: &mut R,
    out_dir: &Path,
    staging: Staging,
    offsets: Vec<u64>,
    offer: Offer,
    mut on_progress: impl FnMut(u64),
) -> CoreResult<ReceiveResult>
where
    S: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    // Bounded by MAX_ENTRIES, so the casts cannot truncate.
    let partial = offsets.iter().filter(|o| **o > 0).count() as u32;
    write_message(send, &ControlMessage::Accept { partial }).await?;
    for (index, &bytes) in offsets.iter().enumerate().filter(|(_, o)| **o > 0) {
        let index = index as u32;
        write_message(send, &ControlMessage::Have { index, bytes }).await?;
    }

    let mut done: u64 = offsets.iter().sum();
    on_progress(done);
    let mut mismatches = Vec::new();
    for (entry, &offset) in offer.files.iter().zip(&offsets) {
        // A complete, non-empty file was already verified while laying out the staging directory.
        if offset == entry.size && offset > 0 {
            continue;
        }
        let verified = append_to_file(
            recv,
            &staging.path(&entry.name),
            offset,
            entry.size,
            &entry.hash,
            |n| on_progress(done + n),
        )
        .await?;
        done += entry.size - offset;
        // Keep draining after a mismatch so the sender gets to read our verdict.
        if !verified {
            mismatches.push(entry.name.clone());
        }
    }

    if let Some(name) = mismatches.first().cloned() {
        for name in mismatches {
            tokio::fs::remove_file(staging.path(&name)).await?;
        }
        write_message(
            send,
            &ControlMessage::Error {
                message: "hash mismatch".to_string(),
            },
        )
        .await?;
        return Ok(ReceiveResult::HashMismatch { offer, name });
    }

    // Checked again: something may have appeared while the bytes were in flight.
    if let Some(taken) = existing_destination(out_dir, &offer) {
        let message = "destination already exists".to_string();
        let _ = write_message(send, &ControlMessage::Error { message }).await;
        return Err(CoreError::DestinationExists(taken));
    }
    let paths = staging.publish(out_dir, &offer.top_level())?;
    write_message(send, &ControlMessage::Complete)
        .await
        .map_err(|e| match e {
            CoreError::Io(e) => CoreError::NotConfirmed(e),
            e => e,
        })?;
    Ok(ReceiveResult::Completed { offer, paths })
}

fn collision() -> CoreError {
    CoreError::Protocol("offered names collide on this filesystem".to_string())
}

/// Continue the file at `path`, which holds `offset` bytes, up to `size`; returns whether the
/// whole file matches `expected`. `on_progress` gets the bytes received by this call.
async fn append_to_file<R>(
    recv: &mut R,
    path: &Path,
    offset: u64,
    size: u64,
    expected: &[u8; 32],
    mut on_progress: impl FnMut(u64),
) -> CoreResult<bool>
where
    R: AsyncRead + Unpin,
{
    let mut file = tokio::fs::File::options()
        .read(true)
        .write(true)
        .open(path)
        .await?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; CHUNK];

    let mut held = offset;
    while held > 0 {
        let want = held.min(buf.len() as u64) as usize;
        file.read_exact(&mut buf[..want]).await?;
        hasher.update(&buf[..want]);
        held -= want as u64;
    }
    file.seek(io::SeekFrom::Start(offset)).await?;

    let mut remaining = size - offset;
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let failure = match recv.read(&mut buf[..want]).await {
            Ok(0) => CoreError::Protocol(format!(
                "connection closed with {remaining} bytes of a file still missing"
            )),
            Ok(n) => {
                hasher.update(&buf[..n]);
                file.write_all(&buf[..n]).await?;
                remaining -= n as u64;
                on_progress(size - offset - remaining);
                continue;
            }
            Err(e) => e.into(),
        };
        // What did arrive is what the next attempt resumes from.
        file.flush().await?;
        return Err(failure);
    }
    file.flush().await?;
    Ok(hasher.finalize().as_bytes() == expected)
}

/// Read `file` fully to compute its BLAKE3 hash and byte length (the offer's contract).
async fn hash_and_size<F: AsyncRead + Unpin>(file: &mut F) -> CoreResult<(u64, [u8; 32])> {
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
    Ok((size, *hasher.finalize().as_bytes()))
}

/// Write a length-prefixed control message.
async fn write_message<W: AsyncWrite + Unpin>(
    w: &mut W,
    message: &ControlMessage,
) -> CoreResult<()> {
    let bytes = encode(message).map_err(|e| CoreError::Protocol(format!("encode: {e}")))?;
    let len = u32::try_from(bytes.len())
        .map_err(|_| CoreError::Protocol("control message too large to frame".to_string()))?;
    w.write_all(&len.to_le_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// User-facing copy for a protocol mismatch, worded by which side is older.
fn incompatible_version_message(peer: u16) -> String {
    if peer < PROTOCOL_VERSION {
        format!("the other side runs an older keyp (protocol {peer}); both sides need keyp 0.4 or newer")
    } else {
        format!("the other side runs a newer keyp (protocol {peer}); update this side to keyp 0.4 or newer")
    }
}

/// What the sender tells a peer whose protocol version it cannot speak.
fn incompatible_peer_message(peer: u16) -> String {
    format!(
        "incompatible keyp versions (protocol {peer} vs {PROTOCOL_VERSION}); \
         both sides need keyp 0.4 or newer"
    )
}

/// Read a length-prefixed control message, refusing an implausibly large length before allocating.
async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> CoreResult<ControlMessage> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_CONTROL_MESSAGE {
        return Err(CoreError::Protocol(format!(
            "control message too large: {len} bytes (max {MAX_CONTROL_MESSAGE})"
        )));
    }
    let mut bytes = vec![0u8; len];
    r.read_exact(&mut bytes).await?;
    decode(&bytes).map_err(|e| CoreError::Protocol(format!("decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incompatible_version_uses_old_peer_copy() {
        let msg = CoreError::IncompatibleVersion(2).to_string();
        assert!(msg.contains("both sides need keyp 0.4 or newer"), "{msg}");
        assert!(msg.contains("protocol 2"), "{msg}");
    }

    #[test]
    fn incompatible_version_names_the_newer_side() {
        let newer = CoreError::IncompatibleVersion(PROTOCOL_VERSION + 1).to_string();
        assert!(newer.contains("newer keyp"), "{newer}");
        assert!(newer.contains("update this side"), "{newer}");
        let older = CoreError::IncompatibleVersion(PROTOCOL_VERSION - 1).to_string();
        assert!(older.contains("older keyp"), "{older}");
    }

    #[test]
    fn incompatible_peer_message_is_neutral() {
        let msg = incompatible_peer_message(2);
        assert_eq!(
            msg,
            format!(
                "incompatible keyp versions (protocol 2 vs {PROTOCOL_VERSION}); \
                 both sides need keyp 0.4 or newer"
            )
        );
        assert!(!msg.contains("older"));
    }

    async fn send_path<S, R>(
        send: &mut S,
        recv: &mut R,
        path: &Path,
        on_progress: impl FnMut(u64),
    ) -> CoreResult<SendOutcome>
    where
        S: AsyncWrite + Unpin,
        R: AsyncRead + Unpin,
    {
        let source = prepare(&[path.to_path_buf()]).await?;
        send_files(send, recv, &source, on_progress).await
    }

    #[tokio::test]
    async fn read_message_rejects_an_oversized_length_prefix() {
        // A peer-supplied length far beyond any real control message must be refused before
        // allocating (B9). Feed a 4-byte LE length of 0xFFFF_FFFF and nothing else.
        let framed = u32::MAX.to_le_bytes();
        let mut cursor = &framed[..];
        let err = read_message(&mut cursor).await.unwrap_err().to_string();
        assert!(err.contains("too large"), "got: {err}");
    }

    #[tokio::test]
    async fn refuses_to_overwrite_an_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("dup.bin");
        std::fs::write(&src, b"new contents").unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("dup.bin"), b"PRECIOUS EXISTING").unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(a);
        let (mut b_rd, mut b_wr) = tokio::io::split(b);
        let sender =
            tokio::spawn(async move { send_path(&mut a_wr, &mut a_rd, &src, |_| {}).await });
        let recv = receive_files(&mut b_wr, &mut b_rd, &out, |_, _| true, |_| {}).await;
        let _ = sender.await.unwrap();

        assert!(recv.is_err(), "receiver must refuse to overwrite");
        assert_eq!(
            std::fs::read(out.join("dup.bin")).unwrap(),
            b"PRECIOUS EXISTING" as &[u8],
            "the existing file must be untouched"
        );
    }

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
            send_path(&mut a_wr, &mut a_rd, &src, |_| {}).await.unwrap();
        });
        let result = receive_files(&mut b_wr, &mut b_rd, &out, |_, _| true, |_| {})
            .await
            .unwrap();
        sender.await.unwrap();

        match result {
            ReceiveResult::Completed { offer, paths } => {
                assert_eq!(offer.files[0].name, "hello.txt");
                assert_eq!(offer.total_size(), contents.len() as u64);
                assert_eq!(std::fs::read(&paths[0]).unwrap(), contents);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn transfers_an_empty_file() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("empty.bin");
        std::fs::write(&src, b"").unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(a);
        let (mut b_rd, mut b_wr) = tokio::io::split(b);
        let sender =
            tokio::spawn(
                async move { send_path(&mut a_wr, &mut a_rd, &src, |_| {}).await.unwrap() },
            );
        let result = receive_files(&mut b_wr, &mut b_rd, &out, |_, _| true, |_| {})
            .await
            .unwrap();
        assert_eq!(sender.await.unwrap(), SendOutcome::Completed);
        match result {
            ReceiveResult::Completed { paths, .. } => {
                assert_eq!(std::fs::read(&paths[0]).unwrap(), b"" as &[u8]);
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn send_bails_if_the_source_shrinks_after_hashing() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("shrinker.bin");
        std::fs::write(&src, vec![7u8; 200_000]).unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();

        let (a, b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(a);
        let (mut b_rd, mut b_wr) = tokio::io::split(b);
        let src2 = src.clone();
        let trunc = src.clone();
        let sender = tokio::spawn(async move {
            // Truncate the source after the first chunk is sent, so the stream pass hits EOF early.
            send_path(&mut a_wr, &mut a_rd, &src2, move |_| {
                let _ = std::fs::write(&trunc, b"");
            })
            .await
        });
        let recv = receive_files(&mut b_wr, &mut b_rd, &out, |_, _| true, |_| {}).await;
        let send = sender.await.unwrap();
        assert!(send.is_err(), "sender must bail when the source shrinks");
        assert!(recv.is_err(), "receiver must not hang; it errors out");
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
            tokio::spawn(async move { send_path(&mut a_wr, &mut a_rd, &src, |_| {}).await });
        let result = receive_files(&mut b_wr, &mut b_rd, &out, |_, _| false, |_| {})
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
            send_path(&mut s_send, &mut s_recv, &send_src, move |n| {
                sent_cb.lock().unwrap().push(n)
            })
            .await
            .unwrap();
        });
        let receiver = tokio::spawn(async move {
            let res = receive_files(
                &mut r_send,
                &mut r_recv,
                &out,
                |_, _| true,
                move |n| recvd_cb.lock().unwrap().push(n),
            )
            .await
            .unwrap();
            matches!(res, ReceiveResult::Completed { .. })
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
