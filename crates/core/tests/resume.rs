//! Resuming interrupted transfers, and expiry of what they leave behind.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use keyp_core::{
    prepare, receive_files, send_files, staging_dir, CoreError, Offer, ReceiveResult, SendOutcome,
};
use keyp_wire::{decode, encode, ControlMessage, PROTOCOL_VERSION};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const BIG: usize = 300_000;

struct Fixture {
    // Removes the directory when dropped; only the Unix tests also read it.
    #[cfg_attr(not(unix), allow(dead_code))]
    tmp: tempfile::TempDir,
    src: PathBuf,
    out: PathBuf,
}

/// `dir/a.bin` (small) and `dir/b.bin` (spans several chunks), sent in that order.
fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("dir");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("a.bin"), b"first file").unwrap();
    std::fs::write(src.join("b.bin"), big()).unwrap();
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    Fixture { tmp, src, out }
}

fn big() -> Vec<u8> {
    (0..BIG).map(|i| (i % 251) as u8).collect()
}

async fn offer_of(path: &Path) -> Offer {
    prepare(&[path.to_path_buf()])
        .await
        .unwrap()
        .offer()
        .clone()
}

struct Run {
    sent: Result<SendOutcome, CoreError>,
    received: Result<ReceiveResult, CoreError>,
    /// What the sender's progress callback reported first: the bytes it did not need to send.
    resumed_from: Option<u64>,
    apparently_present: Option<u64>,
}

async fn run(src: &Path, out: &Path, accept: bool) -> Run {
    let source = prepare(&[src.to_path_buf()]).await.unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let first = Arc::new(Mutex::new(None));
    let seen = first.clone();
    let sender = tokio::spawn(async move {
        send_files(&mut a_wr, &mut a_rd, &source, move |n| {
            seen.lock().unwrap().get_or_insert(n);
        })
        .await
    });
    let mut apparently_present = None;
    let received = receive_files(
        &mut b_wr,
        &mut b_rd,
        out,
        |_, present| {
            apparently_present = Some(present);
            accept
        },
        |_| {},
    )
    .await;
    drop((b_rd, b_wr));
    let sent = sender.await.unwrap();
    let resumed_from = *first.lock().unwrap();
    Run {
        sent,
        received,
        resumed_from,
        apparently_present,
    }
}

/// Put partial data where an interrupted attempt would have left it.
async fn plant(f: &Fixture, files: &[(&str, &[u8])]) -> PathBuf {
    let staging = staging_dir(&f.out, &offer_of(&f.src).await);
    std::fs::create_dir_all(staging.join("data/dir")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(staging.join("lock"), b"").unwrap();
    for (name, bytes) in files {
        std::fs::write(staging.join("data").join(name), bytes).unwrap();
    }
    staging
}

fn assert_delivered(f: &Fixture) {
    assert_eq!(
        std::fs::read(f.out.join("dir/a.bin")).unwrap(),
        b"first file"
    );
    assert_eq!(std::fs::read(f.out.join("dir/b.bin")).unwrap(), big());
    assert_eq!(
        std::fs::read_dir(&f.out).unwrap().count(),
        1,
        "no staging left"
    );
}

/// Cut the connection after `limit` bytes have flowed towards the receiver.
async fn interrupted(f: &Fixture, limit: u64) {
    let source = prepare(std::slice::from_ref(&f.src)).await.unwrap();
    let (a, relay_a) = tokio::io::duplex(1024);
    let (relay_b, b) = tokio::io::duplex(1024);
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let (from_a, mut to_a) = tokio::io::split(relay_a);
    let (mut from_b, mut to_b) = tokio::io::split(relay_b);
    let sender =
        tokio::spawn(async move { send_files(&mut a_wr, &mut a_rd, &source, |_| {}).await });
    let forward = tokio::spawn(async move {
        tokio::io::copy(&mut from_a.take(limit), &mut to_b)
            .await
            .unwrap();
        to_b.shutdown().await.unwrap();
    });
    let back = tokio::spawn(async move { tokio::io::copy(&mut from_b, &mut to_a).await });
    let received = receive_files(&mut b_wr, &mut b_rd, &f.out, |_, _| true, |_| {}).await;
    assert!(received.is_err(), "got {received:?}");
    forward.await.unwrap();
    sender.abort();
    back.abort();
}

#[tokio::test]
async fn a_rerun_fetches_only_what_is_missing() {
    let f = fixture();
    interrupted(&f, 150_000).await;
    assert!(!f.out.join("dir").exists(), "nothing under final names");

    let second = run(&f.src, &f.out, true).await;

    assert_eq!(second.sent.unwrap(), SendOutcome::Completed);
    assert!(matches!(
        second.received,
        Ok(ReceiveResult::Completed { .. })
    ));
    let resumed = second.resumed_from.unwrap();
    assert!(
        (100_000..150_000).contains(&resumed),
        "resumed from {resumed}"
    );
    assert_eq!(second.apparently_present, Some(resumed));
    assert_delivered(&f);
}

#[tokio::test]
async fn the_staging_name_depends_on_content_not_argument_order() {
    let tmp = tempfile::tempdir().unwrap();
    let (x, y) = (tmp.path().join("x"), tmp.path().join("y"));
    std::fs::write(&x, b"1").unwrap();
    std::fs::write(&y, b"2").unwrap();
    let one = prepare(&[x.clone(), y.clone()]).await.unwrap();
    let two = prepare(&[y.clone(), x.clone()]).await.unwrap();
    let out = Path::new("out");

    assert_eq!(staging_dir(out, one.offer()), staging_dir(out, two.offer()));
    std::fs::write(&y, b"3").unwrap();
    let changed = prepare(&[x, y]).await.unwrap();
    assert_ne!(
        staging_dir(out, one.offer()),
        staging_dir(out, changed.offer())
    );
}

#[tokio::test]
async fn a_corrupt_prefix_fails_that_file_only_and_the_next_run_repairs_it() {
    let f = fixture();
    plant(
        &f,
        &[("dir/a.bin", b"first file"), ("dir/b.bin", &[0u8; 1000])],
    )
    .await;

    let bad = run(&f.src, &f.out, true).await;

    match bad.received.unwrap() {
        ReceiveResult::HashMismatch { name, .. } => assert_eq!(name, "dir/b.bin"),
        other => panic!("expected HashMismatch, got {other:?}"),
    }
    assert!(!f.out.join("dir").exists());
    let good = run(&f.src, &f.out, true).await;
    assert_eq!(good.resumed_from, Some(10), "the good file was kept");
    assert_delivered(&f);
}

#[tokio::test]
async fn staged_files_that_are_too_long_or_wrong_are_fetched_again() {
    let f = fixture();
    plant(
        &f,
        &[
            ("dir/a.bin", b"FIRST FILE"),
            ("dir/b.bin", &vec![1u8; BIG + 5]),
        ],
    )
    .await;

    let r = run(&f.src, &f.out, true).await;

    assert!(matches!(r.received, Ok(ReceiveResult::Completed { .. })));
    assert_eq!(r.resumed_from, Some(0));
    assert_delivered(&f);
}

#[tokio::test]
async fn an_unlisted_file_in_staging_is_refused() {
    let f = fixture();
    plant(&f, &[("dir/extra", b"planted")]).await;

    let r = run(&f.src, &f.out, true).await;

    assert!(matches!(r.received, Err(CoreError::UnsafeStaging(_))));
    assert_eq!(r.sent.unwrap(), SendOutcome::Declined);
    assert!(!f.out.join("dir").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn links_in_staging_are_refused_and_their_targets_untouched() {
    for kind in ["symlink", "hard link", "symlinked data", "symlinked root"] {
        let f = fixture();
        let outside = f.tmp.path().join("outside");
        std::fs::write(&outside, b"keep me").unwrap();
        let elsewhere = f.tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let staging = plant(&f, &[]).await;
        match kind {
            "symlink" => {
                std::os::unix::fs::symlink(&outside, staging.join("data/dir/b.bin")).unwrap()
            }
            "hard link" => std::fs::hard_link(&outside, staging.join("data/dir/b.bin")).unwrap(),
            "symlinked data" => {
                std::fs::remove_dir_all(staging.join("data")).unwrap();
                std::os::unix::fs::symlink(&elsewhere, staging.join("data")).unwrap();
            }
            _ => {
                std::fs::remove_dir_all(&staging).unwrap();
                std::os::unix::fs::symlink(&elsewhere, &staging).unwrap();
            }
        }

        let r = run(&f.src, &f.out, true).await;

        assert!(
            matches!(r.received, Err(CoreError::UnsafeStaging(_))),
            "{kind}: {:?}",
            r.received
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep me", "{kind}");
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0, "{kind}");
    }
}

#[tokio::test]
async fn a_second_receiver_of_the_same_offer_is_refused() {
    let f = fixture();
    let staging = plant(&f, &[]).await;
    let lock = std::fs::File::options()
        .write(true)
        .open(staging.join("lock"))
        .unwrap();
    lock.try_lock().unwrap();

    let r = run(&f.src, &f.out, true).await;

    assert!(
        matches!(r.received, Err(CoreError::Busy(_))),
        "{:?}",
        r.received
    );
    assert_eq!(r.sent.unwrap(), SendOutcome::Declined);
}

#[tokio::test]
async fn declining_keeps_partial_data_and_creates_none() {
    let f = fixture();
    let fresh = run(&f.src, &f.out, false).await;
    assert!(matches!(fresh.received, Ok(ReceiveResult::Rejected)));
    assert_eq!(std::fs::read_dir(&f.out).unwrap().count(), 0);

    let staging = plant(&f, &[("dir/a.bin", b"first file")]).await;
    let again = run(&f.src, &f.out, false).await;
    assert_eq!(again.apparently_present, Some(10));
    assert!(staging.join("data/dir/a.bin").exists());
}

/// Backdate everything under `path`.
#[cfg(unix)]
fn age(path: &Path, by: Duration) {
    if path.is_dir() {
        for entry in std::fs::read_dir(path).unwrap() {
            age(&entry.unwrap().path(), by);
        }
    }
    let file = std::fs::File::open(path).unwrap();
    file.set_modified(SystemTime::now() - by).unwrap();
}

#[cfg(unix)]
fn leftover(out: &Path, name: &str) -> PathBuf {
    let dir = out.join(name);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::write(dir.join("data/f"), b"x").unwrap();
    std::fs::write(dir.join("lock"), b"").unwrap();
    dir
}

#[cfg(unix)]
#[tokio::test]
async fn partial_data_expires_after_a_day() {
    let f = fixture();
    let day = Duration::from_secs(24 * 60 * 60);
    let hour = Duration::from_secs(60 * 60);
    let old = leftover(&f.out, &format!(".keyp-part-{}", "a".repeat(64)));
    let recent = leftover(&f.out, &format!(".keyp-part-{}", "b".repeat(64)));
    let busy = leftover(&f.out, &format!(".keyp-part-{}", "c".repeat(64)));
    let lookalike = leftover(&f.out, ".keyp-part-notes");
    for dir in [&old, &busy, &lookalike] {
        age(dir, day + hour);
    }
    age(&recent, day - hour);
    let lock = std::fs::File::options()
        .write(true)
        .open(busy.join("lock"))
        .unwrap();
    lock.try_lock().unwrap();

    run(&f.src, &f.out, false).await;

    assert!(!old.exists());
    assert!(recent.exists());
    assert!(busy.exists());
    assert!(lookalike.exists());
}

/// A receiver that asks for a nonsensical offset must not be served.
#[tokio::test]
async fn the_sender_refuses_bad_offsets() {
    let f = fixture();
    let have = |index, bytes| ControlMessage::Have { index, bytes };
    for bad in [
        vec![have(2, 1)],
        vec![have(0, 11)],
        vec![have(0, 1), have(0, 1)],
    ] {
        let source = prepare(std::slice::from_ref(&f.src)).await.unwrap();
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (mut a_rd, mut a_wr) = tokio::io::split(a);
        let (mut b_rd, mut b_wr) = tokio::io::split(b);
        let sender =
            tokio::spawn(async move { send_files(&mut a_wr, &mut a_rd, &source, |_| {}).await });
        let mut messages = vec![ControlMessage::Hello {
            protocol_version: PROTOCOL_VERSION,
        }];
        messages.push(ControlMessage::Accept {
            partial: bad.len() as u32,
        });
        messages.extend(bad.clone());
        for message in messages {
            let bytes = encode(&message).unwrap();
            let _ = b_wr.write_all(&(bytes.len() as u32).to_le_bytes()).await;
            let _ = b_wr.write_all(&bytes).await;
        }
        // Drain whatever the sender says, so it is never blocked on us.
        let mut len = [0u8; 4];
        while b_rd.read_exact(&mut len).await.is_ok() {
            let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
            if b_rd.read_exact(&mut body).await.is_err() || decode(&body).is_err() {
                break;
            }
        }

        let result = sender.await.unwrap();

        assert!(
            matches!(&result, Err(CoreError::Protocol(m)) if m.contains("offset")),
            "{bad:?}: {result:?}"
        );
    }
}

/// Someone else could have prepared a directory they can still write into.
#[cfg(unix)]
#[tokio::test]
async fn a_staging_directory_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let staging = plant(&f, &[]).await;
    std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o777)).unwrap();

    let r = run(&f.src, &f.out, true).await;

    assert!(matches!(r.received, Err(CoreError::UnsafeStaging(_))));
    assert!(!f.out.join("dir").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn a_new_staging_directory_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    interrupted(&f, 150_000).await;

    let staging = staging_dir(&f.out, &offer_of(&f.src).await);
    let mode = std::fs::metadata(staging).unwrap().permissions().mode();

    assert_eq!(mode & 0o077, 0, "mode {mode:o}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_storage_error_keeps_the_partial_data() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let staging = plant(&f, &[("dir/a.bin", b"first"), ("dir/b.bin", b"x")]).await;
    let locked = staging.join("data/dir/a.bin");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).unwrap();
    if std::fs::File::options().append(true).open(&locked).is_ok() {
        return; // root ignores permissions
    }

    let r = run(&f.src, &f.out, true).await;

    assert!(
        matches!(r.received, Err(CoreError::Io(_))),
        "{:?}",
        r.received
    );
    assert!(staging.join("data/dir/b.bin").exists());
}

#[tokio::test]
async fn an_attempt_restarts_the_day() {
    let f = fixture();
    let staging = plant(&f, &[("dir/b.bin", &[0u8; 1000])]).await;
    let lock = std::fs::File::options()
        .write(true)
        .open(staging.join("lock"))
        .unwrap();
    let long_ago = SystemTime::now() - Duration::from_secs(23 * 60 * 60);
    lock.set_modified(long_ago).unwrap();
    drop(lock);

    let r = run(&f.src, &f.out, true).await;

    assert!(matches!(r.received, Ok(ReceiveResult::HashMismatch { .. })));
    let touched = std::fs::metadata(staging.join("lock"))
        .unwrap()
        .modified()
        .unwrap();
    assert!(touched.elapsed().unwrap() < Duration::from_secs(60));
}

/// Our own staging names must never arrive as content: expiry would later delete it.
#[tokio::test]
async fn staging_names_are_neither_sent_nor_accepted() {
    let name = format!(".keyp-part-{}", "d".repeat(64));
    let f = fixture();
    std::fs::create_dir(f.src.join(&name)).unwrap();
    let source = prepare(std::slice::from_ref(&f.src)).await.unwrap();
    assert_eq!(source.skipped(), [f.src.join(&name)]);
    assert!(prepare(&[f.src.join(&name)]).await.is_err());

    for path in [name.clone(), format!("ok/{}", name.to_uppercase())] {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (_a_rd, mut a_wr) = tokio::io::split(a);
        let (mut b_rd, mut b_wr) = tokio::io::split(b);
        for message in [
            ControlMessage::Offer { files: 0, dirs: 1 },
            ControlMessage::Dir { path: path.clone() },
        ] {
            let bytes = encode(&message).unwrap();
            a_wr.write_all(&(bytes.len() as u32).to_le_bytes())
                .await
                .unwrap();
            a_wr.write_all(&bytes).await.unwrap();
        }

        let r = receive_files(&mut b_wr, &mut b_rd, &f.out, |_, _| false, |_| {}).await;

        assert!(matches!(r, Err(CoreError::Protocol(_))), "{path}: {r:?}");
    }
}
