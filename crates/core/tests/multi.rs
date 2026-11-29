//! Multi-file and directory transfers over in-memory pipes.

use std::path::{Path, PathBuf};

use keyp_core::{prepare, receive_files, send_files, CoreError, ReceiveResult, SendOutcome};
use keyp_wire::{encode, ControlMessage, FileEntry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

async fn transfer(
    sources: Vec<PathBuf>,
    out: &Path,
) -> (
    Result<SendOutcome, CoreError>,
    Result<ReceiveResult, CoreError>,
) {
    let source = prepare(&sources).await.unwrap();
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let sender =
        tokio::spawn(async move { send_files(&mut a_wr, &mut a_rd, &source, |_| {}).await });
    let received = receive_files(&mut b_wr, &mut b_rd, out, |_, _| true, |_| {}).await;
    (sender.await.unwrap(), received)
}

#[tokio::test]
async fn a_directory_arrives_with_its_structure() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("photos");
    write(&src.join("a.txt"), b"alpha");
    write(&src.join("nested/deep/b.bin"), &vec![9u8; 200_000]);
    write(&src.join("nested/empty.txt"), b"");
    std::fs::create_dir(src.join("hollow")).unwrap();
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();

    let (sent, received) = transfer(vec![src], &out).await;

    assert_eq!(sent.unwrap(), SendOutcome::Completed);
    assert!(matches!(received.unwrap(), ReceiveResult::Completed { .. }));
    let got = out.join("photos");
    assert_eq!(std::fs::read(got.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(
        std::fs::read(got.join("nested/deep/b.bin")).unwrap(),
        vec![9u8; 200_000]
    );
    assert_eq!(std::fs::read(got.join("nested/empty.txt")).unwrap(), b"");
    assert!(got.join("hollow").is_dir());
    assert_eq!(
        std::fs::read_dir(&out).unwrap().count(),
        1,
        "no staging left"
    );
}

#[tokio::test]
async fn several_paths_arrive_side_by_side() {
    let tmp = tempfile::tempdir().unwrap();
    write(&tmp.path().join("one.txt"), b"1");
    write(&tmp.path().join("dir/two.txt"), b"22");
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();

    let (_, received) = transfer(
        vec![tmp.path().join("one.txt"), tmp.path().join("dir")],
        &out,
    )
    .await;

    match received.unwrap() {
        ReceiveResult::Completed { offer, paths } => {
            assert_eq!(offer.files.len(), 2);
            assert_eq!(offer.total_size(), 3);
            assert_eq!(paths, vec![out.join("dir"), out.join("one.txt")]);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(std::fs::read(out.join("dir/two.txt")).unwrap(), b"22");
}

/// A manifest far larger than one control message must still get through.
#[tokio::test]
async fn thousands_of_files_fit() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("many");
    for i in 0..3000 {
        write(&src.join(format!("file-number-{i:05}.txt")), b"x");
    }
    let out = tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();

    let (_, received) = transfer(vec![src], &out).await;

    assert!(matches!(received.unwrap(), ReceiveResult::Completed { .. }));
    assert_eq!(std::fs::read_dir(out.join("many")).unwrap().count(), 3000);
}

#[tokio::test]
async fn two_sources_with_the_same_name_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    write(&tmp.path().join("a/x.txt"), b"a");
    write(&tmp.path().join("b/x.txt"), b"b");

    let err = prepare(&[tmp.path().join("a/x.txt"), tmp.path().join("b/x.txt")])
        .await
        .unwrap_err();

    assert!(err.to_string().contains("x.txt"), "got: {err}");
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_inside_a_directory_are_skipped_and_reported() {
    let tmp = tempfile::tempdir().unwrap();
    write(&tmp.path().join("secret"), b"not yours");
    let src = tmp.path().join("dir");
    write(&src.join("real.txt"), b"r");
    std::os::unix::fs::symlink(tmp.path().join("secret"), src.join("link")).unwrap();

    let source = prepare(std::slice::from_ref(&src)).await.unwrap();

    assert_eq!(source.offer().files.len(), 1);
    assert_eq!(source.skipped(), [src.join("link")]);
}

#[tokio::test]
async fn an_existing_destination_directory_is_not_merged_into() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("dir");
    write(&src.join("new.txt"), b"new");
    let out = tmp.path().join("out");
    write(&out.join("dir/old.txt"), b"old");

    let (sent, received) = transfer(vec![src], &out).await;

    assert!(matches!(received, Err(CoreError::DestinationExists(_))));
    assert_eq!(sent.unwrap(), SendOutcome::Declined);
    assert!(!out.join("dir/new.txt").exists());
}

/// Play a hand-written sender: send the manifest, then `body` if the receiver accepts.
async fn hostile(
    messages: Vec<ControlMessage>,
    body: &'static [u8],
    out: &Path,
) -> Result<ReceiveResult, CoreError> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let sender = tokio::spawn(async move {
        let mut sink = [0u8; 256];
        let _ = a_rd.read(&mut sink).await;
        for message in messages {
            let bytes = encode(&message).unwrap();
            let _ = a_wr.write_all(&(bytes.len() as u32).to_le_bytes()).await;
            let _ = a_wr.write_all(&bytes).await;
        }
        let _ = a_wr.write_all(body).await;
        while matches!(a_rd.read(&mut sink).await, Ok(n) if n > 0) {}
    });
    let result = receive_files(&mut b_wr, &mut b_rd, out, |_, _| true, |_| {}).await;
    drop((b_rd, b_wr));
    sender.abort();
    result
}

fn file(name: &str, content: &[u8]) -> ControlMessage {
    ControlMessage::File {
        entry: FileEntry {
            name: name.to_string(),
            size: content.len() as u64,
            hash: *blake3::hash(content).as_bytes(),
        },
    }
}

#[tokio::test]
async fn unsafe_paths_reject_the_whole_offer() {
    for bad in [
        "../escape",
        "/abs",
        "a/../../b",
        "a//b",
        "a/./b",
        "",
        "a\\b",
        "a\nb",
        "invoice\u{202E}fdp.docm",
        "dir\u{202E}x/a.txt",
        "a\u{200B}b.txt",
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("out");
        std::fs::create_dir(&out).unwrap();
        for entry in [
            file(bad, b"x"),
            ControlMessage::Dir {
                path: bad.to_string(),
            },
        ] {
            let (files, dirs) = match entry {
                ControlMessage::File { .. } => (1, 0),
                _ => (0, 1),
            };
            let result = hostile(
                vec![ControlMessage::Offer { files, dirs }, entry],
                b"x",
                &out,
            )
            .await;
            assert!(
                matches!(result, Err(CoreError::Protocol(_))),
                "{bad:?} gave {result:?}"
            );
        }
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }
}

#[tokio::test]
async fn an_implausible_entry_count_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let offer = ControlMessage::Offer {
        files: u32::MAX,
        dirs: 0,
    };

    let result = hostile(vec![offer], b"", tmp.path()).await;

    assert!(matches!(result, Err(CoreError::Protocol(m)) if m.contains("too many")));
}

#[tokio::test]
async fn one_bad_hash_keeps_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let offer = ControlMessage::Offer { files: 2, dirs: 0 };

    // The second file's body does not match its announced hash.
    let result = hostile(
        vec![offer, file("d/good", b"good"), file("d/bad", b"want")],
        b"goodgot!",
        tmp.path(),
    )
    .await;

    match result.unwrap() {
        ReceiveResult::HashMismatch { name, .. } => assert_eq!(name, "d/bad"),
        other => panic!("expected HashMismatch, got {other:?}"),
    }
    assert!(!tmp.path().join("d").exists());
}

#[tokio::test]
async fn a_connection_lost_midway_leaves_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let offer = ControlMessage::Offer { files: 2, dirs: 0 };
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (mut a_rd, mut a_wr) = tokio::io::split(a);
    let (mut b_rd, mut b_wr) = tokio::io::split(b);
    let sender = tokio::spawn(async move {
        let mut sink = [0u8; 256];
        let _ = a_rd.read(&mut sink).await;
        for message in [offer, file("first", b"11"), file("second", b"22")] {
            let bytes = encode(&message).unwrap();
            a_wr.write_all(&(bytes.len() as u32).to_le_bytes())
                .await
                .unwrap();
            a_wr.write_all(&bytes).await.unwrap();
        }
        a_wr.write_all(b"11").await.unwrap();
        a_wr.shutdown().await.unwrap();
    });

    let result = receive_files(&mut b_wr, &mut b_rd, tmp.path(), |_, _| true, |_| {}).await;

    sender.await.unwrap();
    assert!(result.is_err(), "got {result:?}");
    assert!(!tmp.path().join("first").exists());
    assert!(!tmp.path().join("second").exists());
}

/// On a case-insensitive filesystem `D/` and `d/` merge; that must fail cleanly rather than move
/// half of the result into place.
#[tokio::test]
async fn names_differing_only_in_case_never_leave_a_partial_result() {
    let tmp = tempfile::tempdir().unwrap();
    let offer = ControlMessage::Offer { files: 2, dirs: 0 };

    let result = hostile(
        vec![offer, file("D/a", b"a"), file("d/b", b"b")],
        b"ab",
        tmp.path(),
    )
    .await;

    let kept = std::fs::read_dir(tmp.path()).unwrap().count();
    match result {
        Ok(ReceiveResult::Completed { .. }) => assert_eq!(kept, 2),
        Err(CoreError::Protocol(m)) => {
            assert!(m.contains("collide"), "got: {m}");
            assert_eq!(kept, 0);
        }
        other => panic!("unexpected {other:?}"),
    }
}
