//! What is being offered: collecting local sources (sender) and validating peer paths (receiver).

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use keyp_wire::FileEntry;

use crate::staging::PREFIX;
use crate::{CoreError, CoreResult};

/// Upper bound on files plus empty directories in one offer.
pub(crate) const MAX_ENTRIES: usize = 100_000;
/// Upper bound on the summed length of all paths, so a peer cannot size our memory use.
pub(crate) const MAX_PATH_BYTES: usize = 16 * 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;

/// Everything being offered in one transfer. Paths are relative, with `/` separators.
#[derive(Debug, Clone, Default)]
pub struct Offer {
    pub files: Vec<FileEntry>,
    /// Directories with nothing in them; all others are implied by the file paths.
    pub dirs: Vec<String>,
}

impl Offer {
    /// Sum of all file sizes. Saturates: the sizes are peer-supplied.
    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .fold(0, |sum, file| sum.saturating_add(file.size))
    }

    /// The distinct first path components: what will appear in the destination directory.
    pub fn top_level(&self) -> BTreeSet<&str> {
        self.files
            .iter()
            .map(|file| file.name.as_str())
            .chain(self.dirs.iter().map(String::as_str))
            .map(|path| path.split('/').next().unwrap_or(path))
            .collect()
    }
}

/// A hashed set of local files, ready to be sent.
#[derive(Debug)]
pub struct Source {
    pub(crate) offer: Offer,
    /// Local path of each entry in `offer.files`, in the same order.
    pub(crate) paths: Vec<PathBuf>,
    skipped: Vec<PathBuf>,
}

impl Source {
    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Local path of every file to be sent, in offer order.
    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// Symlinks and special files found inside directories, which are not sent.
    pub fn skipped(&self) -> &[PathBuf] {
        &self.skipped
    }
}

/// Files at least this large are hashed on all cores at once, one chunk of this size at a time.
const LARGE: usize = 16 * 1024 * 1024;

/// Walk and hash `paths` (files or directories). Done before any peer is involved, so a long
/// hashing pass does not eat into key lifetimes or connection timeouts.
pub async fn prepare(paths: &[PathBuf]) -> CoreResult<Source> {
    prepare_with_progress(paths, |_, _| {}).await
}

/// [`prepare`], reporting `(hashed_bytes, total_bytes)` as files finish hashing. The last call
/// is always `(total, total)`.
pub async fn prepare_with_progress(
    paths: &[PathBuf],
    on_progress: impl FnMut(u64, u64) + Send,
) -> CoreResult<Source> {
    hash(walk(paths).await?, on_progress).await
}

/// A walked source: everything but the hashes.
#[derive(Debug)]
struct Walk {
    /// Offer name, local path and size as seen while walking, in offer order.
    files: Vec<(String, PathBuf, u64)>,
    dirs: Vec<String>,
    skipped: Vec<PathBuf>,
}

async fn walk(paths: &[PathBuf]) -> CoreResult<Walk> {
    let paths = paths.to_vec();
    tokio::task::spawn_blocking(move || walk_blocking(&paths))
        .await
        .unwrap_or_else(|e| Err(stopped(e)))
}

/// A blocking job that did not finish: re-raise its panic, or report that it was stopped.
fn stopped(error: tokio::task::JoinError) -> CoreError {
    if error.is_panic() {
        std::panic::resume_unwind(error.into_panic());
    }
    CoreError::Source(format!("preparing the files stopped: {error}"))
}

fn walk_blocking(paths: &[PathBuf]) -> CoreResult<Walk> {
    let mut walk = Walk {
        files: Vec::new(),
        dirs: Vec::new(),
        skipped: Vec::new(),
    };
    let mut roots = BTreeSet::new();
    let mut path_bytes = 0usize;
    let mut pending = Vec::new();

    for path in paths {
        let name = root_name(path)?;
        if !roots.insert(name.clone()) {
            return Err(CoreError::Source(format!(
                "two sources are both named {name}"
            )));
        }
        // A symlink named explicitly is followed; ones found while walking are not.
        let metadata = std::fs::metadata(path).map_err(|e| unreadable(path, &e))?;
        pending.push((path.clone(), name, metadata));
    }
    pending.reverse();

    while let Some((path, name, metadata)) = pending.pop() {
        if metadata.is_dir() {
            let mut children = Vec::new();
            for entry in std::fs::read_dir(&path).map_err(|e| unreadable(&path, &e))? {
                let entry = entry.map_err(|e| unreadable(&path, &e))?;
                let child = entry.path();
                let metadata = entry.metadata().map_err(|e| unreadable(&child, &e))?;
                if !metadata.is_file() && !metadata.is_dir() {
                    walk.skipped.push(child);
                    continue;
                }
                let file_name = entry.file_name();
                let file_name = file_name.to_str().ok_or_else(|| not_utf8(&child))?;
                if is_staging_name(file_name) {
                    walk.skipped.push(child);
                    continue;
                }
                children.push((child, format!("{name}/{file_name}"), metadata));
            }
            if children.is_empty() {
                path_bytes += check_path(&name)?;
                walk.dirs.push(name);
            }
            // Reverse order on the stack so that entries come out sorted by name.
            children.sort_by(|a, b| b.1.cmp(&a.1));
            pending.extend(children);
        } else if metadata.is_file() {
            path_bytes += check_path(&name)?;
            walk.files.push((name, path, metadata.len()));
        } else {
            return Err(CoreError::Source(format!(
                "{} is neither a file nor a directory",
                path.display()
            )));
        }
        if walk.files.len() + walk.dirs.len() > MAX_ENTRIES || path_bytes > MAX_PATH_BYTES {
            return Err(CoreError::Source("too many files to send".to_string()));
        }
    }
    if roots.is_empty() {
        return Err(CoreError::Source("nothing to send".to_string()));
    }
    walk.skipped.sort();
    Ok(walk)
}

/// Hash every walked file off the async runtime: large files one at a time on all cores, small
/// ones side by side, one per core. Sizes are what was hashed, not what the walk saw.
async fn hash(walk: Walk, mut on_progress: impl FnMut(u64, u64) + Send) -> CoreResult<Source> {
    let total = walk
        .files
        .iter()
        .fold(0u64, |sum, (_, _, size)| sum.saturating_add(*size));
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut hashed: Vec<Option<(u64, [u8; 32])>> = vec![None; walk.files.len()];
    let mut jobs = tokio::task::JoinSet::new();
    // Jobs report hashed bytes here as they go, so a large file moves the progress too.
    let (bytes_tx, mut bytes_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
    let (mut next, mut busy, mut done) = (0, 0, 0u64);
    on_progress(0, total);

    loop {
        // A large file takes every slot, so it never shares the cores with other work.
        while let Some((_, path, size)) = walk.files.get(next) {
            let large = *size >= LARGE as u64;
            let weight = if large { cores } else { 1 };
            if busy > 0 && busy + weight > cores {
                break;
            }
            let (index, path, bytes_tx) = (next, path.clone(), bytes_tx.clone());
            // Once `prepare` is dropped the receiver is gone and the job stops.
            jobs.spawn_blocking(move || {
                let report = |n| bytes_tx.send(n).is_ok();
                (index, weight, hash_file(&path, large, report))
            });
            busy += weight;
            next += 1;
        }
        tokio::select! {
            Some(n) = bytes_rx.recv() => {
                done = done.saturating_add(n);
                if n > 0 && done < total {
                    on_progress(done, total);
                }
            }
            joined = jobs.join_next() => {
                let Some(joined) = joined else { break };
                let (index, weight, result) = joined.map_err(stopped)?;
                busy -= weight;
                hashed[index] = Some(result?);
            }
        }
    }
    on_progress(total, total);

    let mut files = Vec::with_capacity(walk.files.len());
    let mut paths = Vec::with_capacity(walk.files.len());
    for ((name, path, _), hashed) in walk.files.into_iter().zip(hashed) {
        let (size, hash) = hashed.expect("every walked file was hashed");
        files.push(FileEntry { name, size, hash });
        paths.push(path);
    }
    Ok(Source {
        offer: Offer {
            files,
            dirs: walk.dirs,
        },
        paths,
        skipped: walk.skipped,
    })
}

/// Paths whose hashing was cancelled, with the bytes hashed by then.
#[cfg(test)]
pub(crate) static STOPPED: std::sync::Mutex<Vec<(PathBuf, u64)>> =
    std::sync::Mutex::new(Vec::new());

/// The BLAKE3 hash and byte length of the file at `path` (the offer's contract), passing the
/// bytes hashed to `report`, which returns false once nobody is waiting for the result. Plain
/// reads, not mmap: a file truncated before or while it is read just hashes short and is offered
/// consistently; only a change after hashing is caught at transfer time (source changed / hash
/// mismatch). Nothing here can crash the process.
fn hash_file(
    path: &Path,
    large: bool,
    report: impl Fn(u64) -> bool,
) -> CoreResult<(u64, [u8; 32])> {
    if !report(0) {
        return Err(CoreError::Io(cancelled()));
    }
    let mut file = std::fs::File::open(path).map_err(|e| unreadable(path, &e))?;
    let mut hasher = blake3::Hasher::new();
    let read = if large {
        hash_chunks(&mut file, &mut hasher, report)
    } else {
        hasher.update_reader(file).map(|h| {
            report(h.count());
        })
    };
    #[cfg(test)]
    if read
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::Interrupted)
    {
        STOPPED
            .lock()
            .unwrap()
            .push((path.to_path_buf(), hasher.count()));
    }
    read.map_err(|e| CoreError::Source(format!("{}: {}", path.display(), CoreError::Io(e))))?;
    Ok((hasher.count(), *hasher.finalize().as_bytes()))
}

fn cancelled() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Interrupted, "hashing cancelled")
}

/// Hash `file` in [`LARGE`] chunks, each on all cores, reading the next chunk meanwhile.
fn hash_chunks(
    file: &mut std::fs::File,
    hasher: &mut blake3::Hasher,
    report: impl Fn(u64) -> bool,
) -> std::io::Result<()> {
    let (mut current, mut next) = (vec![0u8; LARGE], vec![0u8; LARGE]);
    let mut n = fill(file, &mut current)?;
    while n > 0 {
        let read = std::thread::scope(|s| {
            let reader = s.spawn(|| fill(file, &mut next));
            hasher.update_rayon(&current[..n]);
            reader
                .join()
                .unwrap_or_else(|e| std::panic::resume_unwind(e))
        });
        if !report(n as u64) {
            return Err(cancelled());
        }
        n = read?;
        std::mem::swap(&mut current, &mut next);
    }
    Ok(())
}

/// Read into `buf` until it is full or the file ends, returning how much was read.
fn fill(file: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match file.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(read) => n += read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// The name a source path will have on the other side (`.` and `..` are resolved first).
fn root_name(path: &Path) -> CoreResult<String> {
    let resolved;
    let name = match path.file_name() {
        Some(name) => name,
        None => {
            resolved = std::fs::canonicalize(path).map_err(|e| unreadable(path, &e))?;
            resolved
                .file_name()
                .ok_or_else(|| CoreError::Source(format!("{} has no file name", path.display())))?
        }
    };
    Ok(name.to_str().ok_or_else(|| not_utf8(path))?.to_string())
}

fn unreadable(path: &Path, error: &std::io::Error) -> CoreError {
    CoreError::Source(format!("cannot read {}: {error}", path.display()))
}

fn not_utf8(path: &Path) -> CoreError {
    CoreError::Source(format!("{} is not a UTF-8 name", path.display()))
}

/// [`validate_path`] for a local source, returning the path length.
fn check_path(path: &str) -> CoreResult<usize> {
    if validate_path(path) {
        Ok(path.len())
    } else {
        Err(CoreError::Source(format!(
            "unsupported file name: {}",
            path.escape_debug()
        )))
    }
}

/// Names reserved for partial data: received as content, expiry would later delete it.
fn is_staging_name(part: &str) -> bool {
    part.to_ascii_lowercase().starts_with(PREFIX)
}

/// Whether `path` is a plain relative path that cannot leave the directory it is joined to.
/// Unsafe paths are refused rather than rewritten, so two entries can never silently collide.
pub(crate) fn validate_path(path: &str) -> bool {
    path.len() <= MAX_PATH_LEN
        && path.split('/').all(|part| {
            // Windows: drive letters and data streams (`:`), and silently trimmed trailing
            // dots and spaces, which could turn a name into `..`.
            let windows_unsafe = cfg!(windows)
                && (part.contains(':')
                    || part.ends_with(['.', ' '])
                    || is_windows_device_name(part));
            !matches!(part, "" | "." | "..")
                && !part.contains('\\')
                && !part.chars().any(|c| c.is_control() || is_format_char(c))
                && !windows_unsafe
                && !is_staging_name(part)
        })
}

/// Invisible characters that let a name pose as another (bidi overrides, zero-width, BOM).
/// ZWNJ/ZWJ (U+200C/D) stay allowed: emoji sequences and Persian/Indic scripts need them.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}'
        | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Whether Windows maps `part` to a device (`NUL.txt` opens `NUL`), whatever the extension.
/// Compiled everywhere so it is tested everywhere; only applied on Windows.
fn is_windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => upper
            .strip_prefix("COM")
            .or_else(|| upper.strip_prefix("LPT"))
            .is_some_and(|n| {
                matches!(n, "¹" | "²" | "³") || (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::{is_windows_device_name, validate_path};

    #[test]
    fn format_characters_are_refused() {
        for path in [
            "invoice\u{202E}fdp.docm",
            "a\u{200B}b.txt",
            "a\u{200E}b.txt",
            "a\u{200F}b.txt",
            "\u{FEFF}x",
            "soft\u{00AD}hyphen",
            "dir\u{202E}x/a.txt",
            "a\u{2066}b",
        ] {
            assert!(!validate_path(path), "{path:?}");
        }
        for path in [
            "résumé.pdf",
            "日本語.txt",
            "emoji 😀.png",
            "\u{0645}\u{200C}\u{0627}.txt",
            "👨\u{200D}💻.png",
        ] {
            assert!(validate_path(path), "{path:?}");
        }
    }

    #[test]
    fn windows_device_names_are_recognised() {
        for part in [
            "CON",
            "con",
            "Prn",
            "aux",
            "NUL",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "COM0",
            "LPT0",
            "COM¹",
            "COM²",
            "com³",
            "LPT¹",
            "LPT²",
            "lpt³",
            "NUL.txt",
            "con.tar.gz",
            "nul .txt",
            "CONIN$",
            "conout$",
        ] {
            assert!(is_windows_device_name(part), "{part:?}");
        }
    }

    #[test]
    fn ordinary_names_are_not_device_names() {
        for part in [
            "CONSOLE",
            "console.log",
            "icon",
            "NULL",
            "COM",
            "COM10",
            "LPT",
            "COM⁴",
            "AUXILIARY.txt",
            ".con",
            " NUL",
            "a.CON",
            "file.txt",
        ] {
            assert!(!is_windows_device_name(part), "{part:?}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn device_names_are_allowed_off_windows() {
        assert!(super::validate_path("dir/NUL.txt"));
    }
}

#[cfg(test)]
mod prepare_tests {
    use std::path::Path;

    use super::{hash, prepare_with_progress, walk, LARGE, STOPPED};

    fn write(path: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }

    /// Bytes that differ from offset to offset, so a misplaced chunk changes the hash.
    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed)
            .collect()
    }

    #[tokio::test]
    async fn parallel_prepare_matches_sequential() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let top = tmp.path().join("top.txt");
        let mut expected: Vec<(String, Vec<u8>)> = vec![
            ("src/a/b/deep.txt".into(), b"deep".to_vec()),
            ("src/a/zero.bin".into(), Vec::new()),
            ("src/big.bin".into(), pattern(20 * 1024 * 1024 + 7, 1)),
        ];
        for i in 0..200u32 {
            let len = (i as usize * 7919) % 300_000;
            expected.push((format!("src/small/f{i:03}"), pattern(len, i as u8)));
        }
        expected.push(("top.txt".into(), b"top".to_vec()));
        for (name, bytes) in &expected {
            write(&tmp.path().join(name), bytes);
        }
        std::fs::create_dir_all(src.join("a/empty_dir")).unwrap();

        let source = prepare_with_progress(&[src, top], |_, _| {}).await.unwrap();

        let offer = source.offer();
        let got: Vec<_> = offer
            .files
            .iter()
            .map(|f| (f.name.clone(), f.size, f.hash))
            .collect();
        let want: Vec<_> = expected
            .iter()
            .map(|(name, bytes)| {
                (
                    name.clone(),
                    bytes.len() as u64,
                    *blake3::hash(bytes).as_bytes(),
                )
            })
            .collect();
        assert_eq!(got, want);
        assert_eq!(offer.dirs, ["src/a/empty_dir"]);
        let paths: Vec<_> = expected.iter().map(|(n, _)| tmp.path().join(n)).collect();
        assert_eq!(source.paths, paths);
        assert!(source.skipped().is_empty());
    }

    #[tokio::test]
    async fn progress_reaches_total_with_empty_files() {
        for contents in [&[&b""[..], b"", b"hello", b""][..], &[b"", b""]] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("d");
            for (i, bytes) in contents.iter().enumerate() {
                write(&dir.join(format!("{i}")), bytes);
            }
            let mut calls = Vec::new();
            let source = prepare_with_progress(&[dir], |done, total| calls.push((done, total)))
                .await
                .unwrap();
            let total = source.offer().total_size();
            assert!(!calls.is_empty());
            assert!(calls.iter().all(|&(_, t)| t == total), "{calls:?}");
            assert!(calls.windows(2).all(|w| w[0].0 <= w[1].0), "{calls:?}");
            assert_eq!(calls.last(), Some(&(total, total)));
        }
    }

    #[tokio::test]
    async fn large_file_reports_progress_while_hashing() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("big.bin");
        write(&file, &pattern(50 * 1024 * 1024, 3));
        let mut calls = Vec::new();
        prepare_with_progress(&[file], |done, total| calls.push((done, total)))
            .await
            .unwrap();
        let partial = calls
            .iter()
            .filter(|&&(done, total)| 0 < done && done < total)
            .count();
        assert!(partial > 1, "{calls:?}");
    }

    #[tokio::test]
    async fn exact_multiple_of_the_chunk_size_hashes_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("even.bin");
        let bytes = pattern(2 * LARGE, 5);
        write(&file, &bytes);
        let mut calls = Vec::new();
        let source = prepare_with_progress(&[file], |done, total| calls.push((done, total)))
            .await
            .unwrap();
        let entry = &source.offer().files[0];
        assert_eq!(entry.size, bytes.len() as u64);
        assert_eq!(entry.hash, *blake3::hash(&bytes).as_bytes());
        let total = bytes.len() as u64;
        assert_eq!(calls, [(0, total), (LARGE as u64, total), (total, total)]);
    }

    #[tokio::test]
    async fn cancelling_stops_hashing_a_large_file() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("huge.bin");
        let size = 16 * LARGE;
        std::fs::File::create(&file)
            .unwrap()
            .set_len(size as u64)
            .unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let mut started_tx = Some(started_tx);
        let hashing = prepare_with_progress(std::slice::from_ref(&file), move |done, _| {
            if done > 0 {
                if let Some(tx) = started_tx.take() {
                    let _ = tx.send(());
                }
            }
        });
        tokio::select! {
            biased;
            _ = started_rx => {}
            _ = hashing => panic!("hashing finished before it could be cancelled"),
        }
        // The future is dropped; the blocking job must notice and stop well short of the end.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let hashed = loop {
            let stopped = STOPPED
                .lock()
                .unwrap()
                .iter()
                .find(|(p, _)| *p == file)
                .map(|e| e.1);
            if let Some(hashed) = stopped {
                break hashed;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the hashing job never stopped"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        assert!(hashed < size as u64 / 2, "hashed {hashed} of {size} bytes");
    }

    #[tokio::test]
    async fn vanished_file_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("d");
        write(&dir.join("a"), b"a");
        write(&dir.join("b"), b"b");
        let walked = walk(std::slice::from_ref(&dir)).await.unwrap();
        std::fs::remove_file(dir.join("b")).unwrap();
        let err = hash(walked, |_, _| {}).await.unwrap_err().to_string();
        assert!(err.contains("cannot read"), "{err}");
        assert!(err.contains(&dir.join("b").display().to_string()), "{err}");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::validate_path;

    #[test]
    fn names_windows_would_reinterpret_are_refused() {
        for path in [
            "C:",
            "dir/C:x",
            "file:stream",
            "dir./x",
            "name ",
            ".. ",
            "a\\b",
        ] {
            assert!(!validate_path(path), "{path:?}");
        }
        assert!(validate_path("dir/file.txt"));
    }

    #[test]
    fn device_names_are_refused() {
        for path in ["CON", "dir/nul.txt", "aux/file", "COM1.tar.gz", "lpt²"] {
            assert!(!validate_path(path), "{path:?}");
        }
        assert!(validate_path("console/file.txt"));
    }
}
