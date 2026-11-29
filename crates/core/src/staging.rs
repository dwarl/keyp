//! Partial data on the receiving side: where it lives, what may be trusted in it, and when it
//! expires. Layout: `<out>/.keyp-part-<id>/{lock, data/…}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::download_mark::{mark_downloaded, mark_tree};
use crate::manifest::Offer;
use crate::{collision, hash_and_size, CoreError, CoreResult};

pub(crate) const PREFIX: &str = ".keyp-part-";
const LOCK: &str = "lock";
const DATA: &str = "data";
/// Partial data untouched for this long is deleted by the next receive into the same directory.
const STALE_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Where partial data for `offer` is kept. The name depends only on what is offered, so a later
/// attempt finds it whatever the key, sender or argument order.
pub fn staging_dir(out_dir: &Path, offer: &Offer) -> PathBuf {
    let mut files: Vec<_> = offer.files.iter().collect();
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut dirs: Vec<_> = offer.dirs.iter().collect();
    dirs.sort();

    let mut hasher = blake3::Hasher::new();
    let mut field = |bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    field(&(files.len() as u64).to_le_bytes());
    for file in files {
        field(file.name.as_bytes());
        field(&file.size.to_le_bytes());
        field(&file.hash);
    }
    for dir in dirs {
        field(dir.as_bytes());
    }
    out_dir.join(format!("{PREFIX}{}", hasher.finalize().to_hex()))
}

/// Delete stale staging directories in `out_dir`. Best effort: anything doubtful is left alone.
pub(crate) fn expire(out_dir: &Path) {
    let Ok(entries) = fs::read_dir(out_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_ours = name
            .to_str()
            .and_then(|n| n.strip_prefix(PREFIX))
            .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        let root = entry.path();
        if !is_ours || !is_real_dir(&root) {
            continue;
        }
        let lock_path = root.join(LOCK);
        if !lock_path.symlink_metadata().is_ok_and(|m| m.is_file()) {
            continue;
        }
        let Ok(lock) = File::options().write(true).open(&lock_path) else {
            continue;
        };
        if lock.try_lock().is_err() {
            continue;
        }
        let stale = newest_change(&root)
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE_AFTER);
        if stale {
            // Does not follow symlinks.
            let _ = fs::remove_dir_all(&root);
        }
    }
}

fn newest_change(root: &Path) -> Option<SystemTime> {
    let mut newest = None;
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = path.symlink_metadata().ok()?;
        newest = newest.max(Some(metadata.modified().ok()?));
        if metadata.is_dir() {
            for entry in fs::read_dir(&path).ok()? {
                pending.push(entry.ok()?.path());
            }
        }
    }
    newest
}

/// Bytes that appear to be here already, judged by size alone (nothing is hashed or changed).
pub(crate) fn apparently_present(out_dir: &Path, offer: &Offer) -> u64 {
    let root = staging_dir(out_dir, offer);
    let data = root.join(DATA);
    if !is_real_dir(&root) || !is_real_dir(&data) {
        return 0;
    }
    offer
        .files
        .iter()
        .filter_map(|file| {
            let metadata = data.join(&file.name).symlink_metadata().ok()?;
            (metadata.is_file() && metadata.len() <= file.size).then_some(metadata.len())
        })
        .sum()
}

/// A locked staging directory.
pub(crate) struct Staging {
    root: PathBuf,
    data: PathBuf,
    _lock: File,
}

impl Staging {
    /// Create or reopen the staging directory for `offer` and take its lock.
    pub(crate) fn open(out_dir: &Path, offer: &Offer) -> CoreResult<Self> {
        let root = staging_dir(out_dir, offer);
        ensure_private_root(out_dir, &root)?;
        let lock_path = root.join(LOCK);
        match lock_path.symlink_metadata() {
            Ok(m) if !is_plain_file(&m) => return Err(CoreError::UnsafeStaging(root)),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(CoreError::Busy(root)),
            Err(TryLockError::Error(e)) => return Err(e.into()),
        }
        // An attempt counts as use, even one that receives nothing. Best effort.
        let _ = lock.set_modified(SystemTime::now());
        let data = root.join(DATA);
        ensure_dir(&data)?;
        Ok(Self {
            root,
            data,
            _lock: lock,
        })
    }

    /// Where the offered path `name` is staged.
    pub(crate) fn path(&self, name: &str) -> PathBuf {
        self.data.join(name)
    }

    /// Make `data/` hold exactly the offered tree and return how many leading bytes of each file
    /// can be reused.
    pub(crate) async fn lay_out(&self, offer: &Offer) -> CoreResult<Vec<u64>> {
        let expected = expected_tree(offer)?;
        // Content that no earlier receive of this offer could have written is never touched.
        for (path, is_dir) in self.walk()? {
            if expected.get(&path) != Some(&is_dir) {
                return Err(CoreError::UnsafeStaging(self.root.clone()));
            }
        }
        // Sorted order puts every directory before its contents.
        for (path, is_dir) in &expected {
            let path = self.path(path);
            let made = if *is_dir {
                fs::create_dir_all(&path)
            } else {
                File::options()
                    .append(true)
                    .create(true)
                    .open(&path)
                    .map(drop)
            };
            // Only these mean two names became one; anything else (disk full, permissions) must
            // not cost the user their partial data.
            made.map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists
                | io::ErrorKind::IsADirectory
                | io::ErrorKind::NotADirectory => collision(),
                _ => e.into(),
            })?;
        }
        // Fewer entries than names means the filesystem folded some together (case-insensitivity).
        if self.walk()?.len() != expected.len() {
            return Err(collision());
        }

        let mut offsets = Vec::with_capacity(offer.files.len());
        for entry in &offer.files {
            let path = self.path(&entry.name);
            let len = path.symlink_metadata()?.len();
            let keep = if len < entry.size {
                true
            } else if len == entry.size && len > 0 {
                let mut file = tokio::fs::File::open(&path).await?;
                hash_and_size(&mut file).await?.1 == entry.hash
            } else {
                len == 0
            };
            if !keep {
                File::options().write(true).open(&path)?.set_len(0)?;
            }
            offsets.push(if keep { len } else { 0 });
        }
        Ok(offsets)
    }

    /// Every entry under `data/`, as relative `/` paths mapped to "is a directory".
    fn walk(&self) -> CoreResult<BTreeMap<String, bool>> {
        let unsafe_content = || CoreError::UnsafeStaging(self.root.clone());
        let mut found = BTreeMap::new();
        let mut pending = vec![(self.data.clone(), String::new())];
        while let Some((dir, prefix)) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_str().ok_or_else(unsafe_content)?;
                let relative = format!("{prefix}{name}");
                let metadata = entry.path().symlink_metadata()?;
                if metadata.is_dir() {
                    pending.push((entry.path(), format!("{relative}/")));
                } else if !is_plain_file(&metadata) {
                    return Err(unsafe_content());
                }
                found.insert(relative, metadata.is_dir());
            }
        }
        Ok(found)
    }

    /// Move the verified top-level entries into `out_dir`, then remove the staging directory.
    pub(crate) fn publish(
        self,
        out_dir: &Path,
        names: &BTreeSet<&str>,
    ) -> CoreResult<Vec<PathBuf>> {
        let mut paths = Vec::new();
        for name in names {
            let path = out_dir.join(name);
            fs::rename(self.path(name), &path)?;
            mark_tree(&path, mark_downloaded);
            paths.push(path);
        }
        self.discard();
        Ok(paths)
    }

    pub(crate) fn discard(self) {
        let root = self.root.clone();
        // Release the lock first: an open file cannot be removed everywhere.
        drop(self);
        let _ = fs::remove_dir_all(root);
    }
}

/// Every path `data/` must contain for `offer`, mapped to "is a directory".
fn expected_tree(offer: &Offer) -> CoreResult<BTreeMap<String, bool>> {
    let mut tree = BTreeMap::new();
    let files = offer.files.iter().map(|f| (f.name.as_str(), false));
    let dirs = offer.dirs.iter().map(|d| (d.as_str(), true));
    for (path, is_dir) in files.chain(dirs) {
        let parents = path.match_indices('/').map(|(i, _)| (&path[..i], true));
        for (path, is_dir) in parents.chain([(path, is_dir)]) {
            if tree
                .insert(path.to_string(), is_dir)
                .is_some_and(|was| was != is_dir)
            {
                return Err(collision());
            }
        }
    }
    Ok(tree)
}

fn is_real_dir(path: &Path) -> bool {
    // `symlink_metadata` reports a symlink as a symlink, never as the directory it points to.
    path.symlink_metadata().is_ok_and(|m| m.is_dir())
}

/// Create the staging root readable by us alone, or check that an existing one could not have
/// been prepared by somebody else. Nothing inside it needs its own check then.
fn ensure_private_root(out_dir: &Path, root: &Path) -> CoreResult<()> {
    match create_private_dir(root) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
        Err(_) => {}
    }
    let unsafe_root = || CoreError::UnsafeStaging(root.to_path_buf());
    let found = root.symlink_metadata()?;
    if !found.is_dir() {
        return Err(unsafe_root());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // A directory we make now shows our user id and what this filesystem does with modes.
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let probe = out_dir.join(format!(".keyp-probe-{}-{nanos}", std::process::id()));
        create_private_dir(&probe)?;
        let ours = probe.symlink_metadata();
        fs::remove_dir(&probe)?;
        let ours = ours?;
        if found.uid() != ours.uid() || found.mode() & 0o022 & !ours.mode() != 0 {
            return Err(unsafe_root());
        }
    }
    #[cfg(not(unix))]
    let _ = out_dir;
    Ok(())
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Create `path` as a directory, or check that what is there is a real one.
fn ensure_dir(path: &Path) -> CoreResult<()> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            if is_real_dir(path) {
                Ok(())
            } else {
                Err(CoreError::UnsafeStaging(path.to_path_buf()))
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// A regular file that is not also reachable under another name.
fn is_plain_file(metadata: &Metadata) -> bool {
    #[cfg(unix)]
    let single = std::os::unix::fs::MetadataExt::nlink(metadata) == 1;
    #[cfg(not(unix))]
    let single = true;
    metadata.is_file() && single
}
