//! Where the local identity lives on disk, and load-or-create-on-first-use. Shared by the
//! transfer commands and `keyp doctor`.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Result;
use keyp_identity::Identity;

/// The per-OS path of this machine's identity key (`<config>/keyp/identity.pem`).
pub fn identity_path() -> Result<PathBuf> {
    Ok(crate::paths::config_dir()?.join("identity.pem"))
}

/// Load the stored identity, creating (and persisting) one on first use.
pub fn load_or_generate() -> Result<Identity> {
    load_or_generate_at(&identity_path()?)
}

/// The key is written in full to a private temp file, then hard-linked into place, which fails if
/// `path` already exists: readers never see a partial file, and concurrent first uses all end up
/// with the identity that was linked first.
fn load_or_generate_at(path: &Path) -> Result<Identity> {
    if path.exists() {
        return Identity::load(path);
    }
    let identity = Identity::generate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = write_temp(path, identity.to_pem().as_bytes())?;
    let linked = std::fs::hard_link(&tmp, path);
    let _ = std::fs::remove_file(&tmp);
    match linked {
        Ok(()) => Ok(identity),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Identity::load(path),
        Err(e) => Err(e.into()),
    }
}

/// Write `contents` to a new, owner-only file next to `path` and flush it to disk.
fn write_temp(path: &Path, contents: &[u8]) -> Result<PathBuf> {
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow::anyhow!("rng: {e}"))?;
    let name = format!(
        "identity.pem.tmp-{}-{}",
        std::process::id(),
        u64::from_le_bytes(nonce)
    );
    let tmp = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(tmp)
}

/// Outcome of [`import_from`].
pub struct ImportResult {
    pub old: Option<[u8; 32]>,
    pub new: [u8; 32],
    pub backup: Option<PathBuf>,
}

/// Copy the identity key to `dest` (never overwriting), private to the owner on Unix.
pub fn export_to(dest: &Path) -> Result<()> {
    load_or_generate()?;
    let pem = std::fs::read(identity_path()?)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(dest)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dest.display()))?;
    let written = file.write_all(&pem).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = std::fs::remove_file(dest);
        return Err(e.into());
    }
    Ok(())
}

/// Replace the local identity with the key in `src`. The file is validated first; a different
/// existing identity is only replaced with `force`, and is kept as `identity.pem.bak-<unix-ts>`.
pub fn import_from(src: &Path, force: bool) -> Result<ImportResult> {
    let new = Identity::load(src)?;
    let path = identity_path()?;
    let old = if path.exists() {
        Some(Identity::load(&path)?)
    } else {
        None
    };
    let new_id = new.id_fingerprint();
    let old_id = old.as_ref().map(Identity::id_fingerprint);
    if old_id == Some(new_id) {
        return Ok(ImportResult {
            old: old_id,
            new: new_id,
            backup: None,
        });
    }
    anyhow::ensure!(
        old.is_none() || force,
        "identity differs; rerun with --force (the current one is backed up)"
    );
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_file_name(format!("identity.pem.tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let swapped = (|| -> Result<Option<PathBuf>> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(new.to_pem().as_bytes())?;
        file.sync_all()?;
        drop(file);
        let backup = if old.is_some() {
            Some(backup_existing(&path)?)
        } else {
            None
        };
        std::fs::rename(&tmp, &path)?;
        Ok(backup)
    })();
    if swapped.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    let backup = swapped?;
    Ok(ImportResult {
        old: old_id,
        new: new_id,
        backup,
    })
}

/// Keep `path`'s current content as `identity.pem.bak-<unix-ts>[-n]` without ever replacing an
/// existing backup. `path` itself stays in place.
fn backup_existing(path: &Path) -> Result<PathBuf> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    for n in 0.. {
        let name = if n == 0 {
            format!("identity.pem.bak-{ts}")
        } else {
            format!("identity.pem.bak-{ts}-{n}")
        };
        let bak = path.with_file_name(name);
        match std::fs::hard_link(path, &bak) {
            Ok(()) => return Ok(bak),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_first_use_agrees_on_one_identity() {
        for _ in 0..10 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("keyp").join("identity.pem");
            let barrier = std::sync::Barrier::new(8);
            let fingerprints: Vec<String> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            load_or_generate_at(&path).map(|id| id.fingerprint())
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap().expect("load_or_generate must not fail"))
                    .collect()
            });
            assert!(
                fingerprints.iter().all(|f| *f == fingerprints[0]),
                "{fingerprints:?}"
            );
            assert_eq!(
                Identity::load(&path).unwrap().fingerprint(),
                fingerprints[0]
            );
            let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            assert_eq!(names, ["identity.pem"], "no temp files left behind");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
    }
}
