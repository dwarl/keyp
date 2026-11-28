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
    let path = identity_path()?;
    if path.exists() {
        return Identity::load(&path);
    }
    let identity = Identity::generate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    identity.save(&path)?;
    Ok(identity)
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
