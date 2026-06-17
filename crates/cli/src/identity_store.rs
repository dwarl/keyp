//! Where the local identity lives on disk, and load-or-create-on-first-use. Shared by the
//! transfer commands and `keyp doctor`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use keyp_identity::Identity;

/// The per-OS path of this machine's identity key (`<config>/keyp/identity.pem`).
pub fn identity_path() -> Result<PathBuf> {
    let dirs = directories::ProjectDirs::from("", "", "keyp")
        .context("could not determine a config directory")?;
    Ok(dirs.config_dir().join("identity.pem"))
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
