//! Where keyp keeps per-user state (identity, config, trust). One resolver so identity, config, and
//! trust always agree; `KEYP_CONFIG_DIR` overrides it (handy for profiles and tests).

use std::path::PathBuf;

use anyhow::{Context, Result};

/// The directory holding `identity.pem`, `config.toml`, and `trust.toml`.
/// `KEYP_CONFIG_DIR` if set and non-empty, else the per-OS config dir for "keyp".
pub fn config_dir() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("KEYP_CONFIG_DIR") {
        if !dir.is_empty() {
            return Ok(PathBuf::from(dir));
        }
    }
    let dirs = directories::ProjectDirs::from("", "", "keyp")
        .context("could not determine a config directory")?;
    Ok(dirs.config_dir().to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_override_wins() {
        // SAFETY: edition 2021, single-threaded test.
        std::env::set_var("KEYP_CONFIG_DIR", "/tmp/keyp-test-xyz");
        assert_eq!(config_dir().unwrap(), PathBuf::from("/tmp/keyp-test-xyz"));
        std::env::remove_var("KEYP_CONFIG_DIR");
    }
}
