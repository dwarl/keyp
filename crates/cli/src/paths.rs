//! Where keyp keeps per-user state (identity, config, trust). One resolver so identity, config, and
//! trust always agree; `KEYP_CONFIG_DIR` overrides it (handy for profiles and tests).

use std::path::{Path, PathBuf};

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

/// True if sending `path` would expose keyp's own state: it is `config_dir`, inside it, or
/// contains it. Both sides are canonicalised (so symlinks count); if `config_dir` does not exist
/// yet the raw forms are compared, and a `path` that cannot be canonicalised is not protected
/// (the send fails later with its own error).
pub fn is_protected_source(path: &Path, config_dir: &Path) -> bool {
    is_protected_in(path, &canonical_or_raw(config_dir))
}

/// The canonical form of `config_dir`, or the raw path if it does not exist yet.
pub fn canonical_or_raw(config_dir: &Path) -> PathBuf {
    config_dir
        .canonicalize()
        .unwrap_or_else(|_| config_dir.to_path_buf())
}

/// [`is_protected_source`] for an already-canonical config dir (see [`canonical_or_raw`]).
pub fn is_protected_in(path: &Path, canonical_config: &Path) -> bool {
    let Ok(path) = path.canonicalize() else {
        return false;
    };
    path.starts_with(canonical_config) || canonical_config.starts_with(&path)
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

    fn canon(p: &Path) -> PathBuf {
        p.canonicalize().unwrap()
    }

    #[test]
    fn config_dir_itself_is_refused() {
        let d = tempfile::tempdir().unwrap();
        assert!(is_protected_source(&canon(d.path()), d.path()));
    }

    #[test]
    fn file_inside_config_dir_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("identity.pem");
        std::fs::write(&f, b"k").unwrap();
        assert!(is_protected_source(&f, d.path()));
    }

    #[test]
    fn parent_of_config_dir_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("keyp");
        std::fs::create_dir(&cfg).unwrap();
        assert!(is_protected_source(&canon(d.path()), &cfg));
    }

    #[test]
    fn missing_config_dir_compares_raw_forms() {
        let d = tempfile::tempdir().unwrap();
        let cfg = canon(d.path()).join("not-yet");
        assert!(is_protected_source(&canon(d.path()), &cfg));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_into_config_dir_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("keyp");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::write(cfg.join("identity.pem"), b"k").unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&cfg, &link).unwrap();
        assert!(is_protected_source(&link, &cfg));
        assert!(is_protected_source(&link.join("identity.pem"), &cfg));
    }

    #[test]
    fn sibling_is_allowed() {
        let d = tempfile::tempdir().unwrap();
        let cfg = d.path().join("keyp");
        let other = d.path().join("docs");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::create_dir(&other).unwrap();
        assert!(!is_protected_source(&other, &cfg));
    }

    #[test]
    fn nonexistent_source_is_not_protected() {
        let d = tempfile::tempdir().unwrap();
        assert!(!is_protected_source(&d.path().join("nope"), d.path()));
    }
}
