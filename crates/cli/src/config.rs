//! `config.toml`: optional endpoints + trust mode. All fields optional; a missing file is an
//! all-default config, a malformed file is a hard error (never run silently on a broken config).

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// How `recv` treats an unknown sender. `tofu` = accept + remember; `strict` = refuse unless known.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustMode {
    #[default]
    Tofu,
    Strict,
}

/// Whether `recv` proves its identity to the sender after a transfer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ShareIdentity {
    #[default]
    Ask,
    Never,
    Contacts,
}

#[derive(Debug, Default, Deserialize)]
pub struct Config {
    pub relay_url: Option<String>,
    pub discovery_url: Option<String>,
    #[serde(default)]
    pub trust_mode: TrustMode,
    #[serde(default)]
    pub share_identity: ShareIdentity,
}

impl Config {
    /// Load `<dir>/config.toml`. Missing file → default config; malformed TOML → error.
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("config.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// The discovery endpoint URL: `KEYP_DISCOVERY_URL` env, else `discovery_url`, else error.
    pub fn discovery_url(&self) -> Result<String> {
        resolve_endpoint(
            "KEYP_DISCOVERY_URL",
            std::env::var("KEYP_DISCOVERY_URL").ok(),
            self.discovery_url.clone(),
            "discovery_url",
        )
    }

    /// The relay endpoint URL: `KEYP_RELAY_URL` env, else `relay_url`, else error.
    pub fn relay_url(&self) -> Result<String> {
        resolve_endpoint(
            "KEYP_RELAY_URL",
            std::env::var("KEYP_RELAY_URL").ok(),
            self.relay_url.clone(),
            "relay_url",
        )
    }
}

/// Resolve an endpoint: the env var wins, else the config value, else a clear error.
/// `field_name` is the config.toml key, used only in the error message.
fn resolve_endpoint(
    env_name: &str,
    env_value: Option<String>,
    config_value: Option<String>,
    field_name: &str,
) -> Result<String> {
    env_value
        .filter(|s| !s.is_empty())
        .or(config_value)
        .with_context(|| {
            format!("{env_name} not set (set {env_name} or {field_name} in config.toml)")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, body: &str) {
        std::fs::write(dir.join("config.toml"), body).unwrap();
    }

    #[test]
    fn missing_file_is_default() {
        let d = tempfile::tempdir().unwrap();
        let c = Config::load(d.path()).unwrap();
        assert!(c.relay_url.is_none() && c.discovery_url.is_none());
        assert_eq!(c.trust_mode, TrustMode::Tofu);
    }

    #[test]
    fn parses_all_fields() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "relay_url = \"r:1\"\ndiscovery_url = \"d:2\"\ntrust_mode = \"strict\"\n",
        );
        let c = Config::load(d.path()).unwrap();
        assert_eq!(c.relay_url.as_deref(), Some("r:1"));
        assert_eq!(c.discovery_url.as_deref(), Some("d:2"));
        assert_eq!(c.trust_mode, TrustMode::Strict);
    }

    #[test]
    fn malformed_is_error() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "relay_url = = oops");
        assert!(Config::load(d.path()).is_err());
    }

    #[test]
    fn unknown_trust_mode_is_error() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "trust_mode = \"paranoid\"\n");
        assert!(Config::load(d.path()).is_err());
    }

    #[test]
    fn share_identity_defaults_to_ask() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load(d.path()).unwrap().share_identity,
            ShareIdentity::Ask
        );
    }

    #[test]
    fn share_identity_parses_all_values() {
        for (text, want) in [
            ("ask", ShareIdentity::Ask),
            ("never", ShareIdentity::Never),
            ("contacts", ShareIdentity::Contacts),
        ] {
            let d = tempfile::tempdir().unwrap();
            write(d.path(), &format!("share_identity = \"{text}\"\n"));
            assert_eq!(Config::load(d.path()).unwrap().share_identity, want);
        }
    }

    #[test]
    fn unknown_share_identity_is_error() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "share_identity = \"always\"\n");
        assert!(Config::load(d.path()).is_err());
    }

    #[test]
    fn unknown_keys_still_load() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "future_option = true\n");
        assert!(Config::load(d.path()).is_ok());
    }

    #[test]
    fn env_overrides_config() {
        let r = resolve_endpoint("X", Some("env".into()), Some("cfg".into()), "x").unwrap();
        assert_eq!(r, "env");
    }
    #[test]
    fn config_used_when_env_absent() {
        let r = resolve_endpoint("X", None, Some("cfg".into()), "x").unwrap();
        assert_eq!(r, "cfg");
    }
    #[test]
    fn empty_env_falls_back_to_config() {
        let r = resolve_endpoint("X", Some(String::new()), Some("cfg".into()), "x").unwrap();
        assert_eq!(r, "cfg");
    }
    #[test]
    fn neither_is_error() {
        assert!(resolve_endpoint("X", None, None, "x").is_err());
    }
}
