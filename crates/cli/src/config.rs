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

    /// The discovery endpoint URL: `KEYP_DISCOVERY_URL` env, else `discovery_url`, else the
    /// built-in default, else error.
    pub fn discovery_url(&self) -> Result<String> {
        resolve_endpoint(
            "KEYP_DISCOVERY_URL",
            std::env::var("KEYP_DISCOVERY_URL").ok(),
            self.discovery_url.clone(),
            BUILTIN_DISCOVERY_URL,
            "discovery_url",
        )
    }

    /// The relay endpoint URL: `KEYP_RELAY_URL` env, else `relay_url`, else the built-in
    /// default, else error.
    pub fn relay_url(&self) -> Result<String> {
        resolve_endpoint(
            "KEYP_RELAY_URL",
            std::env::var("KEYP_RELAY_URL").ok(),
            self.relay_url.clone(),
            BUILTIN_RELAY_URL,
            "relay_url",
        )
    }
}

/// Default endpoints baked in at build time from `KEYP_BUILTIN_RELAY_URL` /
/// `KEYP_BUILTIN_DISCOVERY_URL` (the release workflow sets them); `None` in a plain source build.
pub const BUILTIN_RELAY_URL: Option<&str> = option_env!("KEYP_BUILTIN_RELAY_URL");
pub const BUILTIN_DISCOVERY_URL: Option<&str> = option_env!("KEYP_BUILTIN_DISCOVERY_URL");

/// A built-in default, treating an empty build variable as unset.
pub fn builtin(value: Option<&'static str>) -> Option<&'static str> {
    value.filter(|s| !s.is_empty())
}

/// Resolve an endpoint: the env var wins, else the config value, else the built-in default, else
/// a clear error. Any `scheme://` prefix is stripped so everything downstream sees one canonical
/// `host:port`. `field_name` is the config.toml key, used only in error messages.
fn resolve_endpoint(
    env_name: &str,
    env_value: Option<String>,
    config_value: Option<String>,
    builtin_value: Option<&str>,
    field_name: &str,
) -> Result<String> {
    if let Some(value) = env_value.filter(|s| !s.is_empty()) {
        validate_endpoint(&value).map_err(|e| anyhow::anyhow!("{env_name}: {e}"))?;
        return Ok(strip_scheme(&value).to_string());
    }
    if let Some(value) = config_value {
        validate_endpoint(&value)
            .map_err(|e| anyhow::anyhow!("{field_name} in config.toml: {e}"))?;
        return Ok(strip_scheme(&value).to_string());
    }
    let value = builtin_value.filter(|s| !s.is_empty()).with_context(|| {
        format!("{env_name} not set (set {env_name} or {field_name} in config.toml)")
    })?;
    validate_endpoint(value).map_err(|e| anyhow::anyhow!("built-in {field_name}: {e}"))?;
    Ok(strip_scheme(value).to_string())
}

/// Drop an optional leading `scheme://` (letters, digits, `+`, `-`, `.`), as `resolve` does.
pub(crate) fn strip_scheme(s: &str) -> &str {
    match s.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) =>
        {
            rest
        }
        _ => s,
    }
}

/// Check that `s` is a plain `host:port` (numeric port 1-65535; an optional `scheme://` prefix
/// is ignored; no path, userinfo or whitespace). A shape check only; the host is not resolved here.
pub fn validate_endpoint(s: &str) -> std::result::Result<(), String> {
    const SHAPE: &str = "expected host:port";
    if s.len() > 259 {
        return Err("endpoint is too long".into());
    }
    let s = strip_scheme(s);
    if s.contains(|c: char| c.is_whitespace() || "/?#@".contains(c)) {
        return Err(format!("{SHAPE} (no path or spaces)"));
    }
    let (host, port) = s.rsplit_once(':').ok_or_else(|| SHAPE.to_string())?;
    if host.is_empty() {
        return Err(format!("{SHAPE}, the host is empty"));
    }
    match port.parse::<u16>() {
        Ok(p) if p != 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
        _ => Err("the port must be a number from 1 to 65535".into()),
    }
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
        let r = resolve_endpoint("X", Some("e:1".into()), Some("c:2".into()), None, "x").unwrap();
        assert_eq!(r, "e:1");
    }
    #[test]
    fn config_used_when_env_absent() {
        let r = resolve_endpoint("X", None, Some("c:2".into()), None, "x").unwrap();
        assert_eq!(r, "c:2");
    }
    #[test]
    fn empty_env_falls_back_to_config() {
        let r = resolve_endpoint("X", Some(String::new()), Some("c:2".into()), None, "x").unwrap();
        assert_eq!(r, "c:2");
    }
    #[test]
    fn neither_is_error() {
        assert!(resolve_endpoint("X", None, None, None, "x").is_err());
    }
    #[test]
    fn builtin_used_only_when_env_and_config_are_absent() {
        let b = Some("b:3");
        assert_eq!(resolve_endpoint("X", None, None, b, "x").unwrap(), "b:3");
        let r = resolve_endpoint("X", None, Some("c:2".into()), b, "x").unwrap();
        assert_eq!(r, "c:2");
        let r = resolve_endpoint("X", Some("e:1".into()), Some("c:2".into()), b, "x").unwrap();
        assert_eq!(r, "e:1");
    }
    #[test]
    fn empty_builtin_counts_as_absent() {
        assert!(resolve_endpoint("X", None, None, Some(""), "x").is_err());
    }
    #[test]
    fn bad_builtin_is_named_in_the_error() {
        let e = resolve_endpoint("X", None, None, Some("nope"), "x").unwrap_err();
        assert!(e.to_string().starts_with("built-in x:"), "{e}");
    }
    #[test]
    fn builtin_constants_are_valid_when_set() {
        for b in [BUILTIN_RELAY_URL, BUILTIN_DISCOVERY_URL]
            .into_iter()
            .flatten()
        {
            assert!(b.is_empty() || validate_endpoint(b).is_ok(), "{b}");
        }
    }

    #[test]
    fn endpoint_shape() {
        for ok in [
            "keyp.dwarl.com:7000",
            "1.2.3.4:443",
            "[::1]:7000",
            "http://x:1",
            "quic://h:1",
        ] {
            assert!(validate_endpoint(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://x:1/p",
            "x",
            "x:0",
            "x:70000",
            "x:1/p",
            "a b:1",
            "u@x:1",
            ":1",
            "x:+1",
        ] {
            assert!(validate_endpoint(bad).is_err(), "{bad}");
        }
        assert!(validate_endpoint(&format!("{}:1", "a".repeat(260))).is_err());
    }

    #[test]
    fn scheme_prefix_is_stripped_from_env_and_config_values() {
        let from_env =
            resolve_endpoint("KEYP_X", Some("quic://h:1".into()), None, None, "x_url").unwrap();
        assert_eq!(from_env, "h:1");
        let from_file =
            resolve_endpoint("KEYP_X", None, Some("http://h:2".into()), None, "x_url").unwrap();
        assert_eq!(from_file, "h:2");
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "relay_url = \"quic://h:3\"\n");
        let c = Config::load(d.path()).unwrap();
        if std::env::var("KEYP_RELAY_URL").is_err() {
            assert_eq!(c.relay_url().unwrap(), "h:3");
        }
    }

    #[test]
    fn resolve_rejects_bad_endpoint_naming_source() {
        let e = resolve_endpoint("KEYP_X", Some("x:1/p".into()), None, None, "x_url").unwrap_err();
        assert!(e.to_string().starts_with("KEYP_X:"), "{e}");
        let e = resolve_endpoint("KEYP_X", None, Some("nope".into()), None, "x_url").unwrap_err();
        assert!(e.to_string().starts_with("x_url in config.toml:"), "{e}");
    }
}
