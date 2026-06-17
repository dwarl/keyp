//! Shared tracing-subscriber initialization for the keyp binaries.
//!
//! Library crates use the `tracing` macros directly (the facade); only a binary installs a
//! subscriber, via [`init`]. Logs go to stderr so stdout stays clean for scripting.

use std::io::IsTerminal;
use std::sync::Once;

use tracing_subscriber::{fmt, EnvFilter};

/// The default log level a binary wants before env overrides.
pub enum Profile {
    /// Servers: default `info`, always on.
    Server,
    /// Client: default `off`; only `KEYP_LOG`/`RUST_LOG` turns logging on.
    Client,
}

/// Resolve the effective filter directive from a profile and the two env vars.
/// `KEYP_LOG` wins over `RUST_LOG`; neither set falls back to the profile default.
fn resolve_directive(
    profile: &Profile,
    keyp_log: Option<String>,
    rust_log: Option<String>,
) -> String {
    let default = match profile {
        Profile::Server => "info",
        Profile::Client => "off",
    };
    keyp_log
        .filter(|s| !s.is_empty())
        .or(rust_log.filter(|s| !s.is_empty()))
        .unwrap_or_else(|| default.to_string())
}

static INIT: Once = Once::new();

/// Install the global tracing subscriber. Idempotent (guarded by `Once`): a second call is a
/// no-op and never panics. Logs are written to stderr; ANSI colours only when stderr is a TTY.
pub fn init(profile: Profile) {
    INIT.call_once(|| {
        let directive = resolve_directive(
            &profile,
            std::env::var("KEYP_LOG").ok(),
            std::env::var("RUST_LOG").ok(),
        );
        let filter = EnvFilter::try_new(&directive).unwrap_or_else(|_| EnvFilter::new("off"));
        fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .init();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_per_profile() {
        assert_eq!(resolve_directive(&Profile::Server, None, None), "info");
        assert_eq!(resolve_directive(&Profile::Client, None, None), "off");
    }

    #[test]
    fn keyp_log_wins_over_rust_log() {
        let d = resolve_directive(
            &Profile::Server,
            Some("warn".to_string()),
            Some("trace".to_string()),
        );
        assert_eq!(d, "warn");
    }

    #[test]
    fn rust_log_used_when_keyp_log_absent() {
        let d = resolve_directive(&Profile::Client, None, Some("trace".to_string()));
        assert_eq!(d, "trace");
    }

    #[test]
    fn empty_env_falls_back_to_default() {
        let d = resolve_directive(&Profile::Client, Some(String::new()), None);
        assert_eq!(d, "off");
    }
}
