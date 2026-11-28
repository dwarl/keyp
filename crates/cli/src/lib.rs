//! Library surface of the keyp CLI: transfer sessions ([`session`]), the by-code rendezvous
//! client, config, identity and trust store. Shared by the `keyp` binary, the integration tests,
//! and any other frontend.

pub mod config;
pub mod contact;
pub mod doctor;
pub mod identity_store;
pub mod mailbox;
pub mod paths;
pub mod rate;
pub mod receiver_auth;
pub mod session;
pub mod trust;

/// A peer-controlled string made safe to show: control characters (terminal escapes, CP-11) and
/// bidirectional formatting characters (which can make `exe.txt` read as `txt.exe`) are removed.
/// For display only; never apply it to a path that is used on disk.
pub fn display_safe(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect()
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_safe_strips_control_characters() {
        assert_eq!(display_safe("a\x1b[31mb\nc\u{7f}"), "a[31mbc");
    }

    #[test]
    fn display_safe_strips_bidi_controls() {
        assert_eq!(display_safe("invoice\u{202E}fdp.exe"), "invoicefdp.exe");
        assert_eq!(display_safe("\u{2066}x\u{2069}\u{200F}y\u{061C}"), "xy");
        assert_eq!(display_safe("café 日本"), "café 日本");
    }
}
