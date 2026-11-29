//! `trust.toml`: a receiver-side contacts book — sender fingerprint ↔ optional petname, with the
//! time first seen. Not secret (public fingerprints + local names). Backs TOFU memory + strict mode.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use data_encoding::{HEXLOWER, HEXLOWER_PERMISSIVE};
use serde::{Deserialize, Serialize};

use crate::config::TrustMode;

/// A known sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub fingerprint: [u8; 32],
    pub name: Option<String>,
    pub first_seen: u64,
}

/// On-disk form (fingerprint as hex), kept separate from the in-memory `[u8; 32]`.
#[derive(Debug, Serialize, Deserialize)]
struct ContactDto {
    fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    first_seen: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreDto {
    #[serde(default, rename = "contact")]
    contacts: Vec<ContactDto>,
}

#[derive(Debug, Default)]
pub struct TrustStore {
    contacts: Vec<Contact>,
}

/// Parse a 64-char hex fingerprint (case-insensitive, whitespace ignored so the grouped display
/// form can be pasted) into 32 bytes.
pub fn parse_fingerprint(s: &str) -> Result<[u8; 32]> {
    let compact: String = s.split_whitespace().collect();
    let bytes = HEXLOWER_PERMISSIVE
        .decode(compact.as_bytes())
        .map_err(|_| anyhow!("not a hex fingerprint"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("fingerprint must be 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

/// Lowercase-hex of a fingerprint.
pub fn hex(fp: &[u8; 32]) -> String {
    HEXLOWER.encode(fp)
}

impl TrustStore {
    /// Load `<dir>/trust.toml`. Missing file → empty store; malformed → error (fail-closed).
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("trust.toml");
        let dto: StoreDto = match std::fs::read_to_string(&path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreDto::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        let mut contacts = Vec::with_capacity(dto.contacts.len());
        for c in dto.contacts {
            contacts.push(Contact {
                fingerprint: parse_fingerprint(&c.fingerprint)
                    .with_context(|| format!("bad fingerprint in {}", path.display()))?,
                name: c.name,
                first_seen: c.first_seen,
            });
        }
        Ok(TrustStore { contacts })
    }

    /// Atomically write `<dir>/trust.toml` (temp file + rename, like the receiver's file write).
    pub fn save(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let dto = StoreDto {
            contacts: self
                .contacts
                .iter()
                .map(|c| ContactDto {
                    fingerprint: hex(&c.fingerprint),
                    name: c.name.clone(),
                    first_seen: c.first_seen,
                })
                .collect(),
        };
        let text = toml::to_string_pretty(&dto).context("serializing trust store")?;
        let path = dir.join("trust.toml");
        let tmp = dir.join("trust.toml.tmp");
        std::fs::write(&tmp, text.as_bytes())
            .with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &path)
            .with_context(|| format!("renaming into {}", path.display()))?;
        Ok(())
    }

    pub fn get(&self, fp: &[u8; 32]) -> Option<&Contact> {
        self.contacts.iter().find(|c| &c.fingerprint == fp)
    }

    /// True only for contacts with a name; unnamed TOFU rows do not count.
    pub fn is_named_contact(&self, fp: &[u8; 32]) -> bool {
        self.get(fp).is_some_and(|c| c.name.is_some())
    }

    pub fn list(&self) -> &[Contact] {
        &self.contacts
    }

    /// Insert an unnamed contact if this fingerprint is new. Returns true if it was added.
    pub fn record_tofu(&mut self, fp: [u8; 32], now: u64) -> bool {
        if self.get(&fp).is_some() {
            return false;
        }
        self.contacts.push(Contact {
            fingerprint: fp,
            name: None,
            first_seen: now,
        });
        true
    }

    /// Name a contact. Names must be unique. If `fp` exists (named or not) its name is set; else a
    /// new named contact is added. Error if `name` already belongs to a different fingerprint.
    pub fn add(&mut self, name: &str, fp: [u8; 32], now: u64) -> Result<()> {
        if let Some(existing) = self
            .contacts
            .iter()
            .find(|c| c.name.as_deref() == Some(name))
        {
            if existing.fingerprint != fp {
                return Err(anyhow!(
                    "the name '{name}' is already used by another fingerprint"
                ));
            }
        }
        match self.contacts.iter_mut().find(|c| c.fingerprint == fp) {
            Some(c) => c.name = Some(name.to_string()),
            None => self.contacts.push(Contact {
                fingerprint: fp,
                name: Some(name.to_string()),
                first_seen: now,
            }),
        }
        Ok(())
    }

    /// Remove by petname OR hex fingerprint. Returns true if something was removed.
    pub fn remove(&mut self, key: &str) -> Result<bool> {
        let before = self.contacts.len();
        let by_fp = parse_fingerprint(key).ok();
        self.contacts.retain(|c| {
            let name_match = c.name.as_deref() == Some(key);
            let fp_match = by_fp.map(|fp| c.fingerprint == fp).unwrap_or(false);
            !(name_match || fp_match)
        });
        Ok(self.contacts.len() != before)
    }
}

/// What `recv` should do about a sender, given the store and the active trust mode.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Refuse before the file prompt (strict mode, unknown sender). `reason` is user-facing.
    Refuse { reason: String },
    /// Proceed; show `label` by the prompt. `record` = remember this fingerprint on accept (TOFU).
    Proceed { label: String, record: bool },
}

/// Decide how to treat `fp`: known → labelled proceed; unknown → strict refuses, tofu proceeds and
/// records on accept.
pub fn gate(store: &TrustStore, fp: &[u8; 32], mode: TrustMode) -> Gate {
    match store.get(fp) {
        Some(c) => {
            let label = match &c.name {
                Some(n) => format!("from {n}"),
                None => "from a known sender".to_string(),
            };
            Gate::Proceed {
                label,
                record: false,
            }
        }
        None => {
            let fph = hex(fp);
            match mode {
                TrustMode::Strict => Gate::Refuse {
                    reason: format!(
                        "strict mode: sender {fph} is not in your trust store; \
                         run `keyp trust add <name> {fph}` to allow"
                    ),
                },
                TrustMode::Tofu => Gate::Proceed {
                    label: format!("NEW sender (fingerprint {}…)", &fph[..16]),
                    record: true,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(b: u8) -> [u8; 32] {
        [b; 32]
    }

    #[test]
    fn round_trips_through_disk() {
        let d = tempfile::tempdir().unwrap();
        let mut s = TrustStore::default();
        s.add("alice", fp(1), 100).unwrap();
        s.record_tofu(fp(2), 200);
        s.save(d.path()).unwrap();
        let loaded = TrustStore::load(d.path()).unwrap();
        assert_eq!(loaded.get(&fp(1)).unwrap().name.as_deref(), Some("alice"));
        assert!(loaded.get(&fp(2)).unwrap().name.is_none());
    }

    #[test]
    fn is_named_contact_only_for_named_rows() {
        let mut s = TrustStore::default();
        s.add("alice", fp(1), 100).unwrap();
        s.record_tofu(fp(2), 200);
        assert!(s.is_named_contact(&fp(1)));
        assert!(!s.is_named_contact(&fp(2)));
        assert!(!s.is_named_contact(&fp(3)));
    }

    #[test]
    fn record_tofu_is_idempotent() {
        let mut s = TrustStore::default();
        assert!(s.record_tofu(fp(1), 100));
        assert!(!s.record_tofu(fp(1), 999));
        assert_eq!(s.get(&fp(1)).unwrap().first_seen, 100);
    }

    #[test]
    fn add_names_an_unnamed_row() {
        let mut s = TrustStore::default();
        s.record_tofu(fp(1), 100);
        s.add("bob", fp(1), 100).unwrap();
        assert_eq!(s.get(&fp(1)).unwrap().name.as_deref(), Some("bob"));
        assert_eq!(s.list().len(), 1);
    }

    #[test]
    fn add_rejects_duplicate_name_for_other_fp() {
        let mut s = TrustStore::default();
        s.add("alice", fp(1), 100).unwrap();
        assert!(s.add("alice", fp(2), 100).is_err());
    }

    #[test]
    fn add_renames_same_fp_ok() {
        let mut s = TrustStore::default();
        s.add("a", fp(1), 100).unwrap();
        s.add("a", fp(1), 100).unwrap();
        assert_eq!(s.list().len(), 1);
    }

    #[test]
    fn remove_by_name_and_by_hex() {
        let mut s = TrustStore::default();
        s.add("alice", fp(1), 100).unwrap();
        s.record_tofu(fp(2), 100);
        assert!(s.remove("alice").unwrap());
        assert!(s.remove(&hex(&fp(2))).unwrap());
        assert!(s.list().is_empty());
        assert!(!s.remove("nobody").unwrap());
    }

    #[test]
    fn fingerprint_parse_rejects_bad_length() {
        assert!(parse_fingerprint("abcd").is_err());
        assert!(parse_fingerprint(&"a".repeat(64)).is_ok());
    }

    #[test]
    fn fingerprint_parse_accepts_grouped_form() {
        let grouped = vec!["abcd"; 16].join(" ");
        assert_eq!(
            parse_fingerprint(&format!(" {grouped}\n")).unwrap(),
            parse_fingerprint(&"abcd".repeat(16)).unwrap()
        );
    }

    #[test]
    fn gate_known_named() {
        let mut s = TrustStore::default();
        s.add("alice", fp(1), 100).unwrap();
        assert_eq!(
            gate(&s, &fp(1), TrustMode::Tofu),
            Gate::Proceed {
                label: "from alice".into(),
                record: false
            }
        );
    }

    #[test]
    fn gate_known_unnamed() {
        let mut s = TrustStore::default();
        s.record_tofu(fp(1), 100);
        match gate(&s, &fp(1), TrustMode::Strict) {
            Gate::Proceed { label, record } => {
                assert_eq!(label, "from a known sender");
                assert!(!record);
            }
            g => panic!("{g:?}"),
        }
    }

    #[test]
    fn gate_new_tofu_proceeds_and_records() {
        let s = TrustStore::default();
        match gate(&s, &fp(9), TrustMode::Tofu) {
            Gate::Proceed { record, label } => {
                assert!(record);
                assert!(label.starts_with("NEW sender"));
            }
            g => panic!("{g:?}"),
        }
    }

    #[test]
    fn gate_new_strict_refuses() {
        let s = TrustStore::default();
        assert!(matches!(
            gate(&s, &fp(9), TrustMode::Strict),
            Gate::Refuse { .. }
        ));
    }
}
