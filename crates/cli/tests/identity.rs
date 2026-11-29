//! `keyp identity show/export/import` against isolated config dirs.

use std::path::Path;
use std::process::{Command, Output};

fn keyp(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_keyp"))
        .env("KEYP_CONFIG_DIR", config)
        .args(args)
        .output()
        .unwrap()
}

/// The printed (grouped) form.
fn show_grouped(config: &Path) -> String {
    let out = keyp(config, &["identity", "show"]);
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// The fingerprint as 64 hex chars, as stored on disk.
fn show(config: &Path) -> String {
    show_grouped(config).replace(' ', "")
}

#[test]
fn show_prints_the_grouped_fingerprint() {
    let a = tempfile::tempdir().unwrap();
    let grouped = show_grouped(a.path());
    assert_eq!(grouped.len(), 79);
    assert_eq!(grouped.split(' ').count(), 16);
    assert!(grouped.split(' ').all(|g| g.len() == 4));
}

fn path_str(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn export_import_round_trip_keeps_fingerprint() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let file = tmp.path().join("id.pem");
    let fp = show(&a);
    assert!(keyp(&a, &["identity", "export", path_str(&file)])
        .status
        .success());
    assert!(keyp(&b, &["identity", "import", path_str(&file)])
        .status
        .success());
    assert_eq!(show(&b), fp);
}

#[test]
fn export_refuses_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("id.pem");
    std::fs::write(&file, b"keep me").unwrap();
    let out = keyp(tmp.path(), &["identity", "export", path_str(&file)]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(&file).unwrap(), b"keep me");
}

#[cfg(unix)]
#[test]
fn export_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("id.pem");
    let out = keyp(tmp.path(), &["identity", "export", path_str(&file)]);
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("secret key")
            || String::from_utf8_lossy(&out.stdout).contains("secret key")
    );
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn import_invalid_file_leaves_identity_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let a = tmp.path().join("a");
    let before = show(&a);
    let bad = tmp.path().join("bad.pem");
    std::fs::write(&bad, b"not a pem").unwrap();
    let out = keyp(&a, &["identity", "import", path_str(&bad), "--force"]);
    assert!(!out.status.success());
    assert_eq!(show(&a), before);
    let baks = std::fs::read_dir(&a)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("bak")
        })
        .count();
    assert_eq!(baks, 0);
}

#[test]
fn import_different_requires_force() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let file = tmp.path().join("id.pem");
    show(&a);
    let before = show(&b);
    keyp(&a, &["identity", "export", path_str(&file)]);
    let out = keyp(&b, &["identity", "import", path_str(&file)]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--force"));
    assert_eq!(show(&b), before);
}

#[test]
fn import_backs_up_existing() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    let file = tmp.path().join("id.pem");
    let fp_a = show(&a);
    let fp_b = show(&b);
    keyp(&a, &["identity", "export", path_str(&file)]);
    let out = keyp(&b, &["identity", "import", path_str(&file), "--force"]);
    assert!(out.status.success());
    assert_eq!(show(&b), fp_a);
    let backup = std::fs::read_dir(&b)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("identity.pem.bak-")
        })
        .expect("backup file");
    let old = keyp_identity::Identity::load(&backup).unwrap();
    assert_eq!(old.fingerprint(), fp_b);
}

#[test]
fn back_to_back_forced_imports_keep_every_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let (a, b, c) = (
        tmp.path().join("a"),
        tmp.path().join("b"),
        tmp.path().join("c"),
    );
    let (fa, fb) = (tmp.path().join("a.pem"), tmp.path().join("b.pem"));
    let (fp_a, fp_b, fp_c) = (show(&a), show(&b), show(&c));
    keyp(&a, &["identity", "export", path_str(&fa)]);
    keyp(&b, &["identity", "export", path_str(&fb)]);
    assert!(keyp(&c, &["identity", "import", path_str(&fa), "--force"])
        .status
        .success());
    assert!(keyp(&c, &["identity", "import", path_str(&fb), "--force"])
        .status
        .success());
    assert_eq!(show(&c), fp_b);
    let mut found: Vec<String> = std::fs::read_dir(&c)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains("identity.pem.bak-"))
        .map(|p| keyp_identity::Identity::load(&p).unwrap().fingerprint())
        .collect();
    found.sort();
    let mut want = vec![fp_c, fp_a];
    want.sort();
    assert_eq!(found, want);
    let leftovers = std::fs::read_dir(&c)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("tmp")
        })
        .count();
    assert_eq!(leftovers, 0);
}
