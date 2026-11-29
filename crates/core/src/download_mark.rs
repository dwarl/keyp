//! Mark received files as downloaded from the internet (macOS quarantine, Windows Mark of the Web)
//! so the OS applies its usual first-open checks. Failures are logged, never fatal.

use std::fs;
use std::io;
use std::path::Path;

/// Mark one published path. No-op on Linux; on Windows only files are marked.
pub(crate) fn mark_downloaded(path: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    return macos::quarantine(path);
    #[cfg(windows)]
    return windows::zone_identifier(path);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Apply `mark` to `root` and everything below it, without following symlinks.
pub(crate) fn mark_tree(root: &Path, mark: impl Fn(&Path) -> io::Result<()>) {
    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let Ok(metadata) = path.symlink_metadata() else {
            continue;
        };
        if let Err(e) = mark(&path) {
            tracing::warn!("cannot mark {} as downloaded: {e}", path.display());
        }
        if metadata.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => pending.extend(entries.flatten().map(|e| e.path())),
                Err(e) => tracing::warn!("cannot list {}: {e}", path.display()),
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::CString;
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) const QUARANTINE: &[u8] = b"com.apple.quarantine\0";

    pub(super) fn quarantine(path: &Path) -> io::Result<()> {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let value = format!("0081;{secs:08x};keyp;");
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: both strings are NUL-terminated and `value` outlives the call.
        let rc = unsafe {
            libc::setxattr(
                path.as_ptr(),
                QUARANTINE.as_ptr().cast(),
                value.as_ptr().cast(),
                value.len(),
                0,
                libc::XATTR_NOFOLLOW,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::io::{self, Write};
    use std::path::Path;

    pub(super) const ZONE_IDENTIFIER: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

    pub(super) fn zone_identifier(path: &Path) -> io::Result<()> {
        if path.symlink_metadata()?.is_dir() {
            return Ok(());
        }
        let stream = format!("{}:Zone.Identifier", path.display());
        std::fs::File::create(stream)?.write_all(ZONE_IDENTIFIER.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        fs::write(dir.path().join("a/f1"), b"1").unwrap();
        fs::write(dir.path().join("a/b/f2"), b"2").unwrap();
        dir
    }

    #[test]
    fn mark_tree_visits_files_and_dirs() {
        let dir = tree();
        let seen = RefCell::new(Vec::new());
        mark_tree(&dir.path().join("a"), |p| {
            seen.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        assert_eq!(seen.borrow().len(), 4);
    }

    #[test]
    fn mark_tree_keeps_going_after_failures() {
        let dir = tree();
        let count = RefCell::new(0);
        mark_tree(&dir.path().join("a"), |_| {
            *count.borrow_mut() += 1;
            Err(io::Error::other("nope"))
        });
        assert_eq!(*count.borrow(), 4);
    }

    #[cfg(unix)]
    #[test]
    fn mark_tree_does_not_follow_symlinks() {
        let dir = tree();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("x"), b"x").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("a/link")).unwrap();
        let seen = RefCell::new(Vec::new());
        mark_tree(&dir.path().join("a"), |p| {
            seen.borrow_mut().push(p.to_path_buf());
            Ok(())
        });
        assert_eq!(seen.borrow().len(), 5);
        assert!(!seen.borrow().iter().any(|p| p.ends_with("x")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn quarantine_xattr_is_set() {
        let dir = tree();
        let file = dir.path().join("a/f1");
        mark_downloaded(&file).unwrap();
        let path = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(file.as_os_str()))
            .unwrap();
        let mut buf = [0u8; 128];
        // SAFETY: valid NUL-terminated strings and a writable buffer of the stated size.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                macos::QUARANTINE.as_ptr().cast(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        assert!(n > 0);
        let value = std::str::from_utf8(&buf[..n as usize]).unwrap();
        assert!(
            value.starts_with("0081;") && value.ends_with(";keyp;"),
            "{value}"
        );
    }

    #[cfg(target_os = "macos")]
    fn has_quarantine(path: &Path) -> bool {
        let path = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()))
            .unwrap();
        // SAFETY: valid NUL-terminated strings; a null buffer with size 0 only queries the size.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                macos::QUARANTINE.as_ptr().cast(),
                std::ptr::null_mut(),
                0,
                0,
                0,
            )
        };
        n > 0
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn publish_marks_files_and_directories() {
        use crate::manifest::Offer;
        use crate::staging::Staging;
        use keyp_wire::FileEntry;
        use std::collections::BTreeSet;

        let out = tempfile::tempdir().unwrap();
        let offer = Offer {
            files: vec![FileEntry {
                name: "d/sub/f".into(),
                size: 1,
                hash: [0; 32],
            }],
            dirs: vec![],
        };
        let staging = Staging::open(out.path(), &offer).unwrap();
        fs::create_dir_all(staging.path("d/sub")).unwrap();
        fs::write(staging.path("d/sub/f"), b"x").unwrap();
        let published = staging.publish(out.path(), &BTreeSet::from(["d"])).unwrap();
        assert_eq!(published, vec![out.path().join("d")]);
        assert!(has_quarantine(&out.path().join("d")));
        assert!(has_quarantine(&out.path().join("d/sub")));
        assert!(has_quarantine(&out.path().join("d/sub/f")));
    }

    #[cfg(windows)]
    #[test]
    fn zone_identifier_is_written() {
        let dir = tree();
        let file = dir.path().join("a/f1");
        mark_downloaded(&file).unwrap();
        let stream = format!("{}:Zone.Identifier", file.display());
        assert_eq!(
            fs::read_to_string(stream).unwrap(),
            windows::ZONE_IDENTIFIER
        );
    }
}
