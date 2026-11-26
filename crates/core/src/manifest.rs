//! What is being offered: collecting local sources (sender) and validating peer paths (receiver).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use keyp_wire::FileEntry;

use crate::staging::PREFIX;
use crate::{hash_and_size, CoreError, CoreResult};

/// Upper bound on files plus empty directories in one offer.
pub(crate) const MAX_ENTRIES: usize = 100_000;
/// Upper bound on the summed length of all paths, so a peer cannot size our memory use.
pub(crate) const MAX_PATH_BYTES: usize = 16 * 1024 * 1024;
const MAX_PATH_LEN: usize = 4096;

/// Everything being offered in one transfer. Paths are relative, with `/` separators.
#[derive(Debug, Clone, Default)]
pub struct Offer {
    pub files: Vec<FileEntry>,
    /// Directories with nothing in them; all others are implied by the file paths.
    pub dirs: Vec<String>,
}

impl Offer {
    /// Sum of all file sizes. Saturates: the sizes are peer-supplied.
    pub fn total_size(&self) -> u64 {
        self.files
            .iter()
            .fold(0, |sum, file| sum.saturating_add(file.size))
    }

    /// The distinct first path components: what will appear in the destination directory.
    pub fn top_level(&self) -> BTreeSet<&str> {
        self.files
            .iter()
            .map(|file| file.name.as_str())
            .chain(self.dirs.iter().map(String::as_str))
            .map(|path| path.split('/').next().unwrap_or(path))
            .collect()
    }
}

/// A hashed set of local files, ready to be sent.
#[derive(Debug)]
pub struct Source {
    pub(crate) offer: Offer,
    /// Local path of each entry in `offer.files`, in the same order.
    pub(crate) paths: Vec<PathBuf>,
    skipped: Vec<PathBuf>,
}

impl Source {
    pub fn offer(&self) -> &Offer {
        &self.offer
    }

    /// Symlinks and special files found inside directories, which are not sent.
    pub fn skipped(&self) -> &[PathBuf] {
        &self.skipped
    }
}

/// Walk and hash `paths` (files or directories). Done before any peer is involved, so a long
/// hashing pass does not eat into key lifetimes or connection timeouts.
pub async fn prepare(paths: &[PathBuf]) -> CoreResult<Source> {
    let mut source = Source {
        offer: Offer::default(),
        paths: Vec::new(),
        skipped: Vec::new(),
    };
    let mut roots = BTreeSet::new();
    let mut path_bytes = 0usize;
    let mut pending = Vec::new();

    for path in paths {
        let name = root_name(path).await?;
        if !roots.insert(name.clone()) {
            return Err(CoreError::Source(format!(
                "two sources are both named {name}"
            )));
        }
        // A symlink named explicitly is followed; ones found while walking are not.
        let metadata = tokio::fs::metadata(path)
            .await
            .map_err(|e| unreadable(path, &e))?;
        pending.push((path.clone(), name, metadata));
    }
    pending.reverse();

    while let Some((path, name, metadata)) = pending.pop() {
        if metadata.is_dir() {
            let mut children = Vec::new();
            let mut entries = tokio::fs::read_dir(&path)
                .await
                .map_err(|e| unreadable(&path, &e))?;
            while let Some(entry) = entries
                .next_entry()
                .await
                .map_err(|e| unreadable(&path, &e))?
            {
                let child = entry.path();
                let metadata = entry.metadata().await.map_err(|e| unreadable(&child, &e))?;
                if !metadata.is_file() && !metadata.is_dir() {
                    source.skipped.push(child);
                    continue;
                }
                let file_name = entry.file_name();
                let file_name = file_name.to_str().ok_or_else(|| not_utf8(&child))?;
                if is_staging_name(file_name) {
                    source.skipped.push(child);
                    continue;
                }
                children.push((child, format!("{name}/{file_name}"), metadata));
            }
            if children.is_empty() {
                path_bytes += check_path(&name)?;
                source.offer.dirs.push(name);
            }
            // Reverse order on the stack so that entries come out sorted by name.
            children.sort_by(|a, b| b.1.cmp(&a.1));
            pending.extend(children);
        } else if metadata.is_file() {
            path_bytes += check_path(&name)?;
            let mut file = tokio::fs::File::open(&path)
                .await
                .map_err(|e| unreadable(&path, &e))?;
            let (size, hash) = hash_and_size(&mut file)
                .await
                .map_err(|e| CoreError::Source(format!("{}: {e}", path.display())))?;
            source.offer.files.push(FileEntry { name, size, hash });
            source.paths.push(path);
        } else {
            return Err(CoreError::Source(format!(
                "{} is neither a file nor a directory",
                path.display()
            )));
        }
        if source.offer.files.len() + source.offer.dirs.len() > MAX_ENTRIES
            || path_bytes > MAX_PATH_BYTES
        {
            return Err(CoreError::Source("too many files to send".to_string()));
        }
    }
    if roots.is_empty() {
        return Err(CoreError::Source("nothing to send".to_string()));
    }
    source.skipped.sort();
    Ok(source)
}

/// The name a source path will have on the other side (`.` and `..` are resolved first).
async fn root_name(path: &Path) -> CoreResult<String> {
    let resolved;
    let name = match path.file_name() {
        Some(name) => name,
        None => {
            resolved = tokio::fs::canonicalize(path)
                .await
                .map_err(|e| unreadable(path, &e))?;
            resolved
                .file_name()
                .ok_or_else(|| CoreError::Source(format!("{} has no file name", path.display())))?
        }
    };
    Ok(name.to_str().ok_or_else(|| not_utf8(path))?.to_string())
}

fn unreadable(path: &Path, error: &std::io::Error) -> CoreError {
    CoreError::Source(format!("cannot read {}: {error}", path.display()))
}

fn not_utf8(path: &Path) -> CoreError {
    CoreError::Source(format!("{} is not a UTF-8 name", path.display()))
}

/// [`validate_path`] for a local source, returning the path length.
fn check_path(path: &str) -> CoreResult<usize> {
    if validate_path(path) {
        Ok(path.len())
    } else {
        Err(CoreError::Source(format!(
            "unsupported file name: {}",
            path.escape_debug()
        )))
    }
}

/// Names reserved for partial data: received as content, expiry would later delete it.
fn is_staging_name(part: &str) -> bool {
    part.to_ascii_lowercase().starts_with(PREFIX)
}

/// Whether `path` is a plain relative path that cannot leave the directory it is joined to.
/// Unsafe paths are refused rather than rewritten, so two entries can never silently collide.
pub(crate) fn validate_path(path: &str) -> bool {
    path.len() <= MAX_PATH_LEN
        && path.split('/').all(|part| {
            // Windows: drive letters and data streams (`:`), and silently trimmed trailing
            // dots and spaces, which could turn a name into `..`.
            let windows_unsafe = cfg!(windows)
                && (part.contains(':')
                    || part.ends_with(['.', ' '])
                    || is_windows_device_name(part));
            !matches!(part, "" | "." | "..")
                && !part.contains('\\')
                && !part.chars().any(char::is_control)
                && !windows_unsafe
                && !is_staging_name(part)
        })
}

/// Whether Windows maps `part` to a device (`NUL.txt` opens `NUL`), whatever the extension.
/// Compiled everywhere so it is tested everywhere; only applied on Windows.
fn is_windows_device_name(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" => true,
        _ => upper
            .strip_prefix("COM")
            .or_else(|| upper.strip_prefix("LPT"))
            .is_some_and(|n| {
                matches!(n, "¹" | "²" | "³") || (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
            }),
    }
}

#[cfg(test)]
mod tests {
    use super::is_windows_device_name;

    #[test]
    fn windows_device_names_are_recognised() {
        for part in [
            "CON",
            "con",
            "Prn",
            "aux",
            "NUL",
            "COM1",
            "com9",
            "LPT1",
            "lpt9",
            "COM0",
            "LPT0",
            "COM¹",
            "COM²",
            "com³",
            "LPT¹",
            "LPT²",
            "lpt³",
            "NUL.txt",
            "con.tar.gz",
            "nul .txt",
            "CONIN$",
            "conout$",
        ] {
            assert!(is_windows_device_name(part), "{part:?}");
        }
    }

    #[test]
    fn ordinary_names_are_not_device_names() {
        for part in [
            "CONSOLE",
            "console.log",
            "icon",
            "NULL",
            "COM",
            "COM10",
            "LPT",
            "COM⁴",
            "AUXILIARY.txt",
            ".con",
            " NUL",
            "a.CON",
            "file.txt",
        ] {
            assert!(!is_windows_device_name(part), "{part:?}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn device_names_are_allowed_off_windows() {
        assert!(super::validate_path("dir/NUL.txt"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::validate_path;

    #[test]
    fn names_windows_would_reinterpret_are_refused() {
        for path in [
            "C:",
            "dir/C:x",
            "file:stream",
            "dir./x",
            "name ",
            ".. ",
            "a\\b",
        ] {
            assert!(!validate_path(path), "{path:?}");
        }
        assert!(validate_path("dir/file.txt"));
    }

    #[test]
    fn device_names_are_refused() {
        for path in ["CON", "dir/nul.txt", "aux/file", "COM1.tar.gz", "lpt²"] {
            assert!(!validate_path(path), "{path:?}");
        }
        assert!(validate_path("console/file.txt"));
    }
}
