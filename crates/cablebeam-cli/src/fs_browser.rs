use std::path::{Path, PathBuf};

use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FsEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_archive: bool,
    pub size: u64,
    pub mtime_secs: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FsListResponse {
    pub path: String,
    pub parent: Option<String>,
    pub roots: Vec<String>,
    pub entries: Vec<FsEntry>,
}

fn is_archive_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".zip")
        || lower.ends_with(".7z")
        || lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.zst")
        || lower.ends_with(".rar")
}

pub fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

fn clean_display_path(p: &Path) -> String {
    let s = p.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    s
}

pub fn available_roots() -> Vec<String> {
    let mut roots = Vec::new();
    if let Some(home) = user_home_dir() {
        roots.push(clean_display_path(&home));
    }

    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:\\", letter as char);
            if Path::new(&drive).exists() && !roots.contains(&drive) {
                roots.push(drive);
            }
        }
    }

    #[cfg(not(windows))]
    {
        for candidate in ["/", "/mnt", "/media", "/Volumes"] {
            let p = Path::new(candidate);
            if p.is_dir() {
                let s = candidate.to_string();
                if !roots.contains(&s) {
                    roots.push(s);
                }
            }
        }
    }

    roots
}

pub fn list_directory(requested: Option<&str>) -> std::io::Result<FsListResponse> {
    let target = match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => PathBuf::from(raw),
        None => user_home_dir().unwrap_or_else(|| {
            #[cfg(windows)]
            {
                PathBuf::from(r"C:\")
            }
            #[cfg(not(windows))]
            {
                PathBuf::from("/")
            }
        }),
    };

    let resolved = if target.is_dir() {
        std::fs::canonicalize(&target).unwrap_or(target)
    } else if let Some(parent) = target.parent().filter(|p| p.is_dir()) {
        std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf())
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("directory not found: {}", target.display()),
        ));
    };

    let parent = resolved
        .parent()
        .map(clean_display_path)
        .filter(|p| !p.is_empty() && p != &clean_display_path(&resolved));

    let mut entries = Vec::new();
    for item in std::fs::read_dir(&resolved)?.flatten() {
        let path = item.path();
        let name = item.file_name().to_string_lossy().into_owned();
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        let size = if is_dir { 0 } else { meta.len() };
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        entries.push(FsEntry {
            is_archive: !is_dir && is_archive_name(&name),
            name,
            path: clean_display_path(&path),
            is_dir,
            size,
            mtime_secs,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    Ok(FsListResponse {
        path: clean_display_path(&resolved),
        parent,
        roots: available_roots(),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_directory_sorts_dirs_first_and_flags_archives() {
        let base = std::env::temp_dir().join(format!(
            "cablebeam-fs-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("ZetaFolder")).unwrap();
        std::fs::write(base.join("alpha.zip"), b"pk").unwrap();
        std::fs::write(base.join("beta.bin"), b"1234").unwrap();

        let resp = list_directory(Some(base.to_str().unwrap())).unwrap();
        assert_eq!(resp.entries.len(), 3);
        assert!(resp.entries[0].is_dir);
        assert_eq!(resp.entries[0].name, "ZetaFolder");
        assert!(resp.entries[1].is_archive);
        assert_eq!(resp.entries[1].name, "alpha.zip");
        assert!(!resp.entries[2].is_archive);
        assert_eq!(resp.entries[2].size, 4);

        let _ = std::fs::remove_dir_all(&base);
    }
}
