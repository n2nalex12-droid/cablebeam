use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::{CoreError, Result};
use crate::protocol::FileEntry;
use crate::security::sanitize_relative_path;

/// Default chunk size: 4 MiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

/// Maximum allowed chunk size (16 MiB) so `ChunkData` frames stay well below `MAX_FRAME_PAYLOAD`.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Sample window used for adaptive entropy-aware Zstd compression (64 KiB).
pub const SAMPLE_SIZE: usize = 64 * 1024;

/// Default Zstd compression level.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Single file or directory entry discovered during source scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub file_index: u32,
    pub rel_path: String,
    #[serde(skip)]
    pub abs_path: PathBuf,
    pub size: u64,
    pub is_dir: bool,
    pub mtime_secs: i64,
    pub unix_mode: Option<u32>,
    pub chunk_count: u64,
}

impl ManifestEntry {
    pub fn to_file_entry(&self) -> FileEntry {
        FileEntry {
            file_index: self.file_index,
            rel_path: self.rel_path.clone(),
            size: self.size,
            is_dir: self.is_dir,
            mtime_secs: self.mtime_secs,
            unix_mode: self.unix_mode,
            chunk_count: self.chunk_count,
        }
    }
}

/// Deterministic manifest of all files and directories to transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub transfer_id: String,
    pub root_name: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub chunk_size: u32,
    pub entries: Vec<ManifestEntry>,
}

impl TransferManifest {
    pub fn to_file_entries(&self) -> Vec<FileEntry> {
        self.entries.iter().map(ManifestEntry::to_file_entry).collect()
    }
}

/// Computes the number of chunks required for a file of `size` bytes at `chunk_size`.
pub fn compute_chunk_count(size: u64, is_dir: bool, chunk_size: u32) -> u64 {
    if is_dir || size == 0 || chunk_size == 0 {
        0
    } else {
        size.div_ceil(chunk_size as u64)
    }
}

/// Computes the expected uncompressed length of `chunk_index` for a file of `file_size`.
pub fn expected_chunk_len(file_size: u64, chunk_size: u32, chunk_index: u64) -> usize {
    let cs = chunk_size as u64;
    let start = chunk_index.saturating_mul(cs);
    if start >= file_size {
        0
    } else {
        (file_size - start).min(cs) as usize
    }
}

fn extract_mtime_secs(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| match t.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).ok(),
            Err(e) => i64::try_from(e.duration().as_secs()).ok().map(|s| -s),
        })
        .unwrap_or(0)
}

#[cfg(unix)]
fn extract_unix_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode())
}

#[cfg(not(unix))]
fn extract_unix_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

fn path_to_forward_slashes(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(s) => {
                let text = s.to_str().ok_or_else(|| CoreError::UnsafePath {
                    raw: path.display().to_string(),
                    reason: "non-UTF-8 path component".to_owned(),
                })?;
                parts.push(text);
            }
            std::path::Component::CurDir => {}
            other => {
                return Err(CoreError::UnsafePath {
                    raw: path.display().to_string(),
                    reason: format!("unexpected path component: {other:?}"),
                });
            }
        }
    }
    Ok(parts.join("/"))
}

fn resolve_base_name(src: &Path) -> Result<String> {
    let candidate = if let Some(name) = src.file_name() {
        name.to_os_string()
    } else {
        let canon = fs::canonicalize(src).map_err(|_| CoreError::SourceNotFound(src.to_path_buf()))?;
        canon
            .file_name()
            .ok_or_else(|| CoreError::InvalidConfig(format!("source has no file name: {}", src.display())))?
            .to_os_string()
    };

    let s = candidate.to_str().ok_or_else(|| CoreError::UnsafePath {
        raw: src.display().to_string(),
        reason: "non-UTF-8 source name".to_owned(),
    })?;
    Ok(s.to_owned())
}

/// Scans one or more source files, `.zip` archives, or nested directories using `DEFAULT_CHUNK_SIZE`.
///
/// Produces a deterministic [`TransferManifest`] including empty directories and a stable
/// `transfer_id` derived from manifest metadata so interrupted transfers resume cleanly.
pub fn scan_sources(paths: &[PathBuf]) -> Result<TransferManifest> {
    scan_sources_with_chunk_size(paths, DEFAULT_CHUNK_SIZE)
}

/// Scans source paths with an explicit `chunk_size`.
pub fn scan_sources_with_chunk_size(
    paths: &[PathBuf],
    chunk_size: u32,
) -> Result<TransferManifest> {
    if paths.is_empty() {
        return Err(CoreError::InvalidConfig(
            "at least one source path must be provided".to_owned(),
        ));
    }
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(CoreError::InvalidConfig(format!(
            "chunk_size must be between 1 and {MAX_CHUNK_SIZE}, got {chunk_size}"
        )));
    }

    let mut entries = Vec::new();
    let mut seen_rel_paths = HashSet::new();
    let mut root_names = Vec::with_capacity(paths.len());

    for src in paths {
        if !src.exists() {
            return Err(CoreError::SourceNotFound(src.clone()));
        }
        let meta = fs::symlink_metadata(src)?;
        let base_name = resolve_base_name(src)?;
        root_names.push(base_name.clone());

        if meta.is_file() {
            sanitize_relative_path(&base_name)?;
            if !seen_rel_paths.insert(base_name.clone()) {
                return Err(CoreError::InvalidConfig(format!(
                    "duplicate relative path in source selection: {base_name}"
                )));
            }
            let size = meta.len();
            entries.push(ManifestEntry {
                file_index: 0,
                rel_path: base_name,
                abs_path: src.clone(),
                size,
                is_dir: false,
                mtime_secs: extract_mtime_secs(&meta),
                unix_mode: extract_unix_mode(&meta),
                chunk_count: compute_chunk_count(size, false, chunk_size),
            });
        } else if meta.is_dir() {
            for res in WalkDir::new(src).follow_links(false).sort_by_file_name() {
                let dent = res.map_err(|e| {
                    CoreError::Io(
                        e.into_io_error()
                            .unwrap_or_else(|| std::io::Error::other("walkdir error")),
                    )
                })?;
                let ft = dent.file_type();
                if !ft.is_file() && !ft.is_dir() {
                    // Skip symlinks, FIFOs, sockets, device nodes safely.
                    continue;
                }

                let rel_sub = dent
                    .path()
                    .strip_prefix(src)
                    .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
                let rel_path = if rel_sub.as_os_str().is_empty() {
                    base_name.clone()
                } else {
                    let sub_str = path_to_forward_slashes(rel_sub)?;
                    format!("{base_name}/{sub_str}")
                };

                sanitize_relative_path(&rel_path)?;
                if !seen_rel_paths.insert(rel_path.clone()) {
                    return Err(CoreError::InvalidConfig(format!(
                        "duplicate relative path in source selection: {rel_path}"
                    )));
                }

                let dmeta = dent.metadata().map_err(|e| {
                    CoreError::Io(
                        e.into_io_error()
                            .unwrap_or_else(|| std::io::Error::other("metadata error")),
                    )
                })?;
                let is_dir = ft.is_dir();
                let size = if is_dir { 0 } else { dmeta.len() };
                entries.push(ManifestEntry {
                    file_index: 0,
                    rel_path,
                    abs_path: dent.path().to_path_buf(),
                    size,
                    is_dir,
                    mtime_secs: extract_mtime_secs(&dmeta),
                    unix_mode: extract_unix_mode(&dmeta),
                    chunk_count: compute_chunk_count(size, is_dir, chunk_size),
                });
            }
        } else {
            return Err(CoreError::InvalidConfig(format!(
                "unsupported source file type: {}",
                src.display()
            )));
        }
    }

    // Deterministic ordering across platforms and filesystems.
    entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path).then(a.is_dir.cmp(&b.is_dir)));

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut id_hasher = blake3::Hasher::new();
    id_hasher.update(b"cablebeam-manifest-v1");
    id_hasher.update(&chunk_size.to_le_bytes());

    for (idx, entry) in entries.iter_mut().enumerate() {
        entry.file_index = u32::try_from(idx)
            .map_err(|_| CoreError::InvalidConfig("too many files in transfer".to_owned()))?;
        if !entry.is_dir {
            total_bytes = total_bytes.saturating_add(entry.size);
            total_files = total_files.saturating_add(1);
        }

        let path_bytes = entry.rel_path.as_bytes();
        id_hasher.update(&(path_bytes.len() as u32).to_le_bytes());
        id_hasher.update(path_bytes);
        id_hasher.update(&[u8::from(entry.is_dir)]);
        id_hasher.update(&entry.size.to_le_bytes());
        id_hasher.update(&entry.mtime_secs.to_le_bytes());
    }

    let hash = id_hasher.finalize();
    let transfer_id = hex::encode(&hash.as_bytes()[..16]);
    let root_name = if root_names.len() == 1 {
        root_names.into_iter().next().unwrap_or_else(|| "transfer".to_owned())
    } else {
        format!("{} items", root_names.len())
    };

    Ok(TransferManifest {
        transfer_id,
        root_name,
        total_bytes,
        total_files,
        chunk_size,
        entries,
    })
}

/// Tests Zstd compression on up to the first 64 KiB of `sample`.
///
/// Returns `true` only if the compressed output is at most 95% of the sample size,
/// allowing incompressible files (`.rpf`, `.zip`, `.pak`, `.mp4`, encrypted/random blobs)
/// to stream at raw wire speed without wasting CPU.
pub fn should_compress_sample(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    let window = &sample[..sample.len().min(SAMPLE_SIZE)];
    match zstd::bulk::compress(window, DEFAULT_ZSTD_LEVEL) {
        Ok(compressed) => compressed.len().saturating_mul(100) <= window.len().saturating_mul(95),
        Err(_) => false,
    }
}

/// Compresses a chunk payload with `zstd::bulk`.
pub fn compress_chunk(data: &[u8], level: i32) -> Result<Vec<u8>> {
    zstd::bulk::compress(data, level).map_err(|e| CoreError::Compression(e.to_string()))
}

/// Decompresses a chunk payload with `zstd::bulk`, bounded by `max_uncompressed_size`.
pub fn decompress_chunk(data: &[u8], max_uncompressed_size: usize) -> Result<Vec<u8>> {
    zstd::bulk::decompress(data, max_uncompressed_size)
        .map_err(|e| CoreError::Compression(e.to_string()))
}

/// Computes the 32-byte BLAKE3 digest of an in-memory chunk.
pub fn hash_chunk(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Streams a file from disk in 1 MiB blocks to compute its full BLAKE3 hash without
/// loading multi-gigabyte files into RAM.
pub fn hash_file_streaming(path: &Path) -> Result<[u8; 32]> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Reads a single chunk from `path` at `chunk_index * chunk_size` using positional I/O.
pub fn read_chunk_at(
    path: &Path,
    chunk_index: u64,
    chunk_size: u32,
    file_size: u64,
) -> Result<Bytes> {
    let len = expected_chunk_len(file_size, chunk_size, chunk_index);
    if len == 0 {
        return Ok(Bytes::new());
    }
    let offset = chunk_index
        .checked_mul(chunk_size as u64)
        .ok_or_else(|| CoreError::InvalidConfig("chunk offset overflow".to_owned()))?;

    let file = File::open(path)?;
    let mut buf = vec![0u8; len];
    read_exact_at_platform(&file, &mut buf, offset)?;
    Ok(Bytes::from(buf))
}

#[cfg(unix)]
fn read_exact_at_platform(file: &File, buf: &mut [u8], offset: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)?;
    Ok(())
}

#[cfg(windows)]
fn read_exact_at_platform(file: &File, mut buf: &mut [u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF during seek_read",
            )));
        }
        buf = &mut buf[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn read_exact_at_platform(mut file: &File, buf: &mut [u8], offset: u64) -> Result<()> {
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(offset))?;
    file.read_exact(buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use tempfile::TempDir;

    #[test]
    fn adaptive_zstd_skips_random_and_compresses_text() {
        let mut random_buf = vec![0u8; 128 * 1024];
        rand::thread_rng().fill_bytes(&mut random_buf);
        assert!(
            !should_compress_sample(&random_buf),
            "random/incompressible data should bypass compression"
        );

        let text = b"CableBeam high-speed USB4/LAN transfer log line with repetitive JSON fields. "
            .repeat(1500);
        assert!(
            should_compress_sample(&text),
            "repetitive text should trigger compression"
        );

        let compressed = compress_chunk(&text, DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(compressed.len() < text.len() / 2);
        let decompressed = decompress_chunk(&compressed, text.len()).unwrap();
        assert_eq!(decompressed, text);
    }

    #[test]
    fn scan_sources_is_deterministic_and_handles_empty_dirs_and_archives() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("GameMod");
        let empty_dir = root.join("empty_sub");
        let nested_dir = root.join("x64").join("dlc");
        fs::create_dir_all(&empty_dir).unwrap();
        fs::create_dir_all(&nested_dir).unwrap();

        fs::write(root.join("archive.zip"), b"PK\x03\x04dummyzip").unwrap();
        fs::write(nested_dir.join("patch.rpf"), vec![7u8; 9000]).unwrap();

        let m1 = scan_sources_with_chunk_size(std::slice::from_ref(&root), 4096).unwrap();
        let m2 = scan_sources_with_chunk_size(std::slice::from_ref(&root), 4096).unwrap();

        assert_eq!(m1.transfer_id, m2.transfer_id);
        assert_eq!(m1.root_name, "GameMod");
        assert_eq!(m1.total_files, 2);
        assert_eq!(m1.total_bytes, 12 + 9000);

        let rels: Vec<&str> = m1.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(rels.contains(&"GameMod"));
        assert!(rels.contains(&"GameMod/empty_sub"));
        assert!(rels.contains(&"GameMod/archive.zip"));
        assert!(rels.contains(&"GameMod/x64"));
        assert!(rels.contains(&"GameMod/x64/dlc"));
        assert!(rels.contains(&"GameMod/x64/dlc/patch.rpf"));

        let empty_entry = m1
            .entries
            .iter()
            .find(|e| e.rel_path == "GameMod/empty_sub")
            .unwrap();
        assert!(empty_entry.is_dir);
        assert_eq!(empty_entry.chunk_count, 0);

        let rpf_entry = m1
            .entries
            .iter()
            .find(|e| e.rel_path == "GameMod/x64/dlc/patch.rpf")
            .unwrap();
        assert_eq!(rpf_entry.chunk_count, 3); // 9000 / 4096 -> 3 chunks
    }
}
