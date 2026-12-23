use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(not(any(unix, windows)))]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::chunker::{
    compute_chunk_count, expected_chunk_len, hash_chunk, hash_file_streaming, MAX_CHUNK_SIZE,
};
use crate::error::{CoreError, Result};
use crate::protocol::{FileEntry, FileResumeInfo};
use crate::security::{constant_time_eq, sanitize_relative_path};

const STATE_MAGIC: [u8; 4] = *b"CBST";
const STATE_VERSION: u8 = 1;
const STATE_HEADER_LEN: usize = 66;

/// Compact 64-bit word-backed chunk verification bitmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkBitmap {
    num_chunks: u64,
    words: Vec<u64>,
}

impl ChunkBitmap {
    /// Creates an empty bitmap tracking `num_chunks` chunks.
    pub fn new(num_chunks: u64) -> Self {
        let word_count = usize::try_from(num_chunks.div_ceil(64)).unwrap_or(0);
        Self {
            num_chunks,
            words: vec![0u64; word_count],
        }
    }

    /// Reconstructs a bitmap from serialized words, validating length and clearing trailing bits.
    pub fn from_words(num_chunks: u64, mut words: Vec<u64>) -> Result<Self> {
        let expected_words = usize::try_from(num_chunks.div_ceil(64))
            .map_err(|_| CoreError::ResumeMismatch("bitmap too large".to_owned()))?;
        if words.len() != expected_words {
            return Err(CoreError::ResumeMismatch(format!(
                "bitmap word count mismatch: expected {expected_words}, got {}",
                words.len()
            )));
        }
        // Mask out any unused bits in the final word.
        let rem = (num_chunks % 64) as u32;
        if rem != 0 {
            if let Some(last) = words.last_mut() {
                *last &= (1u64 << rem) - 1;
            }
        }
        Ok(Self { num_chunks, words })
    }

    pub fn num_chunks(&self) -> u64 {
        self.num_chunks
    }

    pub fn words(&self) -> &[u64] {
        &self.words
    }

    pub fn is_set(&self, idx: u64) -> bool {
        if idx >= self.num_chunks {
            return false;
        }
        let word_idx = (idx / 64) as usize;
        let bit_idx = (idx % 64) as u32;
        self.words
            .get(word_idx)
            .is_some_and(|w| (w & (1u64 << bit_idx)) != 0)
    }

    pub fn set(&mut self, idx: u64) -> bool {
        if idx >= self.num_chunks {
            return false;
        }
        let word_idx = (idx / 64) as usize;
        let bit_idx = (idx % 64) as u32;
        if let Some(w) = self.words.get_mut(word_idx) {
            let mask = 1u64 << bit_idx;
            let was_set = (*w & mask) != 0;
            *w |= mask;
            !was_set
        } else {
            false
        }
    }

    pub fn clear(&mut self, idx: u64) {
        if idx >= self.num_chunks {
            return;
        }
        let word_idx = (idx / 64) as usize;
        let bit_idx = (idx % 64) as u32;
        if let Some(w) = self.words.get_mut(word_idx) {
            *w &= !(1u64 << bit_idx);
        }
    }

    pub fn count_set(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }

    pub fn is_complete(&self) -> bool {
        self.count_set() == self.num_chunks
    }

    pub fn missing_chunks(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for idx in 0..self.num_chunks {
            if !self.is_set(idx) {
                out.push(idx);
            }
        }
        out
    }

    pub fn verified_bytes(&self, file_size: u64, chunk_size: u32) -> u64 {
        if self.num_chunks == 0 || file_size == 0 {
            return 0;
        }
        let mut total = 0u64;
        for idx in 0..self.num_chunks {
            if self.is_set(idx) {
                total = total.saturating_add(expected_chunk_len(file_size, chunk_size, idx) as u64);
            }
        }
        total
    }
}

struct FileSlotState {
    bitmap: ChunkBitmap,
    finalized: bool,
    part_file: Option<File>,
}

struct FileEntryResume {
    entry: FileEntry,
    dest_path: PathBuf,
    part_path: PathBuf,
    state_path: PathBuf,
    rel_path_hash: [u8; 32],
    state: Mutex<FileSlotState>,
}

/// Manages staging `.part` files and binary `.state.bin` chunk bitmaps under
/// `<dest_dir>/.cablebeam/<transfer_id>/` so interrupted multi-gigabyte transfers
/// resume at exact verified chunk boundaries and finalize atomically.
pub struct ResumeStore {
    dest_dir: PathBuf,
    cablebeam_root: PathBuf,
    state_dir: PathBuf,
    transfer_id: String,
    chunk_size: u32,
    files: Vec<FileEntryResume>,
}

impl ResumeStore {
    /// Opens an existing resume store or initializes a new one under `<dest_dir>/.cablebeam/<transfer_id>/`.
    ///
    /// Strictly validates `transfer_id` and every `FileEntry::rel_path` via [`sanitize_relative_path`].
    pub fn open_or_create(
        dest_dir: &Path,
        transfer_id: &str,
        chunk_size: u32,
        entries: &[FileEntry],
    ) -> Result<Self> {
        if transfer_id.is_empty()
            || !transfer_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(CoreError::UnsafePath {
                raw: transfer_id.to_owned(),
                reason: "invalid transfer_id".to_owned(),
            });
        }
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(CoreError::InvalidConfig(format!(
                "invalid chunk_size {chunk_size}"
            )));
        }

        let cablebeam_root = dest_dir.join(".cablebeam");
        let state_dir = cablebeam_root.join(transfer_id);
        fs::create_dir_all(&state_dir)?;

        let mut files = Vec::with_capacity(entries.len());

        for (expected_idx, entry) in entries.iter().enumerate() {
            if entry.file_index as usize != expected_idx {
                return Err(CoreError::MalformedFrame(format!(
                    "non-contiguous file_index: expected {expected_idx}, got {}",
                    entry.file_index
                )));
            }
            let expected_chunks = compute_chunk_count(entry.size, entry.is_dir, chunk_size);
            if entry.chunk_count != expected_chunks {
                return Err(CoreError::ResumeMismatch(format!(
                    "chunk_count mismatch for {}: expected {expected_chunks}, got {}",
                    entry.rel_path, entry.chunk_count
                )));
            }

            let sanitized = sanitize_relative_path(&entry.rel_path)?;
            let dest_path = dest_dir.join(sanitized);
            let part_path = state_dir.join(format!("file_{}.part", entry.file_index));
            let state_path = state_dir.join(format!("file_{}.state.bin", entry.file_index));
            let rel_path_hash = hash_chunk(entry.rel_path.as_bytes());

            let (mut bitmap, mut finalized) =
                load_file_state(&state_path, chunk_size, entry.size, entry.chunk_count, &rel_path_hash)
                    .unwrap_or_else(|| (ChunkBitmap::new(entry.chunk_count), false));

            if finalized {
                if entry.is_dir {
                    if !dest_path.is_dir() {
                        finalized = false;
                        bitmap = ChunkBitmap::new(0);
                    }
                } else {
                    let valid_dest = fs::metadata(&dest_path)
                        .map(|m| m.is_file() && m.len() == entry.size)
                        .unwrap_or(false);
                    if !valid_dest {
                        finalized = false;
                        bitmap = ChunkBitmap::new(entry.chunk_count);
                    }
                }
            } else if !entry.is_dir {
                // Reconcile bitmap with actual `.part` file length on disk so crash-truncated
                // chunks are never mistakenly treated as verified.
                match fs::metadata(&part_path) {
                    Ok(meta) if meta.is_file() => {
                        let disk_len = meta.len();
                        for idx in 0..entry.chunk_count {
                            if bitmap.is_set(idx) {
                                let end = idx
                                    .saturating_mul(chunk_size as u64)
                                    .saturating_add(expected_chunk_len(entry.size, chunk_size, idx) as u64);
                                if end > disk_len {
                                    bitmap.clear(idx);
                                }
                            }
                        }
                    }
                    _ => {
                        bitmap = ChunkBitmap::new(entry.chunk_count);
                    }
                }
            }

            let slot = FileSlotState {
                bitmap,
                finalized,
                part_file: None,
            };
            // Persist reconciled state if needed when partial state existed.
            if state_path.exists() {
                save_file_state(
                    &state_path,
                    slot.finalized,
                    chunk_size,
                    entry.size,
                    &rel_path_hash,
                    &slot.bitmap,
                )?;
            }

            files.push(FileEntryResume {
                entry: entry.clone(),
                dest_path,
                part_path,
                state_path,
                rel_path_hash,
                state: Mutex::new(slot),
            });
        }

        Ok(Self {
            dest_dir: dest_dir.to_path_buf(),
            cablebeam_root,
            state_dir,
            transfer_id: transfer_id.to_owned(),
            chunk_size,
            files,
        })
    }

    pub fn dest_dir(&self) -> &Path {
        &self.dest_dir
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn transfer_id(&self) -> &str {
        &self.transfer_id
    }

    pub fn chunk_size(&self) -> u32 {
        self.chunk_size
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn file_entry(&self, file_index: u32) -> Option<&FileEntry> {
        self.files.get(file_index as usize).map(|f| &f.entry)
    }

    /// Creates all directory entries in the destination directory.
    pub fn create_directories(&self) -> Result<()> {
        for f in &self.files {
            if f.entry.is_dir {
                fs::create_dir_all(&f.dest_path)?;
                let _ = apply_metadata_to_path(&f.dest_path, f.entry.mtime_secs, f.entry.unix_mode);
                let mut guard = f
                    .state
                    .lock()
                    .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;
                guard.finalized = true;
                save_file_state(
                    &f.state_path,
                    true,
                    self.chunk_size,
                    0,
                    &f.rel_path_hash,
                    &guard.bitmap,
                )?;
            }
        }
        Ok(())
    }

    /// Returns per-file resume bitmaps to send back in `TransferAccept`.
    pub fn resume_info(&self) -> Result<Vec<FileResumeInfo>> {
        let mut out = Vec::with_capacity(self.files.len());
        for f in &self.files {
            let guard = f
                .state
                .lock()
                .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;
            out.push(FileResumeInfo {
                file_index: f.entry.file_index,
                num_chunks: guard.bitmap.num_chunks(),
                verified_chunks: guard.bitmap.words().to_vec(),
            });
        }
        Ok(out)
    }

    /// Returns the total number of bytes already verified on disk across all files.
    pub fn bytes_already_verified(&self) -> Result<u64> {
        let mut total = 0u64;
        for f in &self.files {
            if f.entry.is_dir {
                continue;
            }
            let guard = f
                .state
                .lock()
                .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;
            total = total.saturating_add(guard.bitmap.verified_bytes(f.entry.size, self.chunk_size));
        }
        Ok(total)
    }

    /// Verifies `uncompressed_data` against `expected_hash`, writes it at exact offset
    /// `chunk_index * chunk_size` in `.part`, and updates the persistent chunk bitmap.
    ///
    /// Returns `Ok(true)` if the chunk was newly verified and written, or `Ok(false)` if it was
    /// already verified.
    pub fn write_verified_chunk(
        &self,
        file_index: u32,
        chunk_index: u64,
        uncompressed_data: &[u8],
        expected_hash: &[u8; 32],
    ) -> Result<bool> {
        let f = self.files.get(file_index as usize).ok_or_else(|| {
            CoreError::MalformedFrame(format!("invalid file_index: {file_index}"))
        })?;

        if f.entry.is_dir {
            return Err(CoreError::MalformedFrame(format!(
                "cannot write chunk to directory entry {}",
                f.entry.rel_path
            )));
        }
        if chunk_index >= f.entry.chunk_count {
            return Err(CoreError::MalformedFrame(format!(
                "chunk_index {chunk_index} out of bounds (count {})",
                f.entry.chunk_count
            )));
        }

        let expected_len = expected_chunk_len(f.entry.size, self.chunk_size, chunk_index);
        if uncompressed_data.len() != expected_len {
            return Err(CoreError::IntegrityMismatch(format!(
                "chunk {chunk_index} length mismatch for {}: expected {expected_len}, got {}",
                f.entry.rel_path,
                uncompressed_data.len()
            )));
        }

        let actual_hash = hash_chunk(uncompressed_data);
        if !constant_time_eq(&actual_hash, expected_hash) {
            return Err(CoreError::IntegrityMismatch(format!(
                "BLAKE3 mismatch on {} chunk {chunk_index}",
                f.entry.rel_path
            )));
        }

        let offset = chunk_index
            .checked_mul(self.chunk_size as u64)
            .ok_or_else(|| CoreError::InvalidConfig("chunk offset overflow".to_owned()))?;

        let mut guard = f
            .state
            .lock()
            .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;

        if guard.finalized || guard.bitmap.is_set(chunk_index) {
            return Ok(false);
        }

        if guard.part_file.is_none() {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&f.part_path)?;
            guard.part_file = Some(file);
        }

        let part = guard
            .part_file
            .as_mut()
            .ok_or_else(|| CoreError::Io(std::io::Error::other("missing part file handle")))?;
        write_all_at_platform(part, uncompressed_data, offset)?;

        guard.bitmap.set(chunk_index);
        save_file_state(
            &f.state_path,
            false,
            self.chunk_size,
            f.entry.size,
            &f.rel_path_hash,
            &guard.bitmap,
        )?;

        Ok(true)
    }

    pub fn is_file_complete(&self, file_index: u32) -> Result<bool> {
        let f = self.files.get(file_index as usize).ok_or_else(|| {
            CoreError::MalformedFrame(format!("invalid file_index: {file_index}"))
        })?;
        let guard = f
            .state
            .lock()
            .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;
        Ok(guard.finalized || guard.bitmap.is_complete())
    }

    pub fn is_transfer_complete(&self) -> Result<bool> {
        for f in &self.files {
            let guard = f
                .state
                .lock()
                .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;
            if !guard.finalized {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Finalizes a file once all chunks are verified: optionally checks full-file BLAKE3,
    /// sets mtime/permissions, and atomically moves `.part` to `<dest_dir>/<sanitized_rel_path>`.
    pub fn finalize_file(
        &self,
        file_index: u32,
        expected_full_blake3: Option<&[u8; 32]>,
    ) -> Result<PathBuf> {
        let f = self.files.get(file_index as usize).ok_or_else(|| {
            CoreError::MalformedFrame(format!("invalid file_index: {file_index}"))
        })?;

        let mut guard = f
            .state
            .lock()
            .map_err(|_| CoreError::TaskJoin("resume mutex poisoned".to_owned()))?;

        if guard.finalized {
            if f.entry.is_dir && f.dest_path.is_dir() {
                return Ok(f.dest_path.clone());
            }
            if !f.entry.is_dir
                && fs::metadata(&f.dest_path)
                    .map(|m| m.is_file() && m.len() == f.entry.size)
                    .unwrap_or(false)
            {
                return Ok(f.dest_path.clone());
            }
        }

        if f.entry.is_dir {
            fs::create_dir_all(&f.dest_path)?;
            let _ = apply_metadata_to_path(&f.dest_path, f.entry.mtime_secs, f.entry.unix_mode);
            guard.finalized = true;
            save_file_state(
                &f.state_path,
                true,
                self.chunk_size,
                0,
                &f.rel_path_hash,
                &guard.bitmap,
            )?;
            return Ok(f.dest_path.clone());
        }

        if !guard.bitmap.is_complete() {
            let missing = guard.bitmap.missing_chunks();
            return Err(CoreError::ResumeMismatch(format!(
                "cannot finalize {}: {} chunks still missing",
                f.entry.rel_path,
                missing.len()
            )));
        }

        // Flush and close `.part` handle before hashing/renaming.
        if let Some(part) = guard.part_file.take() {
            part.sync_all()?;
        } else if f.entry.size == 0 && !f.part_path.exists() {
            File::create(&f.part_path)?;
        }

        let part_meta = fs::metadata(&f.part_path)?;
        if part_meta.len() != f.entry.size {
            return Err(CoreError::IntegrityMismatch(format!(
                "part file size mismatch for {}: expected {}, got {}",
                f.entry.rel_path,
                f.entry.size,
                part_meta.len()
            )));
        }

        if let Some(expected_hash) = expected_full_blake3 {
            let actual = hash_file_streaming(&f.part_path)?;
            if !constant_time_eq(&actual, expected_hash) {
                return Err(CoreError::IntegrityMismatch(format!(
                    "full-file BLAKE3 mismatch for {}",
                    f.entry.rel_path
                )));
            }
        }

        if let Some(parent) = f.dest_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Apply mtime and permissions before atomic move into place.
        let _ = apply_metadata_to_file(&f.part_path, f.entry.mtime_secs, f.entry.unix_mode);

        atomic_move(&f.part_path, &f.dest_path)?;

        guard.finalized = true;
        save_file_state(
            &f.state_path,
            true,
            self.chunk_size,
            f.entry.size,
            &f.rel_path_hash,
            &guard.bitmap,
        )?;

        Ok(f.dest_path.clone())
    }

    /// Removes `.cablebeam/<transfer_id>/` once the entire transfer completes, and removes
    /// `.cablebeam/` itself if no other active transfers remain.
    pub fn cleanup_transfer(&self) -> Result<()> {
        if self.state_dir.exists() {
            fs::remove_dir_all(&self.state_dir)?;
        }
        // Only succeeds if `.cablebeam` is now empty.
        let _ = fs::remove_dir(&self.cablebeam_root);
        Ok(())
    }
}

fn load_file_state(
    state_path: &Path,
    expected_chunk_size: u32,
    expected_file_size: u64,
    expected_num_chunks: u64,
    expected_rel_path_hash: &[u8; 32],
) -> Option<(ChunkBitmap, bool)> {
    let data = fs::read(state_path).ok()?;
    if data.len() < STATE_HEADER_LEN {
        return None;
    }
    if data[0..4] != STATE_MAGIC || data[4] != STATE_VERSION {
        return None;
    }
    let finalized = data[5] != 0;
    let chunk_size = u32::from_le_bytes([data[6], data[7], data[8], data[9]]);
    let file_size = u64::from_le_bytes([
        data[10], data[11], data[12], data[13], data[14], data[15], data[16], data[17],
    ]);
    let num_chunks = u64::from_le_bytes([
        data[18], data[19], data[20], data[21], data[22], data[23], data[24], data[25],
    ]);
    let mut path_hash = [0u8; 32];
    path_hash.copy_from_slice(&data[26..58]);
    let word_count = u64::from_le_bytes([
        data[58], data[59], data[60], data[61], data[62], data[63], data[64], data[65],
    ]);

    if chunk_size != expected_chunk_size
        || file_size != expected_file_size
        || num_chunks != expected_num_chunks
        || !constant_time_eq(&path_hash, expected_rel_path_hash)
    {
        return None;
    }

    let word_count_usize = usize::try_from(word_count).ok()?;
    let expected_len = STATE_HEADER_LEN.checked_add(word_count_usize.checked_mul(8)?)?;
    if data.len() != expected_len {
        return None;
    }

    let mut words = Vec::with_capacity(word_count_usize);
    for chunk in data[STATE_HEADER_LEN..].as_chunks::<8>().0 {
        words.push(u64::from_le_bytes(*chunk));
    }

    let bitmap = ChunkBitmap::from_words(num_chunks, words).ok()?;
    Some((bitmap, finalized))
}

fn save_file_state(
    state_path: &Path,
    finalized: bool,
    chunk_size: u32,
    file_size: u64,
    rel_path_hash: &[u8; 32],
    bitmap: &ChunkBitmap,
) -> Result<()> {
    let words = bitmap.words();
    let mut buf = Vec::with_capacity(STATE_HEADER_LEN + words.len() * 8);
    buf.extend_from_slice(&STATE_MAGIC);
    buf.push(STATE_VERSION);
    buf.push(u8::from(finalized));
    buf.extend_from_slice(&chunk_size.to_le_bytes());
    buf.extend_from_slice(&file_size.to_le_bytes());
    buf.extend_from_slice(&bitmap.num_chunks().to_le_bytes());
    buf.extend_from_slice(rel_path_hash);
    buf.extend_from_slice(&(words.len() as u64).to_le_bytes());
    for &w in words {
        buf.extend_from_slice(&w.to_le_bytes());
    }

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(state_path)?;
    file.write_all(&buf)?;
    Ok(())
}

fn atomic_move(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Cross-device fallback (or Windows destination overwrite if needed)
            if dst.exists() {
                let _ = fs::remove_file(dst);
                if fs::rename(src, dst).is_ok() {
                    return Ok(());
                }
            }
            if e.kind() == std::io::ErrorKind::CrossesDevices {
                fs::copy(src, dst)?;
                fs::remove_file(src)?;
                Ok(())
            } else {
                Err(CoreError::Io(e))
            }
        }
    }
}

fn apply_metadata_to_file(path: &Path, mtime_secs: i64, unix_mode: Option<u32>) -> Result<()> {
    if mtime_secs >= 0 {
        let f = OpenOptions::new().write(true).open(path)?;
        let ts = UNIX_EPOCH + Duration::from_secs(mtime_secs as u64);
        let _ = f.set_modified(ts);
    }
    apply_unix_mode(path, unix_mode);
    Ok(())
}

fn apply_metadata_to_path(path: &Path, _mtime_secs: i64, unix_mode: Option<u32>) -> Result<()> {
    apply_unix_mode(path, unix_mode);
    Ok(())
}

#[cfg(unix)]
fn apply_unix_mode(path: &Path, unix_mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = unix_mode {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
fn apply_unix_mode(_path: &Path, _unix_mode: Option<u32>) {}

#[cfg(unix)]
fn write_all_at_platform(file: &mut File, data: &[u8], offset: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(data, offset)?;
    Ok(())
}

#[cfg(windows)]
fn write_all_at_platform(file: &mut File, mut data: &[u8], mut offset: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        let n = file.seek_write(data, offset)?;
        if n == 0 {
            return Err(CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "seek_write wrote 0 bytes",
            )));
        }
        data = &data[n..];
        offset += n as u64;
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn write_all_at_platform(file: &mut File, data: &[u8], offset: u64) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn resume_bitmap_handles_mid_transfer_corruption_and_completion() {
        let dest = TempDir::new().unwrap();
        let chunk_size = 1024u32;
        let payload = vec![0x42u8; 2500]; // 3 chunks: 1024 + 1024 + 452
        let full_hash = hash_chunk(&payload);

        let entry = FileEntry {
            file_index: 0,
            rel_path: "sub/test.bin".to_owned(),
            size: payload.len() as u64,
            is_dir: false,
            mtime_secs: 1_700_000_000,
            unix_mode: None,
            chunk_count: 3,
        };

        // Session 1: write chunks 0 and 2, reject corrupted chunk 1, then drop store.
        {
            let store =
                ResumeStore::open_or_create(
                    dest.path(),
                    "tx_abc123",
                    chunk_size,
                    std::slice::from_ref(&entry),
                )
                    .unwrap();

            let c0 = &payload[0..1024];
            let h0 = hash_chunk(c0);
            assert!(store.write_verified_chunk(0, 0, c0, &h0).unwrap());

            // Corrupt chunk 1 must be rejected and NOT marked in bitmap.
            let mut bad_c1 = payload[1024..2048].to_vec();
            let h1 = hash_chunk(&bad_c1);
            bad_c1[10] ^= 0xFF;
            let err = store.write_verified_chunk(0, 1, &bad_c1, &h1).unwrap_err();
            assert!(matches!(err, CoreError::IntegrityMismatch(_)));

            let c2 = &payload[2048..2500];
            let h2 = hash_chunk(c2);
            assert!(store.write_verified_chunk(0, 2, c2, &h2).unwrap());

            let info = store.resume_info().unwrap();
            let bm = ChunkBitmap::from_words(info[0].num_chunks, info[0].verified_chunks.clone())
                .unwrap();
            assert!(bm.is_set(0));
            assert!(!bm.is_set(1));
            assert!(bm.is_set(2));
            assert_eq!(store.bytes_already_verified().unwrap(), 1024 + 452);
        }

        // Session 2: reopen ResumeStore, verify only chunk 1 is missing, write chunk 1, finalize, cleanup.
        {
            let store =
                ResumeStore::open_or_create(dest.path(), "tx_abc123", chunk_size, &[entry])
                    .unwrap();
            let info = store.resume_info().unwrap();
            let bm = ChunkBitmap::from_words(info[0].num_chunks, info[0].verified_chunks.clone())
                .unwrap();
            assert_eq!(bm.missing_chunks(), vec![1]);

            let c1 = &payload[1024..2048];
            let h1 = hash_chunk(c1);
            assert!(store.write_verified_chunk(0, 1, c1, &h1).unwrap());

            let final_path = store.finalize_file(0, Some(&full_hash)).unwrap();
            assert_eq!(final_path, dest.path().join("sub").join("test.bin"));
            assert_eq!(fs::read(&final_path).unwrap(), payload);

            assert!(store.is_transfer_complete().unwrap());
            store.cleanup_transfer().unwrap();
            assert!(!dest.path().join(".cablebeam").exists());
        }
    }

    #[test]
    fn resume_store_rejects_metadata_mismatch_and_resets_safely() {
        let dest = TempDir::new().unwrap();
        let entry_v1 = FileEntry {
            file_index: 0,
            rel_path: "data.bin".to_owned(),
            size: 1024,
            is_dir: false,
            mtime_secs: 100,
            unix_mode: None,
            chunk_count: 1,
        };

        {
            let store =
                ResumeStore::open_or_create(dest.path(), "tx_meta", 1024, &[entry_v1]).unwrap();
            let data = vec![1u8; 1024];
            let h = hash_chunk(&data);
            store.write_verified_chunk(0, 0, &data, &h).unwrap();
            assert_eq!(store.bytes_already_verified().unwrap(), 1024);
        }

        // Reopen with changed file size under same transfer_id -> must invalidate old bitmap.
        let entry_v2 = FileEntry {
            file_index: 0,
            rel_path: "data.bin".to_owned(),
            size: 2048,
            is_dir: false,
            mtime_secs: 100,
            unix_mode: None,
            chunk_count: 2,
        };
        let store2 =
            ResumeStore::open_or_create(dest.path(), "tx_meta", 1024, &[entry_v2]).unwrap();
        assert_eq!(store2.bytes_already_verified().unwrap(), 0);
    }
}
