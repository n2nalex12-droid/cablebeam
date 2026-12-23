pub mod chunker;
pub mod error;
pub mod protocol;
pub mod resume;
pub mod security;

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

pub use chunker::{
    compress_chunk, decompress_chunk, hash_chunk, hash_file_streaming, scan_sources,
    scan_sources_with_chunk_size, should_compress_sample, ManifestEntry, TransferManifest,
    DEFAULT_CHUNK_SIZE, DEFAULT_ZSTD_LEVEL, MAX_CHUNK_SIZE, SAMPLE_SIZE,
};
pub use error::{CoreError, Result};
pub use protocol::{
    read_frame, read_frame_opt, write_frame, FileEntry, FileResumeInfo, Frame, FrameType,
    CHUNK_DATA_HEADER_LEN, FLAG_ZSTD, FRAME_HEADER_LEN, MAGIC, MAX_FRAME_PAYLOAD,
    PROTOCOL_VERSION,
};
pub use resume::{ChunkBitmap, ResumeStore};
pub use security::{
    compute_auth_proof, compute_server_auth_proof, constant_time_eq, generate_nonce,
    sanitize_relative_path, verify_auth_proof, verify_server_auth_proof,
};

/// Compression behavior for chunk payloads.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionMode {
    /// Sample the first 64 KiB of each file; skip Zstd if compressed size > 95%.
    #[default]
    Auto,
    /// Disable Zstd compression completely.
    Off,
    /// Always attempt Zstd compression on every chunk (falls back to raw if >= raw size).
    Force,
}

/// Configuration for a CableBeam transfer session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferConfig {
    pub chunk_size: u32,
    pub max_streams: usize,
    pub compression: CompressionMode,
    pub zstd_level: i32,
    pub verify_full_file_hash: bool,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_CHUNK_SIZE,
            max_streams: 4,
            compression: CompressionMode::Auto,
            zstd_level: DEFAULT_ZSTD_LEVEL,
            verify_full_file_hash: true,
        }
    }
}

impl TransferConfig {
    pub fn validate(&self) -> Result<()> {
        if self.chunk_size == 0 || self.chunk_size > MAX_CHUNK_SIZE {
            return Err(CoreError::InvalidConfig(format!(
                "chunk_size must be between 1 and {MAX_CHUNK_SIZE}, got {}",
                self.chunk_size
            )));
        }
        if self.max_streams == 0 {
            return Err(CoreError::InvalidConfig(
                "max_streams must be at least 1".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Role of the local endpoint in a transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferRole {
    Sender,
    Receiver,
}

/// Lifecycle state of a transfer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    Connecting,
    Authenticating,
    Negotiating,
    Transferring,
    Verifying,
    Completed,
    Failed,
    Cancelled,
}

/// Real-time progress snapshot consumed by the CLI and Web UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: String,
    pub role: TransferRole,
    pub state: TransferState,
    pub files_done: u64,
    pub total_files: u64,
    pub bytes_transferred: u64,
    pub bytes_skipped_resumed: u64,
    pub total_bytes: u64,
    pub current_file: Option<String>,
    pub speed_bps: u64,
    pub compressed_saved_bytes: u64,
    pub started_at: DateTime<Utc>,
}

/// Authenticated remote peer identity returned after handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub device_name: String,
    pub os: String,
    pub protocol_version: u8,
}

#[derive(Debug, Clone, Copy)]
struct ChunkTask {
    file_index: u32,
    chunk_index: u64,
}

struct SharedProgress {
    transfer_id: Mutex<String>,
    role: TransferRole,
    state: Mutex<TransferState>,
    files_done: AtomicU64,
    total_files: AtomicU64,
    bytes_transferred: AtomicU64,
    bytes_skipped_resumed: AtomicU64,
    total_bytes: AtomicU64,
    current_file: Mutex<Option<String>>,
    compressed_saved_bytes: AtomicU64,
    started_at: DateTime<Utc>,
    tx: watch::Sender<TransferProgress>,
}

impl SharedProgress {
    fn new(
        transfer_id: String,
        role: TransferRole,
        total_files: u64,
        total_bytes: u64,
    ) -> Self {
        let started_at = Utc::now();
        let initial = TransferProgress {
            transfer_id: transfer_id.clone(),
            role,
            state: TransferState::Connecting,
            files_done: 0,
            total_files,
            bytes_transferred: 0,
            bytes_skipped_resumed: 0,
            total_bytes,
            current_file: None,
            speed_bps: 0,
            compressed_saved_bytes: 0,
            started_at,
        };
        let (tx, _) = watch::channel(initial);
        Self {
            transfer_id: Mutex::new(transfer_id),
            role,
            state: Mutex::new(TransferState::Connecting),
            files_done: AtomicU64::new(0),
            total_files: AtomicU64::new(total_files),
            bytes_transferred: AtomicU64::new(0),
            bytes_skipped_resumed: AtomicU64::new(0),
            total_bytes: AtomicU64::new(total_bytes),
            current_file: Mutex::new(None),
            compressed_saved_bytes: AtomicU64::new(0),
            started_at,
            tx,
        }
    }

    fn snapshot(&self) -> TransferProgress {
        let bytes_transferred = self.bytes_transferred.load(Ordering::Relaxed);
        let elapsed_ms = (Utc::now() - self.started_at).num_milliseconds().max(1) as u64;
        let speed_bps = bytes_transferred.saturating_mul(1000) / elapsed_ms;

        TransferProgress {
            transfer_id: self
                .transfer_id
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default(),
            role: self.role,
            state: self
                .state
                .lock()
                .map(|g| *g)
                .unwrap_or(TransferState::Failed),
            files_done: self.files_done.load(Ordering::Relaxed),
            total_files: self.total_files.load(Ordering::Relaxed),
            bytes_transferred,
            bytes_skipped_resumed: self.bytes_skipped_resumed.load(Ordering::Relaxed),
            total_bytes: self.total_bytes.load(Ordering::Relaxed),
            current_file: self.current_file.lock().ok().and_then(|g| g.clone()),
            speed_bps,
            compressed_saved_bytes: self.compressed_saved_bytes.load(Ordering::Relaxed),
            started_at: self.started_at,
        }
    }

    fn emit(&self) {
        let _ = self.tx.send(self.snapshot());
    }

    fn set_state(&self, new_state: TransferState) {
        if let Ok(mut guard) = self.state.lock() {
            *guard = new_state;
        }
        self.emit();
    }

    fn set_current_file(&self, path: Option<String>) {
        if let Ok(mut guard) = self.current_file.lock() {
            *guard = path;
        }
    }
}

/// High-level sender session orchestrating PIN authentication, resume negotiation,
/// multi-stream pipelined chunk dispatch, adaptive Zstd compression, and progress reporting.
pub struct SenderSession {
    manifest: TransferManifest,
    pin: String,
    device_name: String,
    config: TransferConfig,
    queue: Mutex<VecDeque<ChunkTask>>,
    compression_decisions: Mutex<Vec<Option<bool>>>,
    cancelled: AtomicBool,
    progress: Arc<SharedProgress>,
}

impl SenderSession {
    pub fn new(
        manifest: TransferManifest,
        pin: impl Into<String>,
        device_name: impl Into<String>,
        config: TransferConfig,
    ) -> Result<Self> {
        config.validate()?;
        if manifest.chunk_size != config.chunk_size {
            return Err(CoreError::InvalidConfig(format!(
                "manifest chunk_size ({}) does not match TransferConfig chunk_size ({})",
                manifest.chunk_size, config.chunk_size
            )));
        }

        let entry_count = manifest.entries.len();
        let progress = Arc::new(SharedProgress::new(
            manifest.transfer_id.clone(),
            TransferRole::Sender,
            manifest.total_files,
            manifest.total_bytes,
        ));

        Ok(Self {
            manifest,
            pin: pin.into(),
            device_name: device_name.into(),
            config,
            queue: Mutex::new(VecDeque::new()),
            compression_decisions: Mutex::new(vec![None; entry_count]),
            cancelled: AtomicBool::new(false),
            progress,
        })
    }

    pub fn manifest(&self) -> &TransferManifest {
        &self.manifest
    }

    pub fn config(&self) -> &TransferConfig {
        &self.config
    }

    pub fn subscribe_progress(&self) -> watch::Receiver<TransferProgress> {
        self.progress.tx.subscribe()
    }

    pub fn progress(&self) -> TransferProgress {
        self.progress.snapshot()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
        self.progress.set_state(TransferState::Cancelled);
    }

    /// Performs the `Hello` -> `AuthChallenge` -> `AuthProof` -> `AuthOk` handshake
    /// without sending the PIN in plaintext.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<PeerInfo> {
        self.progress.set_state(TransferState::Authenticating);
        let client_nonce = generate_nonce();

        write_frame(
            stream,
            0,
            &Frame::Hello {
                device_name: self.device_name.clone(),
                os: std::env::consts::OS.to_owned(),
                protocol_version: PROTOCOL_VERSION,
                nonce: client_nonce,
            },
        )
        .await?;

        let (_, challenge) = read_frame(stream).await?;
        let (server_nonce, peer_info) = match challenge {
            Frame::AuthChallenge {
                nonce,
                device_name,
                os,
                protocol_version,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::UnsupportedVersion(protocol_version));
                }
                (
                    nonce,
                    PeerInfo {
                        device_name,
                        os,
                        protocol_version,
                    },
                )
            }
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                return Err(CoreError::Cancelled(reason));
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                return Err(CoreError::UnexpectedFrame {
                    expected: "AuthChallenge".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                });
            }
        };

        let proof = compute_auth_proof(&self.pin, &client_nonce, &server_nonce);
        write_frame(stream, 0, &Frame::AuthProof { proof }).await?;

        let (_, auth_ok) = read_frame(stream).await?;
        match auth_ok {
            Frame::AuthOk {
                accepted,
                server_proof,
                reason,
            } => {
                if !accepted {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::AuthenticationFailed(
                        reason.unwrap_or_else(|| "rejected by receiver".to_owned()),
                    ));
                }
                if !verify_server_auth_proof(&self.pin, &client_nonce, &server_nonce, &server_proof)
                {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::AuthenticationFailed(
                        "receiver failed mutual PIN verification".to_owned(),
                    ));
                }
                Ok(peer_info)
            }
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                Err(CoreError::Cancelled(reason))
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                Err(CoreError::UnexpectedFrame {
                    expected: "AuthOk".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                })
            }
        }
    }

    /// Sends `TransferOffer`, receives `TransferAccept` with resume bitmaps,
    /// and populates the pending chunk queue skipping already-verified chunks.
    pub async fn negotiate_offer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<()> {
        self.progress.set_state(TransferState::Negotiating);

        write_frame(
            stream,
            0,
            &Frame::TransferOffer {
                transfer_id: self.manifest.transfer_id.clone(),
                root_name: self.manifest.root_name.clone(),
                total_bytes: self.manifest.total_bytes,
                total_files: self.manifest.total_files,
                chunk_size: self.manifest.chunk_size,
                files: self.manifest.to_file_entries(),
            },
        )
        .await?;

        let (_, resp) = read_frame(stream).await?;
        let resume_bitmaps = match resp {
            Frame::TransferAccept {
                accepted,
                reason,
                resume_bitmaps,
            } => {
                if !accepted {
                    self.progress.set_state(TransferState::Cancelled);
                    return Err(CoreError::TransferRejected(
                        reason.unwrap_or_else(|| "transfer rejected by receiver".to_owned()),
                    ));
                }
                resume_bitmaps
            }
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                return Err(CoreError::Cancelled(reason));
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                return Err(CoreError::UnexpectedFrame {
                    expected: "TransferAccept".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                });
            }
        };

        let mut bitmaps_by_file: Vec<Option<ChunkBitmap>> = vec![None; self.manifest.entries.len()];
        for info in resume_bitmaps {
            if let Some(slot) = bitmaps_by_file.get_mut(info.file_index as usize) {
                let bm = ChunkBitmap::from_words(info.num_chunks, info.verified_chunks)?;
                *slot = Some(bm);
            }
        }

        let mut pending = VecDeque::new();
        let mut skipped_bytes = 0u64;

        for entry in &self.manifest.entries {
            if entry.is_dir || entry.chunk_count == 0 {
                continue;
            }
            let bm_opt = bitmaps_by_file
                .get(entry.file_index as usize)
                .and_then(|o| o.as_ref());

            for chunk_idx in 0..entry.chunk_count {
                let already_done = bm_opt.is_some_and(|bm| bm.is_set(chunk_idx));
                if already_done {
                    let len = chunker::expected_chunk_len(
                        entry.size,
                        self.manifest.chunk_size,
                        chunk_idx,
                    ) as u64;
                    skipped_bytes = skipped_bytes.saturating_add(len);
                } else {
                    pending.push_back(ChunkTask {
                        file_index: entry.file_index,
                        chunk_index: chunk_idx,
                    });
                }
            }
        }

        {
            let mut q = self
                .queue
                .lock()
                .map_err(|_| CoreError::TaskJoin("sender queue poisoned".to_owned()))?;
            *q = pending;
        }

        self.progress
            .bytes_skipped_resumed
            .store(skipped_bytes, Ordering::Relaxed);
        self.progress.set_state(TransferState::Transferring);
        Ok(())
    }

    fn pop_next_task(&self) -> Result<Option<ChunkTask>> {
        let mut q = self
            .queue
            .lock()
            .map_err(|_| CoreError::TaskJoin("sender queue poisoned".to_owned()))?;
        Ok(q.pop_front())
    }

    fn decide_compression(&self, file_index: u32, raw: &[u8]) -> Result<bool> {
        match self.config.compression {
            CompressionMode::Off => Ok(false),
            CompressionMode::Force => Ok(true),
            CompressionMode::Auto => {
                let mut guard = self
                    .compression_decisions
                    .lock()
                    .map_err(|_| CoreError::TaskJoin("compression cache poisoned".to_owned()))?;
                if let Some(Some(cached)) = guard.get(file_index as usize) {
                    return Ok(*cached);
                }
                let decision = should_compress_sample(raw);
                if let Some(slot) = guard.get_mut(file_index as usize) {
                    *slot = Some(decision);
                }
                Ok(decision)
            }
        }
    }

    /// Drives one parallel data stream until the shared chunk queue is empty.
    pub async fn run_data_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        stream_id: u16,
    ) -> Result<()> {
        let chunk_size = self.manifest.chunk_size;
        let zstd_level = self.config.zstd_level;

        while let Some(task) = self.pop_next_task()? {
            if self.cancelled.load(Ordering::Relaxed) {
                let _ = write_frame(
                    stream,
                    stream_id,
                    &Frame::Cancel {
                        reason: "cancelled by sender".to_owned(),
                    },
                )
                .await;
                return Err(CoreError::Cancelled("cancelled by sender".to_owned()));
            }

            let entry = &self.manifest.entries[task.file_index as usize];
            let abs_path = entry.abs_path.clone();
            let file_size = entry.size;
            let rel_path = entry.rel_path.clone();
            let chunk_index = task.chunk_index;

            self.progress.set_current_file(Some(rel_path));

            let raw = tokio::task::spawn_blocking(move || {
                chunker::read_chunk_at(&abs_path, chunk_index, chunk_size, file_size)
            })
            .await
            .map_err(|e| CoreError::TaskJoin(e.to_string()))??;

            let raw_len = raw.len();
            let should_compress = self.decide_compression(task.file_index, &raw)?;

            let (blake3_hash, flags, payload_bytes) = tokio::task::spawn_blocking(move || {
                let digest = hash_chunk(&raw);
                if should_compress && !raw.is_empty() {
                    if let Ok(compressed) = compress_chunk(&raw, zstd_level) {
                        if compressed.len() < raw.len() {
                            return (digest, FLAG_ZSTD, Bytes::from(compressed));
                        }
                    }
                }
                (digest, 0u8, raw)
            })
            .await
            .map_err(|e| CoreError::TaskJoin(e.to_string()))?;

            let saved = if flags & FLAG_ZSTD != 0 {
                raw_len.saturating_sub(payload_bytes.len()) as u64
            } else {
                0
            };

            write_frame(
                stream,
                stream_id,
                &Frame::ChunkData {
                    file_index: task.file_index,
                    chunk_index,
                    flags,
                    uncompressed_len: raw_len as u32,
                    blake3_hash,
                    data: payload_bytes,
                },
            )
            .await?;

            let (_, ack) = read_frame(stream).await?;
            match ack {
                Frame::ChunkAck {
                    file_index,
                    chunk_index: ack_chunk,
                    ok,
                    error,
                } => {
                    if file_index != task.file_index || ack_chunk != chunk_index {
                        self.progress.set_state(TransferState::Failed);
                        return Err(CoreError::MalformedFrame(format!(
                            "ChunkAck mismatch: expected ({}, {}), got ({file_index}, {ack_chunk})",
                            task.file_index, chunk_index
                        )));
                    }
                    if !ok {
                        self.progress.set_state(TransferState::Failed);
                        return Err(CoreError::IntegrityMismatch(
                            error.unwrap_or_else(|| "receiver rejected chunk".to_owned()),
                        ));
                    }
                }
                Frame::Cancel { reason } => {
                    self.progress.set_state(TransferState::Cancelled);
                    return Err(CoreError::Cancelled(reason));
                }
                other => {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::UnexpectedFrame {
                        expected: "ChunkAck".to_owned(),
                        got: format!("{:?}", other.frame_type()),
                    });
                }
            }

            self.progress
                .bytes_transferred
                .fetch_add(raw_len as u64, Ordering::Relaxed);
            if saved > 0 {
                self.progress
                    .compressed_saved_bytes
                    .fetch_add(saved, Ordering::Relaxed);
            }
            self.progress.emit();
        }

        Ok(())
    }

    /// Sends `FileComplete` for every file (with optional full-file BLAKE3 verification)
    /// and concludes with `TransferComplete`.
    pub async fn finalize_transfer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<TransferProgress> {
        self.progress.set_state(TransferState::Verifying);

        for entry in &self.manifest.entries {
            if entry.is_dir {
                continue;
            }
            let full_blake3 = if self.config.verify_full_file_hash {
                let p = entry.abs_path.clone();
                tokio::task::spawn_blocking(move || hash_file_streaming(&p))
                    .await
                    .map_err(|e| CoreError::TaskJoin(e.to_string()))??
            } else {
                [0u8; 32]
            };

            write_frame(
                stream,
                0,
                &Frame::FileComplete {
                    file_index: entry.file_index,
                    full_blake3,
                },
            )
            .await?;

            self.progress.files_done.fetch_add(1, Ordering::Relaxed);
            self.progress.emit();
        }

        write_frame(
            stream,
            0,
            &Frame::TransferComplete {
                total_bytes_verified: self.manifest.total_bytes,
            },
        )
        .await?;

        let (_, ack) = read_frame(stream).await?;
        match ack {
            Frame::TransferComplete {
                total_bytes_verified,
            } => {
                if total_bytes_verified != self.manifest.total_bytes {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::IntegrityMismatch(format!(
                        "total verified bytes mismatch: expected {}, got {total_bytes_verified}",
                        self.manifest.total_bytes
                    )));
                }
                self.progress.set_current_file(None);
                self.progress.set_state(TransferState::Completed);
                Ok(self.progress.snapshot())
            }
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                Err(CoreError::Cancelled(reason))
            }
            Frame::Error { message, .. } => {
                self.progress.set_state(TransferState::Failed);
                Err(CoreError::IntegrityMismatch(message))
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                Err(CoreError::UnexpectedFrame {
                    expected: "TransferComplete".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                })
            }
        }
    }

    /// Runs the full transfer end-to-end on a single bidirectional stream.
    pub async fn run_transfer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<TransferProgress> {
        self.handshake(stream).await?;
        self.negotiate_offer(stream).await?;
        self.run_data_stream(stream, 1).await?;
        self.finalize_transfer(stream).await
    }
}

struct ChunkPayload {
    file_index: u32,
    chunk_index: u64,
    flags: u8,
    uncompressed_len: u32,
    blake3_hash: [u8; 32],
    data: Bytes,
}

/// High-level receiver session orchestrating PIN challenge verification, `ResumeStore`
/// initialization, multi-stream chunk reception, full-file verification, and cleanup.
pub struct ReceiverSession {
    dest_dir: PathBuf,
    pin: String,
    device_name: String,
    config: TransferConfig,
    progress: Arc<SharedProgress>,
}

impl ReceiverSession {
    pub fn new(
        dest_dir: impl Into<PathBuf>,
        pin: impl Into<String>,
        device_name: impl Into<String>,
        config: TransferConfig,
    ) -> Result<Self> {
        config.validate()?;
        let progress = Arc::new(SharedProgress::new(
            String::new(),
            TransferRole::Receiver,
            0,
            0,
        ));
        Ok(Self {
            dest_dir: dest_dir.into(),
            pin: pin.into(),
            device_name: device_name.into(),
            config,
            progress,
        })
    }

    pub fn subscribe_progress(&self) -> watch::Receiver<TransferProgress> {
        self.progress.tx.subscribe()
    }

    pub fn progress(&self) -> TransferProgress {
        self.progress.snapshot()
    }

    /// Performs the receiver side of `Hello` -> `AuthChallenge` -> `AuthProof` -> `AuthOk`.
    pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<PeerInfo> {
        self.progress.set_state(TransferState::Authenticating);

        let (_, hello) = read_frame(stream).await?;
        let (client_nonce, peer_info) = match hello {
            Frame::Hello {
                device_name,
                os,
                protocol_version,
                nonce,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::UnsupportedVersion(protocol_version));
                }
                (
                    nonce,
                    PeerInfo {
                        device_name,
                        os,
                        protocol_version,
                    },
                )
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                return Err(CoreError::UnexpectedFrame {
                    expected: "Hello".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                });
            }
        };

        let server_nonce = generate_nonce();
        write_frame(
            stream,
            0,
            &Frame::AuthChallenge {
                nonce: server_nonce,
                device_name: self.device_name.clone(),
                os: std::env::consts::OS.to_owned(),
                protocol_version: PROTOCOL_VERSION,
            },
        )
        .await?;

        let (_, proof_frame) = read_frame(stream).await?;
        let client_proof = match proof_frame {
            Frame::AuthProof { proof } => proof,
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                return Err(CoreError::Cancelled(reason));
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                return Err(CoreError::UnexpectedFrame {
                    expected: "AuthProof".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                });
            }
        };

        if !verify_auth_proof(&self.pin, &client_nonce, &server_nonce, &client_proof) {
            let _ = write_frame(
                stream,
                0,
                &Frame::AuthOk {
                    accepted: false,
                    server_proof: [0u8; 32],
                    reason: Some("invalid PIN".to_owned()),
                },
            )
            .await;
            self.progress.set_state(TransferState::Failed);
            return Err(CoreError::AuthenticationFailed("invalid PIN".to_owned()));
        }

        let server_proof = compute_server_auth_proof(&self.pin, &client_nonce, &server_nonce);
        write_frame(
            stream,
            0,
            &Frame::AuthOk {
                accepted: true,
                server_proof,
                reason: None,
            },
        )
        .await?;

        Ok(peer_info)
    }

    /// Reads `TransferOffer`, runs `accept_cb` to approve/reject, initializes [`ResumeStore`],
    /// and replies with `TransferAccept` containing verified chunk bitmaps.
    pub async fn negotiate_offer<S, F>(
        &self,
        stream: &mut S,
        accept_cb: F,
    ) -> Result<Arc<ResumeStore>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
        F: FnOnce(&str, &str, u64, u64) -> std::result::Result<(), String>,
    {
        self.progress.set_state(TransferState::Negotiating);

        let (_, offer) = read_frame(stream).await?;
        let (transfer_id, root_name, total_bytes, total_files, chunk_size, files) = match offer {
            Frame::TransferOffer {
                transfer_id,
                root_name,
                total_bytes,
                total_files,
                chunk_size,
                files,
            } => (
                transfer_id,
                root_name,
                total_bytes,
                total_files,
                chunk_size,
                files,
            ),
            Frame::Cancel { reason } => {
                self.progress.set_state(TransferState::Cancelled);
                return Err(CoreError::Cancelled(reason));
            }
            other => {
                self.progress.set_state(TransferState::Failed);
                return Err(CoreError::UnexpectedFrame {
                    expected: "TransferOffer".to_owned(),
                    got: format!("{:?}", other.frame_type()),
                });
            }
        };

        if let Err(reason) = accept_cb(&transfer_id, &root_name, total_bytes, total_files) {
            let _ = write_frame(
                stream,
                0,
                &Frame::TransferAccept {
                    accepted: false,
                    reason: Some(reason.clone()),
                    resume_bitmaps: Vec::new(),
                },
            )
            .await;
            self.progress.set_state(TransferState::Cancelled);
            return Err(CoreError::TransferRejected(reason));
        }

        let store = Arc::new(ResumeStore::open_or_create(
            &self.dest_dir,
            &transfer_id,
            chunk_size,
            &files,
        )?);
        store.create_directories()?;

        let resume_bitmaps = store.resume_info()?;
        let skipped = store.bytes_already_verified()?;

        if let Ok(mut id_guard) = self.progress.transfer_id.lock() {
            *id_guard = transfer_id;
        }
        self.progress
            .total_files
            .store(total_files, Ordering::Relaxed);
        self.progress
            .total_bytes
            .store(total_bytes, Ordering::Relaxed);
        self.progress
            .bytes_skipped_resumed
            .store(skipped, Ordering::Relaxed);
        self.progress.set_state(TransferState::Transferring);

        write_frame(
            stream,
            0,
            &Frame::TransferAccept {
                accepted: true,
                reason: None,
                resume_bitmaps,
            },
        )
        .await?;

        Ok(store)
    }

    async fn process_chunk_data<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        stream_id: u16,
        store: &Arc<ResumeStore>,
        chunk: ChunkPayload,
    ) -> Result<()> {
        let ChunkPayload {
            file_index,
            chunk_index,
            flags,
            uncompressed_len,
            blake3_hash,
            data,
        } = chunk;
        if uncompressed_len > store.chunk_size() {
            let msg = format!(
                "uncompressed_len {uncompressed_len} exceeds chunk_size {}",
                store.chunk_size()
            );
            let _ = write_frame(
                stream,
                stream_id,
                &Frame::ChunkAck {
                    file_index,
                    chunk_index,
                    ok: false,
                    error: Some(msg.clone()),
                },
            )
            .await;
            return Err(CoreError::MalformedFrame(msg));
        }

        if let Some(entry) = store.file_entry(file_index) {
            self.progress
                .set_current_file(Some(entry.rel_path.clone()));
        }

        let wire_len = data.len();
        let store_clone = Arc::clone(store);
        let write_res = tokio::task::spawn_blocking(move || -> Result<(bool, usize)> {
            let plain_buf;
            let slice: &[u8] = if flags & FLAG_ZSTD != 0 {
                plain_buf = decompress_chunk(&data, uncompressed_len as usize)?;
                &plain_buf
            } else {
                &data
            };
            let plain_len = slice.len();
            let newly_written = store_clone.write_verified_chunk(
                file_index,
                chunk_index,
                slice,
                &blake3_hash,
            )?;
            Ok((newly_written, plain_len))
        })
        .await
        .map_err(|e| CoreError::TaskJoin(e.to_string()))?;

        match write_res {
            Ok((newly_written, plain_len)) => {
                write_frame(
                    stream,
                    stream_id,
                    &Frame::ChunkAck {
                        file_index,
                        chunk_index,
                        ok: true,
                        error: None,
                    },
                )
                .await?;

                if newly_written {
                    self.progress
                        .bytes_transferred
                        .fetch_add(plain_len as u64, Ordering::Relaxed);
                    if flags & FLAG_ZSTD != 0 {
                        self.progress.compressed_saved_bytes.fetch_add(
                            plain_len.saturating_sub(wire_len) as u64,
                            Ordering::Relaxed,
                        );
                    }
                    self.progress.emit();
                }
                Ok(())
            }
            Err(e) => {
                let _ = write_frame(
                    stream,
                    stream_id,
                    &Frame::ChunkAck {
                        file_index,
                        chunk_index,
                        ok: false,
                        error: Some(e.to_string()),
                    },
                )
                .await;
                self.progress.set_state(TransferState::Failed);
                Err(e)
            }
        }
    }

    async fn process_file_complete(
        &self,
        store: &Arc<ResumeStore>,
        file_index: u32,
        full_blake3: [u8; 32],
    ) -> Result<()> {
        let verify_full = self.config.verify_full_file_hash;
        let store_clone = Arc::clone(store);
        tokio::task::spawn_blocking(move || {
            let hash_opt = if verify_full { Some(&full_blake3) } else { None };
            store_clone.finalize_file(file_index, hash_opt)
        })
        .await
        .map_err(|e| CoreError::TaskJoin(e.to_string()))??;

        self.progress.files_done.fetch_add(1, Ordering::Relaxed);
        self.progress.emit();
        Ok(())
    }

    /// Drives one parallel data stream receiving `ChunkData` frames until clean EOF.
    pub async fn run_data_stream<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        store: &Arc<ResumeStore>,
    ) -> Result<()> {
        while let Some((stream_id, frame)) = read_frame_opt(stream).await? {
            match frame {
                Frame::ChunkData {
                    file_index,
                    chunk_index,
                    flags,
                    uncompressed_len,
                    blake3_hash,
                    data,
                } => {
                    self.process_chunk_data(
                        stream,
                        stream_id,
                        store,
                        ChunkPayload {
                            file_index,
                            chunk_index,
                            flags,
                            uncompressed_len,
                            blake3_hash,
                            data,
                        },
                    )
                    .await?;
                }
                Frame::ChunkBitmapRequest { file_index } => {
                    let info = store
                        .resume_info()?
                        .into_iter()
                        .find(|r| r.file_index == file_index)
                        .ok_or_else(|| {
                            CoreError::MalformedFrame(format!("unknown file_index {file_index}"))
                        })?;
                    write_frame(
                        stream,
                        stream_id,
                        &Frame::ChunkBitmapResponse {
                            file_index,
                            num_chunks: info.num_chunks,
                            verified_chunks: info.verified_chunks,
                        },
                    )
                    .await?;
                }
                Frame::Cancel { reason } => {
                    self.progress.set_state(TransferState::Cancelled);
                    return Err(CoreError::Cancelled(reason));
                }
                other => {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::UnexpectedFrame {
                        expected: "ChunkData".to_owned(),
                        got: format!("{:?}", other.frame_type()),
                    });
                }
            }
        }
        Ok(())
    }

    /// Drives the control stream after negotiation (or a combined single stream),
    /// handling `FileComplete`, `TransferComplete`, and (if single-stream) `ChunkData`.
    pub async fn run_control_loop<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        store: &Arc<ResumeStore>,
    ) -> Result<TransferProgress> {
        loop {
            let (stream_id, frame) = read_frame(stream).await?;
            match frame {
                Frame::ChunkData {
                    file_index,
                    chunk_index,
                    flags,
                    uncompressed_len,
                    blake3_hash,
                    data,
                } => {
                    self.process_chunk_data(
                        stream,
                        stream_id,
                        store,
                        ChunkPayload {
                            file_index,
                            chunk_index,
                            flags,
                            uncompressed_len,
                            blake3_hash,
                            data,
                        },
                    )
                    .await?;
                }
                Frame::FileComplete {
                    file_index,
                    full_blake3,
                } => {
                    self.progress.set_state(TransferState::Verifying);
                    if let Err(e) = self.process_file_complete(store, file_index, full_blake3).await {
                        let _ = write_frame(
                            stream,
                            0,
                            &Frame::Error {
                                code: 1,
                                message: e.to_string(),
                            },
                        )
                        .await;
                        self.progress.set_state(TransferState::Failed);
                        return Err(e);
                    }
                }
                Frame::TransferComplete {
                    total_bytes_verified,
                } => {
                    if !store.is_transfer_complete()? {
                        let msg = "TransferComplete received before all files were finalized".to_owned();
                        let _ = write_frame(
                            stream,
                            0,
                            &Frame::Error {
                                code: 2,
                                message: msg.clone(),
                            },
                        )
                        .await;
                        self.progress.set_state(TransferState::Failed);
                        return Err(CoreError::ResumeMismatch(msg));
                    }

                    store.cleanup_transfer()?;
                    write_frame(
                        stream,
                        0,
                        &Frame::TransferComplete {
                            total_bytes_verified,
                        },
                    )
                    .await?;
                    self.progress.set_current_file(None);
                    self.progress.set_state(TransferState::Completed);
                    return Ok(self.progress.snapshot());
                }
                Frame::Cancel { reason } => {
                    self.progress.set_state(TransferState::Cancelled);
                    return Err(CoreError::Cancelled(reason));
                }
                other => {
                    self.progress.set_state(TransferState::Failed);
                    return Err(CoreError::UnexpectedFrame {
                        expected: "FileComplete or TransferComplete".to_owned(),
                        got: format!("{:?}", other.frame_type()),
                    });
                }
            }
        }
    }

    /// Runs the full receiver workflow end-to-end on a single bidirectional stream.
    pub async fn run_transfer<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> Result<TransferProgress> {
        self.handshake(stream).await?;
        let store = self.negotiate_offer(stream, |_, _, _, _| Ok(())).await?;
        self.run_control_loop(stream, &store).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use tokio::io::duplex;

    #[tokio::test]
    async fn end_to_end_single_and_parallel_transfer_with_resume() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let folder = src_dir.path().join("MyBundle");
        fs::create_dir_all(folder.join("empty")).unwrap();
        fs::create_dir_all(folder.join("nested")).unwrap();

        let text_data = b"repetitive cablebeam log data for zstd compression test\n".repeat(400);
        let random_data: Vec<u8> = (0..50_000).map(|i| (i * 31 % 251) as u8).collect();
        fs::write(folder.join("logs.txt"), &text_data).unwrap();
        fs::write(folder.join("nested").join("blob.rpf"), &random_data).unwrap();
        fs::write(folder.join("empty_file.dat"), b"").unwrap();

        let cfg = TransferConfig {
            chunk_size: 8192,
            max_streams: 3,
            compression: CompressionMode::Auto,
            zstd_level: 3,
            verify_full_file_hash: true,
        };

        let manifest = scan_sources_with_chunk_size(&[folder], cfg.chunk_size).unwrap();
        let sender = Arc::new(SenderSession::new(manifest, "654321", "sender-pc", cfg.clone()).unwrap());
        let receiver = Arc::new(ReceiverSession::new(dst_dir.path(), "654321", "receiver-pc", cfg).unwrap());

        // Control stream handshake + offer negotiation
        let (mut s_ctrl, mut r_ctrl) = duplex(128 * 1024);
        let s_clone = Arc::clone(&sender);
        let r_clone = Arc::clone(&receiver);

        let r_neg = tokio::spawn(async move {
            let peer = r_clone.handshake(&mut r_ctrl).await.unwrap();
            assert_eq!(peer.device_name, "sender-pc");
            let store = r_clone
                .negotiate_offer(&mut r_ctrl, |_, _, _, _| Ok(()))
                .await
                .unwrap();
            (r_ctrl, store)
        });

        let peer = s_clone.handshake(&mut s_ctrl).await.unwrap();
        assert_eq!(peer.device_name, "receiver-pc");
        s_clone.negotiate_offer(&mut s_ctrl).await.unwrap();
        let (mut r_ctrl, store) = r_neg.await.unwrap();

        // Spawn 3 parallel data streams
        let mut s_handles = Vec::new();
        let mut r_handles = Vec::new();
        for sid in 1u16..=3 {
            let (mut s_data, mut r_data) = duplex(128 * 1024);
            let sc = Arc::clone(&sender);
            let rc = Arc::clone(&receiver);
            let st = Arc::clone(&store);
            s_handles.push(tokio::spawn(async move {
                sc.run_data_stream(&mut s_data, sid).await.unwrap();
            }));
            r_handles.push(tokio::spawn(async move {
                rc.run_data_stream(&mut r_data, &st).await.unwrap();
            }));
        }

        for h in s_handles {
            h.await.unwrap();
        }
        for h in r_handles {
            h.await.unwrap();
        }

        // Finalize over control stream
        let r_fin = tokio::spawn(async move { receiver.run_control_loop(&mut r_ctrl, &store).await.unwrap() });
        let s_prog = sender.finalize_transfer(&mut s_ctrl).await.unwrap();
        let r_prog = r_fin.await.unwrap();

        assert_eq!(s_prog.state, TransferState::Completed);
        assert_eq!(r_prog.state, TransferState::Completed);
        assert!(s_prog.compressed_saved_bytes > 0);
        assert!(dst_dir.path().join("MyBundle").join("empty").is_dir());
        assert_eq!(
            fs::read(dst_dir.path().join("MyBundle").join("logs.txt")).unwrap(),
            text_data
        );
        assert_eq!(
            fs::read(dst_dir.path().join("MyBundle").join("nested").join("blob.rpf")).unwrap(),
            random_data
        );
        assert_eq!(
            fs::read(dst_dir.path().join("MyBundle").join("empty_file.dat")).unwrap(),
            b""
        );
        assert!(!dst_dir.path().join(".cablebeam").exists());
    }

    #[tokio::test]
    async fn wrong_pin_is_rejected_during_handshake() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();
        let file = src_dir.path().join("test.txt");
        fs::write(&file, b"hello").unwrap();

        let cfg = TransferConfig::default();
        let manifest = scan_sources(&[file]).unwrap();
        let sender = SenderSession::new(manifest, "111111", "s", cfg.clone()).unwrap();
        let receiver = ReceiverSession::new(dst_dir.path(), "999999", "r", cfg).unwrap();

        let (mut s_io, mut r_io) = duplex(64 * 1024);
        let r_task = tokio::spawn(async move { receiver.run_transfer(&mut r_io).await });
        let s_res = sender.run_transfer(&mut s_io).await;
        let r_res = r_task.await.unwrap();

        assert!(matches!(s_res, Err(CoreError::AuthenticationFailed(_))));
        assert!(matches!(r_res, Err(CoreError::AuthenticationFailed(_))));
    }

    #[tokio::test]
    async fn end_to_end_interrupted_transfer_resumes_skipping_verified_chunks() {
        let src_dir = TempDir::new().unwrap();
        let dst_dir = TempDir::new().unwrap();

        let file = src_dir.path().join("big_mod.rpf");
        let payload: Vec<u8> = (0..40_000).map(|i| ((i * 17 + 5) % 256) as u8).collect();
        fs::write(&file, &payload).unwrap();

        let cfg = TransferConfig {
            chunk_size: 4096, // 10 chunks
            max_streams: 2,
            compression: CompressionMode::Auto,
            zstd_level: 3,
            verify_full_file_hash: true,
        };
        let manifest = scan_sources_with_chunk_size(&[file], cfg.chunk_size).unwrap();
        let transfer_id = manifest.transfer_id.clone();

        // Simulate partial session: pre-populate chunks 0..5 via ResumeStore as if interrupted
        {
            let store = ResumeStore::open_or_create(
                dst_dir.path(),
                &transfer_id,
                cfg.chunk_size,
                &manifest.to_file_entries(),
            )
            .unwrap();
            for idx in 0..5u64 {
                let start = (idx as usize) * 4096;
                let end = start + 4096;
                let slice = &payload[start..end];
                let h = hash_chunk(slice);
                store.write_verified_chunk(0, idx, slice, &h).unwrap();
            }
        }

        // Now run full transfer; receiver should advertise chunks 0..5 verified and skip 20480 bytes
        let sender = SenderSession::new(manifest, "123456", "s", cfg.clone()).unwrap();
        let receiver = ReceiverSession::new(dst_dir.path(), "123456", "r", cfg).unwrap();

        let (mut s_io, mut r_io) = duplex(64 * 1024);
        let r_task = tokio::spawn(async move { receiver.run_transfer(&mut r_io).await.unwrap() });
        let s_prog = sender.run_transfer(&mut s_io).await.unwrap();
        let r_prog = r_task.await.unwrap();

        assert_eq!(s_prog.bytes_skipped_resumed, 5 * 4096);
        assert_eq!(r_prog.bytes_skipped_resumed, 5 * 4096);
        assert_eq!(s_prog.bytes_transferred, 40_000 - 5 * 4096);
        assert_eq!(r_prog.bytes_transferred, 40_000 - 5 * 4096);
        assert_eq!(fs::read(dst_dir.path().join("big_mod.rpf")).unwrap(), payload);
        assert!(!dst_dir.path().join(".cablebeam").exists());
    }
}
