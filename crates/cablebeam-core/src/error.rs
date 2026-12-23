use std::path::PathBuf;
use thiserror::Error;

/// Unified error type for `cablebeam-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid frame magic: expected CBLM, got {0:?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u8),

    #[error("unknown frame type: {0}")]
    UnknownFrameType(u8),

    #[error("frame payload too large: {size} bytes (max {max} bytes)")]
    FrameTooLarge { size: u32, max: u32 },

    #[error("malformed frame: {0}")]
    MalformedFrame(String),

    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,

    #[error("unexpected frame: expected {expected}, got {got}")]
    UnexpectedFrame { expected: String, got: String },

    #[error("unsafe path rejected ({raw:?}): {reason}")]
    UnsafePath { raw: String, reason: String },

    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("integrity mismatch: {0}")]
    IntegrityMismatch(String),

    #[error("resume state mismatch: {0}")]
    ResumeMismatch(String),

    #[error("transfer rejected: {0}")]
    TransferRejected(String),

    #[error("transfer cancelled: {0}")]
    Cancelled(String),

    #[error("source path not found or inaccessible: {0}")]
    SourceNotFound(PathBuf),

    #[error("task join error: {0}")]
    TaskJoin(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
