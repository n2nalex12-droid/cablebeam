use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{CoreError, Result};

/// 4-byte wire magic identifying CableBeam protocol frames.
pub const MAGIC: [u8; 4] = *b"CBLM";

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed frame header size: magic (4) + version (1) + msg_type (1) + stream_id (2) + payload_len (4).
pub const FRAME_HEADER_LEN: usize = 12;

/// Fixed binary header inside a `ChunkData` payload:
/// file_index (4) + chunk_index (8) + flags (1) + uncompressed_len (4) + blake3_hash (32).
pub const CHUNK_DATA_HEADER_LEN: usize = 49;

/// Hard upper bound on a single frame's payload length (32 MiB) to prevent OOM on malformed frames.
pub const MAX_FRAME_PAYLOAD: u32 = 32 * 1024 * 1024;

/// `ChunkData::flags` bit indicating the chunk payload is Zstd-compressed.
pub const FLAG_ZSTD: u8 = 1 << 0;

/// Wire message type discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameType {
    Hello = 1,
    AuthChallenge = 2,
    AuthProof = 3,
    AuthOk = 4,
    TransferOffer = 5,
    TransferAccept = 6,
    ChunkBitmapRequest = 7,
    ChunkBitmapResponse = 8,
    ChunkData = 9,
    ChunkAck = 10,
    FileComplete = 11,
    TransferComplete = 12,
    Cancel = 13,
    Error = 14,
}

impl TryFrom<u8> for FrameType {
    type Error = CoreError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::AuthChallenge),
            3 => Ok(Self::AuthProof),
            4 => Ok(Self::AuthOk),
            5 => Ok(Self::TransferOffer),
            6 => Ok(Self::TransferAccept),
            7 => Ok(Self::ChunkBitmapRequest),
            8 => Ok(Self::ChunkBitmapResponse),
            9 => Ok(Self::ChunkData),
            10 => Ok(Self::ChunkAck),
            11 => Ok(Self::FileComplete),
            12 => Ok(Self::TransferComplete),
            13 => Ok(Self::Cancel),
            14 => Ok(Self::Error),
            other => Err(CoreError::UnknownFrameType(other)),
        }
    }
}

/// File or directory entry advertised in `TransferOffer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    pub file_index: u32,
    pub rel_path: String,
    pub size: u64,
    pub is_dir: bool,
    pub mtime_secs: i64,
    pub unix_mode: Option<u32>,
    pub chunk_count: u64,
}

/// Per-file resume bitmap returned in `TransferAccept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileResumeInfo {
    pub file_index: u32,
    pub num_chunks: u64,
    /// Packed 64-bit little-endian bitmap words where bit `(i % 64)` of `verified_chunks[i / 64]`
    /// indicates chunk `i` is already verified on disk at the receiver.
    pub verified_chunks: Vec<u64>,
}

/// Protocol frame payload variants.
///
/// Control frames use `serde_json`, while `ChunkData` uses a zero-overhead fixed binary header
/// followed directly by raw `Bytes` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello {
        device_name: String,
        os: String,
        protocol_version: u8,
        nonce: [u8; 32],
    },
    AuthChallenge {
        nonce: [u8; 32],
        device_name: String,
        os: String,
        protocol_version: u8,
    },
    AuthProof {
        proof: [u8; 32],
    },
    AuthOk {
        accepted: bool,
        server_proof: [u8; 32],
        reason: Option<String>,
    },
    TransferOffer {
        transfer_id: String,
        root_name: String,
        total_bytes: u64,
        total_files: u64,
        chunk_size: u32,
        files: Vec<FileEntry>,
    },
    TransferAccept {
        accepted: bool,
        reason: Option<String>,
        resume_bitmaps: Vec<FileResumeInfo>,
    },
    ChunkBitmapRequest {
        file_index: u32,
    },
    ChunkBitmapResponse {
        file_index: u32,
        num_chunks: u64,
        verified_chunks: Vec<u64>,
    },
    ChunkData {
        file_index: u32,
        chunk_index: u64,
        flags: u8,
        uncompressed_len: u32,
        blake3_hash: [u8; 32],
        data: Bytes,
    },
    ChunkAck {
        file_index: u32,
        chunk_index: u64,
        ok: bool,
        error: Option<String>,
    },
    FileComplete {
        file_index: u32,
        full_blake3: [u8; 32],
    },
    TransferComplete {
        total_bytes_verified: u64,
    },
    Cancel {
        reason: String,
    },
    Error {
        code: u32,
        message: String,
    },
}

impl Frame {
    pub fn frame_type(&self) -> FrameType {
        match self {
            Frame::Hello { .. } => FrameType::Hello,
            Frame::AuthChallenge { .. } => FrameType::AuthChallenge,
            Frame::AuthProof { .. } => FrameType::AuthProof,
            Frame::AuthOk { .. } => FrameType::AuthOk,
            Frame::TransferOffer { .. } => FrameType::TransferOffer,
            Frame::TransferAccept { .. } => FrameType::TransferAccept,
            Frame::ChunkBitmapRequest { .. } => FrameType::ChunkBitmapRequest,
            Frame::ChunkBitmapResponse { .. } => FrameType::ChunkBitmapResponse,
            Frame::ChunkData { .. } => FrameType::ChunkData,
            Frame::ChunkAck { .. } => FrameType::ChunkAck,
            Frame::FileComplete { .. } => FrameType::FileComplete,
            Frame::TransferComplete { .. } => FrameType::TransferComplete,
            Frame::Cancel { .. } => FrameType::Cancel,
            Frame::Error { .. } => FrameType::Error,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct HelloBody {
    device_name: String,
    os: String,
    protocol_version: u8,
    nonce: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct AuthChallengeBody {
    nonce: [u8; 32],
    device_name: String,
    os: String,
    protocol_version: u8,
}

#[derive(Serialize, Deserialize)]
struct AuthProofBody {
    proof: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct AuthOkBody {
    accepted: bool,
    server_proof: [u8; 32],
    reason: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct TransferOfferBody {
    transfer_id: String,
    root_name: String,
    total_bytes: u64,
    total_files: u64,
    chunk_size: u32,
    files: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize)]
struct TransferAcceptBody {
    accepted: bool,
    reason: Option<String>,
    resume_bitmaps: Vec<FileResumeInfo>,
}

#[derive(Serialize, Deserialize)]
struct ChunkBitmapRequestBody {
    file_index: u32,
}

#[derive(Serialize, Deserialize)]
struct ChunkBitmapResponseBody {
    file_index: u32,
    num_chunks: u64,
    verified_chunks: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
struct ChunkAckBody {
    file_index: u32,
    chunk_index: u64,
    ok: bool,
    error: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct FileCompleteBody {
    file_index: u32,
    full_blake3: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct TransferCompleteBody {
    total_bytes_verified: u64,
}

#[derive(Serialize, Deserialize)]
struct CancelBody {
    reason: String,
}

#[derive(Serialize, Deserialize)]
struct ErrorBody {
    code: u32,
    message: String,
}

fn encode_frame_header(msg_type: FrameType, stream_id: u16, payload_len: u32) -> [u8; FRAME_HEADER_LEN] {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&MAGIC);
    hdr[4] = PROTOCOL_VERSION;
    hdr[5] = msg_type as u8;
    hdr[6..8].copy_from_slice(&stream_id.to_be_bytes());
    hdr[8..12].copy_from_slice(&payload_len.to_be_bytes());
    hdr
}

fn serialize_control_payload(frame: &Frame) -> Result<Vec<u8>> {
    let bytes = match frame {
        Frame::Hello {
            device_name,
            os,
            protocol_version,
            nonce,
        } => serde_json::to_vec(&HelloBody {
            device_name: device_name.clone(),
            os: os.clone(),
            protocol_version: *protocol_version,
            nonce: *nonce,
        })?,
        Frame::AuthChallenge {
            nonce,
            device_name,
            os,
            protocol_version,
        } => serde_json::to_vec(&AuthChallengeBody {
            nonce: *nonce,
            device_name: device_name.clone(),
            os: os.clone(),
            protocol_version: *protocol_version,
        })?,
        Frame::AuthProof { proof } => serde_json::to_vec(&AuthProofBody { proof: *proof })?,
        Frame::AuthOk {
            accepted,
            server_proof,
            reason,
        } => serde_json::to_vec(&AuthOkBody {
            accepted: *accepted,
            server_proof: *server_proof,
            reason: reason.clone(),
        })?,
        Frame::TransferOffer {
            transfer_id,
            root_name,
            total_bytes,
            total_files,
            chunk_size,
            files,
        } => serde_json::to_vec(&TransferOfferBody {
            transfer_id: transfer_id.clone(),
            root_name: root_name.clone(),
            total_bytes: *total_bytes,
            total_files: *total_files,
            chunk_size: *chunk_size,
            files: files.clone(),
        })?,
        Frame::TransferAccept {
            accepted,
            reason,
            resume_bitmaps,
        } => serde_json::to_vec(&TransferAcceptBody {
            accepted: *accepted,
            reason: reason.clone(),
            resume_bitmaps: resume_bitmaps.clone(),
        })?,
        Frame::ChunkBitmapRequest { file_index } => {
            serde_json::to_vec(&ChunkBitmapRequestBody {
                file_index: *file_index,
            })?
        }
        Frame::ChunkBitmapResponse {
            file_index,
            num_chunks,
            verified_chunks,
        } => serde_json::to_vec(&ChunkBitmapResponseBody {
            file_index: *file_index,
            num_chunks: *num_chunks,
            verified_chunks: verified_chunks.clone(),
        })?,
        Frame::ChunkAck {
            file_index,
            chunk_index,
            ok,
            error,
        } => serde_json::to_vec(&ChunkAckBody {
            file_index: *file_index,
            chunk_index: *chunk_index,
            ok: *ok,
            error: error.clone(),
        })?,
        Frame::FileComplete {
            file_index,
            full_blake3,
        } => serde_json::to_vec(&FileCompleteBody {
            file_index: *file_index,
            full_blake3: *full_blake3,
        })?,
        Frame::TransferComplete {
            total_bytes_verified,
        } => serde_json::to_vec(&TransferCompleteBody {
            total_bytes_verified: *total_bytes_verified,
        })?,
        Frame::Cancel { reason } => serde_json::to_vec(&CancelBody {
            reason: reason.clone(),
        })?,
        Frame::Error { code, message } => serde_json::to_vec(&ErrorBody {
            code: *code,
            message: message.clone(),
        })?,
        Frame::ChunkData { .. } => {
            return Err(CoreError::MalformedFrame(
                "ChunkData must use binary encoder".to_owned(),
            ));
        }
    };
    Ok(bytes)
}

fn deserialize_frame_payload(msg_type: FrameType, payload: Bytes) -> Result<Frame> {
    match msg_type {
        FrameType::Hello => {
            let b: HelloBody = serde_json::from_slice(&payload)?;
            Ok(Frame::Hello {
                device_name: b.device_name,
                os: b.os,
                protocol_version: b.protocol_version,
                nonce: b.nonce,
            })
        }
        FrameType::AuthChallenge => {
            let b: AuthChallengeBody = serde_json::from_slice(&payload)?;
            Ok(Frame::AuthChallenge {
                nonce: b.nonce,
                device_name: b.device_name,
                os: b.os,
                protocol_version: b.protocol_version,
            })
        }
        FrameType::AuthProof => {
            let b: AuthProofBody = serde_json::from_slice(&payload)?;
            Ok(Frame::AuthProof { proof: b.proof })
        }
        FrameType::AuthOk => {
            let b: AuthOkBody = serde_json::from_slice(&payload)?;
            Ok(Frame::AuthOk {
                accepted: b.accepted,
                server_proof: b.server_proof,
                reason: b.reason,
            })
        }
        FrameType::TransferOffer => {
            let b: TransferOfferBody = serde_json::from_slice(&payload)?;
            Ok(Frame::TransferOffer {
                transfer_id: b.transfer_id,
                root_name: b.root_name,
                total_bytes: b.total_bytes,
                total_files: b.total_files,
                chunk_size: b.chunk_size,
                files: b.files,
            })
        }
        FrameType::TransferAccept => {
            let b: TransferAcceptBody = serde_json::from_slice(&payload)?;
            Ok(Frame::TransferAccept {
                accepted: b.accepted,
                reason: b.reason,
                resume_bitmaps: b.resume_bitmaps,
            })
        }
        FrameType::ChunkBitmapRequest => {
            let b: ChunkBitmapRequestBody = serde_json::from_slice(&payload)?;
            Ok(Frame::ChunkBitmapRequest {
                file_index: b.file_index,
            })
        }
        FrameType::ChunkBitmapResponse => {
            let b: ChunkBitmapResponseBody = serde_json::from_slice(&payload)?;
            Ok(Frame::ChunkBitmapResponse {
                file_index: b.file_index,
                num_chunks: b.num_chunks,
                verified_chunks: b.verified_chunks,
            })
        }
        FrameType::ChunkData => {
            if payload.len() < CHUNK_DATA_HEADER_LEN {
                return Err(CoreError::MalformedFrame(format!(
                    "ChunkData payload too short: {} < {}",
                    payload.len(),
                    CHUNK_DATA_HEADER_LEN
                )));
            }
            let file_index = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            let chunk_index = u64::from_be_bytes([
                payload[4], payload[5], payload[6], payload[7], payload[8], payload[9],
                payload[10], payload[11],
            ]);
            let flags = payload[12];
            let uncompressed_len =
                u32::from_be_bytes([payload[13], payload[14], payload[15], payload[16]]);
            let mut blake3_hash = [0u8; 32];
            blake3_hash.copy_from_slice(&payload[17..49]);
            let data = payload.slice(CHUNK_DATA_HEADER_LEN..);
            Ok(Frame::ChunkData {
                file_index,
                chunk_index,
                flags,
                uncompressed_len,
                blake3_hash,
                data,
            })
        }
        FrameType::ChunkAck => {
            let b: ChunkAckBody = serde_json::from_slice(&payload)?;
            Ok(Frame::ChunkAck {
                file_index: b.file_index,
                chunk_index: b.chunk_index,
                ok: b.ok,
                error: b.error,
            })
        }
        FrameType::FileComplete => {
            let b: FileCompleteBody = serde_json::from_slice(&payload)?;
            Ok(Frame::FileComplete {
                file_index: b.file_index,
                full_blake3: b.full_blake3,
            })
        }
        FrameType::TransferComplete => {
            let b: TransferCompleteBody = serde_json::from_slice(&payload)?;
            Ok(Frame::TransferComplete {
                total_bytes_verified: b.total_bytes_verified,
            })
        }
        FrameType::Cancel => {
            let b: CancelBody = serde_json::from_slice(&payload)?;
            Ok(Frame::Cancel { reason: b.reason })
        }
        FrameType::Error => {
            let b: ErrorBody = serde_json::from_slice(&payload)?;
            Ok(Frame::Error {
                code: b.code,
                message: b.message,
            })
        }
    }
}

/// Writes a framed message asynchronously to `writer` and flushes it.
///
/// For [`Frame::ChunkData`], the frame header and 49-byte chunk header are written
/// from a stack buffer followed directly by `data` without copying the chunk payload.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    stream_id: u16,
    frame: &Frame,
) -> Result<()> {
    match frame {
        Frame::ChunkData {
            file_index,
            chunk_index,
            flags,
            uncompressed_len,
            blake3_hash,
            data,
        } => {
            let total_payload = CHUNK_DATA_HEADER_LEN
                .checked_add(data.len())
                .ok_or(CoreError::FrameTooLarge {
                    size: u32::MAX,
                    max: MAX_FRAME_PAYLOAD,
                })?;
            if total_payload > MAX_FRAME_PAYLOAD as usize {
                return Err(CoreError::FrameTooLarge {
                    size: total_payload.min(u32::MAX as usize) as u32,
                    max: MAX_FRAME_PAYLOAD,
                });
            }
            let payload_len = total_payload as u32;
            let mut buf = [0u8; FRAME_HEADER_LEN + CHUNK_DATA_HEADER_LEN];
            buf[0..FRAME_HEADER_LEN].copy_from_slice(&encode_frame_header(
                FrameType::ChunkData,
                stream_id,
                payload_len,
            ));
            let c = &mut buf[FRAME_HEADER_LEN..];
            c[0..4].copy_from_slice(&file_index.to_be_bytes());
            c[4..12].copy_from_slice(&chunk_index.to_be_bytes());
            c[12] = *flags;
            c[13..17].copy_from_slice(&uncompressed_len.to_be_bytes());
            c[17..49].copy_from_slice(blake3_hash);

            writer.write_all(&buf).await?;
            if !data.is_empty() {
                writer.write_all(data).await?;
            }
            writer.flush().await?;
        }
        other => {
            let payload = serialize_control_payload(other)?;
            if payload.len() > MAX_FRAME_PAYLOAD as usize {
                return Err(CoreError::FrameTooLarge {
                    size: payload.len().min(u32::MAX as usize) as u32,
                    max: MAX_FRAME_PAYLOAD,
                });
            }
            let hdr = encode_frame_header(other.frame_type(), stream_id, payload.len() as u32);
            writer.write_all(&hdr).await?;
            if !payload.is_empty() {
                writer.write_all(&payload).await?;
            }
            writer.flush().await?;
        }
    }
    Ok(())
}

/// Reads a single frame asynchronously from `reader`, returning `Ok(None)` on clean EOF
/// before the first byte of a frame header.
pub async fn read_frame_opt<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<(u16, Frame)>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let n = reader.read(&mut hdr[..1]).await?;
    if n == 0 {
        return Ok(None);
    }
    match reader.read_exact(&mut hdr[1..]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CoreError::UnexpectedEof);
        }
        Err(e) => return Err(CoreError::Io(e)),
    }

    let magic: [u8; 4] = [hdr[0], hdr[1], hdr[2], hdr[3]];
    if magic != MAGIC {
        return Err(CoreError::InvalidMagic(magic));
    }
    let version = hdr[4];
    if version != PROTOCOL_VERSION {
        return Err(CoreError::UnsupportedVersion(version));
    }
    let msg_type = FrameType::try_from(hdr[5])?;
    let stream_id = u16::from_be_bytes([hdr[6], hdr[7]]);
    let payload_len = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);

    if payload_len > MAX_FRAME_PAYLOAD {
        return Err(CoreError::FrameTooLarge {
            size: payload_len,
            max: MAX_FRAME_PAYLOAD,
        });
    }

    let mut payload = vec![0u8; payload_len as usize];
    if payload_len > 0 {
        match reader.read_exact(&mut payload).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(CoreError::UnexpectedEof);
            }
            Err(e) => return Err(CoreError::Io(e)),
        }
    }

    let frame = deserialize_frame_payload(msg_type, Bytes::from(payload))?;
    Ok(Some((stream_id, frame)))
}

/// Reads a single frame asynchronously from `reader`, returning `CoreError::UnexpectedEof` on EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<(u16, Frame)> {
    read_frame_opt(reader)
        .await?
        .ok_or(CoreError::UnexpectedEof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn roundtrip_all_frame_types() {
        let frames = vec![
            (
                0u16,
                Frame::Hello {
                    device_name: "steamdeck".to_owned(),
                    os: "linux".to_owned(),
                    protocol_version: PROTOCOL_VERSION,
                    nonce: [0xAA; 32],
                },
            ),
            (
                0,
                Frame::AuthChallenge {
                    nonce: [0xBB; 32],
                    device_name: "gaming-rig".to_owned(),
                    os: "windows".to_owned(),
                    protocol_version: PROTOCOL_VERSION,
                },
            ),
            (0, Frame::AuthProof { proof: [0xCC; 32] }),
            (
                0,
                Frame::AuthOk {
                    accepted: true,
                    server_proof: [0xDD; 32],
                    reason: None,
                },
            ),
            (
                0,
                Frame::TransferOffer {
                    transfer_id: "deadbeef1234".to_owned(),
                    root_name: "GTAV".to_owned(),
                    total_bytes: 150_000_000_000,
                    total_files: 42,
                    chunk_size: 4 * 1024 * 1024,
                    files: vec![FileEntry {
                        file_index: 0,
                        rel_path: "GTAV/x64a.rpf".to_owned(),
                        size: 1024 * 1024,
                        is_dir: false,
                        mtime_secs: 1_700_000_000,
                        unix_mode: Some(0o644),
                        chunk_count: 1,
                    }],
                },
            ),
            (
                0,
                Frame::TransferAccept {
                    accepted: true,
                    reason: None,
                    resume_bitmaps: vec![FileResumeInfo {
                        file_index: 0,
                        num_chunks: 1,
                        verified_chunks: vec![0],
                    }],
                },
            ),
            (0, Frame::ChunkBitmapRequest { file_index: 0 }),
            (
                0,
                Frame::ChunkBitmapResponse {
                    file_index: 0,
                    num_chunks: 2,
                    verified_chunks: vec![0b01],
                },
            ),
            (
                3,
                Frame::ChunkData {
                    file_index: 0,
                    chunk_index: 7,
                    flags: FLAG_ZSTD,
                    uncompressed_len: 4_194_304,
                    blake3_hash: [0x55; 32],
                    data: Bytes::from_static(b"compressed-payload-bytes"),
                },
            ),
            (
                3,
                Frame::ChunkAck {
                    file_index: 0,
                    chunk_index: 7,
                    ok: true,
                    error: None,
                },
            ),
            (
                0,
                Frame::FileComplete {
                    file_index: 0,
                    full_blake3: [0x77; 32],
                },
            ),
            (
                0,
                Frame::TransferComplete {
                    total_bytes_verified: 1024 * 1024,
                },
            ),
            (
                0,
                Frame::Cancel {
                    reason: "user aborted".to_owned(),
                },
            ),
            (
                0,
                Frame::Error {
                    code: 42,
                    message: "disk full".to_owned(),
                },
            ),
        ];

        let (mut client, mut server) = duplex(64 * 1024);
        let expected = frames.clone();

        let writer = tokio::spawn(async move {
            for (sid, f) in frames {
                write_frame(&mut client, sid, &f).await.unwrap();
            }
        });

        for (exp_sid, exp_frame) in expected {
            let (got_sid, got_frame) = read_frame(&mut server).await.unwrap();
            assert_eq!(got_sid, exp_sid);
            assert_eq!(got_frame, exp_frame);
        }

        assert!(read_frame_opt(&mut server).await.unwrap().is_none());
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn rejects_bad_magic_version_and_oversized_frame() {
        // Bad magic
        let (mut w, mut r) = duplex(1024);
        w.write_all(b"NOPE\x01\x01\x00\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        drop(w);
        assert!(matches!(
            read_frame(&mut r).await,
            Err(CoreError::InvalidMagic(_))
        ));

        // Bad version
        let (mut w, mut r) = duplex(1024);
        w.write_all(b"CBLM\x09\x01\x00\x00\x00\x00\x00\x00")
            .await
            .unwrap();
        drop(w);
        assert!(matches!(
            read_frame(&mut r).await,
            Err(CoreError::UnsupportedVersion(9))
        ));

        // Oversized payload (> 32 MiB)
        let (mut w, mut r) = duplex(1024);
        let hdr = encode_frame_header(FrameType::ChunkData, 1, MAX_FRAME_PAYLOAD + 1);
        w.write_all(&hdr).await.unwrap();
        drop(w);
        assert!(matches!(
            read_frame(&mut r).await,
            Err(CoreError::FrameTooLarge { .. })
        ));
    }
}
