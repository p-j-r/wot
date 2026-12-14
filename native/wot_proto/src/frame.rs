//! §2.2 binary-framed JSON+payload codec.
//!
//! Wire layout:
//! `<<FrameLen:32/big, JsonLen:32/big, JsonHeader:JsonLen/binary, RawPayload/binary>>`
//! where `FrameLen = 4 + JsonLen + RawPayload.len()`.
//!
//! Erlang External Term Format (`<<131, ...>>`) and oversized frame/chunk
//! lengths are rejected *before* any heap allocation.

use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;

use crate::errors::{WireError, WireErrorCode};

/// Maximum size of a control frame body (`FrameLen`) in bytes (`4 MiB`).
pub const MAX_CONTROL_FRAME: usize = 4 * 1024 * 1024;

/// Maximum size of a streamed `RawPayload` chunk in bytes (`1 MiB`).
pub const MAX_STREAM_CHUNK: usize = 1024 * 1024;

/// First byte of Erlang External Term Format (`<<131, ...>>`).
pub const ERLANG_ETF_VERSION: u8 = 131;

/// Configurable framing limits (defaulting to §21.1 constants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameLimits {
    /// Maximum total frame body length (`FrameLen`, default `4 MiB`).
    pub max_control_frame: usize,
    /// Maximum `RawPayload` length (default `1 MiB`).
    pub max_stream_chunk: usize,
}

impl Default for FrameLimits {
    fn default() -> Self {
        Self {
            max_control_frame: MAX_CONTROL_FRAME,
            max_stream_chunk: MAX_STREAM_CHUNK,
        }
    }
}

/// Errors produced by frame encoding or decoding.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Detected Erlang External Term Format (`<<131, ...>>`).
    #[error("rejected Erlang External Term Format (version byte 131)")]
    ErlangEtf,

    /// Frame length exceeded `max_control_frame`.
    #[error("control frame length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },

    /// Raw payload length exceeded `max_stream_chunk`.
    #[error("stream chunk payload length {len} exceeds maximum {max}")]
    StreamChunkTooLarge { len: usize, max: usize },

    /// Inconsistent or zero length prefix (`FrameLen < 4`, `JsonLen == 0`, or `4 + JsonLen > FrameLen`).
    #[error("invalid frame length header (frame_len={frame_len}, json_len={json_len})")]
    InvalidLength { frame_len: u32, json_len: u32 },

    /// `JsonHeader` was not valid UTF-8 or not a JSON object.
    #[error("invalid JSON frame header: {0}")]
    InvalidJsonHeader(String),

    /// Underlying I/O failure.
    #[error("frame I/O error: {0}")]
    Io(#[from] io::Error),
}

impl FrameError {
    /// Map this framing error to the corresponding `WireError`.
    #[must_use]
    pub fn to_wire_error(&self) -> WireError {
        let code = match self {
            Self::FrameTooLarge { .. } | Self::StreamChunkTooLarge { .. } => {
                WireErrorCode::FrameTooLarge
            }
            Self::ErlangEtf | Self::InvalidLength { .. } | Self::InvalidJsonHeader(_) => {
                WireErrorCode::BrainUnreachable
            }
            Self::Io(_) => WireErrorCode::BrainUnreachable,
        };
        WireError::new(code, self.to_string())
    }
}

/// A decoded §2.2 frame holding the validated JSON header bytes and optional raw payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// UTF-8 JSON object bytes (`JsonHeader`).
    pub json_header: Vec<u8>,
    /// Binary tail bytes (`RawPayload`), empty for control-only frames.
    pub raw_payload: Vec<u8>,
}

impl Frame {
    /// Construct a frame from a serializable header struct and raw binary payload.
    pub fn from_header<T: Serialize>(
        header: &T,
        raw_payload: Vec<u8>,
        limits: FrameLimits,
    ) -> Result<Self, FrameError> {
        let json_header =
            serde_json::to_vec(header).map_err(|e| FrameError::InvalidJsonHeader(e.to_string()))?;
        validate_json_object_bytes(&json_header)?;
        let frame = Self {
            json_header,
            raw_payload,
        };
        frame.validate_bounds(limits)?;
        Ok(frame)
    }

    /// Construct a frame directly from validated JSON bytes and raw payload.
    pub fn from_raw(
        json_header: Vec<u8>,
        raw_payload: Vec<u8>,
        limits: FrameLimits,
    ) -> Result<Self, FrameError> {
        validate_json_object_bytes(&json_header)?;
        let frame = Self {
            json_header,
            raw_payload,
        };
        frame.validate_bounds(limits)?;
        Ok(frame)
    }

    /// Parse `JsonHeader` as a `serde_json::Value`.
    pub fn header_value(&self) -> Result<serde_json::Value, FrameError> {
        serde_json::from_slice(&self.json_header)
            .map_err(|e| FrameError::InvalidJsonHeader(e.to_string()))
    }

    /// Deserialize `JsonHeader` into a typed struct.
    pub fn header_as<T: DeserializeOwned>(&self) -> Result<T, FrameError> {
        serde_json::from_slice(&self.json_header)
            .map_err(|e| FrameError::InvalidJsonHeader(e.to_string()))
    }

    /// Encode this frame into wire bytes:
    /// `<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary, RawPayload/binary>>`.
    pub fn encode(&self, limits: FrameLimits) -> Result<Vec<u8>, FrameError> {
        let (frame_len, json_len) = self.validate_bounds(limits)?;
        let mut out = Vec::with_capacity(4 + frame_len as usize);
        out.extend_from_slice(&frame_len.to_be_bytes());
        out.extend_from_slice(&json_len.to_be_bytes());
        out.extend_from_slice(&self.json_header);
        out.extend_from_slice(&self.raw_payload);
        Ok(out)
    }

    /// Write this frame atomically to a synchronous `Write` sink.
    pub fn write_to<W: Write>(&self, writer: &mut W, limits: FrameLimits) -> Result<(), FrameError> {
        let (frame_len, json_len) = self.validate_bounds(limits)?;
        writer.write_all(&frame_len.to_be_bytes())?;
        writer.write_all(&json_len.to_be_bytes())?;
        writer.write_all(&self.json_header)?;
        if !self.raw_payload.is_empty() {
            writer.write_all(&self.raw_payload)?;
        }
        Ok(())
    }

    fn validate_bounds(&self, limits: FrameLimits) -> Result<(u32, u32), FrameError> {
        if self.json_header.is_empty() {
            return Err(FrameError::InvalidJsonHeader(
                "empty JSON header".to_owned(),
            ));
        }
        if self.json_header[0] == ERLANG_ETF_VERSION {
            return Err(FrameError::ErlangEtf);
        }
        if self.raw_payload.len() > limits.max_stream_chunk {
            return Err(FrameError::StreamChunkTooLarge {
                len: self.raw_payload.len(),
                max: limits.max_stream_chunk,
            });
        }
        let body_len = 4usize
            .checked_add(self.json_header.len())
            .and_then(|n| n.checked_add(self.raw_payload.len()))
            .ok_or(FrameError::FrameTooLarge {
                len: usize::MAX,
                max: limits.max_control_frame,
            })?;
        if body_len > limits.max_control_frame {
            return Err(FrameError::FrameTooLarge {
                len: body_len,
                max: limits.max_control_frame,
            });
        }
        let frame_len = u32::try_from(body_len).map_err(|_| FrameError::FrameTooLarge {
            len: body_len,
            max: limits.max_control_frame,
        })?;
        let json_len =
            u32::try_from(self.json_header.len()).map_err(|_| FrameError::FrameTooLarge {
                len: self.json_header.len(),
                max: limits.max_control_frame,
            })?;
        Ok((frame_len, json_len))
    }
}

/// Validate the 4-byte `FrameLen` prefix before reading further or allocating.
fn validate_frame_len_prefix(prefix: [u8; 4], limits: FrameLimits) -> Result<u32, FrameError> {
    if prefix[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    let frame_len = u32::from_be_bytes(prefix);
    if (frame_len as usize) > limits.max_control_frame {
        return Err(FrameError::FrameTooLarge {
            len: frame_len as usize,
            max: limits.max_control_frame,
        });
    }
    if frame_len < 4 {
        return Err(FrameError::InvalidLength {
            frame_len,
            json_len: 0,
        });
    }
    Ok(frame_len)
}

/// Validate the 4-byte `JsonLen` prefix against `FrameLen` and limits before allocating.
fn validate_json_len_prefix(
    frame_len: u32,
    json_prefix: [u8; 4],
    limits: FrameLimits,
) -> Result<(usize, usize), FrameError> {
    if json_prefix[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    let json_len = u32::from_be_bytes(json_prefix);
    if json_len == 0 || 4u64 + u64::from(json_len) > u64::from(frame_len) {
        return Err(FrameError::InvalidLength {
            frame_len,
            json_len,
        });
    }
    let json_len_usize = json_len as usize;
    let raw_len = (frame_len as usize) - 4 - json_len_usize;
    if raw_len > limits.max_stream_chunk {
        return Err(FrameError::StreamChunkTooLarge {
            len: raw_len,
            max: limits.max_stream_chunk,
        });
    }
    Ok((json_len_usize, raw_len))
}

fn validate_json_object_bytes(bytes: &[u8]) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::InvalidJsonHeader(
            "empty JSON header".to_owned(),
        ));
    }
    if bytes[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|e| FrameError::InvalidJsonHeader(format!("non-UTF-8 JSON header: {e}")))?;
    let val: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| FrameError::InvalidJsonHeader(e.to_string()))?;
    if !val.is_object() {
        return Err(FrameError::InvalidJsonHeader(
            "JSON header must be a JSON object".to_owned(),
        ));
    }
    Ok(())
}

/// Read one complete frame from a synchronous reader, returning `Ok(None)` only
/// on clean EOF before the first byte of a frame.
///
/// Rejects ETF (`<<131, ...>>`) and oversized lengths *before* allocating payload buffers.
pub fn read_frame<R: Read>(
    reader: &mut R,
    limits: FrameLimits,
) -> Result<Option<Frame>, FrameError> {
    let mut first = [0u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    // Check ETF immediately on the very first byte before reading or allocating anything.
    if first[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }

    let mut frame_prefix = [first[0], 0, 0, 0];
    reader.read_exact(&mut frame_prefix[1..])?;
    let frame_len = validate_frame_len_prefix(frame_prefix, limits)?;

    let mut json_prefix = [0u8; 4];
    reader.read_exact(&mut json_prefix)?;
    let (json_len, raw_len) = validate_json_len_prefix(frame_len, json_prefix, limits)?;

    let mut json_header = vec![0u8; json_len];
    reader.read_exact(&mut json_header)?;
    validate_json_object_bytes(&json_header)?;

    let mut raw_payload = vec![0u8; raw_len];
    if raw_len > 0 {
        reader.read_exact(&mut raw_payload)?;
    }

    Ok(Some(Frame {
        json_header,
        raw_payload,
    }))
}

/// Incremental, zero-allocation-until-validated frame decoder for split TCP/pipe buffers.
///
/// Returns `Ok(None)` when more bytes are needed, `Ok(Some((frame, consumed_bytes)))`
/// when a complete frame is parsed, or `Err(...)` immediately upon seeing an ETF header
/// or oversized length prefix even if the full frame has not arrived yet.
pub fn try_decode_frame(
    buf: &[u8],
    limits: FrameLimits,
) -> Result<Option<(Frame, usize)>, FrameError> {
    if buf.is_empty() {
        return Ok(None);
    }
    if buf[0] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    if buf.len() < 4 {
        return Ok(None);
    }
    let frame_prefix: [u8; 4] = buf[0..4].try_into().expect("slice len checked");
    let frame_len = validate_frame_len_prefix(frame_prefix, limits)?;

    if buf.len() >= 5 && buf[4] == ERLANG_ETF_VERSION {
        return Err(FrameError::ErlangEtf);
    }
    if buf.len() < 8 {
        return Ok(None);
    }
    let json_prefix: [u8; 4] = buf[4..8].try_into().expect("slice len checked");
    let (json_len, raw_len) = validate_json_len_prefix(frame_len, json_prefix, limits)?;

    let total_len = 4usize + (frame_len as usize);
    if buf.len() < total_len {
        return Ok(None);
    }

    let json_slice = &buf[8..8 + json_len];
    validate_json_object_bytes(json_slice)?;
    let raw_slice = &buf[8 + json_len..8 + json_len + raw_len];

    Ok(Some((
        Frame {
            json_header: json_slice.to_vec(),
            raw_payload: raw_slice.to_vec(),
        },
        total_len,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn frame_roundtrip_control_and_payload() {
        let header = serde_json::json!({"v": 1, "req_id": "abc", "op": "read"});
        let payload = vec![0x5a; 1024];
        let frame = Frame::from_header(&header, payload.clone(), FrameLimits::default()).unwrap();
        let encoded = frame.encode(FrameLimits::default()).unwrap();

        let (decoded, consumed) = try_decode_frame(&encoded, FrameLimits::default())
            .unwrap()
            .unwrap();
        assert_eq!(consumed, encoded.len());
        assert_eq!(decoded, frame);

        let mut cursor = Cursor::new(&encoded);
        let read = read_frame(&mut cursor, FrameLimits::default())
            .unwrap()
            .unwrap();
        assert_eq!(read, frame);
        assert!(read_frame(&mut cursor, FrameLimits::default())
            .unwrap()
            .is_none());
    }

    #[test]
    fn rejects_erlang_etf_before_allocation() {
        // Raw ETF: <<131, 80, ...>> (compressed term bomb)
        let raw_etf = vec![131u8, 80, 0x7f, 0xff, 0xff, 0xff];
        assert!(matches!(
            try_decode_frame(&raw_etf, FrameLimits::default()),
            Err(FrameError::ErlangEtf)
        ));
        assert!(matches!(
            read_frame(&mut Cursor::new(&raw_etf), FrameLimits::default()),
            Err(FrameError::ErlangEtf)
        ));

        // Packet-4 wrapped ETF: <<FrameLen:32/big, 131, ...>>
        let mut wrapped_etf = Vec::new();
        wrapped_etf.extend_from_slice(&16u32.to_be_bytes());
        wrapped_etf.extend_from_slice(&[131u8, 80, 0, 0, 0, 10]);
        assert!(matches!(
            try_decode_frame(&wrapped_etf, FrameLimits::default()),
            Err(FrameError::ErlangEtf)
        ));
    }

    #[test]
    fn rejects_oversized_frames_before_allocation() {
        // Claim a 2 GiB frame with only 8 bytes in the stream
        let mut huge = Vec::new();
        huge.extend_from_slice(&((MAX_CONTROL_FRAME as u32) + 1).to_be_bytes());
        huge.extend_from_slice(&10u32.to_be_bytes());
        assert!(matches!(
            try_decode_frame(&huge, FrameLimits::default()),
            Err(FrameError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            read_frame(&mut Cursor::new(&huge), FrameLimits::default()),
            Err(FrameError::FrameTooLarge { .. })
        ));

        // Claim a 2 MiB raw chunk inside a 3 MiB frame (> MAX_STREAM_CHUNK = 1 MiB)
        let mut huge_chunk = Vec::new();
        let json_len = 16u32;
        let raw_len = (MAX_STREAM_CHUNK as u32) + 1;
        huge_chunk.extend_from_slice(&(4 + json_len + raw_len).to_be_bytes());
        huge_chunk.extend_from_slice(&json_len.to_be_bytes());
        assert!(matches!(
            try_decode_frame(&huge_chunk, FrameLimits::default()),
            Err(FrameError::StreamChunkTooLarge { .. })
        ));
    }

    #[test]
    fn handles_split_reads_and_truncated_frames() {
        let header = serde_json::json!({"v": 1, "req_id": "1", "op": "ping"});
        let frame = Frame::from_header(&header, vec![1, 2, 3], FrameLimits::default()).unwrap();
        let bytes = frame.encode(FrameLimits::default()).unwrap();

        for split in 0..bytes.len() {
            let res = try_decode_frame(&bytes[..split], FrameLimits::default()).unwrap();
            assert!(res.is_none(), "expected None at split {split}");
        }
        assert!(read_frame(&mut Cursor::new(&bytes[..bytes.len() - 1]), FrameLimits::default()).is_err());
    }
}
