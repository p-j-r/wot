//! FastCDC blob chunking (`1 / 4 / 8 MiB` min/avg/max, `chunk_min = 4 MiB`, `max_blob_bytes = 256 MiB`).

use std::io::Read;

use fastcdc::v2020::{FastCDC, StreamCDC};
use thiserror::Error;
use wot_proto::ObjectId;

use crate::objects::{BlobChunkRef, BlobObject, ChunkObject};

/// Inline threshold: blobs `<= 4 MiB` are stored inline; larger blobs are chunked (§4.2, §22.1).
pub const CHUNK_MIN_BYTES: usize = 4 * 1024 * 1024;

/// FastCDC minimum chunk size (`1 MiB`).
pub const FASTCDC_MIN_BYTES: usize = 1024 * 1024;

/// FastCDC average chunk size (`4 MiB`).
pub const FASTCDC_AVG_BYTES: usize = 4 * 1024 * 1024;

/// FastCDC maximum chunk size (`8 MiB`).
pub const FASTCDC_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Maximum permitted blob size (`256 MiB`).
pub const MAX_BLOB_BYTES: usize = 256 * 1024 * 1024;

/// Errors returned while splitting a blob with FastCDC.
#[derive(Debug, Error)]
pub enum FastCdcError {
    /// Blob exceeded `max_blob_bytes` (`256 MiB`).
    #[error("blob size {actual} exceeds maximum {MAX_BLOB_BYTES} bytes")]
    BlobTooLarge { actual: usize },

    /// Underlying I/O failure during streaming chunking.
    #[error("fastcdc I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// CBOR encoding error when computing chunk object IDs.
    #[error("chunk encoding error: {0}")]
    Cbor(#[from] crate::cbor::CborError),

    /// Chunk schema/object error.
    #[error(transparent)]
    Object(#[from] crate::objects::ObjectError),
}

/// Output of chunking a blob: the `Blob` object plus any external `Chunk` objects (`> 4 MiB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkedBlob {
    /// Resulting `Blob` (`Inline` when `<= 4 MiB`, `Chunked` when `> 4 MiB`).
    pub blob: BlobObject,
    /// `Chunk` objects referenced by `blob` (empty when `Inline`).
    pub chunks: Vec<ChunkObject>,
}

/// Split an in-memory byte slice according to §4.2 rules (`<= 4 MiB` inline, else FastCDC `1/4/8 MiB`).
pub fn chunk_blob_bytes(data: &[u8]) -> Result<ChunkedBlob, FastCdcError> {
    if data.len() > MAX_BLOB_BYTES {
        return Err(FastCdcError::BlobTooLarge { actual: data.len() });
    }
    if data.len() <= CHUNK_MIN_BYTES {
        return Ok(ChunkedBlob {
            blob: BlobObject::Inline(data.to_vec()),
            chunks: Vec::new(),
        });
    }

    let chunker = FastCDC::new(
        data,
        FASTCDC_MIN_BYTES,
        FASTCDC_AVG_BYTES,
        FASTCDC_MAX_BYTES,
    );
    let mut chunk_refs = Vec::new();
    let mut chunks = Vec::new();
    for entry in chunker {
        let slice = &data[entry.offset..entry.offset + entry.length];
        let chunk_obj = ChunkObject {
            data: slice.to_vec(),
        };
        let chunk_id: ObjectId = chunk_obj.object_id()?;
        chunk_refs.push(BlobChunkRef {
            chunk_id,
            chunk_len: slice.len() as u64,
        });
        chunks.push(chunk_obj);
    }

    Ok(ChunkedBlob {
        blob: BlobObject::Chunked {
            total_size: data.len() as u64,
            chunks: chunk_refs,
        },
        chunks,
    })
}

/// Stream from a `Read` source and produce either an `Inline` or FastCDC `Chunked` blob
/// without buffering a full 256 MiB blob in memory when chunked.
pub fn chunk_blob_reader<R: Read>(reader: &mut R) -> Result<ChunkedBlob, FastCdcError> {
    let mut head = Vec::with_capacity(CHUNK_MIN_BYTES.min(64 * 1024));
    let mut total_read = 0usize;
    let mut buf = [0u8; 64 * 1024];

    // Read up to CHUNK_MIN_BYTES + 1 to decide inline vs chunked.
    while total_read <= CHUNK_MIN_BYTES {
        let to_read = (CHUNK_MIN_BYTES + 1 - total_read).min(buf.len());
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
        total_read += n;
    }

    if total_read <= CHUNK_MIN_BYTES {
        return Ok(ChunkedBlob {
            blob: BlobObject::Inline(head),
            chunks: Vec::new(),
        });
    }

    let chained = std::io::Cursor::new(head).chain(reader);
    let stream_cdc = StreamCDC::new(
        chained,
        FASTCDC_MIN_BYTES,
        FASTCDC_AVG_BYTES,
        FASTCDC_MAX_BYTES,
    );
    let mut total_size = 0usize;
    let mut chunk_refs = Vec::new();
    let mut chunks = Vec::new();

    for res in stream_cdc {
        let chunk = res.map_err(|e| match e {
            fastcdc::v2020::Error::IoError(io_err) => FastCdcError::Io(io_err),
            other => FastCdcError::Io(std::io::Error::other(other.to_string())),
        })?;
        total_size = total_size
            .checked_add(chunk.length)
            .ok_or(FastCdcError::BlobTooLarge { actual: usize::MAX })?;
        if total_size > MAX_BLOB_BYTES {
            return Err(FastCdcError::BlobTooLarge { actual: total_size });
        }
        let chunk_obj = ChunkObject { data: chunk.data };
        let chunk_id = chunk_obj.object_id()?;
        chunk_refs.push(BlobChunkRef {
            chunk_id,
            chunk_len: chunk.length as u64,
        });
        chunks.push(chunk_obj);
    }

    Ok(ChunkedBlob {
        blob: BlobObject::Chunked {
            total_size: total_size as u64,
            chunks: chunk_refs,
        },
        chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_threshold_and_fastcdc_streaming_match_in_memory() {
        // Exactly 4 MiB -> inline
        let exact_4m = vec![0xaa; CHUNK_MIN_BYTES];
        let res_inline = chunk_blob_bytes(&exact_4m).unwrap();
        assert!(matches!(res_inline.blob, BlobObject::Inline(ref d) if d.len() == CHUNK_MIN_BYTES));
        assert!(res_inline.chunks.is_empty());

        // 5 MiB pseudo-random data -> chunked, and StreamCDC matches FastCDC byte-for-byte
        let size = 5 * 1024 * 1024 + 123;
        let mut data = Vec::with_capacity(size);
        let mut x: u64 = 0x1234_5678_9abc_def0;
        for _ in 0..size {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            data.push((x >> 24) as u8);
        }

        let mem = chunk_blob_bytes(&data).unwrap();
        let stream = chunk_blob_reader(&mut std::io::Cursor::new(&data)).unwrap();
        assert_eq!(mem, stream);
        assert!(!mem.chunks.is_empty());
        match &mem.blob {
            BlobObject::Chunked { total_size, chunks } => {
                assert_eq!(*total_size, size as u64);
                let sum: u64 = chunks.iter().map(|c| c.chunk_len).sum();
                assert_eq!(sum, size as u64);
                for c in chunks {
                    assert!(c.chunk_len <= FASTCDC_MAX_BYTES as u64);
                }
            }
            _ => panic!("expected chunked blob"),
        }
    }
}
