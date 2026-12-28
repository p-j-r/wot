//! Bao-tree verified streaming with 64 KiB chunk groups (`chunk_log = 6`).
//!
//! Wire payload layout for `bao_chunk` (§21.1):
//! `<<Flag:8 (0=data_only, 1=outboard_and_data), ChunkIdx:64/big, ProofLen:32/big, Proof:ProofLen/binary, Data/binary>>`
//! with at most `65536` (`64 KiB`) bytes of `Data` per chunk.

use std::io::{self, Cursor, Read, Write};

use bao_tree::io::outboard::{PostOrderMemOutboard, PreOrderMemOutboard};
use bao_tree::io::sync::{
    DecodeResponseIter, Outboard, OutboardMut, encode_ranges_validated,
};
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError, Leaf, Parent};
use bao_tree::iter::BaoChunk;
use bao_tree::{BaoTree, BlockSize, ChunkNum, ChunkRanges};
use thiserror::Error;

use crate::digest::ObjectId;

/// Log2 of 1 KiB chunks per chunk group (`2^6 * 1024 = 65536` bytes = `64 KiB`).
pub const BAO_CHUNK_LOG: u8 = 6;

/// Size of a single `bao-tree` chunk group in bytes (`64 KiB`).
pub const BAO_CHUNK_GROUP_BYTES: usize = 64 * 1024;

/// Number of 1 KiB BLAKE3 chunks in one 64 KiB chunk group.
pub const BAO_CHUNKS_PER_GROUP: u64 = 1 << BAO_CHUNK_LOG;

/// Canonical Wot `bao-tree` block size (`64 KiB`, `chunk_log = 6`).
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(BAO_CHUNK_LOG);

/// Inclusive upper bound (`65_536` bytes = `64 KiB`) for single-block `DataOnly` Bao objects.
///
/// Objects with `total_size <= BAO_STREAM_THRESHOLD_BYTES` occupy a single 64 KiB chunk group
/// (`blocks == 1`, `0`-byte outboard, `Flag = DataOnly`). Companion `.bao` sidecars and
/// multi-block `OutboardAndData` proofs apply strictly above this boundary
/// (`total_size > BAO_STREAM_THRESHOLD_BYTES`, i.e. `>= 65_537` bytes).
pub const BAO_STREAM_THRESHOLD_BYTES: usize = BAO_CHUNK_GROUP_BYTES;

/// Return `true` iff an object of `total_size` bytes spans multiple 64 KiB chunk groups
/// (`total_size > 65_536`) and therefore requires a non-empty Bao outboard tree.
#[must_use]
pub const fn needs_bao_outboard(total_size: u64) -> bool {
    total_size > BAO_STREAM_THRESHOLD_BYTES as u64
}

/// `Flag` byte in a `bao_chunk` wire payload (§21.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum BaoChunkFlag {
    /// Data-only chunk (`0`), used when `total_size <= 64 KiB` or when the receiver already has the outboard.
    DataOnly = 0,
    /// Chunk preceded by its `bao-tree` pre-order parent hash pairs (`1`).
    OutboardAndData = 1,
}

impl TryFrom<u8> for BaoChunkFlag {
    type Error = BaoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::DataOnly),
            1 => Ok(Self::OutboardAndData),
            other => Err(BaoError::InvalidFlag(other)),
        }
    }
}

/// Errors produced by `bao_chunk` encoding, decoding, or verification.
#[derive(Debug, Error)]
pub enum BaoError {
    /// Unknown `Flag` byte (must be `0` or `1`).
    #[error("invalid bao_chunk flag byte: {0}")]
    InvalidFlag(u8),

    /// Wire packet truncated or lengths inconsistent.
    #[error("malformed bao_chunk wire payload: {0}")]
    MalformedPacket(String),

    /// Chunk data length exceeded `65536` bytes or did not match expected chunk size.
    #[error("invalid data length {actual} for chunk {chunk_idx} (expected {expected})")]
    InvalidChunkLength {
        chunk_idx: u64,
        actual: usize,
        expected: usize,
    },

    /// Chunk index out of range for the object size.
    #[error("chunk index {chunk_idx} out of range (total chunks: {total_chunks})")]
    ChunkOutOfRange { chunk_idx: u64, total_chunks: u64 },

    /// Stream chunks arrived out of order or a duplicate chunk arrived.
    #[error("expected chunk index {expected}, got {actual}")]
    UnexpectedChunkIndex { expected: u64, actual: u64 },

    /// Stream ended before all expected chunks were received.
    #[error("incomplete bao stream: received {received} of {expected} chunks")]
    TruncatedStream { received: u64, expected: u64 },

    /// Data-only chunk arrived for multi-group object without a known outboard or proof.
    #[error("missing proof/outboard for chunk {chunk_idx}")]
    MissingProof { chunk_idx: u64 },

    /// Parent proof failed verification while decoding chunk `chunk_idx`.
    #[error("bao proof mismatch at chunk {chunk_idx}")]
    CorruptProof { chunk_idx: u64 },

    /// Leaf data failed BLAKE3/Bao hash verification at exact `chunk_idx`.
    #[error("bao data hash mismatch at chunk {chunk_idx}")]
    CorruptChunk { chunk_idx: u64 },

    /// `bao-tree` encoding error.
    #[error("bao encode error: {0}")]
    Encode(#[from] EncodeError),

    /// Underlying `bao-tree` decode or I/O error.
    #[error("bao I/O error: {0}")]
    Io(#[from] io::Error),
}

impl BaoError {
    /// If the error pinpoints a specific chunk index, return it.
    #[must_use]
    pub const fn chunk_idx(&self) -> Option<u64> {
        match self {
            Self::InvalidChunkLength { chunk_idx, .. }
            | Self::ChunkOutOfRange { chunk_idx, .. }
            | Self::MissingProof { chunk_idx }
            | Self::CorruptProof { chunk_idx }
            | Self::CorruptChunk { chunk_idx } => Some(*chunk_idx),
            Self::UnexpectedChunkIndex { actual, .. } => Some(*actual),
            _ => None,
        }
    }
}

/// Decoded `bao_chunk` wire payload (§21.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaoChunkPacket {
    /// `0 = data_only`, `1 = outboard_and_data`.
    pub flag: BaoChunkFlag,
    /// Zero-based 64 KiB chunk group index.
    pub chunk_idx: u64,
    /// Concatenated 64-byte `(left_hash, right_hash)` parent proof pairs in pre-order.
    pub proof: Vec<u8>,
    /// Chunk payload bytes (`<= 65536`).
    pub data: Vec<u8>,
}

impl BaoChunkPacket {
    /// Header length before `Proof`: `Flag(1) + ChunkIdx(8) + ProofLen(4) = 13`.
    pub const HEADER_LEN: usize = 1 + 8 + 4;

    /// Serialize into wire bytes:
    /// `<<Flag:8, ChunkIdx:64/big, ProofLen:32/big, Proof/binary, Data/binary>>`.
    pub fn encode(&self) -> Result<Vec<u8>, BaoError> {
        if self.data.len() > BAO_CHUNK_GROUP_BYTES {
            return Err(BaoError::InvalidChunkLength {
                chunk_idx: self.chunk_idx,
                actual: self.data.len(),
                expected: BAO_CHUNK_GROUP_BYTES,
            });
        }
        if self.flag == BaoChunkFlag::DataOnly && !self.proof.is_empty() {
            return Err(BaoError::MalformedPacket(
                "data_only chunk must have empty proof".to_owned(),
            ));
        }
        if !self.proof.len().is_multiple_of(64) {
            return Err(BaoError::MalformedPacket(
                "proof length must be a multiple of 64 bytes".to_owned(),
            ));
        }
        let proof_len = u32::try_from(self.proof.len())
            .map_err(|_| BaoError::MalformedPacket("proof exceeds u32::MAX".to_owned()))?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.proof.len() + self.data.len());
        out.push(self.flag as u8);
        out.extend_from_slice(&self.chunk_idx.to_be_bytes());
        out.extend_from_slice(&proof_len.to_be_bytes());
        out.extend_from_slice(&self.proof);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Decode from wire bytes, validating header bounds before copying buffers.
    pub fn decode(bytes: &[u8]) -> Result<Self, BaoError> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(BaoError::MalformedPacket(format!(
                "bao_chunk shorter than {} bytes",
                Self::HEADER_LEN
            )));
        }
        let flag = BaoChunkFlag::try_from(bytes[0])?;
        let chunk_idx = u64::from_be_bytes(bytes[1..9].try_into().expect("8 bytes"));
        let proof_len = u32::from_be_bytes(bytes[9..13].try_into().expect("4 bytes")) as usize;

        let proof_end = Self::HEADER_LEN
            .checked_add(proof_len)
            .ok_or_else(|| BaoError::MalformedPacket("proof_len overflow".to_owned()))?;
        if proof_end > bytes.len() {
            return Err(BaoError::MalformedPacket(format!(
                "proof_len {proof_len} exceeds remaining {} bytes",
                bytes.len() - Self::HEADER_LEN
            )));
        }
        if !proof_len.is_multiple_of(64) {
            return Err(BaoError::MalformedPacket(format!(
                "proof_len {proof_len} is not a multiple of 64"
            )));
        }
        if flag == BaoChunkFlag::DataOnly && proof_len != 0 {
            return Err(BaoError::MalformedPacket(
                "data_only flag requires ProofLen == 0".to_owned(),
            ));
        }
        let data_slice = &bytes[proof_end..];
        if data_slice.len() > BAO_CHUNK_GROUP_BYTES {
            return Err(BaoError::InvalidChunkLength {
                chunk_idx,
                actual: data_slice.len(),
                expected: BAO_CHUNK_GROUP_BYTES,
            });
        }
        Ok(Self {
            flag,
            chunk_idx,
            proof: bytes[Self::HEADER_LEN..proof_end].to_vec(),
            data: data_slice.to_vec(),
        })
    }
}

/// Return the `BaoTree` geometry for `total_size` using `chunk_log = 6` (`64 KiB`).
#[must_use]
pub fn bao_tree(total_size: u64) -> BaoTree {
    BaoTree::new(total_size, BAO_BLOCK_SIZE)
}

/// Return the number of 64 KiB chunk groups for `total_size` (always `>= 1`, even for 0 bytes).
#[must_use]
pub fn total_chunk_groups(total_size: u64) -> u64 {
    bao_tree(total_size).blocks()
}

/// Compute the expected data length for chunk group `chunk_idx` in a blob of `total_size`.
pub fn expected_chunk_len(total_size: u64, chunk_idx: u64) -> Result<usize, BaoError> {
    let total_chunks = total_chunk_groups(total_size);
    if chunk_idx >= total_chunks {
        return Err(BaoError::ChunkOutOfRange {
            chunk_idx,
            total_chunks,
        });
    }
    let start = chunk_idx
        .checked_mul(BAO_CHUNK_GROUP_BYTES as u64)
        .ok_or(BaoError::ChunkOutOfRange {
            chunk_idx,
            total_chunks,
        })?;
    let rem = total_size.saturating_sub(start);
    Ok(rem.min(BAO_CHUNK_GROUP_BYTES as u64) as usize)
}

/// Maximum supported payload size for in-memory Bao streaming verification (256 MiB).
pub const MAX_BAO_STREAM_BYTES: u64 = 256 * 1024 * 1024;

/// Return the `ChunkRanges` covering 64 KiB chunk group `chunk_idx`.
pub fn try_chunk_group_range(chunk_idx: u64) -> Result<ChunkRanges, BaoError> {
    let start_chunk = chunk_idx
        .checked_mul(BAO_CHUNKS_PER_GROUP)
        .ok_or_else(|| BaoError::MalformedPacket("chunk_idx range overflow".to_owned()))?;
    let end_chunk = start_chunk
        .checked_add(BAO_CHUNKS_PER_GROUP)
        .ok_or_else(|| BaoError::MalformedPacket("chunk_idx end range overflow".to_owned()))?;
    Ok(ChunkRanges::from(ChunkNum(start_chunk)..ChunkNum(end_chunk)))
}

/// Return the `ChunkRanges` covering 64 KiB chunk group `chunk_idx`.
#[must_use]
pub fn chunk_group_range(chunk_idx: u64) -> ChunkRanges {
    let start = ChunkNum(chunk_idx.saturating_mul(BAO_CHUNKS_PER_GROUP));
    let end = ChunkNum(start.0.saturating_add(BAO_CHUNKS_PER_GROUP));
    ChunkRanges::from(start..end)
}

/// Compute the BLAKE3 root `ObjectId` and post-order outboard bytes (`chunk_log = 6`).
///
/// Note: for `total_size <= 65536`, `BaoTree::blocks() == 1` and the outboard is empty (`0` bytes).
#[must_use]
pub fn create_post_order_outboard(data: &[u8]) -> (ObjectId, PostOrderMemOutboard) {
    let ob = PostOrderMemOutboard::create(data, BAO_BLOCK_SIZE);
    let id = ObjectId::from(ob.root);
    (id, ob)
}

/// Compute the BLAKE3 root `ObjectId` and pre-order outboard bytes (`chunk_log = 6`).
#[must_use]
pub fn create_pre_order_outboard(data: &[u8]) -> (ObjectId, PreOrderMemOutboard) {
    let ob = PreOrderMemOutboard::create(data, BAO_BLOCK_SIZE);
    let id = ObjectId::from(ob.root);
    (id, ob)
}

/// Compute a post-order outboard directly from a reader of known `size`.
pub fn create_post_order_outboard_reader<R: Read>(
    reader: &mut R,
    size: u64,
) -> io::Result<(ObjectId, PostOrderMemOutboard)> {
    let tree = bao_tree(size);
    let mut outboard_bytes = Vec::with_capacity(
        usize::try_from(tree.outboard_size()).map_err(|_| io::Error::other("outboard too big"))?,
    );
    let root = bao_tree::io::sync::outboard_post_order(reader, tree, &mut outboard_bytes)?;
    let id = ObjectId::from(root);
    Ok((
        id,
        PostOrderMemOutboard {
            root,
            tree,
            data: outboard_bytes,
        },
    ))
}

/// Encode a single 64 KiB chunk group `chunk_idx` with its validated Bao proof (if `blocks > 1`).
///
/// When `total_size <= 65536` (`blocks == 1`), no parent proof exists and `Flag::DataOnly` is used.
/// When `total_size > 65536`, `Flag::OutboardAndData` is emitted with the pre-order parent branch.
pub fn encode_chunk_packet<O: Outboard>(
    data: &[u8],
    outboard: &O,
    chunk_idx: u64,
) -> Result<BaoChunkPacket, BaoError> {
    let tree = outboard.tree();
    if data.len() as u64 != tree.size() {
        return Err(BaoError::Encode(EncodeError::SizeMismatch));
    }
    let expected_len = expected_chunk_len(tree.size(), chunk_idx)?;
    let offset = (chunk_idx as usize) * BAO_CHUNK_GROUP_BYTES;
    let chunk_slice = &data[offset..offset + expected_len];

    debug_assert_eq!(needs_bao_outboard(tree.size()), tree.blocks() > 1);
    if !needs_bao_outboard(tree.size()) {
        return Ok(BaoChunkPacket {
            flag: BaoChunkFlag::DataOnly,
            chunk_idx,
            proof: Vec::new(),
            data: chunk_slice.to_vec(),
        });
    }

    let ranges = try_chunk_group_range(chunk_idx)?;
    let mut encoded = Vec::new();
    encode_ranges_validated(data, outboard, &ranges, &mut encoded)?;
    if encoded.len() < expected_len {
        return Err(BaoError::MalformedPacket(
            "encoded bao range shorter than leaf data".to_owned(),
        ));
    }
    let proof_len = encoded.len() - expected_len;
    if &encoded[proof_len..] != chunk_slice {
        return Err(BaoError::MalformedPacket(
            "encoded bao leaf mismatch".to_owned(),
        ));
    }
    let proof = encoded[..proof_len].to_vec();

    Ok(BaoChunkPacket {
        flag: BaoChunkFlag::OutboardAndData,
        chunk_idx,
        proof,
        data: chunk_slice.to_vec(),
    })
}

/// Construct a `DataOnly` packet (`Flag = 0`, empty proof) for `chunk_idx`.
pub fn encode_data_only_packet(chunk_idx: u64, chunk_data: &[u8]) -> Result<BaoChunkPacket, BaoError> {
    if chunk_data.len() > BAO_CHUNK_GROUP_BYTES {
        return Err(BaoError::InvalidChunkLength {
            chunk_idx,
            actual: chunk_data.len(),
            expected: BAO_CHUNK_GROUP_BYTES,
        });
    }
    Ok(BaoChunkPacket {
        flag: BaoChunkFlag::DataOnly,
        chunk_idx,
        proof: Vec::new(),
        data: chunk_data.to_vec(),
    })
}

/// Encode an entire in-memory payload into verified `bao_chunk` packets.
pub fn encode_all_chunks(data: &[u8]) -> Result<(ObjectId, Vec<BaoChunkPacket>), BaoError> {
    let (id, ob) = create_post_order_outboard(data);
    let count = total_chunk_groups(data.len() as u64);
    let mut packets = Vec::with_capacity(count as usize);
    for idx in 0..count {
        packets.push(encode_chunk_packet(data, &ob, idx)?);
    }
    Ok((id, packets))
}

/// Verify a single standalone `BaoChunkPacket` against `expected_root` and `total_size`.
pub fn verify_chunk_packet(
    expected_root: &ObjectId,
    total_size: u64,
    packet: &BaoChunkPacket,
) -> Result<(), BaoError> {
    let mut dummy = BaoStreamVerifier::new_single_chunk(*expected_root, total_size, packet.chunk_idx)?;
    dummy.verify_and_record(packet, None::<&mut io::Sink>)
}

/// Incremental streaming verifier for `bao_chunk` frames.
///
/// Validates each chunk immediately upon arrival (either via its embedded `proof`
/// or against a known outboard) and fails on the exact corrupt `chunk_idx`.
pub struct BaoStreamVerifier {
    root: ObjectId,
    tree: BaoTree,
    total_chunks: u64,
    next_chunk_idx: u64,
    single_target_chunk: Option<u64>,
    outboard: PreOrderMemOutboard,
    known_outboard: bool,
}

impl BaoStreamVerifier {
    /// Start a sequential streaming verifier expecting chunks `0..total_chunk_groups(total_size)`,
    /// validating size bounds and outboard allocation capacity without silent truncation.
    pub fn try_new(expected_root: ObjectId, total_size: u64) -> Result<Self, BaoError> {
        if total_size > MAX_BAO_STREAM_BYTES {
            return Err(BaoError::MalformedPacket(format!(
                "total_size {total_size} exceeds MAX_BAO_STREAM_BYTES ({MAX_BAO_STREAM_BYTES})"
            )));
        }
        let tree = bao_tree(total_size);
        let total_chunks = tree.blocks();
        let outboard_size = usize::try_from(tree.outboard_size()).map_err(|_| {
            BaoError::MalformedPacket("outboard buffer exceeds addressable memory".to_owned())
        })?;
        Ok(Self {
            root: expected_root,
            tree,
            total_chunks,
            next_chunk_idx: 0,
            single_target_chunk: None,
            outboard: PreOrderMemOutboard {
                root: blake3::Hash::from(expected_root),
                tree,
                data: vec![0u8; outboard_size],
            },
            known_outboard: false,
        })
    }

    /// Start a sequential streaming verifier expecting chunks `0..total_chunk_groups(total_size)`.
    #[must_use]
    pub fn new(expected_root: ObjectId, total_size: u64) -> Self {
        Self::try_new(expected_root, total_size)
            .expect("BaoStreamVerifier::new total_size exceeds MAX_BAO_STREAM_BYTES")
    }

    /// Start a streaming verifier backed by a pre-populated trusted outboard,
    /// allowing `Flag = DataOnly` chunks even when `total_size > 64 KiB`.
    pub fn with_pre_order_outboard(outboard: PreOrderMemOutboard) -> Result<Self, BaoError> {
        if outboard.tree.block_size() != BAO_BLOCK_SIZE {
            return Err(BaoError::MalformedPacket(
                "outboard block size is not chunk_log = 6".to_owned(),
            ));
        }
        let expected_len = usize::try_from(outboard.tree.outboard_size())
            .map_err(|_| BaoError::MalformedPacket("outboard too large".to_owned()))?;
        if outboard.data.len() != expected_len {
            return Err(BaoError::MalformedPacket(format!(
                "outboard byte length {} does not match expected {expected_len}",
                outboard.data.len()
            )));
        }
        let root = ObjectId::from(outboard.root);
        let total_chunks = outboard.tree.blocks();
        Ok(Self {
            root,
            tree: outboard.tree,
            total_chunks,
            next_chunk_idx: 0,
            single_target_chunk: None,
            outboard,
            known_outboard: true,
        })
    }

    fn new_single_chunk(
        expected_root: ObjectId,
        total_size: u64,
        chunk_idx: u64,
    ) -> Result<Self, BaoError> {
        let mut s = Self::try_new(expected_root, total_size)?;
        if chunk_idx >= s.total_chunks {
            return Err(BaoError::ChunkOutOfRange {
                chunk_idx,
                total_chunks: s.total_chunks,
            });
        }
        s.next_chunk_idx = chunk_idx;
        s.single_target_chunk = Some(chunk_idx);
        Ok(s)
    }

    /// Expected `ObjectId` root.
    #[must_use]
    pub const fn root(&self) -> ObjectId {
        self.root
    }

    /// Next expected chunk index.
    #[must_use]
    pub const fn next_chunk_idx(&self) -> u64 {
        self.next_chunk_idx
    }

    /// Total expected chunk groups (`>= 1`).
    #[must_use]
    pub const fn total_chunks(&self) -> u64 {
        self.total_chunks
    }

    /// Verify the next `BaoChunkPacket` and write its verified payload bytes to `sink`.
    pub fn push_chunk<W: Write>(
        &mut self,
        packet: &BaoChunkPacket,
        sink: &mut W,
    ) -> Result<(), BaoError> {
        if packet.chunk_idx != self.next_chunk_idx {
            return Err(BaoError::UnexpectedChunkIndex {
                expected: self.next_chunk_idx,
                actual: packet.chunk_idx,
            });
        }
        self.verify_and_record(packet, Some(sink))?;
        self.next_chunk_idx += 1;
        Ok(())
    }

    fn verify_and_record<W: Write>(
        &mut self,
        packet: &BaoChunkPacket,
        mut sink: Option<&mut W>,
    ) -> Result<(), BaoError> {
        let chunk_idx = packet.chunk_idx;
        let expected_len = expected_chunk_len(self.tree.size(), chunk_idx)?;
        if packet.data.len() != expected_len {
            return Err(BaoError::InvalidChunkLength {
                chunk_idx,
                actual: packet.data.len(),
                expected: expected_len,
            });
        }

        debug_assert_eq!(needs_bao_outboard(self.tree.size()), self.total_chunks > 1);
        if !needs_bao_outboard(self.tree.size()) {
            if !packet.proof.is_empty() {
                return Err(BaoError::CorruptProof { chunk_idx });
            }
            let actual = ObjectId::hash_bytes(&packet.data);
            if actual != self.root {
                return Err(BaoError::CorruptChunk { chunk_idx });
            }
            if let Some(w) = sink.as_mut() {
                w.write_all(&packet.data)?;
            }
            return Ok(());
        }

        // Multi-chunk-group tree (total_size > 65536)
        let ranges = try_chunk_group_range(chunk_idx)?;
        let proof_bytes: Vec<u8> = match packet.flag {
            BaoChunkFlag::OutboardAndData => {
                if packet.proof.is_empty() {
                    return Err(BaoError::MissingProof { chunk_idx });
                }
                packet.proof.clone()
            }
            BaoChunkFlag::DataOnly => {
                if !self.known_outboard {
                    return Err(BaoError::MissingProof { chunk_idx });
                }
                let mut gathered = Vec::new();
                for item in self.tree.ranges_pre_order_chunks_iter_ref(&ranges, 0) {
                    if let BaoChunk::Parent { node, .. } = item {
                        let (l, r) = self
                            .outboard
                            .load(node)?
                            .ok_or(BaoError::MissingProof { chunk_idx })?;
                        gathered.extend_from_slice(l.as_bytes());
                        gathered.extend_from_slice(r.as_bytes());
                    }
                }
                gathered
            }
        };

        let root_hash = blake3::Hash::from(self.root);
        let mut reader = Cursor::new(&proof_bytes).chain(Cursor::new(&packet.data));
        let mut iter = DecodeResponseIter::new(root_hash, self.tree, &mut reader, &ranges);
        let mut saw_leaf = false;
        for item in &mut iter {
            match item {
                Ok(BaoContentItem::Parent(Parent { node, pair })) => {
                    if self.single_target_chunk.is_none() {
                        self.outboard.save(node, &pair)?;
                    }
                }
                Ok(BaoContentItem::Leaf(Leaf { data, .. })) => {
                    if data.as_ref() != packet.data.as_slice() {
                        return Err(BaoError::CorruptChunk { chunk_idx });
                    }
                    saw_leaf = true;
                }
                Err(DecodeError::LeafHashMismatch(_)) => {
                    return Err(BaoError::CorruptChunk { chunk_idx });
                }
                Err(DecodeError::ParentHashMismatch(_)) => {
                    return Err(BaoError::CorruptProof { chunk_idx });
                }
                Err(DecodeError::ParentNotFound(_) | DecodeError::LeafNotFound(_)) => {
                    return Err(BaoError::MalformedPacket(format!(
                        "truncated bao proof/data at chunk {chunk_idx}"
                    )));
                }
                Err(DecodeError::Io(e)) => return Err(BaoError::Io(e)),
            }
        }
        if !saw_leaf {
            return Err(BaoError::MalformedPacket(format!(
                "missing leaf for chunk {chunk_idx}"
            )));
        }
        // Ensure no trailing unconsumed proof bytes were attached.
        let mut trailing = [0u8; 1];
        if reader.read(&mut trailing)? != 0 {
            return Err(BaoError::CorruptProof { chunk_idx });
        }
        if let Some(w) = sink.as_mut() {
            w.write_all(&packet.data)?;
        }
        Ok(())
    }

    /// Finish verification, ensuring every chunk was received, and return the populated pre-order outboard.
    pub fn finish(self) -> Result<PreOrderMemOutboard, BaoError> {
        if self.next_chunk_idx != self.total_chunks {
            return Err(BaoError::TruncatedStream {
                received: self.next_chunk_idx,
                expected: self.total_chunks,
            });
        }
        Ok(self.outboard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| ((i * 131 + 17) & 0xff) as u8).collect()
    }

    #[test]
    fn small_and_exact_64k_blobs_roundtrip() {
        for len in [0usize, 1, 1024, 65535, 65536] {
            assert!(!needs_bao_outboard(len as u64));
            let data = patterned_bytes(len);
            let (id, packets) = encode_all_chunks(&data).unwrap();
            assert_eq!(packets.len(), 1);
            assert_eq!(packets[0].flag, BaoChunkFlag::DataOnly);
            assert!(packets[0].proof.is_empty());

            let wire = packets[0].encode().unwrap();
            let decoded_pkt = BaoChunkPacket::decode(&wire).unwrap();
            verify_chunk_packet(&id, len as u64, &decoded_pkt).unwrap();

            let mut verifier = BaoStreamVerifier::new(id, len as u64);
            let mut out = Vec::new();
            verifier.push_chunk(&decoded_pkt, &mut out).unwrap();
            let ob = verifier.finish().unwrap();
            assert_eq!(out, data);
            assert_eq!(ob.data.len(), 0);
        }
    }

    #[test]
    fn exact_64k_vs_64k_plus_one_boundary() {
        assert_eq!(BAO_STREAM_THRESHOLD_BYTES, 65_536);
        assert!(!needs_bao_outboard(65_536));
        assert!(needs_bao_outboard(65_537));

        let exact_64k = patterned_bytes(65_536);
        let (_, ob_64k) = create_post_order_outboard(&exact_64k);
        assert_eq!(ob_64k.tree().blocks(), 1);
        assert!(ob_64k.data.is_empty());

        let over_64k = patterned_bytes(65_537);
        let (id_over, packets_over) = encode_all_chunks(&over_64k).unwrap();
        let (_, ob_over) = create_post_order_outboard(&over_64k);
        assert_eq!(ob_over.tree().blocks(), 2);
        assert_eq!(ob_over.data.len(), 64);
        assert_eq!(packets_over.len(), 2);
        assert_eq!(packets_over[0].flag, BaoChunkFlag::OutboardAndData);
        assert_eq!(packets_over[1].flag, BaoChunkFlag::OutboardAndData);
        assert_eq!(packets_over[0].data.len(), 65_536);
        assert_eq!(packets_over[1].data.len(), 1);

        let mut verifier = BaoStreamVerifier::new(id_over, 65_537);
        let mut out = Vec::new();
        for pkt in &packets_over {
            verifier.push_chunk(pkt, &mut out).unwrap();
        }
        let pre_ob = verifier.finish().unwrap();
        assert_eq!(out, over_64k);
        assert_eq!(pre_ob.data.len(), 64);
    }

    #[test]
    fn multi_chunk_streaming_and_exact_corrupt_chunk_detection() {
        // 300 KiB = 5 chunk groups (4 * 64 KiB + 44 KiB)
        let data = patterned_bytes(300 * 1024);
        let (id, packets) = encode_all_chunks(&data).unwrap();
        assert_eq!(packets.len(), 5);
        for (idx, pkt) in packets.iter().enumerate() {
            assert_eq!(pkt.flag, BaoChunkFlag::OutboardAndData);
            assert_eq!(pkt.chunk_idx, idx as u64);
            assert!(!pkt.proof.is_empty());
            verify_chunk_packet(&id, data.len() as u64, pkt).unwrap();
        }

        // Valid incremental stream
        let mut verifier = BaoStreamVerifier::new(id, data.len() as u64);
        let mut recovered = Vec::new();
        for pkt in &packets {
            let wire = pkt.encode().unwrap();
            let decoded = BaoChunkPacket::decode(&wire).unwrap();
            verifier.push_chunk(&decoded, &mut recovered).unwrap();
        }
        let pre_ob = verifier.finish().unwrap();
        assert_eq!(recovered, data);

        // Corrupt chunk index 3 (4th chunk) and ensure verifier stops at exact chunk_idx = 3
        let mut bad_verifier = BaoStreamVerifier::new(id, data.len() as u64);
        let mut partial = Vec::new();
        for (idx, pkt) in packets.iter().enumerate() {
            let mut pkt = pkt.clone();
            if idx == 3 {
                pkt.data[123] ^= 0xff;
            }
            let res = bad_verifier.push_chunk(&pkt, &mut partial);
            if idx < 3 {
                res.unwrap();
            } else {
                let err = res.unwrap_err();
                assert!(matches!(err, BaoError::CorruptChunk { chunk_idx: 3 }));
                assert_eq!(err.chunk_idx(), Some(3));
                break;
            }
        }

        // Corrupt proof byte at chunk index 2 -> CorruptProof { chunk_idx: 2 }
        let mut bad_proof_pkt = packets[2].clone();
        bad_proof_pkt.proof[0] ^= 0x01;
        let err = verify_chunk_packet(&id, data.len() as u64, &bad_proof_pkt).unwrap_err();
        assert!(matches!(err, BaoError::CorruptProof { chunk_idx: 2 }));

        // Data-only streaming verification when outboard is already known
        let mut ob_verifier = BaoStreamVerifier::with_pre_order_outboard(pre_ob).unwrap();
        let mut out2 = Vec::new();
        for pkt in &packets {
            let data_only = encode_data_only_packet(pkt.chunk_idx, &pkt.data).unwrap();
            ob_verifier.push_chunk(&data_only, &mut out2).unwrap();
        }
        ob_verifier.finish().unwrap();
        assert_eq!(out2, data);
    }
}
