//! External KEK keyfile management & STREAM AES-256-GCM chunk primitives (§5.2).
//!
//! Shared exclusively by `wot_web` and `wot_cli` via Cargo feature `kek` so
//! `wot_store`, `wot_vcs`, `wot_engine`, and `wotd` remain free of S3/HTTP media keys.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom as _, SystemRandom};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::cbor::{CborError, CborValue, IntKeyMap, IntMapReader};

/// Formal STREAM chunk size (64 KiB plaintext per authenticated AEAD chunk).
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// AES-256-GCM authentication tag size (16 bytes).
pub const GCM_TAG_LEN: usize = 16;
/// Canonical STREAM AEAD algorithm identifier persisted in `S3EncMeta`.
pub const STREAM_CIPHER_NAME: &str = "aes-256-gcm-stream-v1";

#[derive(Debug, Error)]
pub enum KekError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("CBOR error: {0}")]
    Cbor(#[from] CborError),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("insecure KEK keyfile permissions on `{path}`: {detail}")]
    InsecurePermissions { path: String, detail: String },
    #[error("KEK file already exists at `{0}`")]
    AlreadyExists(String),
    #[error("unknown KEK ID {0}")]
    UnknownKekId(u32),
    #[error("cryptographic failure: {0}")]
    Crypto(&'static str),
    #[error("invalid encryption metadata: {0}")]
    InvalidMeta(String),
}

impl From<String> for KekError {
    fn from(s: String) -> Self {
        Self::InvalidMeta(s)
    }
}

impl From<&'static str> for KekError {
    fn from(s: &'static str) -> Self {
        Self::InvalidMeta(s.to_owned())
    }
}

fn cbor_bytes(v: &CborValue) -> Result<&[u8], KekError> {
    match v {
        CborValue::Bytes(b) => Ok(b.as_slice()),
        _ => Err(KekError::InvalidMeta("expected CBOR bytes".to_owned())),
    }
}

fn cbor_text(v: &CborValue) -> Result<&str, KekError> {
    match v {
        CborValue::Text(s) => Ok(s.as_str()),
        _ => Err(KekError::InvalidMeta("expected CBOR text".to_owned())),
    }
}

/// Encrypted DEK & STREAM parameters stored in `ExternalMediaRecord.s3_enc_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3EncMeta {
    /// Current wrapping KEK version ID (mutated by `wot kek rewrap`).
    pub kek_id: u32,
    /// Random 12-byte AES-256-GCM nonce used to wrap `dek` under `KEK[kek_id]`.
    pub wrap_nonce: [u8; 12],
    /// `AES-256-GCM(KEK[kek_id], wrap_nonce, DEK, AAD="wot-dek-wrap-v1" || kek_id || att_id || repo_hash)`.
    pub wrapped_dek: Vec<u8>,
    /// Random 4-byte STREAM nonce prefix combined with `(u56_be(chunk_idx) || final_flag)`.
    pub nonce_prefix: [u8; 4],
    /// Plaintext chunk size in bytes (default `65536`).
    pub chunk_size: u32,
    /// Total plaintext byte length committed before encryption/upload.
    pub plaintext_len: u64,
    /// Plaintext BLAKE3 digest (verified on stream completion).
    pub plaintext_blake3: [u8; 32],
    /// Cipher algorithm identifier (`"aes-256-gcm-stream-v1"`).
    pub cipher: String,
    /// Immutable KEK ID committed into S3 object chunk AAD so `wot kek rewrap` never re-uploads bytes.
    pub aad_kek_id: u32,
}

impl S3EncMeta {
    pub fn encode(&self) -> Result<Vec<u8>, KekError> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(u64::from(self.kek_id)));
        m.insert(1, CborValue::bytes(&self.wrap_nonce[..]));
        m.insert(2, CborValue::bytes(&self.wrapped_dek[..]));
        m.insert(3, CborValue::bytes(&self.nonce_prefix[..]));
        m.insert(4, CborValue::uint(u64::from(self.chunk_size)));
        m.insert(5, CborValue::uint(self.plaintext_len));
        m.insert(6, CborValue::bytes(&self.plaintext_blake3[..]));
        m.insert(7, CborValue::text(&self.cipher));
        m.insert(8, CborValue::uint(u64::from(self.aad_kek_id)));
        Ok(m.encode()?)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, KekError> {
        let cv = CborValue::decode(bytes)?;
        let mut r = IntMapReader::from_value(&cv)?;
        let kek_id = r.take_req(0)?.as_u32()?;
        let wrap_nonce: [u8; 12] = cbor_bytes(r.take_req(1)?)?
            .try_into()
            .map_err(|_| KekError::InvalidMeta("wrap_nonce must be 12 bytes".to_owned()))?;
        let wrapped_dek = cbor_bytes(r.take_req(2)?)?.to_vec();
        if wrapped_dek.len() != 32 + GCM_TAG_LEN {
            return Err(KekError::InvalidMeta("wrapped_dek must be 48 bytes".to_owned()));
        }
        let nonce_prefix: [u8; 4] = cbor_bytes(r.take_req(3)?)?
            .try_into()
            .map_err(|_| KekError::InvalidMeta("nonce_prefix must be 4 bytes".to_owned()))?;
        let chunk_size = r.take_req(4)?.as_u32()?;
        if chunk_size == 0 || chunk_size > 16 * 1024 * 1024 {
            return Err(KekError::InvalidMeta("chunk_size must be 1..=16 MiB".to_owned()));
        }
        let plaintext_len = r.take_req(5)?.as_u64()?;
        let plaintext_blake3: [u8; 32] = cbor_bytes(r.take_req(6)?)?
            .try_into()
            .map_err(|_| KekError::InvalidMeta("plaintext_blake3 must be 32 bytes".to_owned()))?;
        let cipher = cbor_text(r.take_req(7)?)?.to_owned();
        if cipher != STREAM_CIPHER_NAME {
            return Err(KekError::InvalidMeta(format!("unsupported cipher `{cipher}`")));
        }
        let aad_kek_id = match r.take_opt(8) {
            Some(v) => v.as_u32()?,
            None => kek_id,
        };
        r.finish().map_err(KekError::InvalidMeta)?;
        Ok(Self {
            kek_id,
            wrap_nonce,
            wrapped_dek,
            nonce_prefix,
            chunk_size,
            plaintext_len,
            plaintext_blake3,
            cipher,
            aad_kek_id,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct SealedKekJson {
    version: u32,
    active_kek_id: u32,
    keys: BTreeMap<String, String>,
}

/// Root-owned `0600` sealed KEK store stored strictly outside `fjall` and S3.
#[derive(Debug, Clone)]
pub struct SealedKekFile {
    pub version: u32,
    pub active_kek_id: u32,
    pub keys: BTreeMap<u32, [u8; 32]>,
}

impl Drop for SealedKekFile {
    fn drop(&mut self) {
        for raw in self.keys.values_mut() {
            for b in raw.iter_mut() {
                // SAFETY: `b` points to valid aligned owned stack/map memory inside `self.keys`.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

impl SealedKekFile {
    /// Generate a brand-new `0600` KEK file initialized with `KEK[1]`.
    pub fn init_new(path: &Path, force: bool) -> Result<Self, KekError> {
        if path.exists() && !force {
            return Err(KekError::AlreadyExists(path.display().to_string()));
        }
        let mut key1 = [0u8; 32];
        random_bytes(&mut key1)?;
        let mut keys = BTreeMap::new();
        keys.insert(1, key1);
        let store = Self {
            version: 1,
            active_kek_id: 1,
            keys,
        };
        store.save_atomic(path)?;
        Ok(store)
    }

    /// Load an existing KEK keyfile, failing closed on group/world-readable POSIX modes.
    pub fn load_checked(path: &Path) -> Result<Self, KekError> {
        let meta = fs::metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(KekError::InsecurePermissions {
                    path: path.display().to_string(),
                    detail: format!("mode {mode:03o} must have zero group/other bits (expected 0600)"),
                });
            }
        }
        #[cfg(not(unix))]
        let _ = &meta;

        let raw = fs::read_to_string(path)?;
        let parsed: SealedKekJson = serde_json::from_str(&raw)?;
        if parsed.version != 1 {
            return Err(KekError::InvalidMeta(format!(
                "unsupported KEK file version {}",
                parsed.version
            )));
        }
        let mut keys = BTreeMap::new();
        for (id_str, b64) in parsed.keys {
            let id: u32 = id_str
                .parse()
                .map_err(|_| KekError::InvalidMeta(format!("invalid KEK id `{id_str}`")))?;
            let decoded = URL_SAFE_NO_PAD
                .decode(b64.as_bytes())
                .map_err(|_| KekError::InvalidMeta(format!("invalid KEK base64 for id {id}")))?;
            let key: [u8; 32] = decoded
                .try_into()
                .map_err(|_| KekError::InvalidMeta(format!("KEK {id} must be 32 bytes")))?;
            keys.insert(id, key);
        }
        if !keys.contains_key(&parsed.active_kek_id) {
            return Err(KekError::UnknownKekId(parsed.active_kek_id));
        }
        Ok(Self {
            version: parsed.version,
            active_kek_id: parsed.active_kek_id,
            keys,
        })
    }

    /// Atomically persist KEK file with `0600` permissions via `temp -> sync -> rename`.
    pub fn save_atomic(&self, path: &Path) -> Result<(), KekError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut encoded_keys = BTreeMap::new();
        for (id, raw) in &self.keys {
            encoded_keys.insert(id.to_string(), URL_SAFE_NO_PAD.encode(raw));
        }
        let json_bytes = serde_json::to_vec_pretty(&SealedKekJson {
            version: self.version,
            active_kek_id: self.active_kek_id,
            keys: encoded_keys,
        })?;

        let mut suffix = [0u8; 8];
        random_bytes(&mut suffix)?;
        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("kek"),
            hex::encode(suffix)
        );
        let tmp_path = path.with_file_name(tmp_name);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&json_bytes)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        drop(f);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Rotate active KEK to `max_id + 1` in memory (caller saves via `save_atomic`).
    pub fn rotate(&mut self) -> Result<u32, KekError> {
        let next_id = self
            .keys
            .keys()
            .copied()
            .max()
            .unwrap_or(self.active_kek_id)
            .checked_add(1)
            .ok_or(KekError::Crypto("KEK ID overflow"))?;
        let mut raw = [0u8; 32];
        random_bytes(&mut raw)?;
        self.keys.insert(next_id, raw);
        self.active_kek_id = next_id;
        Ok(next_id)
    }

    /// Wrap a 32-byte attachment DEK under `active_kek_id`.
    pub fn wrap_dek(
        &self,
        att_id: &[u8; 16],
        repo: &str,
        dek: &[u8; 32],
    ) -> Result<(u32, [u8; 12], Vec<u8>), KekError> {
        let kek_id = self.active_kek_id;
        let kek = self
            .keys
            .get(&kek_id)
            .ok_or(KekError::UnknownKekId(kek_id))?;
        let mut wrap_nonce = [0u8; 12];
        random_bytes(&mut wrap_nonce)?;
        let aad = dek_wrap_aad(kek_id, att_id, repo);
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, kek).map_err(|_| KekError::Crypto("invalid KEK"))?,
        );
        let mut buf = dek.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(wrap_nonce),
            Aad::from(aad.as_slice()),
            &mut buf,
        )
        .map_err(|_| KekError::Crypto("DEK wrap failed"))?;
        Ok((kek_id, wrap_nonce, buf))
    }

    /// Unwrap a 32-byte attachment DEK under `KEK[kek_id]`.
    pub fn unwrap_dek(
        &self,
        kek_id: u32,
        att_id: &[u8; 16],
        repo: &str,
        wrap_nonce: &[u8; 12],
        wrapped_dek: &[u8],
    ) -> Result<[u8; 32], KekError> {
        let kek = self
            .keys
            .get(&kek_id)
            .ok_or(KekError::UnknownKekId(kek_id))?;
        let aad = dek_wrap_aad(kek_id, att_id, repo);
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, kek).map_err(|_| KekError::Crypto("invalid KEK"))?,
        );
        let mut buf = wrapped_dek.to_vec();
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(*wrap_nonce),
                Aad::from(aad.as_slice()),
                &mut buf,
            )
            .map_err(|_| KekError::Crypto("DEK unwrap authentication failed"))?;
        let dek: [u8; 32] = plain
            .try_into()
            .map_err(|_| KekError::Crypto("unwrapped DEK length mismatch"))?;
        Ok(dek)
    }

    /// Re-wrap encoded `S3EncMeta` from its old KEK ID to `active_kek_id` preserving `aad_kek_id`.
    pub fn rewrap_meta(
        &self,
        repo: &str,
        att_id: &[u8; 16],
        old_meta_bytes: &[u8],
    ) -> Result<(S3EncMeta, Vec<u8>), KekError> {
        let old = S3EncMeta::decode(old_meta_bytes)?;
        let dek = self.unwrap_dek(old.kek_id, att_id, repo, &old.wrap_nonce, &old.wrapped_dek)?;
        let (new_kek_id, wrap_nonce, wrapped_dek) = self.wrap_dek(att_id, repo, &dek)?;
        let next = S3EncMeta {
            kek_id: new_kek_id,
            wrap_nonce,
            wrapped_dek,
            nonce_prefix: old.nonce_prefix,
            chunk_size: old.chunk_size,
            plaintext_len: old.plaintext_len,
            plaintext_blake3: old.plaintext_blake3,
            cipher: old.cipher,
            aad_kek_id: old.aad_kek_id,
        };
        let encoded = next.encode()?;
        Ok((next, encoded))
    }
}

/// Generate cryptographically secure random bytes via `ring::rand::SystemRandom`.
pub fn random_bytes(out: &mut [u8]) -> Result<(), KekError> {
    SystemRandom::new()
        .fill(out)
        .map_err(|_| KekError::Crypto("CSPRNG failure"))
}

#[must_use]
pub fn repo_domain_hash(repo: &str) -> [u8; 32] {
    *blake3::hash(repo.as_bytes()).as_bytes()
}

fn dek_wrap_aad(kek_id: u32, att_id: &[u8; 16], repo: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(15 + 4 + 16 + 32);
    aad.extend_from_slice(b"wot-dek-wrap-v1");
    aad.extend_from_slice(&kek_id.to_be_bytes());
    aad.extend_from_slice(att_id);
    aad.extend_from_slice(&repo_domain_hash(repo));
    aad
}

/// Derive STREAM content encryption key: `K_enc = keyed_blake3(DEK, "wot-s3-enc-v1" || attachment_id)`.
#[must_use]
pub fn derive_stream_content_key(dek: &[u8; 32], att_id: &[u8; 16]) -> [u8; 32] {
    let mut msg = [0u8; 13 + 16];
    msg[..13].copy_from_slice(b"wot-s3-enc-v1");
    msg[13..].copy_from_slice(att_id);
    *blake3::keyed_hash(dek, &msg).as_bytes()
}

/// Build per-chunk 12-byte AES-256-GCM nonce: `nonce_prefix(4) || u56_be(chunk_idx)(7) || final_flag(1)`.
pub fn stream_chunk_nonce(
    nonce_prefix: &[u8; 4],
    chunk_index: u64,
    is_final: bool,
) -> Result<[u8; 12], KekError> {
    if chunk_index >> 56 != 0 {
        return Err(KekError::Crypto("chunk index exceeds 56-bit STREAM space"));
    }
    let be = chunk_index.to_be_bytes();
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(nonce_prefix);
    nonce[4..11].copy_from_slice(&be[1..8]);
    nonce[11] = u8::from(is_final);
    Ok(nonce)
}

/// Build canonical chunk AAD (§5.2):
/// `"wot-att-v1" || u32_be(aad_kek_id) || attachment_id(16) || repo_hash(32) || u64_be(i) || final_flag(1) || u64_be(total_plaintext_len)`.
#[must_use]
pub fn stream_chunk_aad(
    aad_kek_id: u32,
    att_id: &[u8; 16],
    repo: &str,
    chunk_index: u64,
    is_final: bool,
    total_plaintext_len: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(10 + 4 + 16 + 32 + 8 + 1 + 8);
    aad.extend_from_slice(b"wot-att-v1");
    aad.extend_from_slice(&aad_kek_id.to_be_bytes());
    aad.extend_from_slice(att_id);
    aad.extend_from_slice(&repo_domain_hash(repo));
    aad.extend_from_slice(&chunk_index.to_be_bytes());
    aad.push(u8::from(is_final));
    aad.extend_from_slice(&total_plaintext_len.to_be_bytes());
    aad
}

/// Compute exact expected STREAM ciphertext byte length for a given plaintext length and chunk size.
pub fn expected_ciphertext_len(plaintext_len: u64, chunk_size: usize) -> Result<u64, KekError> {
    let cs = u64::try_from(chunk_size).map_err(|_| KekError::InvalidMeta("chunk_size overflow".to_owned()))?;
    if cs == 0 {
        return Err(KekError::InvalidMeta("chunk_size must be > 0".to_owned()));
    }
    let chunks = if plaintext_len == 0 {
        1
    } else {
        plaintext_len.div_ceil(cs)
    };
    let tag_bytes = chunks
        .checked_mul(GCM_TAG_LEN as u64)
        .ok_or(KekError::Crypto("ciphertext length overflow"))?;
    plaintext_len
        .checked_add(tag_bytes)
        .ok_or(KekError::Crypto("ciphertext length overflow"))
}

/// Encrypt one STREAM chunk using `AES-256-GCM` and return `ciphertext || tag(16)`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream_chunk(
    k_enc: &[u8; 32],
    nonce_prefix: &[u8; 4],
    aad_kek_id: u32,
    att_id: &[u8; 16],
    repo: &str,
    chunk_index: u64,
    is_final: bool,
    total_plaintext_len: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, KekError> {
    let nonce = stream_chunk_nonce(nonce_prefix, chunk_index, is_final)?;
    let aad = stream_chunk_aad(
        aad_kek_id,
        att_id,
        repo,
        chunk_index,
        is_final,
        total_plaintext_len,
    );
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, k_enc).map_err(|_| KekError::Crypto("invalid K_enc"))?,
    );
    let mut buf = Vec::with_capacity(plaintext.len() + GCM_TAG_LEN);
    buf.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(aad.as_slice()),
        &mut buf,
    )
    .map_err(|_| KekError::Crypto("STREAM chunk encryption failed"))?;
    Ok(buf)
}

/// Decrypt and authenticate one STREAM chunk (`ciphertext || tag(16)`) before returning plaintext.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_stream_chunk(
    k_enc: &[u8; 32],
    nonce_prefix: &[u8; 4],
    aad_kek_id: u32,
    att_id: &[u8; 16],
    repo: &str,
    chunk_index: u64,
    is_final: bool,
    total_plaintext_len: u64,
    ciphertext_with_tag: &[u8],
) -> Result<Vec<u8>, KekError> {
    if ciphertext_with_tag.len() < GCM_TAG_LEN {
        return Err(KekError::Crypto("truncated STREAM chunk"));
    }
    let nonce = stream_chunk_nonce(nonce_prefix, chunk_index, is_final)?;
    let aad = stream_chunk_aad(
        aad_kek_id,
        att_id,
        repo,
        chunk_index,
        is_final,
        total_plaintext_len,
    );
    let key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, k_enc).map_err(|_| KekError::Crypto("invalid K_enc"))?,
    );
    let mut buf = ciphertext_with_tag.to_vec();
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad.as_slice()),
            &mut buf,
        )
        .map_err(|_| KekError::Crypto("STREAM chunk authentication failed"))?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod finish_tests {
    use super::*;

    #[test]
    fn s3_enc_meta_decode_rejects_trailing_unknown_cbor_keys() {
        let meta = S3EncMeta {
            kek_id: 1,
            wrap_nonce: [0x11; 12],
            wrapped_dek: vec![0x22; 32 + GCM_TAG_LEN],
            nonce_prefix: [0x33; 4],
            chunk_size: 65_536,
            plaintext_len: 1024,
            plaintext_blake3: [0x44; 32],
            cipher: STREAM_CIPHER_NAME.to_owned(),
            aad_kek_id: 1,
        };
        let valid = meta.encode().unwrap();
        assert_eq!(S3EncMeta::decode(&valid).unwrap(), meta);

        let CborValue::Map(entries) = CborValue::decode(&valid).unwrap() else {
            panic!("expected map");
        };
        let mut tampered = IntKeyMap::new();
        for (k, v) in entries {
            tampered.insert(k.as_u64().unwrap(), v);
        }
        tampered.insert(99, CborValue::uint(1));
        assert!(S3EncMeta::decode(&tampered.encode().unwrap()).is_err());
    }
}
