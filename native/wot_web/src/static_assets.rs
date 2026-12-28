//! Ed25519 + BLAKE3 signed static asset loader and fail-closed verifier.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use bytes::Bytes;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE, X_FRAME_OPTIONS};
use http::{HeaderValue, Response, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::security::{
    HttpBoxBody, apply_common_security_headers, apply_ui_csp_headers_with_sandbox, full_box_body,
};

/// File name of the signed static asset manifest inside `static_dir`.
pub const STATIC_MANIFEST_FILE: &str = "static_manifest.json";

/// Signed asset manifest emitted by `web/scripts/sign-manifest.mjs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAssetManifest {
    pub v: u8,
    pub assets: BTreeMap<String, ManifestAssetEntry>,
    pub ed25519_sig_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestAssetEntry {
    pub blake3: String,
    pub size: usize,
    pub content_type: String,
}

#[derive(Debug, Error)]
pub enum StaticAssetError {
    #[error("static asset IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid manifest JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid manifest verifying key: {0}")]
    InvalidKey(String),
    #[error("manifest Ed25519 signature verification failed")]
    BadSignature,
    #[error("asset integrity check failed for `{path}`: {reason}")]
    TamperedAsset { path: String, reason: String },
}

/// Canonical newline-separated payload signed by Ed25519 across both Node.js and Rust.
#[must_use]
pub fn canonical_manifest_payload(assets: &BTreeMap<String, ManifestAssetEntry>) -> Vec<u8> {
    let mut out = String::from("WOT-WEB-MANIFEST-V1\n");
    for (rel, entry) in assets {
        out.push_str(&format!("{rel}\t{}\t{}\n", entry.size, entry.blake3));
    }
    out.into_bytes()
}

/// Parse hex verifying key (32 bytes = 64 lowercase/uppercase hex chars).
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, StaticAssetError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| StaticAssetError::InvalidKey(format!("bad hex: {e}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StaticAssetError::InvalidKey("expected 32-byte Ed25519 public key".to_owned()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| StaticAssetError::InvalidKey(format!("invalid Ed25519 key: {e}")))
}

/// Static asset store verifying Ed25519 manifest signature at startup and BLAKE3 digest per read.
#[derive(Debug, Clone)]
pub struct StaticAssetStore {
    root: PathBuf,
    manifest: SignedAssetManifest,
    blob_sandbox_origin: Option<String>,
}

impl StaticAssetStore {
    /// Load and cryptographically verify `static_manifest.json` + every declared asset at startup.
    pub fn load_verified(root: &Path, verifying_key_hex: &str) -> Result<Self, StaticAssetError> {
        let vk = parse_verifying_key_hex(verifying_key_hex)?;
        let manifest_path = root.join(STATIC_MANIFEST_FILE);
        let raw = fs::read_to_string(&manifest_path)?;
        let manifest: SignedAssetManifest = serde_json::from_str(&raw)?;
        if manifest.v != 1 {
            return Err(StaticAssetError::BadSignature);
        }
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(manifest.ed25519_sig_b64.trim())
            .map_err(|_| StaticAssetError::BadSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| StaticAssetError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        let payload = canonical_manifest_payload(&manifest.assets);
        vk.verify(&payload, &sig)
            .map_err(|_| StaticAssetError::BadSignature)?;

        let store = Self {
            root: root.to_path_buf(),
            manifest,
            blob_sandbox_origin: None,
        };
        // Eagerly verify every asset at load time too so tampering fails immediately at boot.
        for rel in store.manifest.assets.keys() {
            let _ = store.read_verified_asset(rel)?;
        }
        Ok(store)
    }

    /// Attach configured `blob_sandbox_origin` so served UI HTML includes it in CSP directives.
    #[must_use]
    pub fn with_blob_sandbox_origin(mut self, origin: Option<String>) -> Self {
        self.blob_sandbox_origin = origin;
        self
    }

    /// Normalize a request URL path to a safe manifest-relative key and verify BLAKE3 + size on read.
    pub fn read_verified_asset(
        &self,
        rel_path: &str,
    ) -> Result<Option<(Bytes, &str, bool)>, StaticAssetError> {
        let normalized = normalize_static_rel(rel_path);
        let Some(entry) = self.manifest.assets.get(normalized.as_str()) else {
            return Ok(None);
        };
        let disk_path = safe_join(&self.root, &normalized).ok_or_else(|| {
            StaticAssetError::TamperedAsset {
                path: normalized.clone(),
                reason: "unsafe relative path".to_owned(),
            }
        })?;
        let bytes = fs::read(&disk_path).map_err(|e| StaticAssetError::TamperedAsset {
            path: normalized.clone(),
            reason: e.to_string(),
        })?;
        if bytes.len() != entry.size {
            return Err(StaticAssetError::TamperedAsset {
                path: normalized,
                reason: format!("size mismatch (expected {}, got {})", entry.size, bytes.len()),
            });
        }
        let actual_hex = hex::encode(blake3::hash(&bytes).as_bytes());
        if !actual_hex.eq_ignore_ascii_case(&entry.blake3) {
            return Err(StaticAssetError::TamperedAsset {
                path: normalized,
                reason: "BLAKE3 digest mismatch".to_owned(),
            });
        }
        let is_mermaid_sandbox = normalized == "_static/mermaid-sandbox.html"
            || normalized == "mermaid-sandbox.html";
        Ok(Some((
            Bytes::from(bytes),
            entry.content_type.as_str(),
            is_mermaid_sandbox,
        )))
    }

    /// Serve a static asset or clean SPA `index.html` fallback with strict CSP headers.
    #[must_use]
    pub fn serve_http_path(&self, req_path: &str) -> Response<HttpBoxBody> {
        self.serve_http_path_with_sandbox(req_path, self.blob_sandbox_origin.as_deref())
    }

    /// Serve a static asset or clean SPA `index.html` fallback with explicit `blob_sandbox_origin`.
    #[must_use]
    pub fn serve_http_path_with_sandbox(
        &self,
        req_path: &str,
        blob_sandbox_origin: Option<&str>,
    ) -> Response<HttpBoxBody> {
        let cleaned = req_path.trim_start_matches('/');
        let lookup_key = if cleaned.is_empty() {
            "index.html".to_owned()
        } else if let Some(rest) = cleaned.strip_prefix("_static/") {
            if self.manifest.assets.contains_key(cleaned) {
                cleaned.to_owned()
            } else {
                rest.to_owned()
            }
        } else {
            cleaned.to_owned()
        };

        let resolved = match self.read_verified_asset(&lookup_key) {
            Ok(Some(hit)) => Some(hit),
            Ok(None) if !cleaned.starts_with("_static/") && !cleaned.contains('.') => {
                match self.read_verified_asset("index.html") {
                    Ok(hit) => hit,
                    Err(e) => return tamper_500(&e),
                }
            }
            Ok(None) => None,
            Err(e) => return tamper_500(&e),
        };

        let Some((bytes, content_type, is_mermaid_sandbox)) = resolved else {
            let mut resp = Response::new(full_box_body(Bytes::from_static(b"Not Found")));
            *resp.status_mut() = StatusCode::NOT_FOUND;
            apply_common_security_headers(resp.headers_mut());
            return resp;
        };

        let mut resp = Response::new(full_box_body(bytes));
        *resp.status_mut() = StatusCode::OK;
        let h = resp.headers_mut();
        if is_mermaid_sandbox {
            apply_common_security_headers(h);
            h.insert(X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
            h.insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; object-src 'none'",
                ),
            );
        } else if content_type.starts_with("text/html") {
            apply_ui_csp_headers_with_sandbox(
                h,
                blob_sandbox_origin.or(self.blob_sandbox_origin.as_deref()),
            );
        } else {
            apply_common_security_headers(h);
        }
        if let Ok(hv) = HeaderValue::from_str(content_type) {
            h.insert(CONTENT_TYPE, hv);
        }
        resp
    }
}

fn tamper_500(err: &StaticAssetError) -> Response<HttpBoxBody> {
    tracing::error!("static asset verification failure: {err}");
    let mut resp = Response::new(full_box_body(Bytes::from_static(
        b"Static asset integrity verification failed",
    )));
    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    apply_common_security_headers(resp.headers_mut());
    resp
}

fn normalize_static_rel(rel: &str) -> String {
    rel.trim_start_matches('/').to_owned()
}

fn safe_join(root: &Path, rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return None;
    }
    let mut out = root.to_path_buf();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        out.push(seg);
    }
    Some(out)
}
