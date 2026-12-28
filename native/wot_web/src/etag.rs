//! Composite ETag, live epoch/tomb watch cache, and conditional `304 Not Modified`
//! evaluation after live ACL + purge verification.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use http::header::IF_NONE_MATCH;
use http::{HeaderMap, StatusCode};
use wot_proto::WireErrorCode;

use crate::security::ApiHttpError;

/// Live metadata needed to decide `304` vs `410` vs `403` vs `200` on a blob/attachment request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobAuthzState {
    pub blob_id: String,
    pub acl_allowed: bool,
    pub acl_epoch: u64,
    pub purged: bool,
    pub purge_epoch: u64,
    pub acl_domain_hash: String,
}

/// Conditional decision produced BEFORE touching blob payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtagDecision {
    NotModified { etag: String },
    Serve { etag: String },
}

/// In-memory `PurgeTomb` + `acl_epoch` / `purge_epoch` watch cache inside `wot-web`.
///
/// Updated synchronously when `stat` reports fresh epochs, when SSE streams deliver
/// `purge_epoch_advanced` / `attachment_purged`, or when `/api/v1/attachments/:repo/:id/purge`
/// completes, guaranteeing monotonic ETag epochs and instant `410 Gone` eviction.
#[derive(Debug, Clone, Default)]
pub struct EpochTombWatchCache {
    inner: Arc<EpochTombWatchInner>,
}

#[derive(Debug, Default)]
struct EpochTombWatchInner {
    acl_epoch: AtomicU64,
    purge_epoch: AtomicU64,
    purged_blobs: RwLock<HashSet<String>>,
    purged_attachments: RwLock<HashSet<String>>,
}

impl EpochTombWatchCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn acl_epoch(&self) -> u64 {
        self.inner.acl_epoch.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn purge_epoch(&self) -> u64 {
        self.inner.purge_epoch.load(Ordering::Acquire)
    }

    pub fn observe_acl_epoch(&self, epoch: u64) -> u64 {
        if epoch > 0 {
            self.inner.acl_epoch.fetch_max(epoch, Ordering::AcqRel).max(epoch)
        } else {
            self.acl_epoch()
        }
    }

    pub fn observe_purge_epoch(&self, epoch: u64) -> u64 {
        if epoch > 0 {
            self.inner.purge_epoch.fetch_max(epoch, Ordering::AcqRel).max(epoch)
        } else {
            self.purge_epoch()
        }
    }

    /// Record a purge event, advancing the local purge epoch monotonically and inserting tombs.
    pub fn record_purge(
        &self,
        reported_epoch: Option<u64>,
        blob_id: Option<&str>,
        attachment_id: Option<&str>,
    ) -> u64 {
        let next = match reported_epoch.filter(|&e| e > 0) {
            Some(ep) => self.inner.purge_epoch.fetch_max(ep, Ordering::AcqRel).max(ep),
            None => self.inner.purge_epoch.fetch_add(1, Ordering::AcqRel) + 1,
        };
        if let Some(bid) = blob_id.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.inner.purged_blobs.write()
        {
            guard.insert(bid.to_owned());
        }
        if let Some(aid) = attachment_id.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.inner.purged_attachments.write()
        {
            guard.insert(aid.to_owned());
        }
        next
    }

    #[must_use]
    pub fn is_blob_purged(&self, blob_id: &str) -> bool {
        self.inner
            .purged_blobs
            .read()
            .is_ok_and(|g| g.contains(blob_id.trim()))
    }

    #[must_use]
    pub fn is_attachment_purged(&self, attachment_id: &str) -> bool {
        self.inner
            .purged_attachments
            .read()
            .is_ok_and(|g| g.contains(attachment_id.trim()))
    }
}

fn sanitize_etag_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "0".to_owned();
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_graphic() && *c != '"' && *c != '\\')
        .collect();
    if clean.is_empty() {
        "0".to_owned()
    } else {
        clean
    }
}

/// Build the composite strong ETag binding digest, ACL epoch, purge epoch, and `acl_domain_hash`
/// (`"<oid>:<acl_epoch>:<purge_epoch>:<acl_domain_hash>"`).
#[must_use]
pub fn format_composite_etag(
    blob_id: &str,
    acl_epoch: u64,
    purge_epoch: u64,
    acl_domain_hash: &str,
) -> String {
    let dom = sanitize_etag_token(acl_domain_hash);
    format!("\"{blob_id}:{acl_epoch}:{purge_epoch}:{dom}\"")
}

/// Evaluate `If-None-Match` ONLY AFTER enforcing live purge (`410`) and live ACL (`403`).
/// Never short-circuits on client ETag before authorization and purge checks.
pub fn evaluate_conditional_blob(
    headers: &HeaderMap,
    state: &BlobAuthzState,
) -> Result<EtagDecision, ApiHttpError> {
    if !state.acl_allowed {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::AclDenied,
            "Access to this path is denied by repository ACLs.",
        ));
    }
    if state.purged {
        return Err(ApiHttpError {
            status: StatusCode::GONE,
            code: WireErrorCode::Purged.as_str().to_owned(),
            msg: "This object has been physically purged.".to_owned(),
            retryable: false,
            action: "tombstone_notice".to_owned(),
            retry_after_secs: None,
        });
    }

    let expected = format_composite_etag(
        &state.blob_id,
        state.acl_epoch,
        state.purge_epoch,
        &state.acl_domain_hash,
    );
    for raw in headers.get_all(IF_NONE_MATCH) {
        let Ok(s) = raw.to_str() else { continue };
        for tag in s.split(',').map(str::trim) {
            if tag == expected || tag == "*" {
                return Ok(EtagDecision::NotModified { etag: expected });
            }
        }
    }
    Ok(EtagDecision::Serve { etag: expected })
}
