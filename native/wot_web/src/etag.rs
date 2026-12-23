//! Composite ETag & conditional `304 Not Modified` evaluation after live ACL + purge verification.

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
}

/// Conditional decision produced BEFORE touching blob payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtagDecision {
    NotModified { etag: String },
    Serve { etag: String },
}

/// Build the composite strong ETag binding digest, ACL epoch, and purge epoch.
#[must_use]
pub fn format_composite_etag(blob_id: &str, acl_epoch: u64, purge_epoch: u64) -> String {
    format!("\"{blob_id}:a{acl_epoch}:p{purge_epoch}\"")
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

    let expected = format_composite_etag(&state.blob_id, state.acl_epoch, state.purge_epoch);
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
