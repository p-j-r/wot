//! Live resumable HTTP/2 Server-Sent Events (`GET /api/v1/events`) with
//! ACL filtering, `Last-Event-ID`, `resync_required`, `25s` keepalive,
//! and immediate termination on session revocation or SSE slot overflow.

use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode, Uri};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use serde_json::json;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;

use crate::config::ValidatedWebConfig;
use crate::etag::EpochTombWatchCache;
use crate::rate_limit::{RateLimiter, SseLease};
use crate::security::{
    ApiHttpError, AuthChannel, ExtractedAuth, HttpBoxBody, SessionLifecycleTracker,
    apply_common_security_headers, check_host_header, enforce_same_origin_headers, extract_auth,
};
use crate::upstream::UpstreamGateway;

/// Canonical 20 SSE event names matching `wot_proto::schema` and `web/src/api/client.ts`.
pub const CANONICAL_SSE_EVENTS: &[&str] = &[
    "change_landed",
    "change_failed_check",
    "approval_requested",
    "change_conflicted",
    "review_commented",
    "handoff_requested",
    "post_submit_culprit",
    "issue_created",
    "issue_updated",
    "issue_commented",
    "discussion_created",
    "discussion_updated",
    "discussion_commented",
    "attachment_purged",
    "purge_epoch_advanced",
    "radar_updated",
    "landing_queue_updated",
    "approval_recorded",
    "check_completed",
    "resync_required",
];

const SSE_CHANNEL_BOUND: usize = 32;
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Handle `GET /api/v1/events`.
#[allow(clippy::too_many_arguments)]
pub async fn handle_events_sse(
    headers: &HeaderMap,
    uri: &Uri,
    cfg: &ValidatedWebConfig,
    limiter: &RateLimiter,
    session_tracker: &SessionLifecycleTracker,
    epoch_watch: EpochTombWatchCache,
    upstream: Arc<dyn UpstreamGateway>,
    poll_interval: Option<Duration>,
) -> Result<Response<HttpBoxBody>, ApiHttpError> {
    check_host_header(headers, uri, cfg)?;
    let auth = extract_auth(headers, &cfg.raw.auth.cookie_name, cfg.raw.auth.allow_bearer_header)?
        .ok_or_else(|| {
            ApiHttpError::from_wire(
                wot_proto::WireErrorCode::Unauthenticated,
                "Event stream requires authentication.",
            )
        })?;

    if auth.channel == AuthChannel::Web {
        session_tracker.validate_and_touch(&auth.token)?;
        enforce_same_origin_headers(headers, cfg)?;
    }

    // Verify active session upfront before opening the streaming response.
    upstream.verify_session_active(auth.channel, &auth.token).await?;
    let lease = limiter.acquire_sse_slot(&auth.token)?;

    let params = parse_sse_query(headers, uri);
    let initial_page = upstream
        .events_since(
            auth.channel,
            &auth.token,
            params.repo.as_deref(),
            params.after_seq,
            128,
        )
        .await?;

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(SSE_CHANNEL_BOUND);
    let poll = poll_interval.unwrap_or(DEFAULT_POLL_INTERVAL);

    tokio::spawn(run_sse_loop(
        tx,
        upstream,
        auth,
        params,
        initial_page,
        lease,
        epoch_watch,
        poll,
    ));

    let body = StreamBody::new(ReceiverStream::new(rx))
        .map_err(|never| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    h.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, must-revalidate"),
    );
    h.insert(
        HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    apply_common_security_headers(h);
    Ok(resp)
}

#[derive(Debug, Clone)]
struct SseQueryParams {
    repo: Option<String>,
    events_filter: Option<HashSet<String>>,
    after_seq: u64,
}

fn parse_sse_query(headers: &HeaderMap, uri: &Uri) -> SseQueryParams {
    let mut repo = None;
    let mut events_filter = None;
    let mut after_seq = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);

    if let Some(q) = uri.query() {
        for pair in q.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let decoded = simple_percent_decode(v);
                match k {
                    "repo" if !decoded.is_empty() => repo = Some(decoded),
                    "last_event_id" | "after_seq" => {
                        if let Ok(seq) = decoded.trim().parse::<u64>() {
                            after_seq = seq;
                        }
                    }
                    "events" if !decoded.is_empty() => {
                        let set: HashSet<String> = decoded
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect();
                        if !set.is_empty() {
                            events_filter = Some(set);
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    SseQueryParams {
        repo,
        events_filter,
        after_seq,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_sse_loop(
    tx: mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    upstream: Arc<dyn UpstreamGateway>,
    auth: ExtractedAuth,
    params: SseQueryParams,
    initial_page: crate::upstream::UpstreamEventsPage,
    _lease: SseLease,
    epoch_watch: EpochTombWatchCache,
    poll_interval: Duration,
) {
    let mut cursor_seq = params.after_seq;
    let mut last_keepalive = Instant::now();

    if !emit_events_page(
        &tx,
        &params.events_filter,
        &mut cursor_seq,
        &epoch_watch,
        initial_page,
    )
    .await
    {
        return;
    }

    let mut ticker = tokio::time::interval(poll_interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        tokio::select! {
            _ = tx.closed() => break,
            _ = ticker.tick() => {
                // Immediately disconnects when session was revoked/logged out (`Unauthenticated`).
                match upstream
                    .events_since(auth.channel, &auth.token, params.repo.as_deref(), cursor_seq, 128)
                    .await
                {
                    Ok(page) => {
                        let emitted = !page.events.is_empty() || page.resync_required;
                        if !emit_events_page(&tx, &params.events_filter, &mut cursor_seq, &epoch_watch, page).await {
                            break;
                        }
                        if emitted {
                            last_keepalive = Instant::now();
                        } else if last_keepalive.elapsed() >= KEEPALIVE_INTERVAL {
                            if tx.send(Ok(Frame::data(Bytes::from_static(b": keepalive\n\n")))).await.is_err() {
                                break;
                            }
                            last_keepalive = Instant::now();
                        }
                    }
                    Err(_) => {
                        // Fail closed on revocation / auth expiry / broken upstream.
                        break;
                    }
                }
            }
        }
    }
}

async fn emit_events_page(
    tx: &mpsc::Sender<Result<Frame<Bytes>, Infallible>>,
    events_filter: &Option<HashSet<String>>,
    cursor_seq: &mut u64,
    epoch_watch: &EpochTombWatchCache,
    page: crate::upstream::UpstreamEventsPage,
) -> bool {
    if page.resync_required {
        let data = json!({
            "seq": page.head_seq,
            "oldest_retained_seq": cursor_seq,
        });
        let chunk = format!(
            "id: {}\nevent: resync_required\ndata: {}\n\n",
            page.head_seq, data
        );
        if tx.send(Ok(Frame::data(Bytes::from(chunk)))).await.is_err() {
            return false;
        }
        *cursor_seq = (*cursor_seq).max(page.head_seq);
    }

    for ev in page.events {
        let seq = ev.get("event_seq").and_then(|v| v.as_u64()).unwrap_or(*cursor_seq);
        *cursor_seq = (*cursor_seq).max(seq);
        let name = ev
            .get("event")
            .and_then(|v| v.as_str())
            .unwrap_or("change_landed");
        if matches!(name, "attachment_purged" | "purge_epoch_advanced") {
            let ep = ev.get("epoch").and_then(|v| v.as_u64());
            let bid = ev.get("blob_id").and_then(|v| v.as_str());
            let aid = ev.get("attachment_id").and_then(|v| v.as_str());
            epoch_watch.record_purge(ep, bid, aid);
        }
        if let Some(allowed) = events_filter
            && !allowed.contains(name)
        {
            continue;
        }
        let chunk = format!("id: {seq}\nevent: {name}\ndata: {ev}\n\n");
        if tx.send(Ok(Frame::data(Bytes::from(chunk)))).await.is_err() {
            return false;
        }
    }
    true
}

pub(crate) fn simple_percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
