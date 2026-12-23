//! Bounded-cardinality per-IP, per-user, and SSE connection limiters.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::WebRateLimitConfig;
use crate::security::ApiHttpError;

const MAX_TRACKED_BUCKETS: usize = 65_536;

#[derive(Debug, Clone, Copy)]
struct WindowCounter {
    window_start: Instant,
    count: u64,
}

/// Sliding/fixed window rate limiter + active SSE slot tracker.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    cfg: WebRateLimitConfig,
    max_sse_per_user: usize,
    inner: Arc<Mutex<RateLimiterState>>,
}

#[derive(Debug, Default)]
struct RateLimiterState {
    ip_auth: HashMap<IpAddr, WindowCounter>,
    ip_unauth: HashMap<IpAddr, WindowCounter>,
    user_rpc: HashMap<String, WindowCounter>,
    user_sensitive_read: HashMap<String, WindowCounter>,
    user_upload_rpm: HashMap<String, WindowCounter>,
    user_upload_bytes_hr: HashMap<String, WindowCounter>,
    active_sse: HashMap<String, usize>,
}

/// RAII drop guard releasing one active SSE connection slot for a user.
#[derive(Debug)]
pub struct SseLease {
    user_key: String,
    state: Arc<Mutex<RateLimiterState>>,
}

impl Drop for SseLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock()
            && let Some(count) = guard.active_sse.get_mut(&self.user_key)
        {
            if *count <= 1 {
                guard.active_sse.remove(&self.user_key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl RateLimiter {
    #[must_use]
    pub fn new(cfg: WebRateLimitConfig, max_sse_per_user: usize) -> Self {
        Self {
            cfg,
            max_sse_per_user: max_sse_per_user.max(1),
            inner: Arc::new(Mutex::new(RateLimiterState::default())),
        }
    }

    pub fn check_ip_auth(&self, ip: IpAddr) -> Result<(), ApiHttpError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        consume_window(
            &mut g.ip_auth,
            ip,
            Duration::from_secs(60),
            u64::from(self.cfg.auth_rpm_per_ip.max(1)),
            1,
            "Auth endpoint rate limit exceeded.",
        )
    }

    pub fn check_ip_unauth(&self, ip: IpAddr) -> Result<(), ApiHttpError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        consume_window(
            &mut g.ip_unauth,
            ip,
            Duration::from_secs(60),
            u64::from(self.cfg.unauth_rpm_per_ip.max(1)),
            1,
            "IP rate limit exceeded.",
        )
    }

    pub fn check_user_rpc_weighted(&self, user_key: &str, cost: u16) -> Result<(), ApiHttpError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        consume_window(
            &mut g.user_rpc,
            user_key.to_owned(),
            Duration::from_secs(60),
            u64::from(self.cfg.rpc_weighted_rpm_per_user.max(1)),
            u64::from(cost.max(1)),
            "Weighted RPC rate limit exceeded.",
        )
    }

    pub fn check_user_sensitive_read(&self, user_key: &str) -> Result<(), ApiHttpError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        consume_window(
            &mut g.user_sensitive_read,
            user_key.to_owned(),
            Duration::from_secs(60),
            u64::from(self.cfg.sensitive_read_rpm_per_user.max(1)),
            1,
            "Sensitive read rate limit exceeded.",
        )
    }

    pub fn check_user_upload(&self, user_key: &str, bytes: u64) -> Result<(), ApiHttpError> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        consume_window(
            &mut g.user_upload_rpm,
            user_key.to_owned(),
            Duration::from_secs(60),
            u64::from(self.cfg.upload_rpm_per_user.max(1)),
            1,
            "Upload request rate limit exceeded.",
        )?;
        consume_window(
            &mut g.user_upload_bytes_hr,
            user_key.to_owned(),
            Duration::from_secs(3600),
            self.cfg.upload_bytes_per_hour_per_user.max(1),
            bytes,
            "Hourly upload byte quota exceeded.",
        )
    }

    pub fn acquire_sse_slot(&self, user_key: &str) -> Result<SseLease, ApiHttpError> {
        let mut g = self.inner.lock().expect("rate limiter mutex poisoned");
        let cur = g.active_sse.get(user_key).copied().unwrap_or(0);
        if cur >= self.max_sse_per_user {
            return Err(ApiHttpError::rate_limited(
                10,
                format!("Exceeded max {} concurrent SSE event streams.", self.max_sse_per_user),
            ));
        }
        g.active_sse.insert(user_key.to_owned(), cur + 1);
        Ok(SseLease {
            user_key: user_key.to_owned(),
            state: Arc::clone(&self.inner),
        })
    }
}

fn consume_window<K: Eq + std::hash::Hash>(
    map: &mut HashMap<K, WindowCounter>,
    key: K,
    window: Duration,
    cap: u64,
    units: u64,
    msg: &str,
) -> Result<(), ApiHttpError> {
    let now = Instant::now();
    if map.len() >= MAX_TRACKED_BUCKETS {
        map.retain(|_, c| now.duration_since(c.window_start) < window);
        if map.len() >= MAX_TRACKED_BUCKETS {
            map.clear();
        }
    }

    let entry = map.entry(key).or_insert(WindowCounter {
        window_start: now,
        count: 0,
    });
    let elapsed = now.duration_since(entry.window_start);
    if elapsed >= window {
        entry.window_start = now;
        entry.count = 0;
    }
    let next = entry.count.saturating_add(units);
    if next > cap {
        let retry_after = window.saturating_sub(elapsed).as_secs().max(1);
        return Err(ApiHttpError::rate_limited(retry_after, msg));
    }
    entry.count = next;
    Ok(())
}
