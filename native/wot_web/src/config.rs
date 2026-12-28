//! Fail-closed configuration schema and validators for `wot-web`.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_proto::{MAX_BATCH_COST, MAX_BATCH_ITEMS};

/// Top-level TOML file wrapper (`config/wot-web.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFileConfig {
    #[serde(default)]
    pub web: WebConfig,
}

/// `[web]` configuration block with fail-closed security defaults (§6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub tls_mode: TlsMode,
    #[serde(default)]
    pub tls_cert_path: String,
    #[serde(default)]
    pub tls_key_path: String,
    #[serde(default)]
    pub public_origin: String,
    #[serde(default)]
    pub blob_sandbox_origin: String,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_max_rpc_body_bytes")]
    pub max_rpc_body_bytes: usize,
    #[serde(default = "default_max_batch_ops")]
    pub max_batch_ops: usize,
    #[serde(default = "default_max_batch_cost")]
    pub max_batch_cost: u16,
    #[serde(default = "default_max_concurrent_streams_per_conn")]
    pub max_concurrent_streams_per_conn: u32,
    #[serde(default = "default_http2_max_reset_streams_per_min")]
    pub http2_max_reset_streams_per_min: u32,
    #[serde(default = "default_max_sse_per_user")]
    pub max_sse_per_user: usize,
    #[serde(default)]
    pub static_dir: String,
    /// Lowercase 64-hex Ed25519 verifying key pinning `static_dir/static_manifest.json`.
    #[serde(default)]
    pub static_manifest_pubkey_hex: String,
    #[serde(default)]
    pub auth: WebAuthConfig,
    #[serde(default)]
    pub rate_limit: WebRateLimitConfig,
    #[serde(default)]
    pub media: WebMediaConfig,
    #[serde(default)]
    pub upstream: WebUpstreamConfig,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: default_listen_addr(),
            tls_mode: TlsMode::Pem,
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            public_origin: String::new(),
            blob_sandbox_origin: String::new(),
            trusted_proxies: Vec::new(),
            max_rpc_body_bytes: default_max_rpc_body_bytes(),
            max_batch_ops: default_max_batch_ops(),
            max_batch_cost: default_max_batch_cost(),
            max_concurrent_streams_per_conn: default_max_concurrent_streams_per_conn(),
            http2_max_reset_streams_per_min: default_http2_max_reset_streams_per_min(),
            max_sse_per_user: default_max_sse_per_user(),
            static_dir: String::new(),
            static_manifest_pubkey_hex: String::new(),
            auth: WebAuthConfig::default(),
            rate_limit: WebRateLimitConfig::default(),
            media: WebMediaConfig::default(),
            upstream: WebUpstreamConfig::default(),
        }
    }
}

/// TLS listener mode (`"pem"` | `"acme"` | `"plain_loopback_only"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    #[default]
    Pem,
    Acme,
    PlainLoopbackOnly,
}

/// `[web.auth]` settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthConfig {
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    #[serde(default = "default_session_ttl_secs")]
    pub session_ttl_secs: u64,
    #[serde(default = "default_session_idle_secs")]
    pub session_idle_secs: u64,
    #[serde(default = "default_max_sessions_per_user")]
    pub max_sessions_per_user: usize,
    #[serde(default)]
    pub webauthn_rp_id: String,
    #[serde(default = "default_webauthn_rp_name")]
    pub webauthn_rp_name: String,
    #[serde(default)]
    pub webauthn_allow_synced_passkeys_for_owner_actions: bool,
    #[serde(default = "default_true")]
    pub allow_bearer_header: bool,
    #[serde(default)]
    pub allow_anonymous_read: bool,
    #[serde(default)]
    pub oidc: OidcConfig,
}

impl Default for WebAuthConfig {
    fn default() -> Self {
        Self {
            cookie_name: default_cookie_name(),
            session_ttl_secs: default_session_ttl_secs(),
            session_idle_secs: default_session_idle_secs(),
            max_sessions_per_user: default_max_sessions_per_user(),
            webauthn_rp_id: String::new(),
            webauthn_rp_name: default_webauthn_rp_name(),
            webauthn_allow_synced_passkeys_for_owner_actions: false,
            allow_bearer_header: true,
            allow_anonymous_read: false,
            oidc: OidcConfig::default(),
        }
    }
}

/// `[web.auth.oidc]` settings (static issuer/jwks, disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OidcConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub jwks_uri: String,
    #[serde(default)]
    pub client_id: String,
}

/// `[web.rate_limit]` budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebRateLimitConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_auth_rpm")]
    pub auth_rpm_per_ip: u32,
    #[serde(default = "default_unauth_rpm")]
    pub unauth_rpm_per_ip: u32,
    #[serde(default = "default_rpc_weighted_rpm")]
    pub rpc_weighted_rpm_per_user: u32,
    #[serde(default = "default_sensitive_read_rpm")]
    pub sensitive_read_rpm_per_user: u32,
    #[serde(default = "default_upload_rpm")]
    pub upload_rpm_per_user: u32,
    #[serde(default = "default_upload_bytes_per_hour")]
    pub upload_bytes_per_hour_per_user: u64,
}

impl Default for WebRateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auth_rpm_per_ip: default_auth_rpm(),
            unauth_rpm_per_ip: default_unauth_rpm(),
            rpc_weighted_rpm_per_user: default_rpc_weighted_rpm(),
            sensitive_read_rpm_per_user: default_sensitive_read_rpm(),
            upload_rpm_per_user: default_upload_rpm(),
            upload_bytes_per_hour_per_user: default_upload_bytes_per_hour(),
        }
    }
}

/// `[web.media]` attachment policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebMediaConfig {
    #[serde(default = "default_media_backend")]
    pub backend: String,
    #[serde(default = "default_max_attachment_bytes")]
    pub max_attachment_bytes: usize,
    #[serde(default = "default_s3_threshold_bytes")]
    pub s3_threshold_bytes: usize,
    #[serde(default = "default_allowed_mime_types")]
    pub allowed_mime_types: Vec<String>,
    #[serde(default = "default_inline_mime_types")]
    pub inline_mime_types: Vec<String>,
    #[serde(default)]
    pub s3: WebS3Config,
}

impl Default for WebMediaConfig {
    fn default() -> Self {
        Self {
            backend: default_media_backend(),
            max_attachment_bytes: default_max_attachment_bytes(),
            s3_threshold_bytes: default_s3_threshold_bytes(),
            allowed_mime_types: default_allowed_mime_types(),
            inline_mime_types: default_inline_mime_types(),
            s3: WebS3Config::default(),
        }
    }
}

/// `[web.media.s3]` external media settings (strictly disabled by default; Phase 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebS3Config {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default = "default_s3_region")]
    pub region: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default = "default_s3_prefix")]
    pub prefix: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    #[serde(default = "default_s3_ak_env")]
    pub access_key_id_env: String,
    #[serde(default = "default_s3_sk_env")]
    pub secret_access_key_env: String,
    #[serde(default = "default_kek_source")]
    pub kek_source: String,
    #[serde(default = "default_kek_path")]
    pub kek_path: String,
    #[serde(default = "default_delivery_mode")]
    pub delivery_mode: String,
    #[serde(default = "default_presign_ttl_secs")]
    pub presign_ttl_secs: u64,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default)]
    pub allow_private_endpoints: bool,
}

impl Default for WebS3Config {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            region: default_s3_region(),
            bucket: String::new(),
            prefix: default_s3_prefix(),
            force_path_style: true,
            access_key_id_env: default_s3_ak_env(),
            secret_access_key_env: default_s3_sk_env(),
            kek_source: default_kek_source(),
            kek_path: default_kek_path(),
            delivery_mode: default_delivery_mode(),
            presign_ttl_secs: default_presign_ttl_secs(),
            allow_insecure_http: false,
            allow_private_endpoints: false,
        }
    }
}

/// `[web.upstream]` endpoints for `wotd` control plane and `wot-engine --read-sock`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WebUpstreamConfig {
    /// Local Unix socket or Windows Named Pipe path to `wotd`.
    #[serde(default)]
    pub wotd_unix_socket: Option<String>,
    /// Optional SPKI-pinned TLS 1.3 address for `wotd` (`host:port`).
    #[serde(default)]
    pub wotd_tls_addr: Option<String>,
    /// Hex/base64 32-byte Ed25519 public key pinning `wotd` TLS identity.
    #[serde(default)]
    pub brain_ed25519_pubkey: String,
    /// Optional local `--read-sock` endpoint on `wot-engine` for zero-copy/low-heap streaming reads.
    #[serde(default)]
    pub engine_read_sock: Option<String>,
    /// Optional PEM client certificate when connecting to `wotd` over mTLS.
    #[serde(default)]
    pub mtls_client_cert_path: Option<String>,
    /// Optional PEM private key when connecting to `wotd` over mTLS.
    #[serde(default)]
    pub mtls_client_key_path: Option<String>,
}

/// Parsed CIDR range used for fail-closed `trusted_proxies` matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    /// Parse `"127.0.0.1"`, `"10.0.0.0/8"`, `"::1/128"`, etc.
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let s = raw.trim();
        let (ip_str, prefix_opt) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|e| ConfigError::Invalid(format!("invalid CIDR IP `{s}`: {e}")))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u32>()
                        .map_err(|_| ConfigError::Invalid(format!("invalid CIDR prefix `{s}`")))?,
                    None => 32,
                };
                if prefix > 32 {
                    return Err(ConfigError::Invalid(format!("IPv4 prefix > 32 in `{s}`")));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u32>()
                        .map_err(|_| ConfigError::Invalid(format!("invalid CIDR prefix `{s}`")))?,
                    None => 128,
                };
                if prefix > 128 {
                    return Err(ConfigError::Invalid(format!("IPv6 prefix > 128 in `{s}`")));
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    /// Test whether `ip` falls inside this CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            (Self::V4 { .. }, IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    self.contains(IpAddr::V4(mapped))
                } else {
                    false
                }
            }
            (Self::V6 { .. }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = v4.to_ipv6_mapped();
                self.contains(IpAddr::V6(mapped))
            }
        }
    }
}

/// Validated runtime configuration derived from [`WebConfig`].
#[derive(Debug, Clone)]
pub struct ValidatedWebConfig {
    pub raw: WebConfig,
    pub listen_addr: SocketAddr,
    pub public_origin: String,
    pub public_host: String,
    pub blob_sandbox_origin: Option<String>,
    pub trusted_proxies: Vec<IpCidr>,
    pub effective_max_batch_ops: usize,
    pub effective_max_batch_cost: u16,
    pub cookie_secure: bool,
    pub static_dir: Option<PathBuf>,
}

/// Errors returned while loading or validating `[web]` configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("web gateway is disabled (`web.enabled = false`)")]
    Disabled,
    #[error("io error reading config: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid TOML config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid web config: {0}")]
    Invalid(String),
}

impl WebFileConfig {
    /// Parse a config file from TOML text.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }

    /// Load a config file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path)?;
        Self::from_toml_str(&text)
    }
}

impl WebConfig {
    /// Parse `[web]` config directly or from `[web]` root wrapper.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let file = WebFileConfig::from_toml_str(text)?;
        Ok(file.web)
    }

    /// Enforce fail-closed startup invariants and build [`ValidatedWebConfig`].
    pub fn validate(&self) -> Result<ValidatedWebConfig, ConfigError> {
        if !self.enabled {
            return Err(ConfigError::Disabled);
        }

        let origin_trimmed = self.public_origin.trim().trim_end_matches('/').to_owned();
        if origin_trimmed.is_empty() {
            return Err(ConfigError::Invalid(
                "web.public_origin is required when web.enabled = true".to_owned(),
            ));
        }

        let listen_addr: SocketAddr = self.listen_addr.parse().map_err(|e| {
            ConfigError::Invalid(format!("invalid web.listen_addr `{}`: {e}", self.listen_addr))
        })?;

        let (scheme, authority) = origin_trimmed
            .split_once("://")
            .ok_or_else(|| ConfigError::Invalid(format!("web.public_origin must include scheme: `{origin_trimmed}`")))?;
        if authority.is_empty() || authority.contains('/') || authority.contains('@') {
            return Err(ConfigError::Invalid(format!(
                "invalid web.public_origin authority `{authority}`"
            )));
        }

        match self.tls_mode {
            TlsMode::PlainLoopbackOnly => {
                if !is_strict_loopback(listen_addr.ip()) {
                    return Err(ConfigError::Invalid(format!(
                        "tls_mode = plain_loopback_only refuses non-loopback listen_addr {}",
                        listen_addr.ip()
                    )));
                }
                if scheme != "http" && scheme != "https" {
                    return Err(ConfigError::Invalid(format!(
                        "unsupported scheme `{scheme}` in web.public_origin"
                    )));
                }
            }
            TlsMode::Pem => {
                if scheme != "https" {
                    return Err(ConfigError::Invalid(
                        "tls_mode = pem requires https:// in web.public_origin".to_owned(),
                    ));
                }
                if self.tls_cert_path.trim().is_empty() || self.tls_key_path.trim().is_empty() {
                    return Err(ConfigError::Invalid(
                        "tls_mode = pem requires web.tls_cert_path and web.tls_key_path".to_owned(),
                    ));
                }
            }
            TlsMode::Acme => {
                return Err(ConfigError::Invalid(
                    "tls_mode = \"acme\" is not implemented; provision TLS certificates externally and set tls_mode = \"pem\""
                        .to_owned(),
                ));
            }
        }

        let blob_sandbox_origin = if self.blob_sandbox_origin.trim().is_empty() {
            None
        } else {
            let sb_trimmed = self
                .blob_sandbox_origin
                .trim()
                .trim_end_matches('/')
                .to_owned();
            let (sb_scheme, sb_authority) = sb_trimmed.split_once("://").ok_or_else(|| {
                ConfigError::Invalid(format!(
                    "web.blob_sandbox_origin must include scheme: `{sb_trimmed}`"
                ))
            })?;
            if sb_authority.is_empty()
                || sb_authority.contains('/')
                || sb_authority.contains('?')
                || sb_authority.contains('#')
                || sb_authority.contains('@')
            {
                return Err(ConfigError::Invalid(format!(
                    "invalid web.blob_sandbox_origin authority `{sb_authority}`"
                )));
            }
            match self.tls_mode {
                TlsMode::Pem if sb_scheme != "https" => {
                    return Err(ConfigError::Invalid(
                        "tls_mode = pem requires https:// in web.blob_sandbox_origin".to_owned(),
                    ));
                }
                TlsMode::PlainLoopbackOnly if sb_scheme != "http" && sb_scheme != "https" => {
                    return Err(ConfigError::Invalid(format!(
                        "unsupported scheme `{sb_scheme}` in web.blob_sandbox_origin"
                    )));
                }
                _ => {}
            }
            if sb_trimmed.eq_ignore_ascii_case(&origin_trimmed) {
                return Err(ConfigError::Invalid(
                    "web.blob_sandbox_origin must be an isolated origin distinct from web.public_origin"
                        .to_owned(),
                ));
            }
            Some(sb_trimmed)
        };

        if self.auth.cookie_name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "web.auth.cookie_name cannot be empty".to_owned(),
            ));
        }
        if self.auth.oidc.enabled {
            return Err(ConfigError::Invalid(
                "web.auth.oidc.enabled = true is not implemented; disable [web.auth.oidc] or use CLI/WebAuthn login"
                    .to_owned(),
            ));
        }
        if self.auth.session_ttl_secs == 0 || self.auth.session_ttl_secs > 30 * 86_400 {
            return Err(ConfigError::Invalid(
                "web.auth.session_ttl_secs must be within 1..=2592000".to_owned(),
            ));
        }
        if self.auth.session_idle_secs == 0
            || self.auth.session_idle_secs > self.auth.session_ttl_secs
        {
            return Err(ConfigError::Invalid(
                "web.auth.session_idle_secs must be >= 1 and <= web.auth.session_ttl_secs"
                    .to_owned(),
            ));
        }
        if self.auth.max_sessions_per_user == 0 || self.auth.max_sessions_per_user > 256 {
            return Err(ConfigError::Invalid(
                "web.auth.max_sessions_per_user must be within 1..=256".to_owned(),
            ));
        }

        validate_upstream_settings(&self.upstream)?;

        let mut trusted_proxies = Vec::with_capacity(self.trusted_proxies.len());
        for raw in &self.trusted_proxies {
            trusted_proxies.push(IpCidr::parse(raw)?);
        }

        if self.max_rpc_body_bytes == 0 || self.max_rpc_body_bytes > 16 * 1024 * 1024 {
            return Err(ConfigError::Invalid(
                "web.max_rpc_body_bytes must be within 1..=16 MiB".to_owned(),
            ));
        }
        if self.max_concurrent_streams_per_conn == 0 {
            return Err(ConfigError::Invalid(
                "web.max_concurrent_streams_per_conn must be >= 1".to_owned(),
            ));
        }
        if self.media.max_attachment_bytes == 0 || self.media.max_attachment_bytes > 268_435_456 {
            return Err(ConfigError::Invalid(
                "web.media.max_attachment_bytes must be within 1..=268435456".to_owned(),
            ));
        }
        let backend = self.media.backend.trim();
        if !matches!(backend, "cas" | "s3" | "hybrid") {
            return Err(ConfigError::Invalid(format!(
                "web.media.backend must be cas, s3, or hybrid (got `{backend}`)"
            )));
        }
        if matches!(backend, "s3" | "hybrid") && !self.media.s3.enabled {
            return Err(ConfigError::Invalid(format!(
                "web.media.backend = `{backend}` requires web.media.s3.enabled = true"
            )));
        }
        if self.media.s3.enabled {
            crate::s3_media::validate_s3_config(&self.media.s3)
                .map_err(ConfigError::Invalid)?;
        }

        let static_dir = if self.static_dir.trim().is_empty() {
            None
        } else {
            if self.static_manifest_pubkey_hex.trim().is_empty() {
                return Err(ConfigError::Invalid(
                    "web.static_manifest_pubkey_hex is required when web.static_dir is set".to_owned(),
                ));
            }
            Some(PathBuf::from(self.static_dir.trim()))
        };

        let cookie_secure = scheme == "https";
        let public_host = authority.to_ascii_lowercase();

        Ok(ValidatedWebConfig {
            raw: self.clone(),
            listen_addr,
            public_origin: origin_trimmed,
            public_host,
            blob_sandbox_origin,
            trusted_proxies,
            effective_max_batch_ops: self.max_batch_ops.clamp(1, MAX_BATCH_ITEMS),
            effective_max_batch_cost: self.max_batch_cost.clamp(1, MAX_BATCH_COST),
            cookie_secure,
            static_dir,
        })
    }
}

/// Validate `[web.upstream]` fail-closed pairing and mTLS requirements.
pub fn validate_upstream_settings(upstream: &WebUpstreamConfig) -> Result<(), ConfigError> {
    let has_uds = upstream
        .wotd_unix_socket
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_tls = upstream
        .wotd_tls_addr
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_cert = upstream
        .mtls_client_cert_path
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_key = upstream
        .mtls_client_key_path
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());

    if has_uds && has_tls {
        return Err(ConfigError::Invalid(
            "web.upstream cannot configure both wotd_unix_socket and wotd_tls_addr simultaneously"
                .to_owned(),
        ));
    }
    if has_cert != has_key {
        return Err(ConfigError::Invalid(
            "web.upstream.mtls_client_cert_path and mtls_client_key_path must both be configured together"
                .to_owned(),
        ));
    }
    if has_tls {
        if upstream.brain_ed25519_pubkey.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "web.upstream.brain_ed25519_pubkey is required when wotd_tls_addr is configured"
                    .to_owned(),
            ));
        }
        if !has_cert || !has_key {
            return Err(ConfigError::Invalid(
                "web.upstream.mtls_client_cert_path and mtls_client_key_path are required when wotd_tls_addr is configured (wotd requires paired mTLS machine certs for web channel and WebAuthn)"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

fn is_strict_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4 == Ipv4Addr::LOCALHOST || v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6 == Ipv6Addr::LOCALHOST
                || v6.is_loopback()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn default_listen_addr() -> String {
    "127.0.0.1:8443".to_owned()
}
const fn default_max_rpc_body_bytes() -> usize {
    4 * 1024 * 1024
}
const fn default_max_batch_ops() -> usize {
    MAX_BATCH_ITEMS
}
const fn default_max_batch_cost() -> u16 {
    MAX_BATCH_COST
}
const fn default_max_concurrent_streams_per_conn() -> u32 {
    16
}
const fn default_http2_max_reset_streams_per_min() -> u32 {
    60
}
const fn default_max_sse_per_user() -> usize {
    4
}
fn default_cookie_name() -> String {
    "__Host-wot_session".to_owned()
}
const fn default_session_ttl_secs() -> u64 {
    43_200
}
const fn default_session_idle_secs() -> u64 {
    7_200
}
const fn default_max_sessions_per_user() -> usize {
    16
}
fn default_webauthn_rp_name() -> String {
    "Wot Forge".to_owned()
}
const fn default_true() -> bool {
    true
}
const fn default_auth_rpm() -> u32 {
    20
}
const fn default_unauth_rpm() -> u32 {
    60
}
const fn default_rpc_weighted_rpm() -> u32 {
    600
}
const fn default_sensitive_read_rpm() -> u32 {
    120
}
const fn default_upload_rpm() -> u32 {
    30
}
const fn default_upload_bytes_per_hour() -> u64 {
    1_073_741_824
}
fn default_media_backend() -> String {
    "cas".to_owned()
}
const fn default_max_attachment_bytes() -> usize {
    67_108_864
}
const fn default_s3_threshold_bytes() -> usize {
    67_108_864
}
fn default_allowed_mime_types() -> Vec<String> {
    [
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
        "text/plain",
        "application/pdf",
        "video/mp4",
        "video/webm",
        "application/zip",
    ]
    .into_iter()
    .map(ToOwned::to_owned)
    .collect()
}
fn default_inline_mime_types() -> Vec<String> {
    ["image/png", "image/jpeg", "image/webp", "image/gif"]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect()
}
fn default_s3_region() -> String {
    "auto".to_owned()
}
fn default_s3_prefix() -> String {
    "wot-attachments/".to_owned()
}
fn default_s3_ak_env() -> String {
    "WOT_S3_ACCESS_KEY_ID".to_owned()
}
fn default_s3_sk_env() -> String {
    "WOT_S3_SECRET_ACCESS_KEY".to_owned()
}
fn default_kek_source() -> String {
    "keyfile".to_owned()
}
fn default_kek_path() -> String {
    "/etc/wotd/media.kek".to_owned()
}
fn default_delivery_mode() -> String {
    "proxy".to_owned()
}
const fn default_presign_ttl_secs() -> u64 {
    60
}
