//! Pure-Rust FIDO2 WebAuthn registration, login, and action-bound JIT step-up
//! verification supporting `ES256` (`-7`), `EdDSA` (`-8`), and `RS256` (`-257`)
//! via `ring::signature`, with strict `BE=0` default owner policy and monotonic
//! `signCount` rollback protection (§4.4, §6.3–6.4).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64U};
use http::StatusCode;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wot_proto::WireErrorCode;

use crate::config::ValidatedWebConfig;
use crate::security::ApiHttpError;

pub const FLAG_UP: u8 = 0x01;
pub const FLAG_UV: u8 = 0x04;
pub const FLAG_BE: u8 = 0x08;
pub const FLAG_BS: u8 = 0x10;
pub const FLAG_AT: u8 = 0x40;

const CHALLENGE_TTL: Duration = Duration::from_secs(120);
const MAX_CHALLENGES: usize = 8192;
const MAX_ROLLBACK_AUDIT_EVENTS: usize = 1024;
const MAX_CBOR_DEPTH: usize = 16;
const ED25519_SPKI_DER_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengeKind {
    Register,
    Login,
    StepUp,
}

impl ChallengeKind {
    #[must_use]
    pub const fn ceremony_label(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
            Self::StepUp => "stepup",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingChallenge {
    pub kind: ChallengeKind,
    pub challenge_b64u: String,
    pub rp_id: String,
    pub expected_origin: String,
    pub user_id: Option<String>,
    pub action_digest: Option<String>,
    pub brain_spki_sha256: [u8; 32],
    pub nonce32: [u8; 32],
    pub exp_ns: u64,
    pub created_at: Instant,
}

/// Audit event recorded on monotonic `signCount` rollback / suspected credential clone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebAuthnAuditEvent {
    pub event: &'static str,
    pub cred_id_sha256: String,
    pub user_id: Option<String>,
    pub ceremony: ChallengeKind,
    pub stored_sign_count: u32,
    pub presented_sign_count: u32,
    pub timestamp_ns: u64,
    pub upstream_revoked: bool,
}

#[derive(Debug, Default)]
struct ChallengeState {
    entries: HashMap<String, PendingChallenge>,
    revoked_cred_shas: HashSet<String>,
    audit_events: VecDeque<WebAuthnAuditEvent>,
}

/// Bounded single-use WebAuthn challenge manager (120s TTL, max 8,192 entries)
/// plus local fail-closed `signCount` rollback quarantine & audit log.
#[derive(Debug, Clone)]
pub struct WebAuthnManager {
    rng: Arc<SystemRandom>,
    state: Arc<Mutex<ChallengeState>>,
}

impl Default for WebAuthnManager {
    fn default() -> Self {
        Self::new()
    }
}

impl WebAuthnManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            rng: Arc::new(SystemRandom::new()),
            state: Arc::new(Mutex::new(ChallengeState::default())),
        }
    }

    pub fn issue_challenge(
        &self,
        cfg: &ValidatedWebConfig,
        kind: ChallengeKind,
        user_id: Option<String>,
        action_digest: Option<String>,
    ) -> Result<(String, PendingChallenge), ApiHttpError> {
        let normalized_action_digest = action_digest
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if kind == ChallengeKind::StepUp && normalized_action_digest.is_none() {
            return Err(ApiHttpError::from_wire(
                WireErrorCode::HardwareKeyRequired,
                "Step-up WebAuthn challenge requires a non-empty action_digest.",
            ));
        }

        let mut nonce32 = [0u8; 32];
        let mut raw_id = [0u8; 16];
        self.rng
            .fill(&mut nonce32)
            .and_then(|()| self.rng.fill(&mut raw_id))
            .map_err(|_| {
                ApiHttpError::edge(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "rng_failed",
                    "CSPRNG failure generating WebAuthn challenge.",
                    true,
                    "retry",
                )
            })?;

        let challenge_id = format!("wa_{}", hex::encode(raw_id));
        let rp_id = effective_rp_id(cfg);
        let expected_origin = cfg.public_origin.clone();
        let brain_spki_sha256 = derive_brain_spki_sha256(cfg);
        let exp_ns = current_unix_ns().saturating_add(CHALLENGE_TTL.as_nanos() as u64);
        let bound_digest = compute_bound_challenge_bytes(
            &brain_spki_sha256,
            &rp_id,
            &expected_origin,
            kind,
            user_id.as_deref(),
            normalized_action_digest.as_deref(),
            &nonce32,
            exp_ns,
        );
        let challenge_b64u = B64U.encode(bound_digest);
        let pending = PendingChallenge {
            kind,
            challenge_b64u,
            rp_id,
            expected_origin,
            user_id,
            action_digest: normalized_action_digest,
            brain_spki_sha256,
            nonce32,
            exp_ns,
            created_at: Instant::now(),
        };

        let mut g = self.state.lock().expect("webauthn challenge mutex poisoned");
        let now = Instant::now();
        g.entries
            .retain(|_, v| now.duration_since(v.created_at) < CHALLENGE_TTL);
        if g.entries.len() >= MAX_CHALLENGES
            && let Some(oldest) = g
                .entries
                .iter()
                .min_by_key(|(_, v)| v.created_at)
                .map(|(k, _)| k.clone())
        {
            g.entries.remove(&oldest);
        }
        g.entries.insert(challenge_id.clone(), pending.clone());
        Ok((challenge_id, pending))
    }

    /// Quarantine/revoke a credential locally on `signCount` rollback and record an audit entry.
    pub fn record_sign_count_rollback(
        &self,
        cred_id_sha256: &str,
        user_id: Option<&str>,
        ceremony: ChallengeKind,
        stored_sign_count: u32,
        presented_sign_count: u32,
        upstream_revoked: bool,
    ) -> WebAuthnAuditEvent {
        let ts_ns = current_unix_ns();
        let cred_norm = cred_id_sha256.trim().to_ascii_lowercase();
        let ev = WebAuthnAuditEvent {
            event: "webauthn_sign_count_rollback",
            cred_id_sha256: cred_norm.clone(),
            user_id: user_id.map(ToOwned::to_owned),
            ceremony,
            stored_sign_count,
            presented_sign_count,
            timestamp_ns: ts_ns,
            upstream_revoked,
        };
        tracing::warn!(
            target: "wot_web::audit",
            event = ev.event,
            cred_id_sha256 = %ev.cred_id_sha256,
            user_id = ?ev.user_id,
            ceremony = ev.ceremony.ceremony_label(),
            stored_sign_count,
            presented_sign_count,
            upstream_revoked,
            "WebAuthn signCount rollback detected; credential revoked and quarantined"
        );
        let mut g = self.state.lock().expect("webauthn challenge mutex poisoned");
        g.revoked_cred_shas.insert(cred_norm);
        if g.audit_events.len() >= MAX_ROLLBACK_AUDIT_EVENTS {
            g.audit_events.pop_front();
        }
        g.audit_events.push_back(ev.clone());
        ev
    }

    /// Check whether `cred_id_sha256` was quarantined due to a prior `signCount` rollback.
    #[must_use]
    pub fn is_cred_revoked_locally(&self, cred_id_sha256: &str) -> bool {
        let norm = cred_id_sha256.trim().to_ascii_lowercase();
        let g = self.state.lock().expect("webauthn challenge mutex poisoned");
        g.revoked_cred_shas.contains(&norm)
    }

    /// Snapshot recorded WebAuthn security audit events (such as `signCount` rollbacks).
    #[must_use]
    pub fn audit_events(&self) -> Vec<WebAuthnAuditEvent> {
        let g = self.state.lock().expect("webauthn challenge mutex poisoned");
        g.audit_events.iter().cloned().collect()
    }

    pub fn consume_challenge(
        &self,
        challenge_id: &str,
        expected_kind: ChallengeKind,
    ) -> Result<PendingChallenge, ApiHttpError> {
        let mut g = self.state.lock().expect("webauthn challenge mutex poisoned");
        let now = Instant::now();
        g.entries
            .retain(|_, v| now.duration_since(v.created_at) < CHALLENGE_TTL);
        let Some(entry) = g.entries.remove(challenge_id) else {
            return Err(ApiHttpError::edge(
                StatusCode::UNAUTHORIZED,
                "challenge_expired",
                "WebAuthn challenge is unknown, expired, or already consumed.",
                false,
                "restart_webauthn",
            ));
        };
        if entry.kind != expected_kind {
            return Err(ApiHttpError::edge(
                StatusCode::UNAUTHORIZED,
                "challenge_expired",
                "WebAuthn challenge flow mismatch.",
                false,
                "restart_webauthn",
            ));
        }
        Ok(entry)
    }
}

/// Derive effective RP ID from `[web.auth].webauthn_rp_id` or `[web].public_origin` hostname.
#[must_use]
pub fn effective_rp_id(cfg: &ValidatedWebConfig) -> String {
    let explicit = cfg.raw.auth.webauthn_rp_id.trim();
    if !explicit.is_empty() {
        return explicit.to_owned();
    }
    let after_scheme = cfg
        .raw
        .public_origin
        .split_once("://")
        .map_or(cfg.raw.public_origin.as_str(), |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    if authority.starts_with('[') {
        authority
            .split_once(']')
            .map_or(authority, |(h, _)| h)
            .trim_start_matches('[')
            .to_owned()
    } else {
        authority
            .split_once(':')
            .map_or(authority, |(h, _)| h)
            .to_owned()
    }
}

/// Derive 32-byte `brain_spki_sha256` from configured `brain_ed25519_pubkey` (X.509 Ed25519 SPKI DER)
/// or deterministic local socket/origin domain binding when connected over local IPC.
#[must_use]
pub fn derive_brain_spki_sha256(cfg: &ValidatedWebConfig) -> [u8; 32] {
    let raw = cfg.raw.upstream.brain_ed25519_pubkey.trim();
    if !raw.is_empty() {
        let decoded = if raw.len() == 64 {
            hex::decode(raw).ok()
        } else {
            B64.decode(raw).ok()
        };
        if let Some(bytes) = decoded
            && bytes.len() == 32
        {
            let mut spki = Vec::with_capacity(ED25519_SPKI_DER_PREFIX.len() + 32);
            spki.extend_from_slice(&ED25519_SPKI_DER_PREFIX);
            spki.extend_from_slice(&bytes);
            return Sha256::digest(&spki).into();
        }
    }
    let mut h = Sha256::new();
    h.update(b"wot-webauthn-local-spki-v1\0");
    if let Some(sock) = cfg
        .raw
        .upstream
        .wotd_unix_socket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        h.update(sock.as_bytes());
    } else {
        h.update(cfg.public_origin.as_bytes());
    }
    h.finalize().into()
}

/// Deterministically encode `SHA256(CBOR(["wot-webauthn-v1", brain_spki_sha256, rp_id, origin, ceremony, user_id, action_hash_opt, nonce32, exp_ns]))`
/// per `WOT_WEB_FORGE_SPEC.md` §2.2.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_bound_challenge_bytes(
    brain_spki_sha256: &[u8; 32],
    rp_id: &str,
    origin: &str,
    kind: ChallengeKind,
    user_id: Option<&str>,
    action_digest: Option<&str>,
    nonce32: &[u8; 32],
    exp_ns: u64,
) -> [u8; 32] {
    let mut cbor = Vec::with_capacity(224);
    cbor_encode_head(&mut cbor, 4, 9); // 9-element CBOR array
    cbor_encode_tstr(&mut cbor, "wot-webauthn-v1");
    cbor_encode_bstr(&mut cbor, brain_spki_sha256);
    cbor_encode_tstr(&mut cbor, rp_id);
    cbor_encode_tstr(&mut cbor, origin);
    cbor_encode_tstr(&mut cbor, kind.ceremony_label());
    match user_id {
        Some(u) => cbor_encode_tstr(&mut cbor, u),
        None => cbor.push(0xf6), // CBOR null
    }
    match action_digest {
        Some(a) => cbor_encode_tstr(&mut cbor, a),
        None => cbor.push(0xf6), // CBOR null
    }
    cbor_encode_bstr(&mut cbor, nonce32);
    cbor_encode_head(&mut cbor, 0, exp_ns);
    Sha256::digest(&cbor).into()
}

fn cbor_encode_head(out: &mut Vec<u8>, major: u8, val: u64) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= 0xff {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn cbor_encode_bstr(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_encode_head(out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn cbor_encode_tstr(out: &mut Vec<u8>, s: &str) {
    cbor_encode_head(out, 3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn current_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Compute canonical action binding digest `sha256:<hex>` for step-up challenges.
#[must_use]
pub fn compute_action_digest(action: &serde_json::Value) -> String {
    let mut canonical = Vec::new();
    write_canonical_json(action, &mut canonical);
    let digest = Sha256::digest(&canonical);
    format!("sha256:{}", hex::encode(digest))
}

fn write_canonical_json(val: &serde_json::Value, out: &mut Vec<u8>) {
    match val {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push(b'{');
            for (idx, k) in keys.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(kb) = serde_json::to_vec(k) {
                    out.extend_from_slice(&kb);
                }
                out.push(b':');
                write_canonical_json(&map[k], out);
            }
            out.push(b'}');
        }
        serde_json::Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        _ => {
            if let Ok(bytes) = serde_json::to_vec(val) {
                out.extend_from_slice(&bytes);
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct ClientDataJson {
    #[serde(rename = "type")]
    typ: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
}

/// Parsed authenticatorData fields.
#[derive(Debug, Clone)]
pub struct ParsedAuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub aaguid: Option<[u8; 16]>,
    pub cred_id: Option<Vec<u8>>,
    pub cose_pubkey_bytes: Option<Vec<u8>>,
}

/// Verified WebAuthn credential extracted during `register/finish`.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedRegistration {
    pub cred_id: Vec<u8>,
    pub cred_id_sha256: String,
    pub cose_pubkey_bytes: Vec<u8>,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub aaguid: Vec<u8>,
}

/// Verified WebAuthn assertion fields extracted during `login/finish` or `stepup/finish`.
#[derive(Debug, Clone)]
pub struct VerifiedAssertion {
    pub sign_count: u32,
    pub flags: u8,
    pub hw_flags: u8,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

pub fn decode_b64u_or_b64(raw: &str) -> Result<Vec<u8>, ApiHttpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Missing base64 WebAuthn field.",
            false,
            "fix_request",
        ));
    }
    B64U.decode(trimmed)
        .or_else(|_| B64.decode(trimmed))
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE
                .decode(trimmed)
        })
        .map_err(|_| {
            ApiHttpError::edge(
                StatusCode::BAD_REQUEST,
                "path_invalid",
                "Invalid base64url WebAuthn payload.",
                false,
                "fix_request",
            )
        })
}

fn verify_client_data(
    client_data_bytes: &[u8],
    expected_type: &str,
    chal: &PendingChallenge,
) -> Result<(), ApiHttpError> {
    let parsed: ClientDataJson = serde_json::from_slice(client_data_bytes).map_err(|_| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Malformed WebAuthn clientDataJSON.",
            false,
            "fix_request",
        )
    })?;
    if parsed.typ != expected_type {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            format!("Expected WebAuthn ceremony `{expected_type}`, got `{}`.", parsed.typ),
        ));
    }
    if parsed.cross_origin == Some(true) {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            "Cross-origin WebAuthn ceremonies are forbidden.",
        ));
    }
    if chal.kind == ChallengeKind::StepUp
        && chal
            .action_digest
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
    {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::HardwareKeyRequired,
            "Step-up challenge is missing bound action_digest.",
        ));
    }
    if current_unix_ns() > chal.exp_ns {
        return Err(ApiHttpError::edge(
            StatusCode::UNAUTHORIZED,
            "challenge_expired",
            "WebAuthn challenge has expired.",
            false,
            "restart_webauthn",
        ));
    }
    let expected_bound = B64U.encode(compute_bound_challenge_bytes(
        &chal.brain_spki_sha256,
        &chal.rp_id,
        &chal.expected_origin,
        chal.kind,
        chal.user_id.as_deref(),
        chal.action_digest.as_deref(),
        &chal.nonce32,
        chal.exp_ns,
    ));
    if chal.challenge_b64u != expected_bound || parsed.challenge != expected_bound {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            "WebAuthn challenge mismatch.",
        ));
    }
    if parsed.origin.trim_end_matches('/') != chal.expected_origin.trim_end_matches('/') {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            format!(
                "WebAuthn origin `{}` does not match `{}`.",
                parsed.origin, chal.expected_origin
            ),
        ));
    }
    Ok(())
}

fn verify_auth_data_common(
    auth_data: &[u8],
    rp_id: &str,
    require_attestation: bool,
) -> Result<ParsedAuthData, ApiHttpError> {
    if auth_data.len() < 37 {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "WebAuthn authenticatorData truncated (<37 bytes).",
            false,
            "fix_request",
        ));
    }
    let mut rp_id_hash = [0u8; 32];
    rp_id_hash.copy_from_slice(&auth_data[..32]);
    let expected_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    if rp_id_hash != expected_hash {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            "WebAuthn rpIdHash mismatch.",
        ));
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 || (flags & FLAG_UV) == 0 {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::HardwareKeyRequired,
            "Authenticator did not confirm user presence (UP) and user verification (UV).",
        ));
    }
    let sign_count = u32::from_be_bytes(auth_data[33..37].try_into().expect("4"));

    if !require_attestation {
        return Ok(ParsedAuthData {
            rp_id_hash,
            flags,
            sign_count,
            aaguid: None,
            cred_id: None,
            cose_pubkey_bytes: None,
        });
    }

    if (flags & FLAG_AT) == 0 || auth_data.len() < 55 {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Registration authenticatorData missing attestedCredentialData.",
            false,
            "fix_request",
        ));
    }
    let rest = &auth_data[37..];
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&rest[..16]);
    let cred_len = u16::from_be_bytes(rest[16..18].try_into().expect("2")) as usize;
    if cred_len == 0 || cred_len > 1023 || rest.len() < 18 + cred_len {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Invalid attested credentialId length.",
            false,
            "fix_request",
        ));
    }
    let cred_id = rest[18..18 + cred_len].to_vec();
    let cose_slice = &rest[18 + cred_len..];
    let (_, after_cose) = parse_cbor_prefix(cose_slice, 0).map_err(|e| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            format!("Malformed COSE public key CBOR: {e}"),
            false,
            "fix_request",
        )
    })?;
    let cose_len = cose_slice.len() - after_cose.len();
    let cose_pubkey_bytes = cose_slice[..cose_len].to_vec();

    // Ensure the COSE key decodes cleanly as ES256 / EdDSA / RS256 at registration time.
    let _ = parse_cose_pubkey(&cose_pubkey_bytes)?;

    Ok(ParsedAuthData {
        rp_id_hash,
        flags,
        sign_count,
        aaguid: Some(aaguid),
        cred_id: Some(cred_id),
        cose_pubkey_bytes: Some(cose_pubkey_bytes),
    })
}

/// Verify WebAuthn registration (`attestationObject` + `clientDataJSON`).
pub fn verify_registration(
    attestation_object_bytes: &[u8],
    client_data_bytes: &[u8],
    chal: &PendingChallenge,
) -> Result<VerifiedRegistration, ApiHttpError> {
    verify_client_data(client_data_bytes, "webauthn.create", chal)?;
    let (top, trailing) = parse_cbor_prefix(attestation_object_bytes, 0).map_err(|e| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            format!("Malformed attestationObject CBOR: {e}"),
            false,
            "fix_request",
        )
    })?;
    if !trailing.is_empty() {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Trailing bytes in attestationObject.",
            false,
            "fix_request",
        ));
    }
    let pairs = top.as_map().ok_or_else(|| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "attestationObject must be a CBOR map.",
            false,
            "fix_request",
        )
    })?;
    let auth_data_bytes = map_get_text_bytes(pairs, "authData").ok_or_else(|| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "attestationObject missing `authData`.",
            false,
            "fix_request",
        )
    })?;

    let parsed = verify_auth_data_common(auth_data_bytes, &chal.rp_id, true)?;
    let cred_id = parsed.cred_id.expect("checked");
    let cose_pk = parsed.cose_pubkey_bytes.expect("checked");

    // If `attStmt` carries a packed self-attestation signature (`fmt == "packed"` with `sig`),
    // verify it cryptographically too; `"none"` / hardware formats without self-sig pass via UP+UV+COSE validation.
    if let Some(fmt) = map_get_text_str(pairs, "fmt")
        && fmt == "packed"
        && let Some(att_pairs) = map_get_text_map(pairs, "attStmt")
        && let Some(sig) = map_get_text_bytes(att_pairs, "sig")
        && map_get_text_item(att_pairs, "x5c").is_none()
    {
        let client_hash: [u8; 32] = Sha256::digest(client_data_bytes).into();
        let mut msg = Vec::with_capacity(auth_data_bytes.len() + 32);
        msg.extend_from_slice(auth_data_bytes);
        msg.extend_from_slice(&client_hash);
        verify_cose_signature(&cose_pk, &msg, sig)?;
    }

    let cred_sha: [u8; 32] = Sha256::digest(&cred_id).into();
    Ok(VerifiedRegistration {
        cred_id,
        cred_id_sha256: hex::encode(cred_sha),
        cose_pubkey_bytes: cose_pk,
        sign_count: parsed.sign_count,
        backup_eligible: (parsed.flags & FLAG_BE) != 0,
        backup_state: (parsed.flags & FLAG_BS) != 0,
        aaguid: parsed.aaguid.map_or_else(Vec::new, |a| a.to_vec()),
    })
}

/// Failure reason from [`verify_assertion_detailed`], distinguishing cryptographically
/// authenticated `signCount` rollback (clone detection) from other assertion failures.
#[derive(Debug, Clone)]
pub enum AssertionVerifyFailure {
    SignCountRollback {
        stored_sign_count: u32,
        presented_sign_count: u32,
        err: ApiHttpError,
    },
    Rejected(ApiHttpError),
}

impl AssertionVerifyFailure {
    #[must_use]
    pub fn into_http_error(self) -> ApiHttpError {
        match self {
            Self::SignCountRollback { err, .. } | Self::Rejected(err) => err,
        }
    }
}

/// Verify WebAuthn assertion (`authenticatorData` + `clientDataJSON` + `signature`),
/// enforcing monotonic `signCount` rollback protection and optional `BE=0` hardware-only policy.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    auth_data_bytes: &[u8],
    client_data_bytes: &[u8],
    signature_bytes: &[u8],
    cose_pubkey_bytes: &[u8],
    stored_sign_count: u32,
    stored_backup_eligible: bool,
    enforce_hardware_be0: bool,
    chal: &PendingChallenge,
) -> Result<VerifiedAssertion, ApiHttpError> {
    verify_assertion_detailed(
        auth_data_bytes,
        client_data_bytes,
        signature_bytes,
        cose_pubkey_bytes,
        stored_sign_count,
        stored_backup_eligible,
        enforce_hardware_be0,
        chal,
    )
    .map_err(AssertionVerifyFailure::into_http_error)
}

/// Verify WebAuthn assertion returning [`AssertionVerifyFailure::SignCountRollback`] when
/// a valid cryptographic signature presents a rolled-back `signCount`.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion_detailed(
    auth_data_bytes: &[u8],
    client_data_bytes: &[u8],
    signature_bytes: &[u8],
    cose_pubkey_bytes: &[u8],
    stored_sign_count: u32,
    stored_backup_eligible: bool,
    enforce_hardware_be0: bool,
    chal: &PendingChallenge,
) -> Result<VerifiedAssertion, AssertionVerifyFailure> {
    verify_client_data(client_data_bytes, "webauthn.get", chal)
        .map_err(AssertionVerifyFailure::Rejected)?;
    let parsed = verify_auth_data_common(auth_data_bytes, &chal.rp_id, false)
        .map_err(AssertionVerifyFailure::Rejected)?;

    let client_hash: [u8; 32] = Sha256::digest(client_data_bytes).into();
    let mut signed_msg = Vec::with_capacity(auth_data_bytes.len() + 32);
    signed_msg.extend_from_slice(auth_data_bytes);
    signed_msg.extend_from_slice(&client_hash);
    verify_cose_signature(cose_pubkey_bytes, &signed_msg, signature_bytes)
        .map_err(AssertionVerifyFailure::Rejected)?;

    if stored_sign_count > 0 && parsed.sign_count <= stored_sign_count {
        return Err(AssertionVerifyFailure::SignCountRollback {
            stored_sign_count,
            presented_sign_count: parsed.sign_count,
            err: ApiHttpError::from_wire(
                WireErrorCode::Unauthenticated,
                format!(
                    "WebAuthn signCount rollback detected (new {} <= stored {}); credential revoked.",
                    parsed.sign_count, stored_sign_count
                ),
            ),
        });
    }

    let backup_eligible = (parsed.flags & FLAG_BE) != 0;
    let backup_state = (parsed.flags & FLAG_BS) != 0;
    if enforce_hardware_be0 && (backup_eligible || stored_backup_eligible) {
        return Err(AssertionVerifyFailure::Rejected(ApiHttpError::from_wire(
            WireErrorCode::HardwareKeyRequired,
            "Synced passkeys (BE=1) are disallowed for owner/purge actions; use a hardware-bound key (BE=0).",
        )));
    }

    let mut hw_flags = 0u8;
    if (parsed.flags & FLAG_UP) != 0 {
        hw_flags |= wot_proto::SK_FLAG_USER_PRESENCE;
    }
    if (parsed.flags & FLAG_UV) != 0 {
        hw_flags |= wot_proto::SK_FLAG_USER_VERIFICATION;
    }

    Ok(VerifiedAssertion {
        sign_count: parsed.sign_count,
        flags: parsed.flags,
        hw_flags,
        backup_eligible,
        backup_state,
    })
}

#[derive(Debug, Clone)]
enum ParsedCoseKey {
    Es256 { uncompressed_p256: Vec<u8> },
    EdDsa { ed25519_pub: [u8; 32] },
    Rs256 { rsa_der: Vec<u8> },
}

fn parse_cose_pubkey(raw: &[u8]) -> Result<ParsedCoseKey, ApiHttpError> {
    let (item, trailing) = parse_cbor_prefix(raw, 0).map_err(|e| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            format!("Invalid COSE key CBOR: {e}"),
            false,
            "fix_request",
        )
    })?;
    if !trailing.is_empty() {
        return Err(ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "Trailing bytes in COSE key.",
            false,
            "fix_request",
        ));
    }
    let pairs = item.as_map().ok_or_else(|| {
        ApiHttpError::edge(
            StatusCode::BAD_REQUEST,
            "path_invalid",
            "COSE key must be a CBOR map.",
            false,
            "fix_request",
        )
    })?;
    let kty = map_get_int_i128(pairs, 1).ok_or_else(|| bad_cose("COSE key missing `kty`"))?;
    let alg = map_get_int_i128(pairs, 3).ok_or_else(|| bad_cose("COSE key missing `alg`"))?;

    match (kty, alg) {
        (2, -7) => {
            // EC2 / ES256 (P-256)
            if map_get_int_i128(pairs, -1) != Some(1) {
                return Err(bad_cose("ES256 COSE key must use curve P-256 (`crv = 1`)"));
            }
            let x = map_get_int_bytes(pairs, -2).ok_or_else(|| bad_cose("ES256 missing `x`"))?;
            let y = map_get_int_bytes(pairs, -3).ok_or_else(|| bad_cose("ES256 missing `y`"))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(bad_cose("ES256 P-256 coordinates must be 32 bytes each"));
            }
            let mut pk = Vec::with_capacity(65);
            pk.push(0x04);
            pk.extend_from_slice(x);
            pk.extend_from_slice(y);
            Ok(ParsedCoseKey::Es256 {
                uncompressed_p256: pk,
            })
        }
        (1, -8) => {
            // OKP / EdDSA (Ed25519)
            if map_get_int_i128(pairs, -1) != Some(6) {
                return Err(bad_cose("EdDSA COSE key must use curve Ed25519 (`crv = 6`)"));
            }
            let x = map_get_int_bytes(pairs, -2).ok_or_else(|| bad_cose("EdDSA missing `x`"))?;
            let pk: [u8; 32] = x
                .try_into()
                .map_err(|_| bad_cose("Ed25519 COSE key must be 32 bytes"))?;
            Ok(ParsedCoseKey::EdDsa { ed25519_pub: pk })
        }
        (3, -257) => {
            // RSA / RS256
            let n = map_get_int_bytes(pairs, -1).ok_or_else(|| bad_cose("RS256 missing `n`"))?;
            let e = map_get_int_bytes(pairs, -2).ok_or_else(|| bad_cose("RS256 missing `e`"))?;
            if n.len() < 256 || e.is_empty() {
                return Err(bad_cose("RS256 modulus must be >= 2048 bits with valid exponent"));
            }
            let rsa_der = encode_rsa_pkcs1_pub_der(n, e);
            Ok(ParsedCoseKey::Rs256 { rsa_der })
        }
        _ => Err(bad_cose(&format!(
            "Unsupported WebAuthn COSE key kty={kty}, alg={alg} (supported: ES256/-7, EdDSA/-8, RS256/-257)"
        ))),
    }
}

fn bad_cose(msg: &str) -> ApiHttpError {
    ApiHttpError::edge(
        StatusCode::BAD_REQUEST,
        "path_invalid",
        msg,
        false,
        "use_es256_eddsa_or_rs256",
    )
}

fn verify_cose_signature(
    cose_pubkey_bytes: &[u8],
    msg: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ApiHttpError> {
    let key = parse_cose_pubkey(cose_pubkey_bytes)?;
    let ok = match &key {
        ParsedCoseKey::Es256 { uncompressed_p256 } => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, uncompressed_p256)
                .verify(msg, signature_bytes)
                .is_ok()
        }
        ParsedCoseKey::EdDsa { ed25519_pub } => {
            UnparsedPublicKey::new(&ED25519, ed25519_pub)
                .verify(msg, signature_bytes)
                .is_ok()
        }
        ParsedCoseKey::Rs256 { rsa_der } => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, rsa_der)
                .verify(msg, signature_bytes)
                .is_ok()
        }
    };
    if !ok {
        return Err(ApiHttpError::from_wire(
            WireErrorCode::Unauthenticated,
            "WebAuthn cryptographic signature verification failed.",
        ));
    }
    Ok(())
}

/// Encode big-endian unsigned `(n, e)` into ASN.1 DER `RSAPublicKey ::= SEQUENCE { n INTEGER, e INTEGER }`
/// as expected by `ring::signature::RSA_PKCS1_2048_8192_SHA256`.
fn encode_rsa_pkcs1_pub_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(n.len() + e.len() + 16);
    push_der_positive_int(&mut inner, n);
    push_der_positive_int(&mut inner, e);
    let mut seq = Vec::with_capacity(4 + inner.len());
    seq.push(0x30); // SEQUENCE
    push_der_len(&mut seq, inner.len());
    seq.extend_from_slice(&inner);
    seq
}

fn push_der_positive_int(out: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map_or(&[][..], |idx| &raw[idx..]);
    let need_zero = trimmed.is_empty() || (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(need_zero);
    out.push(0x02); // INTEGER
    push_der_len(out, len);
    if need_zero {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

// ──────────────────── Minimal CTAP2/WebAuthn CBOR Parser ────────────────────

#[derive(Debug, Clone)]
enum CborItem {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(#[allow(dead_code)] Vec<CborItem>),
    Map(Vec<(CborItem, CborItem)>),
    Bool(#[allow(dead_code)] bool),
    Null,
}

impl CborItem {
    fn as_map(&self) -> Option<&[(CborItem, CborItem)]> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }
}

fn map_get_text_item<'a>(pairs: &'a [(CborItem, CborItem)], key: &str) -> Option<&'a CborItem> {
    pairs.iter().find_map(|(k, v)| match k {
        CborItem::Text(s) if s == key => Some(v),
        _ => None,
    })
}

fn map_get_text_bytes<'a>(pairs: &'a [(CborItem, CborItem)], key: &str) -> Option<&'a [u8]> {
    match map_get_text_item(pairs, key)? {
        CborItem::Bytes(b) => Some(b),
        _ => None,
    }
}

fn map_get_text_str<'a>(pairs: &'a [(CborItem, CborItem)], key: &str) -> Option<&'a str> {
    match map_get_text_item(pairs, key)? {
        CborItem::Text(s) => Some(s),
        _ => None,
    }
}

fn map_get_text_map<'a>(
    pairs: &'a [(CborItem, CborItem)],
    key: &str,
) -> Option<&'a [(CborItem, CborItem)]> {
    map_get_text_item(pairs, key)?.as_map()
}

fn map_get_int_item(pairs: &[(CborItem, CborItem)], key: i128) -> Option<&CborItem> {
    pairs.iter().find_map(|(k, v)| match k {
        CborItem::Int(i) if *i == key => Some(v),
        _ => None,
    })
}

fn map_get_int_i128(pairs: &[(CborItem, CborItem)], key: i128) -> Option<i128> {
    match map_get_int_item(pairs, key)? {
        CborItem::Int(v) => Some(*v),
        _ => None,
    }
}

fn map_get_int_bytes(pairs: &[(CborItem, CborItem)], key: i128) -> Option<&[u8]> {
    match map_get_int_item(pairs, key)? {
        CborItem::Bytes(b) => Some(b),
        _ => None,
    }
}

fn read_uint_arg(ai: u8, input: &[u8]) -> Result<(u64, &[u8]), String> {
    match ai {
        0..=23 => Ok((u64::from(ai), input)),
        24 => {
            if input.is_empty() {
                return Err("truncated 1-byte CBOR integer".to_owned());
            }
            Ok((u64::from(input[0]), &input[1..]))
        }
        25 => {
            if input.len() < 2 {
                return Err("truncated 2-byte CBOR integer".to_owned());
            }
            Ok((
                u64::from(u16::from_be_bytes(input[..2].try_into().expect("2"))),
                &input[2..],
            ))
        }
        26 => {
            if input.len() < 4 {
                return Err("truncated 4-byte CBOR integer".to_owned());
            }
            Ok((
                u64::from(u32::from_be_bytes(input[..4].try_into().expect("4"))),
                &input[4..],
            ))
        }
        27 => {
            if input.len() < 8 {
                return Err("truncated 8-byte CBOR integer".to_owned());
            }
            Ok((
                u64::from_be_bytes(input[..8].try_into().expect("8")),
                &input[8..],
            ))
        }
        _ => Err(format!("unsupported CBOR additional info {ai}")),
    }
}

fn parse_cbor_prefix(input: &[u8], depth: usize) -> Result<(CborItem, &[u8]), String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("CBOR nesting depth exceeded".to_owned());
    }
    if input.is_empty() {
        return Err("unexpected EOF in CBOR".to_owned());
    }
    let ib = input[0];
    let major = ib >> 5;
    let ai = ib & 0x1f;
    let mut rest = &input[1..];

    match major {
        0 => {
            let (v, r) = read_uint_arg(ai, rest)?;
            Ok((CborItem::Int(i128::from(v)), r))
        }
        1 => {
            let (v, r) = read_uint_arg(ai, rest)?;
            Ok((CborItem::Int(-1 - i128::from(v)), r))
        }
        2 => {
            let (len_u64, r) = read_uint_arg(ai, rest)?;
            let len = usize::try_from(len_u64).map_err(|_| "CBOR bytes len overflow")?;
            if r.len() < len {
                return Err("truncated CBOR byte string".to_owned());
            }
            Ok((CborItem::Bytes(r[..len].to_vec()), &r[len..]))
        }
        3 => {
            let (len_u64, r) = read_uint_arg(ai, rest)?;
            let len = usize::try_from(len_u64).map_err(|_| "CBOR text len overflow")?;
            if r.len() < len {
                return Err("truncated CBOR text string".to_owned());
            }
            let s = std::str::from_utf8(&r[..len])
                .map_err(|_| "invalid UTF-8 in CBOR text")?
                .to_owned();
            Ok((CborItem::Text(s), &r[len..]))
        }
        4 => {
            let (count_u64, mut r) = read_uint_arg(ai, rest)?;
            let count = usize::try_from(count_u64).map_err(|_| "CBOR array len overflow")?;
            if count > 4096 {
                return Err("CBOR array too large".to_owned());
            }
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                let (item, next_r) = parse_cbor_prefix(r, depth + 1)?;
                items.push(item);
                r = next_r;
            }
            Ok((CborItem::Array(items), r))
        }
        5 => {
            let (count_u64, mut r) = read_uint_arg(ai, rest)?;
            let count = usize::try_from(count_u64).map_err(|_| "CBOR map len overflow")?;
            if count > 4096 {
                return Err("CBOR map too large".to_owned());
            }
            let mut pairs = Vec::with_capacity(count);
            for _ in 0..count {
                let (k, r1) = parse_cbor_prefix(r, depth + 1)?;
                let (v, r2) = parse_cbor_prefix(r1, depth + 1)?;
                pairs.push((k, v));
                r = r2;
            }
            Ok((CborItem::Map(pairs), r))
        }
        6 => {
            let (_tag, r) = read_uint_arg(ai, rest)?;
            parse_cbor_prefix(r, depth + 1)
        }
        7 => match ai {
            20 => Ok((CborItem::Bool(false), rest)),
            21 => Ok((CborItem::Bool(true), rest)),
            22 | 23 => Ok((CborItem::Null, rest)),
            24 => {
                if rest.is_empty() {
                    return Err("truncated CBOR simple value".to_owned());
                }
                rest = &rest[1..];
                Ok((CborItem::Null, rest))
            }
            _ => Err(format!("unsupported CBOR simple/float value ai={ai}")),
        },
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod untrusted_input_tests {
    use super::*;
    use proptest::prelude::*;

    const RP_ID: &str = "wot.example";

    /// Authenticator data with a valid prefix, so random bytes reach the credential parser.
    fn auth_data(cred_len: u16, tail: &[u8]) -> Vec<u8> {
        let mut out = Sha256::digest(RP_ID.as_bytes()).to_vec();
        out.push(FLAG_UP | FLAG_UV | FLAG_AT);
        out.extend_from_slice(&[0; 4 + 16]);
        out.extend_from_slice(&cred_len.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20_000))]

        #[test]
        fn cbor_never_reads_past_its_input(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Ok((_, rest)) = parse_cbor_prefix(&bytes, 0) {
                prop_assert!(rest.len() < bytes.len());
                prop_assert!(bytes.ends_with(rest));
            }
            let _ = parse_cose_pubkey(&bytes);
        }

        #[test]
        fn authenticator_data_survives_any_bytes(
            raw in proptest::collection::vec(any::<u8>(), 0..96),
            cred_len in prop_oneof![0..40_u16, any::<u16>()],
        ) {
            let _ = verify_auth_data_common(&raw, RP_ID, true);
            let data = auth_data(cred_len, &raw);
            if let Ok(parsed) = verify_auth_data_common(&data, RP_ID, true) {
                prop_assert_eq!(parsed.cred_id.unwrap().len(), usize::from(cred_len));
            }
        }
    }
}
