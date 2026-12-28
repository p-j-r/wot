//! Shared traits, configuration, KV record codecs and ref-log machinery used by both the brain
//! (`wot-engine`) and the offline workstation (`wot _daemon`).
//!
//! Every sharded key (`ref_heads`, `ref_logs`, `main_seq`, `change_meta`, `land_intent`) is placed
//! with [`wot_store::shard_for_ref`] (§5.2, DECISIONS §5.1):
//! - `main_seq` and `land_intent` use `shard_for_ref(repo, "main")`;
//! - `change_meta` uses `shard_for_ref(repo, "change/<uuid>")`;
//! - `ref_heads` / `ref_logs` use `shard_for_ref(repo, ref_name)`.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use wot_derived::{AclConfig, CheckSpec, DerivedError};
use wot_merge::MergeError;
use wot_model::{
    CborError, CborValue, ChangeId, ChangeStatus, DelegationGrant, IntKeyMap, IntMapReader,
    ObjectError, PathValidationError, PrincipalError, PrincipalKind, RepoScope, SessionContext,
    Verdict, ViaEntry, ref_genesis_sha256, ref_log_entry_sha256,
};
use wot_proto::{ObjectId, Sha256Id, WireError, WireErrorCode};
use wot_revset::RevsetError;
use wot_search::SearchError;
use wot_store::fjall_kv::{
    LeaseEntry, LeaseKind, MainSeqEntry, change_ids_fwd_key, change_ids_rev_key, change_meta_key,
    lease_key, ref_heads_key, ref_logs_key,
};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch, shard_for_ref};

// ─────────────────────────────── errors ───────────────────────────────

/// Error returned by every `wot_vcs` operation: a §21.2 wire code plus a plain-English message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcsError {
    pub code: WireErrorCode,
    pub msg: String,
    /// Optional structured details (e.g. ambiguous prefix candidates, conflict paths).
    pub details: Option<serde_json::Value>,
}

impl VcsError {
    #[must_use]
    pub fn new(code: WireErrorCode, msg: impl Into<String>) -> Self {
        Self {
            code,
            msg: msg.into(),
            details: None,
        }
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    #[must_use]
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(WireErrorCode::NotFound, msg)
    }

    #[must_use]
    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new(WireErrorCode::PathInvalid, msg)
    }

    #[must_use]
    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Self::new(WireErrorCode::PathInvalid, msg)
    }

    /// Convert into the wire error envelope payload.
    #[must_use]
    pub fn to_wire(&self) -> WireError {
        WireError::new(self.code, self.msg.clone())
    }
}

impl fmt::Display for VcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.msg)
    }
}

impl std::error::Error for VcsError {}

macro_rules! from_err {
    ($t:ty, |$e:ident| $code:expr) => {
        impl From<$t> for VcsError {
            fn from($e: $t) -> Self {
                let code = $code;
                VcsError::new(code, $e.to_string())
            }
        }
    };
}

from_err!(StoreError, |e| e.wire_error_code());
from_err!(PrincipalError, |e| e.wire_error_code());
from_err!(PathValidationError, |e| e.wire_error_code());
from_err!(MergeError, |e| e.wire_error_code());
from_err!(RevsetError, |e| e.wire_error_code());
from_err!(ObjectError, |_e| WireErrorCode::PathInvalid);
from_err!(CborError, |_e| WireErrorCode::PathInvalid);
from_err!(serde_json::Error, |_e| WireErrorCode::PathInvalid);
from_err!(SearchError, |e| match &e {
    SearchError::NotFound(_) => WireErrorCode::NotFound,
    SearchError::AmbiguousPrefix { .. } => WireErrorCode::AmbiguousPrefix,
    SearchError::BudgetExceeded(_) => WireErrorCode::SizeLimitExceeded,
    SearchError::Store(s) => s.wire_error_code(),
    _ => WireErrorCode::PathInvalid,
});
from_err!(DerivedError, |e| match &e {
    DerivedError::Store(s) => s.wire_error_code(),
    DerivedError::NotFound(_) => WireErrorCode::NotFound,
    DerivedError::AmbiguousPrefix { .. } => WireErrorCode::AmbiguousPrefix,
    DerivedError::LimitExceeded(_) => WireErrorCode::SizeLimitExceeded,
    _ => WireErrorCode::PathInvalid,
});

/// Shorthand result type.
pub type VcsResult<T> = Result<T, VcsError>;

// ─────────────────────────────── config ───────────────────────────────

/// One `trusted_bundle_brains` entry (`"brain_id:ed25519_pubkey_hex"`, §22.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedBrain {
    pub brain_id: String,
    pub pubkey: [u8; 32],
}

/// Shared VCS configuration (subset of `wotd.toml` / `workstation.toml`, §22.1).
#[derive(Debug, Clone)]
pub struct VcsConfig {
    /// This brain's ID (stamped into bundles).
    pub brain_id: String,
    pub max_blob_bytes: u64,
    pub max_tree_entries: usize,
    /// Above the cap, the oldest intermediate revisions that are not the tip or submitted are pruned.
    pub open_change_rev_cap: usize,
    pub derive_fence_timeout_ms: u64,
    pub upload_lease_secs: u64,
    pub hardware_key_for_owner_actions: bool,
    pub hardware_login_fresh_secs: u64,
    pub action_cache_max_bytes: u64,
    /// `users.brain_owner_bool` snapshot (also consulted through [`PrincipalDirectory`]).
    pub brain_owners: Vec<String>,
    pub trusted_bundle_brains: Vec<TrustedBrain>,
    /// Parsed `config/acls.toml` (empty = access lists disabled).
    pub acls: AclConfig,
    pub acl_epoch: u64,
    /// `radar_window_secs` (§22.1).
    pub radar_window_secs: u64,
    /// Optional allowlisted `https://` hosts permitted for remote API `git_import`/`git_export`.
    pub allowed_git_remote_hosts: Vec<String>,
    /// Optional allowlisted absolute local directories permitted for live API `git_import`/`git_export`.
    pub git_mirror_roots: Vec<PathBuf>,
}

impl Default for VcsConfig {
    fn default() -> Self {
        Self {
            brain_id: "brain".to_owned(),
            max_blob_bytes: wot_model::MAX_BLOB_BYTES as u64,
            max_tree_entries: wot_model::MAX_TREE_ENTRIES,
            open_change_rev_cap: 100,
            derive_fence_timeout_ms: 250,
            upload_lease_secs: 600,
            hardware_key_for_owner_actions: false,
            hardware_login_fresh_secs: 900,
            action_cache_max_bytes: 53_687_091_200,
            brain_owners: Vec::new(),
            trusted_bundle_brains: Vec::new(),
            acls: AclConfig::default(),
            acl_epoch: 0,
            radar_window_secs: 3600,
            allowed_git_remote_hosts: Vec::new(),
            git_mirror_roots: Vec::new(),
        }
    }
}

// ─────────────────────────────── clock ───────────────────────────────

/// Wall clock abstraction (ns since the Unix epoch) so tests are deterministic.
pub trait VcsClock: Send + Sync {
    fn now_ns(&self) -> i64;
}

/// Real system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl VcsClock for SystemClock {
    fn now_ns(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
}

/// Manually-advanced clock for tests (each `now_ns` call ticks by 1 ns to keep ordering strict).
#[derive(Debug)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    #[must_use]
    pub fn new(start_ns: i64) -> Self {
        Self(AtomicI64::new(start_ns))
    }

    pub fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs.saturating_mul(1_000_000_000), Ordering::SeqCst);
    }
}

impl VcsClock for ManualClock {
    fn now_ns(&self) -> i64 {
        self.0.fetch_add(1, Ordering::SeqCst)
    }
}

// ─────────────────────────────── audit ───────────────────────────────

/// One audit record (`wot_audit`, fails closed, §15).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct AuditEvent {
    pub kind: String,
    pub repo: Option<String>,
    pub principal: String,
    pub detail: serde_json::Value,
    pub ts_ns: i64,
}

/// Audit sink. Returning an error aborts the operation (fail closed).
pub trait AuditEventSink: Send + Sync {
    fn record(&self, event: &AuditEvent) -> VcsResult<()>;
}

/// Discards events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullAuditSink;

impl AuditEventSink for NullAuditSink {
    fn record(&self, _event: &AuditEvent) -> VcsResult<()> {
        Ok(())
    }
}

/// Keeps events in memory (tests, and the workstation's local log).
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    pub events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditSink {
    #[must_use]
    pub fn kinds(&self) -> Vec<String> {
        self.events
            .lock()
            .map(|v| v.iter().map(|e| e.kind.clone()).collect())
            .unwrap_or_default()
    }
}

impl AuditEventSink for MemoryAuditSink {
    fn record(&self, event: &AuditEvent) -> VcsResult<()> {
        self.events
            .lock()
            .map_err(|_| VcsError::new(WireErrorCode::Enospc, "audit sink poisoned"))?
            .push(event.clone());
        Ok(())
    }
}

// ─────────────────────────────── checks & action cache ───────────────────────────────

/// Outcome of running one ratified check.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CheckOutcome {
    pub name: String,
    pub passed: bool,
    pub exit_code: i32,
    pub action_result_ids: Vec<ObjectId>,
    pub cached: bool,
}

/// Executes ratified checks (`wot_exec_action`, §10, §14.1).
pub trait CheckExecutor: Send + Sync {
    fn run_check(
        &self,
        repo: &str,
        check: &CheckSpec,
        input_root: &ObjectId,
        rev: &ObjectId,
    ) -> VcsResult<CheckOutcome>;
}

/// Lookup into the shared `action_cache` by `(action_id, acl_domain_hash)` (§4.2, §10).
pub trait ActionCacheLookup: Send + Sync {
    fn lookup(&self, action_id: &ObjectId, acl_domain_hash: &[u8; 32])
    -> VcsResult<Option<ObjectId>>;
}

/// `action_cache` partition reader.
pub struct KvActionCache<'a> {
    pub store: &'a dyn StoreBackend,
}

impl ActionCacheLookup for KvActionCache<'_> {
    fn lookup(
        &self,
        action_id: &ObjectId,
        acl_domain_hash: &[u8; 32],
    ) -> VcsResult<Option<ObjectId>> {
        let key = wot_store::fjall_kv::action_cache_key(action_id, acl_domain_hash);
        match self.store.kv_get(KvPartition::ActionCache, &key)? {
            Some(v) => Ok(Some(wot_store::CacheEntry::decode(&v)?.id)),
            None => Ok(None),
        }
    }
}

// ─────────────────────────────── principals ───────────────────────────────

/// `users` record (§20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    pub display_name: String,
    pub email: String,
    pub login_keys: Vec<Vec<u8>>,
    pub brain_owner: bool,
    pub disabled: bool,
}

/// Auth method tag stored in `SessionRecord::auth_method_u8` (CBOR key `9`).
pub const AUTH_METHOD_SSH_ED25519: u8 = 0;
pub const AUTH_METHOD_WEBAUTHN: u8 = 1;

/// Client channel tag stored in `SessionRecord::channel_u8` (CBOR key `10`).
pub const CHANNEL_CLI: u8 = 0;
pub const CHANNEL_WEB: u8 = 1;
pub const CHANNEL_AGENT: u8 = 2;

/// `sessions` record (§20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub principal_kind: PrincipalKind,
    pub user_id: String,
    pub via: Vec<ViaEntry>,
    pub grant: Option<DelegationGrant>,
    pub expires_ns: i64,
    pub revoked: bool,
    pub login_key_fp: [u8; 32],
    pub login_ns: i64,
    pub hw_flags: u8,
    pub auth_method_u8: u8,
    pub channel_u8: u8,
}

/// Canonical WebAuthn key fingerprint: `SHA256("webauthn:" || cred_id || cose_pubkey_cbor)`.
#[must_use]
pub fn webauthn_key_fingerprint(cred_id: &[u8], cose_pubkey_cbor: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"webauthn:");
    h.update(cred_id);
    h.update(cose_pubkey_cbor);
    h.finalize().into()
}

/// Canonical `KvPartition::WebauthnCreds` key: `user_len_u16_be | user_id | key_fp(32)`.
#[must_use]
pub fn webauthn_cred_key(user_id: &str, key_fp: &[u8; 32]) -> Vec<u8> {
    let ub = user_id.as_bytes();
    let ulen = u16::try_from(ub.len()).expect("user_id len fits in u16");
    let mut out = Vec::with_capacity(2 + ub.len() + 32);
    out.extend_from_slice(&ulen.to_be_bytes());
    out.extend_from_slice(ub);
    out.extend_from_slice(key_fp);
    out
}

/// `machines` record (§20.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachineRecord {
    pub device_pubkey: [u8; 32],
    pub capabilities: Vec<String>,
    pub paired_by_user_id: String,
    pub paired_ns: i64,
    pub revoked: bool,
}

impl MachineRecord {
    #[must_use]
    pub fn can_sign_results(&self) -> bool {
        !self.revoked && self.capabilities.iter().any(|c| c == "sign_results")
    }
}

/// `repos` record (§20.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepoRecord {
    pub remote_url: Option<String>,
    pub push_policy: u8,
    pub last_green_main: u64,
    pub last_full_ns: i64,
    pub acl_epoch: u64,
}

/// Directory of users, sessions, machines and repositories (§9.1), backed by the brain's KV partitions ([`KvPrincipalDirectory`]).
pub trait PrincipalDirectory {
    fn user(&self, user_id: &str) -> VcsResult<Option<UserRecord>>;
    fn session(&self, token_sha256: &[u8; 32]) -> VcsResult<Option<SessionRecord>>;
    fn machine(&self, machine_id: &str) -> VcsResult<Option<MachineRecord>>;
    fn machine_by_pubkey(&self, pubkey: &[u8; 32]) -> VcsResult<Option<(String, MachineRecord)>>;
    fn repo(&self, repo_id: &str) -> VcsResult<Option<RepoRecord>>;
    fn webauthn_cred(&self, _user_id: &str, _key_fp: &[u8; 32]) -> VcsResult<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Build an active [`SessionContext`] from a bearer token (checks revocation, expiry, disabled
    /// users and replaced login keys — §9.1, §22.2 item 5).
    fn resolve_token(&self, token: &str, now_ns: i64) -> VcsResult<SessionContext> {
        let hash = token_sha256(token);
        let rec = self
            .session(&hash)?
            .ok_or_else(|| VcsError::new(WireErrorCode::Unauthenticated, "unknown session token"))?;
        self.session_context(&rec, now_ns)
    }

    /// Turn a stored session into a [`SessionContext`] (checks everything `resolve_token` does).
    fn session_context(&self, rec: &SessionRecord, now_ns: i64) -> VcsResult<SessionContext> {
        if rec.revoked || now_ns >= rec.expires_ns {
            return Err(VcsError::new(
                WireErrorCode::Unauthenticated,
                "session is revoked or expired; run `wot auth login`",
            ));
        }
        if rec.user_id == wot_model::RESERVED_BRAIN_USER_ID {
            return Err(VcsError::new(
                WireErrorCode::Unauthenticated,
                "reserved brain principal cannot authenticate via external session",
            ));
        }
        let user = self.user(&rec.user_id)?.ok_or_else(|| {
            VcsError::new(WireErrorCode::Unauthenticated, "session user does not exist")
        })?;
        if user.disabled {
            return Err(VcsError::new(WireErrorCode::Unauthenticated, "user is disabled"));
        }
        match rec.auth_method_u8 {
            AUTH_METHOD_SSH_ED25519 => {
                if rec.login_key_fp != [0u8; 32]
                    && !user
                        .login_keys
                        .iter()
                        .any(|k| login_key_fingerprint(k) == rec.login_key_fp)
                {
                    return Err(VcsError::new(
                        WireErrorCode::Unauthenticated,
                        "the login key of this session was replaced; sign in again",
                    ));
                }
            }
            AUTH_METHOD_WEBAUTHN => {
                let cred_raw = self
                    .webauthn_cred(&rec.user_id, &rec.login_key_fp)?
                    .ok_or_else(|| {
                        VcsError::new(
                            WireErrorCode::Unauthenticated,
                            "webauthn credential not found or revoked; sign in again",
                        )
                    })?;
                let val = CborValue::decode(&cred_raw)?;
                let mut r = reader(&val)?;
                let cred_id = bytes(req(&mut r, 0)?)?;
                let cose_pubkey = bytes(req(&mut r, 1)?)?;
                let revoked = boolean(req(&mut r, 4)?)?;
                if revoked || webauthn_key_fingerprint(&cred_id, &cose_pubkey) != rec.login_key_fp {
                    return Err(VcsError::new(
                        WireErrorCode::Unauthenticated,
                        "webauthn credential is revoked or invalid; sign in again",
                    ));
                }
            }
            _ => {
                return Err(VcsError::new(
                    WireErrorCode::Unauthenticated,
                    "unsupported session authentication method",
                ));
            }
        }
        let grant = rec
            .grant
            .clone()
            .unwrap_or_else(DelegationGrant::full_user_grant);
        let mut grant = grant;
        if rec.principal_kind != PrincipalKind::User {
            grant.allow_owners_approval = false;
        }
        Ok(SessionContext {
            principal_kind: rec.principal_kind,
            user_id: rec.user_id.clone(),
            user_name: user.display_name,
            user_email: user.email,
            via: rec.via.clone(),
            grant,
            expires_ns: rec.expires_ns,
            revoked: false,
            login_key_fp: rec.login_key_fp,
            login_ns: rec.login_ns,
            hw_flags: rec.hw_flags,
        })
    }
}

/// `sha256(token)` (the `sessions` key, §20.1).
#[must_use]
pub fn token_sha256(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Login key fingerprint stored in `sessions.login_key_fp` (`sha256(login_key bytes)`).
#[must_use]
pub fn login_key_fingerprint(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

fn via_to_cbor(via: &[ViaEntry]) -> CborValue {
    CborValue::Array(
        via.iter()
            .map(|v| {
                let mut m = IntKeyMap::new();
                m.insert(0, CborValue::uint(u64::from(v.kind.to_u8())));
                m.insert(1, CborValue::text(v.id.as_str()));
                m.into_value()
            })
            .collect(),
    )
}

fn via_from_cbor(v: &CborValue) -> VcsResult<Vec<ViaEntry>> {
    let CborValue::Array(items) = v else {
        return Err(corrupt("via must be an array"));
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let mut r = reader(item)?;
        let kind = PrincipalKind::from_u8(req(&mut r, 0)?.as_u8()?)?;
        let id = text(req(&mut r, 1)?)?;
        finish(r)?;
        out.push(ViaEntry { kind, id });
    }
    Ok(out)
}

pub(crate) fn corrupt(msg: impl Into<String>) -> VcsError {
    VcsError::new(WireErrorCode::PathInvalid, format!("corrupt record: {}", msg.into()))
}

pub(crate) fn reader(v: &CborValue) -> VcsResult<IntMapReader<'_>> {
    IntMapReader::from_value(v).map_err(corrupt)
}

pub(crate) fn finish(r: IntMapReader<'_>) -> VcsResult<()> {
    r.finish().map_err(corrupt)
}

pub(crate) fn req<'a>(r: &mut IntMapReader<'a>, k: u64) -> VcsResult<&'a CborValue> {
    r.take_req(k).map_err(corrupt)
}

pub(crate) fn text(v: &CborValue) -> VcsResult<String> {
    match v {
        CborValue::Text(s) => Ok(s.clone()),
        _ => Err(corrupt("expected text")),
    }
}

pub(crate) fn bytes(v: &CborValue) -> VcsResult<Vec<u8>> {
    match v {
        CborValue::Bytes(b) => Ok(b.clone()),
        _ => Err(corrupt("expected bytes")),
    }
}

pub(crate) fn boolean(v: &CborValue) -> VcsResult<bool> {
    match v {
        CborValue::Bool(b) => Ok(*b),
        _ => Err(corrupt("expected bool")),
    }
}

pub(crate) fn oid(v: &CborValue) -> VcsResult<ObjectId> {
    ObjectId::from_slice(&bytes(v)?).map_err(|e| corrupt(e.to_string()))
}

fn arr32(v: &CborValue) -> VcsResult<[u8; 32]> {
    bytes(v)?
        .try_into()
        .map_err(|_| corrupt("expected 32 bytes"))
}

fn text_array(v: &CborValue) -> VcsResult<Vec<String>> {
    match v {
        CborValue::Array(a) => a.iter().map(text).collect(),
        _ => Err(corrupt("expected array")),
    }
}

fn texts_cbor<'a>(it: impl IntoIterator<Item = &'a String>) -> CborValue {
    CborValue::Array(it.into_iter().map(|s| CborValue::text(s.as_str())).collect())
}

/// Encode a [`DelegationGrant`] as deterministic CBOR (`grant_cbor`):
/// `{0?: repos [tstr] (absent = all), 1: ro [tstr], 2: rw [tstr], 3: deny [tstr], 4?: cli_allow [tstr], 5: allow_owners_approval}`.
pub fn encode_grant_cbor(g: &DelegationGrant) -> VcsResult<Vec<u8>> {
    let mut m = IntKeyMap::new();
    if let RepoScope::Allow(set) = &g.repos {
        m.insert(0, texts_cbor(set));
    }
    m.insert(1, texts_cbor(&g.ro_prefixes));
    m.insert(2, texts_cbor(&g.rw_prefixes));
    m.insert(3, texts_cbor(&g.deny_prefixes));
    if let Some(cli) = &g.cli_allow {
        m.insert(4, texts_cbor(cli));
    }
    m.insert(5, CborValue::Bool(g.allow_owners_approval));
    Ok(m.encode()?)
}

/// Decode `grant_cbor` (inverse of [`encode_grant_cbor`]).
pub fn decode_grant_cbor(b: &[u8]) -> VcsResult<DelegationGrant> {
    let v = CborValue::decode(b)?;
    let mut r = reader(&v)?;
    let repos = match r.take_opt(0) {
        Some(x) => RepoScope::Allow(text_array(x)?.into_iter().collect()),
        None => RepoScope::All,
    };
    let ro_prefixes: BTreeSet<String> = text_array(req(&mut r, 1)?)?.into_iter().collect();
    let rw_prefixes: BTreeSet<String> = text_array(req(&mut r, 2)?)?.into_iter().collect();
    let deny_prefixes: BTreeSet<String> = text_array(req(&mut r, 3)?)?.into_iter().collect();
    let cli_allow = r
        .take_opt(4)
        .map(|x| text_array(x).map(|v| v.into_iter().collect()))
        .transpose()?;
    let allow_owners_approval = boolean(req(&mut r, 5)?)?;
    finish(r)?;
    Ok(DelegationGrant {
        repos,
        ro_prefixes,
        rw_prefixes,
        deny_prefixes,
        cli_allow,
        allow_owners_approval,
    })
}

impl UserRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(self.display_name.as_str()));
        m.insert(1, CborValue::text(self.email.as_str()));
        m.insert(
            2,
            CborValue::Array(self.login_keys.iter().map(|k| CborValue::bytes(k.clone())).collect()),
        );
        m.insert(3, CborValue::Bool(self.brain_owner));
        m.insert(4, CborValue::Bool(self.disabled));
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let keys = match req(&mut r, 2)? {
            CborValue::Array(a) => a.iter().map(bytes).collect::<VcsResult<Vec<_>>>()?,
            _ => return Err(corrupt("login_keys")),
        };
        let out = Self {
            display_name: text(req(&mut r, 0)?)?,
            email: text(req(&mut r, 1)?)?,
            login_keys: keys,
            brain_owner: boolean(req(&mut r, 3)?)?,
            disabled: boolean(req(&mut r, 4)?)?,
        };
        finish(r)?;
        Ok(out)
    }
}

impl SessionRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(u64::from(self.principal_kind.to_u8())));
        m.insert(1, CborValue::text(self.user_id.as_str()));
        if !self.via.is_empty() {
            m.insert(2, via_to_cbor(&self.via));
        }
        if let Some(g) = &self.grant {
            m.insert(3, CborValue::bytes(encode_grant_cbor(g)?));
        }
        m.insert(4, CborValue::sint(self.expires_ns));
        m.insert(5, CborValue::Bool(self.revoked));
        m.insert(6, CborValue::bytes(self.login_key_fp.to_vec()));
        m.insert(7, CborValue::sint(self.login_ns));
        m.insert(8, CborValue::uint(u64::from(self.hw_flags)));
        if self.auth_method_u8 != 0 {
            m.insert(9, CborValue::uint(u64::from(self.auth_method_u8)));
        }
        if self.channel_u8 != 0 {
            m.insert(10, CborValue::uint(u64::from(self.channel_u8)));
        }
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let out = Self {
            principal_kind: PrincipalKind::from_u8(req(&mut r, 0)?.as_u8()?)?,
            user_id: text(req(&mut r, 1)?)?,
            via: r.take_opt(2).map(via_from_cbor).transpose()?.unwrap_or_default(),
            grant: r
                .take_opt(3)
                .map(|g| bytes(g).and_then(|b| decode_grant_cbor(&b)))
                .transpose()?,
            expires_ns: req(&mut r, 4)?.as_i64()?,
            revoked: boolean(req(&mut r, 5)?)?,
            login_key_fp: arr32(req(&mut r, 6)?)?,
            login_ns: req(&mut r, 7)?.as_i64()?,
            hw_flags: req(&mut r, 8)?.as_u8()?,
            auth_method_u8: r
                .take_opt(9)
                .map(|v| v.as_u8().map_err(VcsError::from))
                .transpose()?
                .unwrap_or(AUTH_METHOD_SSH_ED25519),
            channel_u8: r
                .take_opt(10)
                .map(|v| v.as_u8().map_err(VcsError::from))
                .transpose()?
                .unwrap_or(CHANNEL_CLI),
        };
        finish(r)?;
        Ok(out)
    }

    /// Record for a session context (used when `wotd` hands the engine a pre-authenticated context).
    #[must_use]
    pub fn from_context(ctx: &SessionContext) -> Self {
        Self {
            principal_kind: ctx.principal_kind,
            user_id: ctx.user_id.clone(),
            via: ctx.via.clone(),
            grant: Some(ctx.grant.clone()),
            expires_ns: ctx.expires_ns,
            revoked: ctx.revoked,
            login_key_fp: ctx.login_key_fp,
            login_ns: ctx.login_ns,
            hw_flags: ctx.hw_flags,
            auth_method_u8: AUTH_METHOD_SSH_ED25519,
            channel_u8: if ctx.principal_kind == PrincipalKind::AgentSession || !ctx.via.is_empty() {
                CHANNEL_AGENT
            } else {
                CHANNEL_CLI
            },
        }
    }
}

impl MachineRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.device_pubkey.to_vec()));
        m.insert(1, texts_cbor(&self.capabilities));
        m.insert(2, CborValue::text(self.paired_by_user_id.as_str()));
        m.insert(3, CborValue::sint(self.paired_ns));
        m.insert(4, CborValue::Bool(self.revoked));
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let out = Self {
            device_pubkey: arr32(req(&mut r, 0)?)?,
            capabilities: text_array(req(&mut r, 1)?)?,
            paired_by_user_id: text(req(&mut r, 2)?)?,
            paired_ns: req(&mut r, 3)?.as_i64()?,
            revoked: boolean(req(&mut r, 4)?)?,
        };
        finish(r)?;
        Ok(out)
    }
}

impl RepoRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        if let Some(u) = &self.remote_url {
            m.insert(0, CborValue::text(u.as_str()));
        }
        m.insert(1, CborValue::uint(u64::from(self.push_policy)));
        m.insert(2, CborValue::uint(self.last_green_main));
        m.insert(3, CborValue::sint(self.last_full_ns));
        m.insert(4, CborValue::uint(self.acl_epoch));
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let out = Self {
            remote_url: r.take_opt(0).map(text).transpose()?,
            push_policy: req(&mut r, 1)?.as_u8()?,
            last_green_main: req(&mut r, 2)?.as_u64()?,
            last_full_ns: req(&mut r, 3)?.as_i64()?,
            acl_epoch: req(&mut r, 4)?.as_u64()?,
        };
        finish(r)?;
        Ok(out)
    }
}

/// [`PrincipalDirectory`] backed by the `users`, `sessions`, `machines` and `repos` partitions.
pub struct KvPrincipalDirectory<'a> {
    pub store: &'a dyn StoreBackend,
}

impl<'a> KvPrincipalDirectory<'a> {
    #[must_use]
    pub fn new(store: &'a dyn StoreBackend) -> Self {
        Self { store }
    }

    pub fn put_user(&self, user_id: &str, rec: &UserRecord) -> VcsResult<()> {
        Ok(self
            .store
            .kv_put(KvPartition::Users, user_id.as_bytes(), &rec.encode()?)?)
    }

    /// Store a session under `sha256(token)`.
    pub fn put_session(&self, token: &str, rec: &SessionRecord) -> VcsResult<()> {
        Ok(self
            .store
            .kv_put(KvPartition::Sessions, &token_sha256(token), &rec.encode()?)?)
    }

    pub fn put_machine(&self, machine_id: &str, rec: &MachineRecord) -> VcsResult<()> {
        Ok(self
            .store
            .kv_put(KvPartition::Machines, machine_id.as_bytes(), &rec.encode()?)?)
    }

    pub fn put_repo(&self, repo_id: &str, rec: &RepoRecord) -> VcsResult<()> {
        Ok(self
            .store
            .kv_put(KvPartition::Repos, repo_id.as_bytes(), &rec.encode()?)?)
    }

    /// Revoke a session by token.
    pub fn revoke_session(&self, token: &str) -> VcsResult<()> {
        let key = token_sha256(token);
        if let Some(mut rec) = self.session(&key)? {
            rec.revoked = true;
            self.store
                .kv_put(KvPartition::Sessions, &key, &rec.encode()?)?;
        }
        Ok(())
    }

    /// All brain owners listed in `users`.
    pub fn brain_owners(&self) -> VcsResult<Vec<String>> {
        let mut out = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::Users, &[])? {
            if UserRecord::decode(&v)?.brain_owner {
                out.push(String::from_utf8_lossy(&k).into_owned());
            }
        }
        Ok(out)
    }
}

impl PrincipalDirectory for KvPrincipalDirectory<'_> {
    fn user(&self, user_id: &str) -> VcsResult<Option<UserRecord>> {
        self.store
            .kv_get(KvPartition::Users, user_id.as_bytes())?
            .map(|b| UserRecord::decode(&b))
            .transpose()
    }

    fn session(&self, token_sha256: &[u8; 32]) -> VcsResult<Option<SessionRecord>> {
        self.store
            .kv_get(KvPartition::Sessions, token_sha256)?
            .map(|b| SessionRecord::decode(&b))
            .transpose()
    }

    fn machine(&self, machine_id: &str) -> VcsResult<Option<MachineRecord>> {
        self.store
            .kv_get(KvPartition::Machines, machine_id.as_bytes())?
            .map(|b| MachineRecord::decode(&b))
            .transpose()
    }

    fn machine_by_pubkey(&self, pubkey: &[u8; 32]) -> VcsResult<Option<(String, MachineRecord)>> {
        for (k, v) in self.store.kv_prefix_scan(KvPartition::Machines, &[])? {
            let rec = MachineRecord::decode(&v)?;
            if &rec.device_pubkey == pubkey {
                return Ok(Some((String::from_utf8_lossy(&k).into_owned(), rec)));
            }
        }
        Ok(None)
    }

    fn repo(&self, repo_id: &str) -> VcsResult<Option<RepoRecord>> {
        self.store
            .kv_get(KvPartition::Repos, repo_id.as_bytes())?
            .map(|b| RepoRecord::decode(&b))
            .transpose()
    }

    fn webauthn_cred(&self, user_id: &str, key_fp: &[u8; 32]) -> VcsResult<Option<Vec<u8>>> {
        Ok(self
            .store
            .kv_get(KvPartition::WebauthnCreds, &webauthn_cred_key(user_id, key_fp))?)
    }
}

// ─────────────────────────────── keys & shards ───────────────────────────────

/// Canonical ref name of a change: `change/<uuid-hyphenated>`.
#[must_use]
pub fn change_ref_name(cid: &ChangeId) -> String {
    format!("change/{}", cid.as_uuid().hyphenated())
}

/// Shard of `main`, `main_seq` and `land_intent` rows of `repo`.
#[must_use]
pub fn main_shard(repo: &str) -> u8 {
    wot_store::repo_main_seq_shard(repo)
}

/// `change_meta` key (`shard_for_ref(repo, "change/<uuid>")`).
#[must_use]
pub fn change_meta_kv_key(repo: &str, cid: &ChangeId) -> Vec<u8> {
    change_meta_key(shard_for_ref(repo, &change_ref_name(cid)), repo, cid.as_bytes())
}

/// `main_seq` key in the repo's `main` shard.
#[must_use]
pub fn main_seq_kv_key(repo: &str, seq: u64) -> Vec<u8> {
    wot_store::repo_main_seq_key(repo, seq)
}

/// `land_intent` key in the repo's `main` shard.
#[must_use]
pub fn land_intent_kv_key(repo: &str, batch_id: u64) -> Vec<u8> {
    wot_store::fjall_kv::land_intent_key(main_shard(repo), repo, batch_id)
}

/// Read one `main_seq` row.
pub fn main_entry(store: &dyn StoreBackend, repo: &str, seq: u64) -> VcsResult<Option<MainSeqEntry>> {
    Ok(wot_store::lookup_main_seq_entry(store, repo, seq)?)
}

/// All `main_seq` rows of `repo` with `seq > since`, ascending.
pub fn main_entries_since(
    store: &dyn StoreBackend,
    repo: &str,
    since: u64,
) -> VcsResult<Vec<(u64, MainSeqEntry)>> {
    let prefix = wot_store::main_seq_prefix(main_shard(repo), repo);
    let mut out = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::MainSeq, &prefix)? {
        if k.len() != prefix.len() + 8 {
            continue;
        }
        let seq = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8 bytes"));
        if seq > since {
            out.push((seq, MainSeqEntry::decode(&v)?));
        }
    }
    Ok(out)
}

/// `main@tip`: the highest `main_seq` row (`None` for an empty repository).
pub fn main_tip(store: &dyn StoreBackend, repo: &str) -> VcsResult<Option<(u64, MainSeqEntry)>> {
    Ok(main_entries_since(store, repo, 0)?.pop())
}

// ─────────────────────────────── change_meta ───────────────────────────────

/// One approval (`change_meta.approvals[]`, §20.1).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Approval {
    pub rev: ObjectId,
    pub by_principal: String,
    pub verdict: Verdict,
    pub ts_ns: i64,
    pub hw_key: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub approved_dirs: Vec<String>,
}

/// `change_meta.imported_from` (§9.1 bundles).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImportedFrom {
    pub source_brain_id: String,
    pub importer_user_id: String,
    pub verified: bool,
}

/// Full `change_meta` record (§20.1; superset of `wot_revset::ChangeMetaRecord`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeMeta {
    pub revisions: Vec<ObjectId>,
    pub description: String,
    pub owner_user_id: String,
    pub owner_via: Vec<ViaEntry>,
    pub approvals: Vec<Approval>,
    pub split_parent: Option<ChangeId>,
    pub status: ChangeStatus,
    pub imported_from: Option<ImportedFrom>,
}

impl ChangeMeta {
    #[must_use]
    pub fn tip(&self) -> Option<ObjectId> {
        self.revisions.last().copied()
    }

    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(
            0,
            CborValue::Array(
                self.revisions
                    .iter()
                    .map(|r| CborValue::bytes(r.as_bytes().to_vec()))
                    .collect(),
            ),
        );
        m.insert(1, CborValue::text(self.description.as_str()));
        let mut owner = IntKeyMap::new();
        owner.insert(0, CborValue::text(self.owner_user_id.as_str()));
        if !self.owner_via.is_empty() {
            owner.insert(1, via_to_cbor(&self.owner_via));
        }
        m.insert(2, owner.into_value());
        m.insert(
            3,
            CborValue::Array(
                self.approvals
                    .iter()
                    .map(|a| {
                        let mut am = IntKeyMap::new();
                        am.insert(0, CborValue::bytes(a.rev.as_bytes().to_vec()));
                        am.insert(1, CborValue::text(a.by_principal.as_str()));
                        am.insert(2, CborValue::uint(u64::from(a.verdict.to_u8())));
                        am.insert(3, CborValue::sint(a.ts_ns));
                        am.insert(4, CborValue::Bool(a.hw_key));
                        if !a.approved_dirs.is_empty() {
                            am.insert(5, texts_cbor(&a.approved_dirs));
                        }
                        am.into_value()
                    })
                    .collect(),
            ),
        );
        if let Some(sp) = &self.split_parent {
            m.insert(4, CborValue::bytes(sp.as_bytes().to_vec()));
        }
        m.insert(5, CborValue::uint(u64::from(self.status.to_u8())));
        if let Some(imp) = &self.imported_from {
            let mut im = IntKeyMap::new();
            im.insert(0, CborValue::text(imp.source_brain_id.as_str()));
            im.insert(1, CborValue::text(imp.importer_user_id.as_str()));
            im.insert(2, CborValue::Bool(imp.verified));
            m.insert(6, im.into_value());
        }
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let revisions = match req(&mut r, 0)? {
            CborValue::Array(a) => a.iter().map(oid).collect::<VcsResult<Vec<_>>>()?,
            _ => return Err(corrupt("revisions")),
        };
        let description = text(req(&mut r, 1)?)?;
        let ov = req(&mut r, 2)?;
        let mut or = reader(ov)?;
        let owner_user_id = text(req(&mut or, 0)?)?;
        let owner_via = or.take_opt(1).map(via_from_cbor).transpose()?.unwrap_or_default();
        finish(or)?;
        let approvals = match r.take_opt(3) {
            Some(CborValue::Array(a)) => a
                .iter()
                .map(|x| {
                    let mut ar = reader(x)?;
                    let app = Approval {
                        rev: oid(req(&mut ar, 0)?)?,
                        by_principal: text(req(&mut ar, 1)?)?,
                        verdict: Verdict::from_u8(req(&mut ar, 2)?.as_u8()?)?,
                        ts_ns: req(&mut ar, 3)?.as_i64()?,
                        hw_key: boolean(req(&mut ar, 4)?)?,
                        approved_dirs: ar.take_opt(5).map(text_array).transpose()?.unwrap_or_default(),
                    };
                    finish(ar)?;
                    Ok(app)
                })
                .collect::<VcsResult<Vec<_>>>()?,
            Some(_) => return Err(corrupt("approvals")),
            None => Vec::new(),
        };
        let split_parent = r
            .take_opt(4)
            .map(|x| {
                bytes(x).and_then(|b| ChangeId::from_slice(&b).map_err(|e| corrupt(e.to_string())))
            })
            .transpose()?;
        let status = ChangeStatus::from_u8(req(&mut r, 5)?.as_u8()?)?;
        let imported_from = r
            .take_opt(6)
            .map(|x| {
                let mut ir = reader(x)?;
                let imp = ImportedFrom {
                    source_brain_id: text(req(&mut ir, 0)?)?,
                    importer_user_id: text(req(&mut ir, 1)?)?,
                    verified: boolean(req(&mut ir, 2)?)?,
                };
                finish(ir)?;
                Ok::<_, VcsError>(imp)
            })
            .transpose()?;
        finish(r)?;
        Ok(Self {
            revisions,
            description,
            owner_user_id,
            owner_via,
            approvals,
            split_parent,
            status,
            imported_from,
        })
    }
}

/// Read a change's `change_meta`.
pub fn read_change_meta(
    store: &dyn StoreBackend,
    repo: &str,
    cid: &ChangeId,
) -> VcsResult<Option<ChangeMeta>> {
    store
        .kv_get(KvPartition::ChangeMeta, &change_meta_kv_key(repo, cid))?
        .map(|b| ChangeMeta::decode(&b))
        .transpose()
}

/// Stage `change_meta` plus the `change_ids` forward/reverse rows (§20.1) into `batch`.
pub fn stage_change_meta(
    batch: &mut WriteBatch,
    repo: &str,
    cid: &ChangeId,
    meta: &ChangeMeta,
) -> VcsResult<()> {
    batch.put(KvPartition::ChangeMeta, change_meta_kv_key(repo, cid), meta.encode()?);
    let disp = cid.display_bytes();
    batch.put(
        KvPartition::ChangeIds,
        change_ids_fwd_key(repo, &disp),
        cid.as_bytes().to_vec(),
    );
    batch.put(
        KvPartition::ChangeIds,
        change_ids_rev_key(&disp),
        repo.as_bytes().to_vec(),
    );
    Ok(())
}

/// All `(change_id, change_meta)` rows of `repo` across shards.
pub fn scan_change_metas(store: &dyn StoreBackend, repo: &str) -> VcsResult<Vec<(ChangeId, ChangeMeta)>> {
    let mut out = Vec::new();
    for shard in 0..wot_store::SHARD_COUNT as u8 {
        let prefix = change_meta_key(shard, repo, &[0u8; 16]);
        let prefix = &prefix[..prefix.len() - 16];
        for (k, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, prefix)? {
            if k.len() != prefix.len() + 16 {
                continue;
            }
            let cid = ChangeId::from_slice(&k[prefix.len()..]).map_err(|e| corrupt(e.to_string()))?;
            out.push((cid, ChangeMeta::decode(&v)?));
        }
    }
    Ok(out)
}

// ─────────────────────────────── ref logs ───────────────────────────────

/// `ref_heads` value (§20.1): `{0: head_rev, 1: seq, 2: log_tip_sha256}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefHead {
    pub head: ObjectId,
    pub seq: u64,
    pub log_tip: Sha256Id,
}

impl RefHead {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.head.as_bytes().to_vec()));
        m.insert(1, CborValue::uint(self.seq));
        m.insert(2, CborValue::bytes(self.log_tip.as_bytes().to_vec()));
        Ok(m.encode()?)
    }

    pub fn decode(b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let out = Self {
            head: oid(req(&mut r, 0)?)?,
            seq: req(&mut r, 1)?.as_u64()?,
            log_tip: Sha256Id::from_bytes(arr32(req(&mut r, 2)?)?),
        };
        finish(r)?;
        Ok(out)
    }
}

/// One `ref_logs` row (§20.1) with its `seq`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RefLogRow {
    pub repo: String,
    pub ref_name: String,
    pub seq: u64,
    pub prev_sha256: Sha256Id,
    pub who: String,
    pub when_ns: i64,
    pub reason: String,
    pub old_rev: ObjectId,
    pub new_rev: ObjectId,
    pub entry_sha256: Sha256Id,
}

impl RefLogRow {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.prev_sha256.as_bytes().to_vec()));
        m.insert(1, CborValue::text(self.who.as_str()));
        m.insert(2, CborValue::sint(self.when_ns));
        m.insert(3, CborValue::text(self.reason.as_str()));
        m.insert(4, CborValue::bytes(self.old_rev.as_bytes().to_vec()));
        m.insert(5, CborValue::bytes(self.new_rev.as_bytes().to_vec()));
        m.insert(6, CborValue::bytes(self.entry_sha256.as_bytes().to_vec()));
        Ok(m.encode()?)
    }

    pub fn decode(repo: &str, ref_name: &str, seq: u64, b: &[u8]) -> VcsResult<Self> {
        let v = CborValue::decode(b)?;
        let mut r = reader(&v)?;
        let out = Self {
            repo: repo.to_owned(),
            ref_name: ref_name.to_owned(),
            seq,
            prev_sha256: Sha256Id::from_bytes(arr32(req(&mut r, 0)?)?),
            who: text(req(&mut r, 1)?)?,
            when_ns: req(&mut r, 2)?.as_i64()?,
            reason: text(req(&mut r, 3)?)?,
            old_rev: oid(req(&mut r, 4)?)?,
            new_rev: oid(req(&mut r, 5)?)?,
            entry_sha256: Sha256Id::from_bytes(arr32(req(&mut r, 6)?)?),
        };
        finish(r)?;
        Ok(out)
    }

    /// Recompute `entry_sha256` (genesis rows use the genesis formula).
    pub fn recompute_sha(&self) -> VcsResult<Sha256Id> {
        if self.seq == 0 {
            return Ok(ref_genesis_sha256(&self.repo, &self.ref_name));
        }
        Ok(ref_log_entry_sha256(
            self.seq,
            &self.prev_sha256,
            &self.who,
            self.when_ns,
            &self.reason,
            self.old_rev.as_bytes(),
            self.new_rev.as_bytes(),
        )?)
    }
}

/// Read a ref head.
pub fn read_ref_head(store: &dyn StoreBackend, repo: &str, ref_name: &str) -> VcsResult<Option<RefHead>> {
    store
        .kv_get(
            KvPartition::RefHeads,
            &ref_heads_key(shard_for_ref(repo, ref_name), repo, ref_name),
        )?
        .map(|b| RefHead::decode(&b))
        .transpose()
}

/// Read a ref's full log, ascending from genesis.
pub fn read_ref_log(store: &dyn StoreBackend, repo: &str, ref_name: &str) -> VcsResult<Vec<RefLogRow>> {
    let shard = shard_for_ref(repo, ref_name);
    let prefix = ref_logs_key(shard, repo, ref_name, 0);
    let prefix = &prefix[..prefix.len() - 8];
    let mut out = Vec::new();
    for (k, v) in store.kv_prefix_scan(KvPartition::RefLogs, prefix)? {
        if k.len() != prefix.len() + 8 {
            continue;
        }
        let seq = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8"));
        out.push(RefLogRow::decode(repo, ref_name, seq, &v)?);
    }
    Ok(out)
}

/// Verify a ref log chain (genesis + every `prev_sha256 -> entry_sha256` link + head tip).
pub fn verify_ref_chain(store: &dyn StoreBackend, repo: &str, ref_name: &str) -> VcsResult<bool> {
    let rows = read_ref_log(store, repo, ref_name)?;
    let mut prev = Sha256Id::ZERO;
    for (i, row) in rows.iter().enumerate() {
        if row.seq != i as u64 || row.prev_sha256 != prev || row.recompute_sha()? != row.entry_sha256 {
            return Ok(false);
        }
        prev = row.entry_sha256;
    }
    match read_ref_head(store, repo, ref_name)? {
        Some(h) => Ok(rows.last().is_some_and(|l| l.entry_sha256 == h.log_tip && l.seq == h.seq)),
        None => Ok(rows.is_empty()),
    }
}

/// One compare-and-swap request on a ref (`cas_batch_ref_commit.updates[]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefCas {
    pub repo: String,
    pub ref_name: String,
    /// Expected current `seq` (`0` when the ref does not exist yet).
    pub expected_seq: u64,
    /// Expected current head (`None` / zero accepted at genesis).
    pub expected_head: Option<ObjectId>,
    pub new_rev: ObjectId,
    pub who: String,
    pub when_ns: i64,
    pub reason: String,
}

/// Accumulates ref compare-and-swaps (and any other KV rows) into one atomic batch.
/// Rust chains `prev_sha256 -> entry_sha256` itself (§19.1); genesis `seq = 0` is written on first use.
pub struct RefTxn<'s> {
    store: &'s dyn StoreBackend,
    pub batch: WriteBatch,
    pending: HashMap<(String, String), RefHead>,
    pub rows: Vec<RefLogRow>,
}

impl<'s> RefTxn<'s> {
    #[must_use]
    pub fn new(store: &'s dyn StoreBackend) -> Self {
        Self {
            store,
            batch: WriteBatch::new(),
            pending: HashMap::new(),
            rows: Vec::new(),
        }
    }

    /// Current head as seen by this transaction (pending writes included).
    pub fn head(&self, repo: &str, ref_name: &str) -> VcsResult<Option<RefHead>> {
        if let Some(h) = self.pending.get(&(repo.to_owned(), ref_name.to_owned())) {
            return Ok(Some(*h));
        }
        read_ref_head(self.store, repo, ref_name)
    }

    /// Stage one CAS. Fails with `cas_mismatch` if `expected_seq` / `expected_head` disagree.
    pub fn cas(&mut self, u: &RefCas) -> VcsResult<RefLogRow> {
        let shard = shard_for_ref(&u.repo, &u.ref_name);
        let cur = self.head(&u.repo, &u.ref_name)?;
        let (prev_sha, old_rev, next_seq) = match cur {
            None => {
                if u.expected_seq != 0 || u.expected_head.is_some_and(|h| h != ObjectId::ZERO) {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!(
                            "ref {}:{} does not exist yet (expected seq 0, got {})",
                            u.repo, u.ref_name, u.expected_seq
                        ),
                    ));
                }
                // Genesis row (seq = 0).
                let genesis = RefLogRow {
                    repo: u.repo.clone(),
                    ref_name: u.ref_name.clone(),
                    seq: 0,
                    prev_sha256: Sha256Id::ZERO,
                    who: u.who.clone(),
                    when_ns: u.when_ns,
                    reason: "genesis".to_owned(),
                    old_rev: ObjectId::ZERO,
                    new_rev: ObjectId::ZERO,
                    entry_sha256: ref_genesis_sha256(&u.repo, &u.ref_name),
                };
                self.batch.put(
                    KvPartition::RefLogs,
                    ref_logs_key(shard, &u.repo, &u.ref_name, 0),
                    genesis.encode()?,
                );
                let sha = genesis.entry_sha256;
                self.rows.push(genesis);
                (sha, ObjectId::ZERO, 1)
            }
            Some(h) => {
                if h.seq != u.expected_seq {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!(
                            "ref {}:{} moved: expected seq {}, current {}",
                            u.repo, u.ref_name, u.expected_seq, h.seq
                        ),
                    )
                    .with_details(serde_json::json!({"current_seq": h.seq, "current_head": h.head})));
                }
                if let Some(eh) = u.expected_head
                    && eh != h.head
                {
                    return Err(VcsError::new(
                        WireErrorCode::CasMismatch,
                        format!("ref {}:{} head is {}, expected {}", u.repo, u.ref_name, h.head, eh),
                    ));
                }
                (h.log_tip, h.head, h.seq + 1)
            }
        };
        let entry = ref_log_entry_sha256(
            next_seq,
            &prev_sha,
            &u.who,
            u.when_ns,
            &u.reason,
            old_rev.as_bytes(),
            u.new_rev.as_bytes(),
        )?;
        let row = RefLogRow {
            repo: u.repo.clone(),
            ref_name: u.ref_name.clone(),
            seq: next_seq,
            prev_sha256: prev_sha,
            who: u.who.clone(),
            when_ns: u.when_ns,
            reason: u.reason.clone(),
            old_rev,
            new_rev: u.new_rev,
            entry_sha256: entry,
        };
        self.batch.put(
            KvPartition::RefLogs,
            ref_logs_key(shard, &u.repo, &u.ref_name, next_seq),
            row.encode()?,
        );
        let head = RefHead {
            head: u.new_rev,
            seq: next_seq,
            log_tip: entry,
        };
        self.batch.put(
            KvPartition::RefHeads,
            ref_heads_key(shard, &u.repo, &u.ref_name),
            head.encode()?,
        );
        self.pending
            .insert((u.repo.clone(), u.ref_name.clone()), head);
        self.rows.push(row.clone());
        Ok(row)
    }

    /// Move a ref to `new_rev` against whatever its current head is (internal server-side moves).
    pub fn advance(&mut self, repo: &str, ref_name: &str, new_rev: ObjectId, who: &str, when_ns: i64, reason: &str) -> VcsResult<RefLogRow> {
        let cur = self.head(repo, ref_name)?;
        self.cas(&RefCas {
            repo: repo.to_owned(),
            ref_name: ref_name.to_owned(),
            expected_seq: cur.map_or(0, |h| h.seq),
            expected_head: cur.map(|h| h.head),
            new_rev,
            who: who.to_owned(),
            when_ns,
            reason: reason.to_owned(),
        })
    }

    /// Stage a `main_seq` append (`expected next seq` is checked against the current tip).
    pub fn main_append(&mut self, repo: &str, seq: u64, entry: &MainSeqEntry) -> VcsResult<()> {
        let tip = main_tip(self.store, repo)?.map_or(0, |(s, _)| s);
        if seq != tip + 1 {
            return Err(VcsError::new(
                WireErrorCode::CasMismatch,
                format!("main_append expected main@{}, got main@{seq}", tip + 1),
            ));
        }
        self.batch
            .put(KvPartition::MainSeq, main_seq_kv_key(repo, seq), entry.encode().to_vec());
        Ok(())
    }
}

/// How ref batches become durable. The brain uses `FjallPackStore::commit_durable` (objects before
/// refs, §5.2); workstations and tests use a plain atomic `kv_write_batch`.
pub trait RefCommitter: Send + Sync {
    fn commit(&self, store: &dyn StoreBackend, batch: WriteBatch) -> VcsResult<()>;
}

/// Plain atomic `kv_write_batch`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainCommitter;

impl RefCommitter for PlainCommitter {
    fn commit(&self, store: &dyn StoreBackend, batch: WriteBatch) -> VcsResult<()> {
        Ok(store.kv_write_batch(batch)?)
    }
}

// ─────────────────────────────── upload leases ───────────────────────────────

/// A staged, engine-verified `write_bytes` upload owned by one principal.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UploadTicket {
    pub upload_id: String,
    pub blob_id: ObjectId,
    pub size: u64,
    pub expires_ns: i64,
}

/// Upload lease id: `"<principal>/<nonce_hex>"` — binding the upload to its uploader.
#[must_use]
pub fn upload_lease_id(principal: &str, nonce: &[u8; 16]) -> String {
    format!("{principal}/{}", hex::encode(nonce))
}

/// Record an upload lease (`leases`, kind 0) protecting `blob_id` from GC until `expires_ns`.
pub fn put_upload_lease(
    store: &dyn StoreBackend,
    upload_id: &str,
    blob_id: &ObjectId,
    expires_ns: i64,
) -> VcsResult<()> {
    let e = LeaseEntry {
        expires_ns,
        shard: wot_store::shard_of(blob_id),
        payload_hash: blob_id.to_bytes(),
    };
    Ok(store.kv_put(KvPartition::Leases, &lease_key(LeaseKind::Upload, upload_id), &e.encode())?)
}

/// Resolve an upload lease for `principal`; refuses uploads made by somebody else or expired.
pub fn take_upload_lease(
    store: &dyn StoreBackend,
    upload_id: &str,
    principal: &str,
    now_ns: i64,
) -> VcsResult<ObjectId> {
    let owner_prefix = format!("{principal}/");
    if !upload_id.starts_with(&owner_prefix) {
        return Err(VcsError::new(
            WireErrorCode::LeaseRejected,
            "upload was not made by this session",
        ));
    }
    let key = lease_key(LeaseKind::Upload, upload_id);
    let Some(v) = store.kv_get(KvPartition::Leases, &key)? else {
        return Err(VcsError::new(WireErrorCode::LeaseRejected, "unknown upload lease"));
    };
    let e = LeaseEntry::decode(&v)?;
    if e.expires_ns <= now_ns {
        return Err(VcsError::new(WireErrorCode::LeaseRejected, "upload lease expired; upload again"));
    }
    Ok(ObjectId::from_bytes(e.payload_hash))
}
