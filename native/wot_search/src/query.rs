//! Regex-confirmed trigram code search, historical `main@N < C` tree-scan fallback,
//! and pre-ranking/pre-counting/pre-truncation ACL enforcement (§6, §21.2, §22.2 item 7, §24.2).

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use wot_model::{
    ByChain, CborValue, ChangeId, IntMapReader, OpenChangeIndex, PrefixResolveError,
    SessionContext, WotObject,
};
use wot_proto::{AtSelector, ObjectId};
use wot_store::{KvPartition, StoreBackend};

use crate::delta::{
    CandidateBlobSource, OverlayDelta, OverlayFileState, merge_deltas_and_overlay,
    read_persisted_deltas_range,
};
use crate::trigram::{
    SearchError, collect_tree_file_blobs, extract_trigram_query, load_searchable_blob,
    read_all_checkpoint_docs, read_checkpoint_doc, read_checkpoint_meta,
};

/// Default maximum hits returned by bounded `search_bounded` calls (`200`, §3.1).
pub const MAX_SEARCH_LIMIT: usize = 200;

/// Maximum UTF-8 bytes retained per matched line in `SearchHit::line_text` (`8 KiB`, §3.1).
pub const MAX_LINE_TEXT_BYTES: usize = 8192;

/// Maximum compiled regex size (`256 KiB`, §3.1).
pub const MAX_REGEX_SIZE_BYTES: usize = 256 * 1024;

/// Maximum regex DFA size (`1 MiB`, §3.1).
pub const MAX_REGEX_DFA_BYTES: usize = 1024 * 1024;

/// Default wall-clock search deadline (`3s`, §3.1).
pub const DEFAULT_SEARCH_DEADLINE: Duration = Duration::from_secs(3);

/// Single confirmed regex line match returned by `search` (§22.2 item 6 & 7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SearchHit {
    /// Repository-relative UTF-8 path.
    pub path: String,
    /// 1-based line number of the matching line.
    pub line_no: u32,
    /// Full text of the matching line (without trailing newline).
    pub line_text: String,
}

impl SearchHit {
    /// Alias returning the matching line text (§22.2 item 6 `SearchHit.text`).
    #[must_use]
    pub fn text(&self) -> &str {
        &self.line_text
    }
}

/// Detailed search result including ACL-safe total hit count and truncation flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOutput {
    /// Matching lines (filtered by ACLs BEFORE ranking, counting, or truncating to `limit`).
    pub hits: Vec<SearchHit>,
    /// Total matching lines across ACL-permitted files (never includes hidden ACL paths).
    pub total_hits: usize,
    /// True if `limit` truncated the ACL-permitted matches (`total_hits > hits.len()`).
    pub truncated: bool,
    /// True if answered via the trigram checkpoint + deltas; false if answered via tree-scan fallback.
    pub used_trigram_index: bool,
}

// ── Access Control (`AclEvaluator` & `AclRules`) ────────────────────────────

/// Caller identity passed to `search` (`&str` user ID, `&SessionContext`, `&ByChain`, etc.).
pub trait SearchPrincipal {
    /// Root user ID for `acls.toml` user & group evaluation.
    fn user_id(&self) -> &str;

    /// Additional session delegation grant check, if the caller is a delegated session.
    fn grant_allows_read(&self, _repo: &str, _path: &str) -> bool {
        true
    }
}

impl SearchPrincipal for str {
    fn user_id(&self) -> &str {
        self
    }
}

impl SearchPrincipal for &str {
    fn user_id(&self) -> &str {
        self
    }
}

impl SearchPrincipal for String {
    fn user_id(&self) -> &str {
        self.as_str()
    }
}

impl SearchPrincipal for &String {
    fn user_id(&self) -> &str {
        self.as_str()
    }
}

impl SearchPrincipal for ByChain {
    fn user_id(&self) -> &str {
        &self.user_id
    }
}

impl SearchPrincipal for &ByChain {
    fn user_id(&self) -> &str {
        &self.user_id
    }
}

impl SearchPrincipal for SessionContext {
    fn user_id(&self) -> &str {
        &self.user_id
    }

    fn grant_allows_read(&self, repo: &str, path: &str) -> bool {
        self.grant.allows_read(repo, path)
    }
}

impl SearchPrincipal for &SessionContext {
    fn user_id(&self) -> &str {
        &self.user_id
    }

    fn grant_allows_read(&self, repo: &str, path: &str) -> bool {
        self.grant.allows_read(repo, path)
    }
}

/// Repository path read-access evaluator enforced BEFORE ranking, counting, or truncating search hits.
pub trait AclEvaluator {
    /// Return `true` if `user_id` is permitted to read `path` in `repo`.
    fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool;
}

impl<T: AclEvaluator + ?Sized> AclEvaluator for &T {
    fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool {
        (**self).can_read(repo, user_id, path)
    }
}

impl<A: AclEvaluator> AclEvaluator for Option<A> {
    fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool {
        match self {
            Some(inner) => inner.can_read(repo, user_id, path),
            None => true,
        }
    }
}

/// Single path-prefix rule inside `AclRules` (§22.1 `config/acls.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPathRule {
    /// Normalized directory or file prefix (`""` = repository root).
    pub path_prefix: String,
    /// Principals allowed to read (`"alice"`, `"group:core"`, or `"*"`).
    pub read: BTreeSet<String>,
    /// Principals allowed to write (`"alice"`, `"group:core"`, or `"*"`).
    pub write: BTreeSet<String>,
}

/// Repository access-list rules (§9.1, §22.1):
/// - Longest matching `path_prefix` wins.
/// - When rules exist for a repository, any path matching no rule is denied (default-deny).
/// - When no rules are configured for a repository, access lists are disabled (default-allow).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRules {
    /// Group definitions (`group_name -> set of user_ids`).
    pub groups: BTreeMap<String, BTreeSet<String>>,
    /// Per-repository rules (`repo_id -> rules`).
    pub repos: BTreeMap<String, Vec<AclPathRule>>,
}

impl AclRules {
    /// Empty `AclRules` (no access lists enabled; permits reads).
    #[must_use]
    pub fn allow_all() -> Self {
        Self::default()
    }

    /// Add or extend a named group (`"core" -> ["alice", "bob"]`).
    pub fn add_group<I, S>(&mut self, group_name: impl Into<String>, members: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let entry = self.groups.entry(group_name.into()).or_default();
        for m in members {
            entry.insert(m.into());
        }
    }

    /// Add a rule for `(repo, path_prefix)`.
    pub fn add_rule<IR, IW, SR, SW>(
        &mut self,
        repo: impl Into<String>,
        path_prefix: impl AsRef<str>,
        read: IR,
        write: IW,
    ) where
        IR: IntoIterator<Item = SR>,
        IW: IntoIterator<Item = SW>,
        SR: Into<String>,
        SW: Into<String>,
    {
        let norm = normalize_acl_prefix(path_prefix.as_ref());
        let read_set: BTreeSet<String> = read.into_iter().map(Into::into).collect();
        let write_set: BTreeSet<String> = write.into_iter().map(Into::into).collect();
        let rules = self.repos.entry(repo.into()).or_default();
        if let Some(existing) = rules.iter_mut().find(|r| r.path_prefix == norm) {
            existing.read = read_set;
            existing.write = write_set;
        } else {
            rules.push(AclPathRule {
                path_prefix: norm,
                read: read_set,
                write: write_set,
            });
        }
    }

    fn principal_in_set(&self, user_id: &str, entries: &BTreeSet<String>) -> bool {
        if entries.contains("*") || entries.contains(user_id) {
            return true;
        }
        for item in entries {
            if let Some(group_name) = item.strip_prefix("group:")
                && let Some(members) = self.groups.get(group_name)
                && members.contains(user_id)
            {
                return true;
            }
        }
        false
    }

    fn longest_matching_rule<'a>(&'a self, repo: &str, path: &str) -> Option<&'a AclPathRule> {
        let rules = self.repos.get(repo)?;
        let norm_path = path.trim_matches('/');
        rules
            .iter()
            .filter(|r| acl_prefix_matches(&r.path_prefix, norm_path))
            .max_by_key(|r| {
                if r.path_prefix.is_empty() {
                    0usize
                } else {
                    r.path_prefix.len() + 1
                }
            })
    }

    /// Evaluate write access for `(repo, user_id, path)`.
    #[must_use]
    pub fn can_write(&self, repo: &str, user_id: &str, path: &str) -> bool {
        let Some(rules) = self.repos.get(repo) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        match self.longest_matching_rule(repo, path) {
            Some(rule) => self.principal_in_set(user_id, &rule.write),
            None => false,
        }
    }
}

impl AclEvaluator for AclRules {
    fn can_read(&self, repo: &str, user_id: &str, path: &str) -> bool {
        let Some(rules) = self.repos.get(repo) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        match self.longest_matching_rule(repo, path) {
            Some(rule) => self.principal_in_set(user_id, &rule.read),
            None => false,
        }
    }
}

fn normalize_acl_prefix(prefix: &str) -> String {
    prefix.trim_matches('/').to_owned()
}

fn acl_prefix_matches(norm_prefix: &str, norm_path: &str) -> bool {
    if norm_prefix.is_empty() {
        return true;
    }
    norm_path == norm_prefix
        || (norm_path.len() > norm_prefix.len()
            && norm_path.starts_with(norm_prefix)
            && norm_path.as_bytes()[norm_prefix.len()] == b'/')
}

fn caller_can_read<A: AclEvaluator + ?Sized, P: SearchPrincipal + ?Sized>(
    acls: &A,
    principal: &P,
    repo: &str,
    path: &str,
) -> bool {
    principal.grant_allows_read(repo, path) && acls.can_read(repo, principal.user_id(), path)
}

// ── Path Filter (`paths?`) ──────────────────────────────────────────────────

struct CompiledPathFilter {
    matchers: Vec<PathMatcher>,
}

enum PathMatcher {
    All,
    Prefix(String),
    Glob(Regex),
}

impl CompiledPathFilter {
    fn compile(patterns: Option<&[String]>) -> Result<Option<Self>, SearchError> {
        let Some(pats) = patterns else {
            return Ok(None);
        };
        let mut matchers = Vec::with_capacity(pats.len());
        for pat in pats {
            let trimmed = pat.trim_matches('/');
            if trimmed.is_empty() {
                matchers.push(PathMatcher::All);
            } else if trimmed.contains(['*', '?', '[', '{']) {
                let re_str = glob_to_regex(trimmed);
                let re = Regex::new(&re_str).map_err(|e| SearchError::InvalidRegex {
                    pattern: pat.clone(),
                    err: e.to_string(),
                })?;
                matchers.push(PathMatcher::Glob(re));
            } else {
                matchers.push(PathMatcher::Prefix(trimmed.to_owned()));
            }
        }
        Ok(Some(Self { matchers }))
    }

    fn matches(&self, path: &str) -> bool {
        let norm = path.trim_matches('/');
        self.matchers.iter().any(|m| match m {
            PathMatcher::All => true,
            PathMatcher::Prefix(p) => acl_prefix_matches(p, norm),
            PathMatcher::Glob(re) => re.is_match(norm),
        })
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::from("^");
    let chars: Vec<char> = glob.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                i += 2;
                if i < chars.len() && chars[i] == '/' {
                    i += 1;
                    out.push_str("(?:.*/)?");
                } else {
                    out.push_str(".*");
                }
            }
            '*' => {
                i += 1;
                out.push_str("[^/]*");
            }
            '?' => {
                i += 1;
                out.push_str("[^/]");
            }
            c => {
                i += 1;
                if ".+()|[]{}^$\\".contains(c) {
                    out.push('\\');
                }
                out.push(c);
            }
        }
    }
    out.push('$');
    out
}

// ── `MainSeq` & `AtSelector` Store Resolution ───────────────────────────────

/// Decoded 72-byte §20.1 `main_seq` value (`revision_bstr(32) | tree_bstr(32) | landed_ns_i64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MainSeqEntry {
    pub main_seq: u64,
    pub revision_id: ObjectId,
    pub tree_id: ObjectId,
    pub landed_ns: i64,
}

/// Canonical shard hash (`0..63`) for `(repo, ref_name)`, delegating to `wot_store::shard_for_ref`.
#[must_use]
pub fn default_ref_shard(repo: &str, ref_name: &str) -> u8 {
    wot_store::shard_for_ref(repo, ref_name)
}

/// Build a §20.1 `main_seq` key (`shard_u8 | repo_len_u16_be | repo | main_seq_u64_be`).
#[must_use]
pub fn encode_main_seq_key(shard: u8, repo: &str, main_seq: u64) -> Vec<u8> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut key = Vec::with_capacity(1 + 2 + rb.len() + 8);
    key.push(shard & 63);
    key.extend_from_slice(&rlen.to_be_bytes());
    key.extend_from_slice(rb);
    key.extend_from_slice(&main_seq.to_be_bytes());
    key
}

/// Encode a §20.1 72-byte `main_seq` value (`revision_bstr(32) | tree_bstr(32) | landed_ns_i64_be`).
#[must_use]
pub fn encode_main_seq_value(revision_id: &ObjectId, tree_id: &ObjectId, landed_ns: i64) -> [u8; 72] {
    let mut val = [0u8; 72];
    val[0..32].copy_from_slice(revision_id.as_bytes());
    val[32..64].copy_from_slice(tree_id.as_bytes());
    val[64..72].copy_from_slice(&landed_ns.to_be_bytes());
    val
}

/// Write a `main_seq` row into `KvPartition::MainSeq` (convenience helper for tests and callers).
pub fn put_main_seq_entry(
    store: &dyn StoreBackend,
    repo: &str,
    main_seq: u64,
    revision_id: &ObjectId,
    tree_id: &ObjectId,
    landed_ns: i64,
) -> Result<(), SearchError> {
    let shard = default_ref_shard(repo, "main");
    let key = encode_main_seq_key(shard, repo, main_seq);
    let val = encode_main_seq_value(revision_id, tree_id, landed_ns);
    store.kv_put(KvPartition::MainSeq, &key, &val)?;
    Ok(())
}

fn decode_main_seq_value(main_seq: u64, bytes: &[u8]) -> Result<MainSeqEntry, SearchError> {
    if bytes.len() != 72 {
        return Err(SearchError::CorruptIndex(format!(
            "expected 72-byte main_seq value, got {}",
            bytes.len()
        )));
    }
    let revision_id = ObjectId::from_slice(&bytes[0..32]).expect("32 bytes");
    let tree_id = ObjectId::from_slice(&bytes[32..64]).expect("32 bytes");
    let landed_ns = i64::from_be_bytes(bytes[64..72].try_into().expect("8 bytes"));
    Ok(MainSeqEntry {
        main_seq,
        revision_id,
        tree_id,
        landed_ns,
    })
}

/// Look up `(repo, main_seq)` across any shard (`0..64`) in `KvPartition::MainSeq`.
pub fn lookup_main_seq(
    store: &dyn StoreBackend,
    repo: &str,
    main_seq: u64,
) -> Result<Option<MainSeqEntry>, SearchError> {
    let preferred = default_ref_shard(repo, "main");
    if let Some(val) = store.kv_get(
        KvPartition::MainSeq,
        &encode_main_seq_key(preferred, repo, main_seq),
    )? {
        return Ok(Some(decode_main_seq_value(main_seq, &val)?));
    }
    for shard in 0..64u8 {
        if shard == preferred {
            continue;
        }
        if let Some(val) = store.kv_get(
            KvPartition::MainSeq,
            &encode_main_seq_key(shard, repo, main_seq),
        )? {
            return Ok(Some(decode_main_seq_value(main_seq, &val)?));
        }
    }
    // Unsharded fallback (`repo_len_u16 | repo | main_seq_u64`)
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut unsharded = Vec::with_capacity(2 + rb.len() + 8);
    unsharded.extend_from_slice(&rlen.to_be_bytes());
    unsharded.extend_from_slice(rb);
    unsharded.extend_from_slice(&main_seq.to_be_bytes());
    if let Some(val) = store.kv_get(KvPartition::MainSeq, &unsharded)? {
        return Ok(Some(decode_main_seq_value(main_seq, &val)?));
    }
    Ok(None)
}

/// List all landed `MainSeqEntry` items for `repo` across shards, ordered by `main_seq`.
fn scan_all_main_seqs(
    store: &dyn StoreBackend,
    repo: &str,
) -> Result<BTreeMap<u64, MainSeqEntry>, SearchError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut out = BTreeMap::new();
    for shard in 0..64u8 {
        let mut prefix = Vec::with_capacity(1 + 2 + rb.len());
        prefix.push(shard);
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(rb);
        for (k, v) in store.kv_prefix_scan(KvPartition::MainSeq, &prefix)? {
            if k.len() == prefix.len() + 8 && v.len() == 72 {
                let seq = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8 bytes"));
                out.insert(seq, decode_main_seq_value(seq, &v)?);
            }
        }
    }
    Ok(out)
}

fn load_revision_tree(
    store: &dyn StoreBackend,
    rev_id: &ObjectId,
) -> Result<(ObjectId, Vec<ObjectId>), SearchError> {
    let obj = store.get_model_object(rev_id)?;
    let WotObject::Revision(rev) = obj else {
        return Err(SearchError::CorruptIndex(format!(
            "expected Revision at {rev_id}, got {:?}",
            obj.tag()
        )));
    };
    Ok((rev.tree, rev.parents))
}

fn resolve_change_head_rev(
    store: &dyn StoreBackend,
    repo: &str,
    cid_bytes: &[u8; 16],
    display_label: &str,
) -> Result<ObjectId, SearchError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");

    // 1. Check `ChangeMeta`: `shard_u8 | repo_len_u16 | repo | change_id(16)` -> `{0: revisions [bstr(32)], ...}`
    for shard in 0..64u8 {
        let mut key = Vec::with_capacity(1 + 2 + rb.len() + 16);
        key.push(shard);
        key.extend_from_slice(&rlen.to_be_bytes());
        key.extend_from_slice(rb);
        key.extend_from_slice(cid_bytes);
        if let Some(val) = store.kv_get(KvPartition::ChangeMeta, &key)? {
            let cbor = CborValue::decode(&val)?;
            let mut r = IntMapReader::from_value(&cbor)
                .map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
            if let Ok(CborValue::Array(revs)) = r.take_req(0)
                && let Some(CborValue::Bytes(last)) = revs.last()
            {
                return ObjectId::from_slice(last)
                    .map_err(|e| SearchError::CorruptIndex(e.to_string()));
            }
        }
    }

    // 2. Check `RefHeads`: `shard_u8 | repo_len_u16 | repo | "change/<uuid>"` -> `{0: head_rev_bstr(32), ...}`
    let ref_name = format!("change/{}", format_uuid_hyphenated(cid_bytes));
    for shard in 0..64u8 {
        let mut key = Vec::with_capacity(1 + 2 + rb.len() + ref_name.len());
        key.push(shard);
        key.extend_from_slice(&rlen.to_be_bytes());
        key.extend_from_slice(rb);
        key.extend_from_slice(ref_name.as_bytes());
        if let Some(val) = store.kv_get(KvPartition::RefHeads, &key)? {
            let cbor = CborValue::decode(&val)?;
            let mut r = IntMapReader::from_value(&cbor)
                .map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
            if let Ok(CborValue::Bytes(head)) = r.take_req(0) {
                return ObjectId::from_slice(head)
                    .map_err(|e| SearchError::CorruptIndex(e.to_string()));
            }
        }
    }

    Err(SearchError::NotFound(display_label.to_owned()))
}

fn format_uuid_hyphenated(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

fn resolve_k_to_z(
    store: &dyn StoreBackend,
    repo: &str,
    prefix_str: &str,
) -> Result<ChangeId, SearchError> {
    let rb = repo.as_bytes();
    let rlen = u16::try_from(rb.len()).expect("repo len fits in u16");
    let mut all_ids = Vec::new();
    let mut open_ids = Vec::new();

    // Scan `ChangeMeta` for open/all changes in `repo`
    for shard in 0..64u8 {
        let mut prefix = Vec::with_capacity(1 + 2 + rb.len());
        prefix.push(shard);
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(rb);
        for (k, v) in store.kv_prefix_scan(KvPartition::ChangeMeta, &prefix)? {
            if k.len() == prefix.len() + 16 {
                let cid = ChangeId::from_slice(&k[prefix.len()..])
                    .map_err(|e| SearchError::CorruptIndex(e.to_string()))?;
                all_ids.push(cid);
                if let Ok(cbor) = CborValue::decode(&v)
                    && let Ok(mut r) = IntMapReader::from_value(&cbor)
                    && let Ok(status_val) = r.take_req(5)
                    && matches!(status_val.as_u8(), Ok(0 | 1 | 4))
                {
                    open_ids.push(cid);
                }
            }
        }
    }

    // Also scan `ChangeIds` forward index `0x01 | repo_len_u16 | repo | ...`
    let mut fwd_prefix = Vec::with_capacity(1 + 2 + rb.len());
    fwd_prefix.push(0x01);
    fwd_prefix.extend_from_slice(&rlen.to_be_bytes());
    fwd_prefix.extend_from_slice(rb);
    for (_, v) in store.kv_prefix_scan(KvPartition::ChangeIds, &fwd_prefix)? {
        if v.len() == 16 {
            let cid = ChangeId::from_slice(&v)
                .map_err(|e| SearchError::CorruptIndex(e.to_string()))?;
            if !all_ids.contains(&cid) {
                all_ids.push(cid);
            }
        }
    }

    let open_index = OpenChangeIndex::from_ids(open_ids);
    let all_index = OpenChangeIndex::from_ids(all_ids);

    match wot_model::resolve_k_to_z_prefix(prefix_str, &open_index, &all_index) {
        Ok(cid) => Ok(cid),
        Err(PrefixResolveError::Ambiguous { prefix, candidates }) => {
            Err(SearchError::AmbiguousPrefix {
                prefix,
                candidates: candidates.into_iter().map(|c| c.to_k_to_z()).collect(),
            })
        }
        Err(e) => Err(SearchError::NotFound(format!("k_to_z:{prefix_str} ({e})"))),
    }
}

fn resolve_ws_rec(
    store: &dyn StoreBackend,
    repo: &str,
    ws_id: &str,
) -> Result<(ObjectId, OverlayDelta), SearchError> {
    let Some(bytes) = store.kv_get(KvPartition::WsRec, ws_id.as_bytes())? else {
        return Err(SearchError::NotFound(format!("ws:{ws_id}")));
    };
    let val = CborValue::decode(&bytes)?;
    let mut r =
        IntMapReader::from_value(&val).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
    let ws_repo = match r.take_req(0).map_err(SearchError::CorruptIndex)? {
        CborValue::Text(s) => s.as_str(),
        _ => {
            return Err(SearchError::CorruptIndex(
                "ws_rec repo_id must be text".to_owned(),
            ));
        }
    };
    if ws_repo != repo {
        return Err(SearchError::NotFound(format!(
            "workspace `{ws_id}` belongs to repo `{ws_repo}`, not `{repo}`"
        )));
    }
    let _ = r.take_opt(1);
    let _ = r.take_opt(2);
    let base_rev = match r.take_req(3).map_err(SearchError::CorruptIndex)? {
        CborValue::Bytes(b) => ObjectId::from_slice(b)
            .map_err(|e| SearchError::CorruptIndex(e.to_string()))?,
        _ => {
            return Err(SearchError::CorruptIndex(
                "ws_rec base_rev must be 32-byte bstr".to_owned(),
            ));
        }
    };
    let _ = r.take_opt(4);
    let mut overlay = OverlayDelta::new();
    if let Some(CborValue::Map(entries)) = r.take_opt(5) {
        for (k, v) in entries {
            let CborValue::Text(path) = k else {
                continue;
            };
            let mut er =
                IntMapReader::from_value(v).map_err(|e| SearchError::CorruptIndex(e.to_owned()))?;
            let kind_u8 = er
                .take_req(0)
                .map_err(SearchError::CorruptIndex)?
                .as_u8()?;
            let payload_opt = er.take_opt(1);
            // `EntryKind::File = 0`, `EntryKind::Exec = 1`; anything else (or missing payload / delete marker) shadows path.
            match (kind_u8, payload_opt) {
                (0 | 1, Some(CborValue::Bytes(b))) => {
                    if b.len() == 32
                        && let Ok(oid) = ObjectId::from_slice(b)
                    {
                        if store.is_purged(&oid)? {
                            overlay.remove(path.clone());
                        } else if store.has_obj(&oid)? {
                            overlay.upsert_blob(store, path.clone(), oid)?;
                        } else {
                            overlay.upsert_bytes(path.clone(), b);
                        }
                    } else {
                        overlay.upsert_bytes(path.clone(), b);
                    }
                }
                (0 | 1, Some(CborValue::Text(t))) => {
                    overlay.upsert_bytes(path.clone(), t.as_bytes());
                }
                _ => {
                    overlay.remove(path.clone());
                }
            }
        }
    }
    Ok((base_rev, overlay))
}

// ── Search Execution (Indexed + Tree-Scan Fallback + Strict ACL Pre-Filter) ─

enum ExecutionPlan {
    /// Use trigram checkpoint `C` (`meta`) + persisted deltas `(C+1)..=base_seq` + optional `overlay`.
    Indexed {
        doc_count: u32,
        persisted_deltas: Vec<crate::delta::PersistedTrigramDelta>,
        overlay: Option<OverlayDelta>,
    },
    /// Full tree-scan fallback (used when `main@N < C` or unindexed revision) + optional `overlay`.
    TreeScan {
        tree_id: Option<ObjectId>,
        overlay: Option<OverlayDelta>,
    },
}

fn build_execution_plan(
    store: &dyn StoreBackend,
    repo: &str,
    at_rev: &AtSelector,
    caller_overlay: Option<&OverlayDelta>,
) -> Result<ExecutionPlan, SearchError> {
    let checkpoint = read_checkpoint_meta(store, repo)?;
    let checkpoint_seq = checkpoint.as_ref().map_or(0, |m| m.checkpoint_seq);
    let doc_count = checkpoint.as_ref().map_or(0, |m| m.doc_count);

    let plan_main_entry = |seq: u64, entry: MainSeqEntry| -> Result<ExecutionPlan, SearchError> {
        // Historical `main@N < C` MUST use tree-scan fallback (§6, §22.2 item 7).
        if seq < checkpoint_seq {
            return Ok(ExecutionPlan::TreeScan {
                tree_id: Some(entry.tree_id),
                overlay: caller_overlay.cloned(),
            });
        }
        // If `seq == checkpoint_seq` (with an actual checkpoint) OR all deltas `C+1..=seq` exist:
        if let Some(deltas) = read_persisted_deltas_range(store, repo, checkpoint_seq, seq)?
            && (checkpoint.is_some() || !deltas.is_empty())
        {
            return Ok(ExecutionPlan::Indexed {
                doc_count,
                persisted_deltas: deltas,
                overlay: caller_overlay.cloned(),
            });
        }
        // Unindexed repository fallback: scan tree directly.
        Ok(ExecutionPlan::TreeScan {
            tree_id: Some(entry.tree_id),
            overlay: caller_overlay.cloned(),
        })
    };

    match at_rev {
        AtSelector::Main(0) => Ok(ExecutionPlan::TreeScan {
            tree_id: None,
            overlay: caller_overlay.cloned(),
        }),
        AtSelector::MainTip => match scan_all_main_seqs(store, repo)?.into_iter().next_back() {
            Some((seq, entry)) => plan_main_entry(seq, entry),
            None => Ok(ExecutionPlan::TreeScan {
                tree_id: None,
                overlay: caller_overlay.cloned(),
            }),
        },
        AtSelector::Main(seq) => {
            let Some(entry) = lookup_main_seq(store, repo, *seq)? else {
                return Err(SearchError::NotFound(format!("main@{seq}")));
            };
            plan_main_entry(*seq, entry)
        }
        AtSelector::Rev(rev_id) => {
            plan_for_revision(store, repo, *rev_id, checkpoint_seq, doc_count, checkpoint.is_some(), caller_overlay)
        }
        AtSelector::Change(uuid) => {
            let head_rev =
                resolve_change_head_rev(store, repo, uuid.as_bytes(), &at_rev.to_string())?;
            plan_for_revision(store, repo, head_rev, checkpoint_seq, doc_count, checkpoint.is_some(), caller_overlay)
        }
        AtSelector::KToZ(prefix) => {
            let cid = resolve_k_to_z(store, repo, prefix)?;
            let head_rev =
                resolve_change_head_rev(store, repo, cid.as_bytes(), &at_rev.to_string())?;
            plan_for_revision(store, repo, head_rev, checkpoint_seq, doc_count, checkpoint.is_some(), caller_overlay)
        }
        AtSelector::Ws(ws_id) => {
            let (base_rev, ws_overlay) = resolve_ws_rec(store, repo, ws_id)?;
            let combined = match caller_overlay {
                Some(extra) => ws_overlay.merged_with(extra),
                None => ws_overlay,
            };
            plan_for_revision(
                store,
                repo,
                base_rev,
                checkpoint_seq,
                doc_count,
                checkpoint.is_some(),
                Some(&combined),
            )
        }
    }
}

fn plan_for_revision(
    store: &dyn StoreBackend,
    repo: &str,
    target_rev: ObjectId,
    checkpoint_seq: u64,
    doc_count: u32,
    has_checkpoint: bool,
    caller_overlay: Option<&OverlayDelta>,
) -> Result<ExecutionPlan, SearchError> {
    let (target_tree, parents) = load_revision_tree(store, &target_rev)?;
    let main_entries = scan_all_main_seqs(store, repo)?;
    let rev_to_main: BTreeMap<ObjectId, (u64, ObjectId)> = main_entries
        .values()
        .map(|e| (e.revision_id, (e.main_seq, e.tree_id)))
        .collect();

    // Check if `target_rev` itself is on `main@seq >= C`, or walk up to 16 first-parent hops
    // to find an indexed `main@base_seq >= C` base and layer the tree diff as an in-memory overlay!
    let mut probe_rev = target_rev;
    let mut probe_parents = parents;
    for hop in 0..=16usize {
        if let Some(&(seq, base_tree)) = rev_to_main.get(&probe_rev)
            && seq >= checkpoint_seq
            && let Some(deltas) = read_persisted_deltas_range(store, repo, checkpoint_seq, seq)?
            && (has_checkpoint || !deltas.is_empty())
        {
            let rev_overlay = if hop == 0 {
                caller_overlay.cloned()
            } else {
                let diff_ov = OverlayDelta::from_tree_diff(store, &base_tree, &target_tree)?;
                Some(match caller_overlay {
                    Some(extra) => diff_ov.merged_with(extra),
                    None => diff_ov,
                })
            };
            return Ok(ExecutionPlan::Indexed {
                doc_count,
                persisted_deltas: deltas,
                overlay: rev_overlay,
            });
        }
        let Some(&p0) = probe_parents.first() else {
            break;
        };
        let Ok((_, next_parents)) = load_revision_tree(store, &p0) else {
            break;
        };
        probe_rev = p0;
        probe_parents = next_parents;
    }

    Ok(ExecutionPlan::TreeScan {
        tree_id: Some(target_tree),
        overlay: caller_overlay.cloned(),
    })
}

/// Primary §7 / Wave 2 code search entry point:
/// `search(store, acls, principal, repo, regex_str, at_rev, path_filter?) -> Result<Vec<SearchHit>, SearchError>`.
///
/// Enforces `acls` (`can_read`) and any session delegation grant **BEFORE** loading candidate blobs,
/// confirming with `regex::Regex`, ranking, counting total hits, or truncating.
pub fn search<A, P>(
    store: &dyn StoreBackend,
    acls: &A,
    principal: &P,
    repo: &str,
    regex_str: &str,
    at_rev: &AtSelector,
    path_filter: Option<&[String]>,
) -> Result<Vec<SearchHit>, SearchError>
where
    A: AclEvaluator + ?Sized,
    P: SearchPrincipal + ?Sized,
{
    Ok(search_with_options(
        store,
        acls,
        principal,
        repo,
        regex_str,
        at_rev,
        path_filter,
        None,
        None,
    )?
    .hits)
}

/// Extended search entry point supporting explicit top-`K` `limit` truncation and live in-memory
/// `OverlayDelta`, returning `SearchOutput` (`hits`, `total_hits`, `truncated`, `used_trigram_index`).
///
/// Guarantees (§6 / §24.2):
/// 1. Access filtering (`acls.can_read` + session delegation grant) runs **BEFORE** regex evaluation,
///    ranking, counting `total_hits`, or truncating to `limit`.
/// 2. Hidden ACL paths NEVER influence `total_hits`, `truncated`, or which hits fill the top-`K` `limit`.
#[allow(clippy::too_many_arguments)]
pub fn search_with_options<A, P>(
    store: &dyn StoreBackend,
    acls: &A,
    principal: &P,
    repo: &str,
    regex_str: &str,
    at_rev: &AtSelector,
    path_filter: Option<&[String]>,
    limit: Option<usize>,
    overlay: Option<&OverlayDelta>,
) -> Result<SearchOutput, SearchError>
where
    A: AclEvaluator + ?Sized,
    P: SearchPrincipal + ?Sized,
{
    search_with_bounds(
        store,
        acls,
        principal,
        repo,
        regex_str,
        at_rev,
        path_filter,
        limit,
        false,
        Some(DEFAULT_SEARCH_DEADLINE),
        overlay,
    )
}

/// Bounded §3.1 search entry point: enforces `limit <= 200`, early-stops once `hits.len() == limit`,
/// truncates long lines at `8 KiB`, caps regex size (`256 KiB` / `1 MiB` DFA), and enforces `3s` deadline.
#[allow(clippy::too_many_arguments)]
pub fn search_bounded<A, P>(
    store: &dyn StoreBackend,
    acls: &A,
    principal: &P,
    repo: &str,
    regex_str: &str,
    at_rev: &AtSelector,
    path_filter: Option<&[String]>,
    limit: Option<usize>,
    overlay: Option<&OverlayDelta>,
) -> Result<SearchOutput, SearchError>
where
    A: AclEvaluator + ?Sized,
    P: SearchPrincipal + ?Sized,
{
    let eff_limit = limit.unwrap_or(MAX_SEARCH_LIMIT).clamp(1, MAX_SEARCH_LIMIT);
    search_with_bounds(
        store,
        acls,
        principal,
        repo,
        regex_str,
        at_rev,
        path_filter,
        Some(eff_limit),
        true,
        Some(DEFAULT_SEARCH_DEADLINE),
        overlay,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_with_bounds<A, P>(
    store: &dyn StoreBackend,
    acls: &A,
    principal: &P,
    repo: &str,
    regex_str: &str,
    at_rev: &AtSelector,
    path_filter: Option<&[String]>,
    limit: Option<usize>,
    early_stop: bool,
    deadline: Option<Duration>,
    overlay: Option<&OverlayDelta>,
) -> Result<SearchOutput, SearchError>
where
    A: AclEvaluator + ?Sized,
    P: SearchPrincipal + ?Sized,
{
    let compiled_re = compile_bounded_regex(regex_str)?;
    let compiled_filter = CompiledPathFilter::compile(path_filter)?;
    let plan = build_execution_plan(store, repo, at_rev, overlay)?;

    let mut candidates: BTreeMap<String, CandidateBlobSource> = BTreeMap::new();
    let used_trigram_index: bool;

    match plan {
        ExecutionPlan::Indexed {
            doc_count,
            persisted_deltas,
            overlay: eff_overlay,
        } => {
            used_trigram_index = true;
            let tri_query = extract_trigram_query(regex_str);
            let overrides = merge_deltas_and_overlay(&persisted_deltas, eff_overlay.as_ref())?;

            // 1. Evaluate checkpoint `main@C` postings
            if doc_count > 0 {
                let matched_doc_ids = tri_query.eval_checkpoint(store, repo, doc_count)?;
                // Bulk-read doc table when many docs match; single-read when selective.
                if matched_doc_ids.len() > (doc_count as usize / 4).max(16) {
                    let all_docs = read_all_checkpoint_docs(store, repo)?;
                    for doc_id in matched_doc_ids {
                        let Some(doc) = all_docs.get(&doc_id) else {
                            continue;
                        };
                        if overrides.contains_key(&doc.path) {
                            continue;
                        }
                        // STRICT ACL PRE-FILTER BEFORE BLOB READ / RANKING / COUNTING / TRUNCATION
                        if !caller_can_read(acls, principal, repo, &doc.path) {
                            continue;
                        }
                        if let Some(ref pf) = compiled_filter
                            && !pf.matches(&doc.path)
                        {
                            continue;
                        }
                        candidates.insert(
                            doc.path.clone(),
                            CandidateBlobSource::StoredBlob(doc.blob_id),
                        );
                    }
                } else {
                    for doc_id in matched_doc_ids {
                        let Some(doc) = read_checkpoint_doc(store, repo, doc_id)? else {
                            continue;
                        };
                        if overrides.contains_key(&doc.path) {
                            continue;
                        }
                        // STRICT ACL PRE-FILTER BEFORE BLOB READ / RANKING / COUNTING / TRUNCATION
                        if !caller_can_read(acls, principal, repo, &doc.path) {
                            continue;
                        }
                        if let Some(ref pf) = compiled_filter
                            && !pf.matches(&doc.path)
                        {
                            continue;
                        }
                        candidates.insert(doc.path, CandidateBlobSource::StoredBlob(doc.blob_id));
                    }
                }
            }

            // 2. Evaluate merged `main@C+1..N` deltas + workspace/pending-change overlay
            for (path, state) in overrides {
                let OverlayFileState::Searchable { source, trigrams } = state else {
                    continue;
                };
                // STRICT ACL PRE-FILTER BEFORE TRIGRAM/REGEX CONFIRMATION, COUNTING, OR TRUNCATION
                if !caller_can_read(acls, principal, repo, &path) {
                    continue;
                }
                if let Some(ref pf) = compiled_filter
                    && !pf.matches(&path)
                {
                    continue;
                }
                if tri_query.matches_sorted_trigrams(&trigrams) {
                    candidates.insert(path, source);
                }
            }
        }
        ExecutionPlan::TreeScan {
            tree_id,
            overlay: eff_overlay,
        } => {
            used_trigram_index = false;
            if let Some(tid) = tree_id {
                for (path, blob_id) in collect_tree_file_blobs(store, &tid)? {
                    if let Some(ref ov) = eff_overlay
                        && ov.entries.contains_key(&path)
                    {
                        continue;
                    }
                    // STRICT ACL PRE-FILTER BEFORE BLOB READ / RANKING / COUNTING / TRUNCATION
                    if !caller_can_read(acls, principal, repo, &path) {
                        continue;
                    }
                    if let Some(ref pf) = compiled_filter
                        && !pf.matches(&path)
                    {
                        continue;
                    }
                    candidates.insert(path, CandidateBlobSource::StoredBlob(blob_id));
                }
            }
            if let Some(ov) = eff_overlay {
                for (path, state) in ov.entries {
                    let OverlayFileState::Searchable { source, .. } = state else {
                        continue;
                    };
                    if !caller_can_read(acls, principal, repo, &path) {
                        continue;
                    }
                    if let Some(ref pf) = compiled_filter
                        && !pf.matches(&path)
                    {
                        continue;
                    }
                    candidates.insert(path, source);
                }
            }
        }
    }

    // Confirm surviving ACL-permitted candidates with `regex::Regex` in deterministic `(path, line_no)` order.
    confirm_and_truncate_candidates(
        store,
        candidates,
        &compiled_re,
        limit,
        early_stop,
        deadline,
        used_trigram_index,
    )
}

/// Reference naive full-tree scan (bypassing the trigram index completely while enforcing identical
/// `<= 1 MiB` UTF-8 non-NUL eligibility, ACL pre-filtering, and `regex::Regex` confirmation).
#[allow(clippy::too_many_arguments)]
pub fn naive_tree_scan_search<A, P>(
    store: &dyn StoreBackend,
    acls: &A,
    principal: &P,
    repo: &str,
    regex_str: &str,
    tree_id: Option<&ObjectId>,
    overlay: Option<&OverlayDelta>,
    path_filter: Option<&[String]>,
    limit: Option<usize>,
) -> Result<SearchOutput, SearchError>
where
    A: AclEvaluator + ?Sized,
    P: SearchPrincipal + ?Sized,
{
    let compiled_re = compile_bounded_regex(regex_str)?;
    let compiled_filter = CompiledPathFilter::compile(path_filter)?;
    let mut candidates: BTreeMap<String, CandidateBlobSource> = BTreeMap::new();

    if let Some(tid) = tree_id {
        for (path, blob_id) in collect_tree_file_blobs(store, tid)? {
            if let Some(ov) = overlay
                && ov.entries.contains_key(&path)
            {
                continue;
            }
            if !caller_can_read(acls, principal, repo, &path) {
                continue;
            }
            if let Some(ref pf) = compiled_filter
                && !pf.matches(&path)
            {
                continue;
            }
            candidates.insert(path, CandidateBlobSource::StoredBlob(blob_id));
        }
    }

    if let Some(ov) = overlay {
        for (path, state) in &ov.entries {
            let OverlayFileState::Searchable { source, .. } = state else {
                continue;
            };
            if !caller_can_read(acls, principal, repo, path) {
                continue;
            }
            if let Some(ref pf) = compiled_filter
                && !pf.matches(path)
            {
                continue;
            }
            candidates.insert(path.clone(), source.clone());
        }
    }

    confirm_and_truncate_candidates(
        store,
        candidates,
        &compiled_re,
        limit,
        false,
        Some(DEFAULT_SEARCH_DEADLINE),
        false,
    )
}

fn compile_bounded_regex(regex_str: &str) -> Result<Regex, SearchError> {
    RegexBuilder::new(regex_str)
        .size_limit(MAX_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_REGEX_DFA_BYTES)
        .build()
        .map_err(|e| SearchError::InvalidRegex {
            pattern: regex_str.to_owned(),
            err: e.to_string(),
        })
}

fn truncate_utf8_line(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&line[..end]);
    out.push_str("...");
    out
}

fn confirm_and_truncate_candidates(
    store: &dyn StoreBackend,
    candidates: BTreeMap<String, CandidateBlobSource>,
    compiled_re: &Regex,
    limit: Option<usize>,
    early_stop: bool,
    deadline: Option<Duration>,
    used_trigram_index: bool,
) -> Result<SearchOutput, SearchError> {
    let started_at = Instant::now();
    let mut hits = Vec::new();
    let mut total_hits: usize = 0;

    for (path, source) in candidates {
        if let Some(d) = deadline
            && started_at.elapsed() > d
        {
            return Err(SearchError::BudgetExceeded(format!(
                "search exceeded deadline {:?}",
                d
            )));
        }
        let text = match source {
            CandidateBlobSource::StoredBlob(blob_id) => {
                let Some(t) = load_searchable_blob(store, &blob_id)? else {
                    continue;
                };
                t
            }
            CandidateBlobSource::InlineText(t) => t,
        };

        for (idx, line) in text.lines().enumerate() {
            if compiled_re.is_match(line) {
                total_hits += 1;
                if limit.is_none_or(|max| hits.len() < max) {
                    hits.push(SearchHit {
                        path: path.clone(),
                        line_no: u32::try_from(idx + 1).unwrap_or(u32::MAX),
                        line_text: truncate_utf8_line(line, MAX_LINE_TEXT_BYTES),
                    });
                } else if early_stop {
                    return Ok(SearchOutput {
                        hits,
                        total_hits,
                        truncated: true,
                        used_trigram_index,
                    });
                }
            }
        }
    }

    let truncated = total_hits > hits.len();
    Ok(SearchOutput {
        hits,
        total_hits,
        truncated,
        used_trigram_index,
    })
}
