//! Git metadata that Wot does not model itself (§12, §19.2, §20.1, §22.2 item 9).
//!
//! * `git_map` key/value codecs (`0x01 | repo | git_oid(20)` forward, `0x02 | repo | wot_id(32) |
//!   git_oid(20)` reverse),
//! * raw commit / tree parsing and encoding (byte-exact),
//! * `canonical_git_extra` construction (the preimage of `git_meta_hash`),
//! * git mode ⇄ Wot [`EntryKind`] mapping (`100644→file`, `100755→exec`, `120000→symlink`,
//!   `160000→gitlink`, anything else is an *unusual mode*),
//! * author / `by` stamping helpers, deterministic change IDs and `Co-authored-by:` /
//!   `Wot-Session:` trailer formatting.

use std::collections::BTreeSet;

use wot_model::{
    ByChain, CanonicalGitExtra, CborValue, ChangeId, EntryKind, GitExtraHeader, GitUnusualMode,
    IntKeyMap, IntMapReader, PrincipalKind, ViaEntry,
};
use wot_proto::ObjectId;

use crate::{GitError, GitHashKind, GitOid, Result, oid_hex, parse_oid};

/// `git_map` value kind: a commit.
pub const GIT_KIND_COMMIT: u8 = 1;
/// Machine ID stamped into `by.via` for imports.
pub const WOT_GIT_MACHINE_ID: &str = "wot-git";

/// Pseudo extra-header key carrying a committer identity that differs from the author's.
pub const PSEUDO_COMMITTER: &[u8] = b"wot-committer";
/// Pseudo extra-header carrying an unparsable raw author line.
pub const PSEUDO_AUTHOR_RAW: &[u8] = b"wot-author-raw";
/// Pseudo extra-header carrying an unparsable raw committer line.
pub const PSEUDO_COMMITTER_RAW: &[u8] = b"wot-committer-raw";
/// Pseudo extra-header carrying `blake3(message)` when the message is not UTF-8.
pub const PSEUDO_MESSAGE_HASH: &[u8] = b"wot-message-blake3";

// ── git_map keys / values ───────────────────────────────────────────────────

fn repo_prefix(tag: u8, repo: &str) -> Result<Vec<u8>> {
    if repo.contains('\0') {
        return Err(GitError::Invalid("repo id contains NUL".into()));
    }
    let len = u16::try_from(repo.len())
        .map_err(|_| GitError::Invalid("repo id longer than 65535 bytes".into()))?;
    let mut k = Vec::with_capacity(3 + repo.len() + 52);
    k.push(tag);
    k.extend_from_slice(&len.to_be_bytes());
    k.extend_from_slice(repo.as_bytes());
    Ok(k)
}

/// Forward key: `0x01 | repo_len_u16 | repo | git_oid(20|32)`.
pub fn git_map_forward_key(repo: &str, oid: &GitOid) -> Result<Vec<u8>> {
    let mut k = repo_prefix(0x01, repo)?;
    k.extend_from_slice(oid.as_bytes());
    Ok(k)
}

/// Reverse key: `0x02 | repo_len_u16 | repo | wot_id(32) | git_oid(20|32)`.
pub fn git_map_reverse_key(repo: &str, wot_id: &ObjectId, oid: &GitOid) -> Result<Vec<u8>> {
    let mut k = repo_prefix(0x02, repo)?;
    k.extend_from_slice(wot_id.as_bytes());
    k.extend_from_slice(oid.as_bytes());
    Ok(k)
}

/// Reverse-key prefix finding every git OID mapped to `wot_id`.
pub fn git_map_reverse_prefix(repo: &str, wot_id: &ObjectId) -> Result<Vec<u8>> {
    let mut k = repo_prefix(0x02, repo)?;
    k.extend_from_slice(wot_id.as_bytes());
    Ok(k)
}

/// Reverse value: a `1B` presence tag.
pub const GIT_MAP_REVERSE_PRESENCE: [u8; 1] = [1];

/// §20.1 shard of the repository `main` ref: `wot_store::shard_for_ref(repo, "main")`.
#[must_use]
pub fn shard_for_repo(repo: &str) -> u8 {
    wot_store::shard_for_ref(repo, "main")
}

/// `main_seq` key: `shard_u8 | repo_len_u16 | repo | main_seq_u64` (big-endian).
pub fn main_seq_key(repo: &str, seq: u64) -> Result<Vec<u8>> {
    let mut k = main_seq_prefix(repo)?;
    k.extend_from_slice(&seq.to_be_bytes());
    Ok(k)
}

/// Prefix of every `main_seq` key of `repo`.
pub fn main_seq_prefix(repo: &str) -> Result<Vec<u8>> {
    let mut k = vec![shard_for_repo(repo)];
    let len = u16::try_from(repo.len())
        .map_err(|_| GitError::Invalid("repo id longer than 65535 bytes".into()))?;
    k.extend_from_slice(&len.to_be_bytes());
    k.extend_from_slice(repo.as_bytes());
    Ok(k)
}

/// `main_seq` value (72 B): `revision(32) | tree(32) | landed_ns_i64`.
#[must_use]
pub fn main_seq_value(rev: &ObjectId, tree: &ObjectId, landed_ns: i64) -> Vec<u8> {
    let mut v = Vec::with_capacity(72);
    v.extend_from_slice(rev.as_bytes());
    v.extend_from_slice(tree.as_bytes());
    v.extend_from_slice(&landed_ns.to_be_bytes());
    v
}

/// Decode a `main_seq` value into `(revision, tree, landed_ns)`.
pub fn parse_main_seq_value(v: &[u8]) -> Result<(ObjectId, ObjectId, i64)> {
    if v.len() != 72 {
        return Err(GitError::Invalid(format!(
            "main_seq value is {} bytes, expected 72",
            v.len()
        )));
    }
    let rev = ObjectId::from_slice(&v[..32]).map_err(|e| GitError::Invalid(e.to_string()))?;
    let tree = ObjectId::from_slice(&v[32..64]).map_err(|e| GitError::Invalid(e.to_string()))?;
    let mut ns = [0u8; 8];
    ns.copy_from_slice(&v[64..]);
    Ok((rev, tree, i64::from_be_bytes(ns)))
}

/// Forward `git_map` value:
/// `{0: wot_id(32), 1: git_kind_u8, 2: raw_headers_bstr, 3?: unusual_modes [{0: path, 1: mode}],
///   4?: empty_dirs [bstr], 5?: raw_message_bstr, 6?: raw_commit_blake3(32)}`.
///
/// `raw_headers` holds every commit header line after the `tree`/`parent` lines, byte-exact
/// (author, committer, `encoding`, `gpgsig`, extra headers …) **without** the blank separator.
/// Key `5` (an extension to §20.1) preserves the message verbatim when it is not valid UTF-8.
/// Key `6` records `blake3(raw_commit_bytes)` to detect hypothetical SHA-1 collision substitution on
/// incremental import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitMapEntry {
    pub wot_id: ObjectId,
    pub git_kind: u8,
    pub raw_headers: Vec<u8>,
    pub unusual_modes: Vec<GitUnusualMode>,
    pub empty_dirs: Vec<Vec<u8>>,
    pub raw_message: Option<Vec<u8>>,
    pub raw_commit_blake3: Option<ObjectId>,
}

impl GitMapEntry {
    /// Deterministic CBOR encoding.
    pub fn to_cbor_bytes(&self) -> Result<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::bytes(self.wot_id.as_bytes().as_slice()));
        m.insert(1, CborValue::uint(u64::from(self.git_kind)));
        m.insert(2, CborValue::bytes(self.raw_headers.as_slice()));
        if !self.unusual_modes.is_empty() {
            m.insert(
                3,
                CborValue::Array(
                    self.unusual_modes
                        .iter()
                        .map(|u| {
                            let mut um = IntKeyMap::new();
                            um.insert(0, CborValue::bytes(u.path.as_slice()));
                            um.insert(1, CborValue::uint(u64::from(u.mode)));
                            um.into_value()
                        })
                        .collect(),
                ),
            );
        }
        if !self.empty_dirs.is_empty() {
            m.insert(
                4,
                CborValue::Array(
                    self.empty_dirs
                        .iter()
                        .map(|p| CborValue::bytes(p.as_slice()))
                        .collect(),
                ),
            );
        }
        m.insert_opt(5, self.raw_message.as_ref(), |b| {
            CborValue::bytes(b.as_slice())
        });
        m.insert_opt(6, self.raw_commit_blake3.as_ref(), |id| {
            CborValue::bytes(id.as_bytes().as_slice())
        });
        Ok(m.encode()?)
    }

    /// Strict decode.
    pub fn from_cbor_bytes(bytes: &[u8]) -> Result<Self> {
        let val = CborValue::decode(bytes)?;
        let bad = |e: String| GitError::Invalid(format!("git_map value: {e}"));
        let mut r = IntMapReader::from_value(&val).map_err(|e| bad(e.to_owned()))?;
        let wot_id = match r.take_req(0).map_err(bad)? {
            CborValue::Bytes(b) => {
                ObjectId::from_slice(b).map_err(|e| GitError::Invalid(e.to_string()))?
            }
            _ => return Err(bad("key 0 must be bytes".into())),
        };
        let git_kind = r.take_req(1).map_err(bad)?.as_u8()?;
        let raw_headers = match r.take_req(2).map_err(bad)? {
            CborValue::Bytes(b) => b.clone(),
            _ => return Err(bad("key 2 must be bytes".into())),
        };
        let mut unusual_modes = Vec::new();
        if let Some(CborValue::Array(items)) = r.take_opt(3) {
            for item in items {
                let mut ir = IntMapReader::from_value(item).map_err(|e| bad(e.to_owned()))?;
                let path = match ir.take_req(0).map_err(bad)? {
                    CborValue::Bytes(b) => b.clone(),
                    _ => return Err(bad("unusual mode path must be bytes".into())),
                };
                let mode = ir.take_req(1).map_err(bad)?.as_u32()?;
                ir.finish().map_err(bad)?;
                unusual_modes.push(GitUnusualMode { path, mode });
            }
        }
        let mut empty_dirs = Vec::new();
        if let Some(CborValue::Array(items)) = r.take_opt(4) {
            for item in items {
                match item {
                    CborValue::Bytes(b) => empty_dirs.push(b.clone()),
                    _ => return Err(bad("empty dir must be bytes".into())),
                }
            }
        }
        let raw_message = match r.take_opt(5) {
            Some(CborValue::Bytes(b)) => Some(b.clone()),
            Some(_) => return Err(bad("key 5 must be bytes".into())),
            None => None,
        };
        let raw_commit_blake3 = match r.take_opt(6) {
            Some(CborValue::Bytes(b)) => {
                Some(ObjectId::from_slice(b).map_err(|e| GitError::Invalid(format!("key 6: {e}")))?)
            }
            Some(_) => return Err(bad("key 6 must be bytes".into())),
            None => None,
        };
        r.finish().map_err(bad)?;
        Ok(Self {
            wot_id,
            git_kind,
            raw_headers,
            unusual_modes,
            empty_dirs,
            raw_message,
            raw_commit_blake3,
        })
    }
}

// ── SHA-1 helper ────────────────────────────────────────────────────────────

/// git object kinds the bridge handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

impl ObjKind {
    /// Loose-object header name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Tree => "tree",
            Self::Commit => "commit",
            Self::Tag => "tag",
        }
    }

    /// Convert to the `gix` kind.
    #[must_use]
    pub const fn to_gix(self) -> gix::objs::Kind {
        match self {
            Self::Blob => gix::objs::Kind::Blob,
            Self::Tree => gix::objs::Kind::Tree,
            Self::Commit => gix::objs::Kind::Commit,
            Self::Tag => gix::objs::Kind::Tag,
        }
    }

    /// Convert from the `gix` kind.
    #[must_use]
    pub const fn from_gix(k: gix::objs::Kind) -> Self {
        match k {
            gix::objs::Kind::Blob => Self::Blob,
            gix::objs::Kind::Tree => Self::Tree,
            gix::objs::Kind::Commit => Self::Commit,
            gix::objs::Kind::Tag => Self::Tag,
        }
    }
}

/// Hash of a git object (`"<kind> <len>\0" || data`) using `sha1dc` for SHA-1 or SHA-256.
pub fn git_hash_for(hash_kind: GitHashKind, kind: ObjKind, data: &[u8]) -> Result<GitOid> {
    match gix::objs::compute_hash(hash_kind.to_gix(), kind.to_gix(), data) {
        Ok(id) => GitOid::from_slice(id.as_bytes()),
        Err(e) => Err(GitError::Collision {
            oid: "<sha1dc>".to_owned(),
            why: e.to_string(),
        }),
    }
}

/// SHA-1 of a git object (`"<kind> <len>\0" || data`).
pub fn git_hash(kind: ObjKind, data: &[u8]) -> Result<GitOid> {
    git_hash_for(GitHashKind::Sha1, kind, data)
}

// ── modes ───────────────────────────────────────────────────────────────────

/// Map a git tree-entry mode to `(kind, is_unusual)`; `None` for modes Wot cannot hold.
#[must_use]
pub fn classify_mode(mode: u32) -> Option<(EntryKind, bool)> {
    match mode {
        0o040_000 => Some((EntryKind::Tree, false)),
        0o120_000 => Some((EntryKind::Symlink, false)),
        0o160_000 => Some((EntryKind::Gitlink, false)),
        0o100_644 => Some((EntryKind::File, false)),
        0o100_755 => Some((EntryKind::Exec, false)),
        m if m & 0o170_000 == 0o100_000 => Some((
            if m & 0o111 != 0 {
                EntryKind::Exec
            } else {
                EntryKind::File
            },
            true,
        )),
        _ => None,
    }
}

/// The mode git writes for a Wot entry kind.
#[must_use]
pub fn default_mode(kind: EntryKind) -> Option<u32> {
    match kind {
        EntryKind::File => Some(0o100_644),
        EntryKind::Exec => Some(0o100_755),
        EntryKind::Symlink => Some(0o120_000),
        EntryKind::Tree => Some(0o040_000),
        EntryKind::Gitlink => Some(0o160_000),
        EntryKind::Conflict => None,
    }
}

// ── trees ───────────────────────────────────────────────────────────────────

/// One raw git tree entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTreeEntry {
    pub mode: u32,
    pub name: Vec<u8>,
    pub oid: GitOid,
}

/// Parse a raw git tree object body (strict: octal modes, no leading zeros, 20-byte SHA-1 or
/// 32-byte SHA-256 OIDs matching `hash_kind`).
pub fn parse_tree_with(data: &[u8], hash_kind: GitHashKind) -> Result<Vec<RawTreeEntry>> {
    let oid_len = hash_kind.len_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let sp = data[i..]
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| GitError::Repo("malformed tree: missing mode terminator".into()))?;
        let mode_txt = &data[i..i + sp];
        if mode_txt.is_empty()
            || mode_txt.len() > 7
            || mode_txt[0] == b'0'
            || !mode_txt.iter().all(|b| (b'0'..=b'7').contains(b))
        {
            return Err(GitError::Repo(format!(
                "malformed or non-canonical tree mode `{}`",
                String::from_utf8_lossy(mode_txt)
            )));
        }
        let mode = u32::from_str_radix(std::str::from_utf8(mode_txt).unwrap_or("0"), 8)
            .map_err(|_| GitError::Repo("bad tree mode".into()))?;
        i += sp + 1;
        let nul = data[i..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| GitError::Repo("malformed tree: missing name terminator".into()))?;
        let name = data[i..i + nul].to_vec();
        i += nul + 1;
        if i + oid_len > data.len() {
            return Err(GitError::Repo("malformed tree: truncated object id".into()));
        }
        let oid = GitOid::from_slice(&data[i..i + oid_len])?;
        i += oid_len;
        out.push(RawTreeEntry { mode, name, oid });
    }
    Ok(out)
}

/// Parse a raw SHA-1 git tree object body.
pub fn parse_tree(data: &[u8]) -> Result<Vec<RawTreeEntry>> {
    parse_tree_with(data, GitHashKind::Sha1)
}

/// Encode git tree entries (the caller supplies them in canonical order).
#[must_use]
pub fn encode_tree(entries: &[RawTreeEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(format!("{:o}", e.mode).as_bytes());
        out.push(b' ');
        out.extend_from_slice(&e.name);
        out.push(0);
        out.extend_from_slice(e.oid.as_bytes());
    }
    out
}

/// Git's canonical tree ordering comparison.
#[must_use]
pub fn tree_entry_cmp(a: &RawTreeEntry, b: &RawTreeEntry) -> std::cmp::Ordering {
    let mut ka = a.name.clone();
    if a.mode == 0o040_000 {
        ka.push(b'/');
    }
    let mut kb = b.name.clone();
    if b.mode == 0o040_000 {
        kb.push(b'/');
    }
    ka.cmp(&kb)
}

// ── commits ─────────────────────────────────────────────────────────────────

/// One logical commit header with its raw bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHeader {
    pub key: Vec<u8>,
    /// Logical value: continuation lines joined with `\n` (leading space removed).
    pub value: Vec<u8>,
    /// The header exactly as stored (including continuation lines and the final `\n`).
    pub raw: Vec<u8>,
}

/// A byte-exact decomposition of a git commit object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommit {
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
    /// Every header after `tree` / `parent` lines, raw, without the blank separator.
    pub raw_headers: Vec<u8>,
    pub headers: Vec<RawHeader>,
    pub message: Vec<u8>,
}

fn hex_line(line: &[u8], prefix: &[u8]) -> Option<GitOid> {
    let rest = line.strip_prefix(prefix)?;
    let rest = rest.strip_suffix(b"\n")?;
    let s = std::str::from_utf8(rest).ok()?;
    // Rebuilding writes lowercase, so uppercase would silently give the commit another ID.
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    parse_oid(s).ok()
}

fn next_line<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= data.len() {
        return None;
    }
    let end = data[*pos..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(data.len(), |p| *pos + p + 1);
    let line = &data[*pos..end];
    *pos = end;
    Some(line)
}

/// Parse a raw commit object. Errors on layouts that cannot be rebuilt byte-exactly.
pub fn parse_commit(data: &[u8]) -> Result<ParsedCommit> {
    let mut pos = 0usize;
    let first =
        next_line(data, &mut pos).ok_or_else(|| GitError::Repo("empty commit object".into()))?;
    let tree = hex_line(first, b"tree ")
        .ok_or_else(|| GitError::Repo("commit does not start with a `tree <oid>` line".into()))?;
    let mut parents = Vec::new();
    loop {
        let save = pos;
        match next_line(data, &mut pos) {
            Some(l) => {
                if let Some(p) = hex_line(l, b"parent ") {
                    if p.kind() != tree.kind() {
                        return Err(GitError::Repo(
                            "commit mixes SHA-1 and SHA-256 tree/parent object IDs".into(),
                        ));
                    }
                    parents.push(p);
                } else if l.starts_with(b"parent ") {
                    // Keeping it as an ordinary header would import the commit without its parent.
                    return Err(GitError::Repo("commit has a malformed `parent` line".into()));
                } else {
                    pos = save;
                    break;
                }
            }
            None => break,
        }
    }
    let hdr_start = pos;
    let mut headers: Vec<RawHeader> = Vec::new();
    let mut sep_found = false;
    while let Some(line) = next_line(data, &mut pos) {
        if line == b"\n" {
            sep_found = true;
            break;
        }
        if !line.ends_with(b"\n") {
            return Err(GitError::Repo("commit header line lacks a newline".into()));
        }
        if line[0] == b' ' {
            let last = headers
                .last_mut()
                .ok_or_else(|| GitError::Repo("continuation line before any header".into()))?;
            last.value.push(b'\n');
            last.value.extend_from_slice(&line[1..line.len() - 1]);
            last.raw.extend_from_slice(line);
        } else {
            let body = &line[..line.len() - 1];
            let (key, value) = match body.iter().position(|&b| b == b' ') {
                Some(sp) => (body[..sp].to_vec(), body[sp + 1..].to_vec()),
                None => (body.to_vec(), Vec::new()),
            };
            headers.push(RawHeader {
                key,
                value,
                raw: line.to_vec(),
            });
        }
    }
    if !sep_found {
        return Err(GitError::Repo(
            "commit has no blank line before the message".into(),
        ));
    }
    let hdr_end = pos - 1; // exclude the blank separator line
    Ok(ParsedCommit {
        tree,
        parents,
        raw_headers: data[hdr_start..hdr_end].to_vec(),
        headers,
        message: data[pos..].to_vec(),
    })
}

/// Rebuild a commit object from its parts (inverse of [`parse_commit`]).
#[must_use]
pub fn encode_commit(
    tree: &GitOid,
    parents: &[GitOid],
    raw_headers: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_headers.len() + message.len() + 128);
    out.extend_from_slice(format!("tree {}\n", oid_hex(tree)).as_bytes());
    for p in parents {
        out.extend_from_slice(format!("parent {}\n", oid_hex(p)).as_bytes());
    }
    out.extend_from_slice(raw_headers);
    out.push(b'\n');
    out.extend_from_slice(message);
    out
}

impl ParsedCommit {
    /// The logical value of the first header named `key`.
    #[must_use]
    pub fn header(&self, key: &[u8]) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|h| h.key == key)
            .map(|h| h.value.as_slice())
    }
}

/// A parsed `Name <email> <secs> <tz>` identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ident {
    pub name: Vec<u8>,
    pub email: Vec<u8>,
    pub secs: i64,
    pub tz_min: i32,
    /// `Name <email>` exactly as it appears (no timestamp).
    pub name_email: Vec<u8>,
    /// All of name, email, seconds and zone parsed cleanly.
    pub ok: bool,
}

/// Parse a git identity header value.
#[must_use]
pub fn parse_ident(v: &[u8]) -> Ident {
    let mut id = Ident::default();
    let Some(gt) = v.iter().rposition(|&b| b == b'>') else {
        id.name_email = v.to_vec();
        return id;
    };
    let Some(lt) = v[..gt].iter().rposition(|&b| b == b'<') else {
        id.name_email = v[..=gt].to_vec();
        return id;
    };
    id.name = v[..lt].strip_suffix(b" ").unwrap_or(&v[..lt]).to_vec();
    id.email = v[lt + 1..gt].to_vec();
    id.name_email = v[..=gt].to_vec();
    let rest = std::str::from_utf8(&v[gt + 1..]).unwrap_or("").trim();
    let mut it = rest.split(' ');
    let secs = it.next().and_then(|s| s.parse::<i64>().ok());
    let tz = it.next().and_then(parse_tz);
    if let (Some(s), Some(t), None) = (secs, tz, it.next()) {
        id.secs = s;
        id.tz_min = t;
        id.ok = true;
    }
    id
}

fn parse_tz(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    if b.len() != 5 || !(b[0] == b'+' || b[0] == b'-') || !b[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let hh: i32 = s[1..3].parse().ok()?;
    let mm: i32 = s[3..5].parse().ok()?;
    let m = hh * 60 + mm;
    Some(if b[0] == b'-' { -m } else { m })
}

/// Format minutes east of UTC as `+HHMM` / `-HHMM`.
#[must_use]
pub fn format_tz(tz_min: i32) -> String {
    let sign = if tz_min < 0 { '-' } else { '+' };
    let a = tz_min.unsigned_abs();
    format!("{sign}{:02}{:02}", a / 60, a % 60)
}

fn is_gpg_key(k: &[u8]) -> bool {
    k == b"gpgsig" || k == b"gpgsig-sha256"
}

/// Build `canonical_git_extra` (§22.2 item 9) for one commit: GPG headers, a non-UTF-8 encoding
/// marker, extra headers, unusual tree modes and empty directories. Lists are sorted
/// canonically so the resulting `git_meta_hash` is deterministic.
#[must_use]
pub fn canonical_extra_for_commit(
    pc: &ParsedCommit,
    unusual: &[GitUnusualMode],
    empties: &[Vec<u8>],
) -> CanonicalGitExtra {
    let mut gpg = Vec::new();
    for h in &pc.headers {
        if is_gpg_key(&h.key) {
            gpg.extend_from_slice(&h.raw);
        }
    }
    let msg_utf8 = std::str::from_utf8(&pc.message).is_ok();
    let enc = pc.header(b"encoding");
    let enc_non_utf8 = enc.filter(|e| {
        let l = String::from_utf8_lossy(e).to_ascii_lowercase();
        !e.is_empty() && l != "utf-8" && l != "utf8"
    });
    let non_utf8_encoding = match (enc_non_utf8, msg_utf8) {
        (Some(e), _) => Some(String::from_utf8_lossy(e).into_owned()),
        (None, false) => Some("binary".to_owned()),
        (None, true) => None,
    };

    let mut extra_headers: Vec<GitExtraHeader> = pc
        .headers
        .iter()
        .filter(|h| {
            !matches!(h.key.as_slice(), b"author" | b"committer" | b"encoding")
                && !is_gpg_key(&h.key)
        })
        .map(|h| GitExtraHeader {
            key: h.key.clone(),
            value: h.value.clone(),
        })
        .collect();

    let author = pc.header(b"author").map(parse_ident);
    let committer = pc.header(b"committer").map(parse_ident);
    if let Some(a) = &author
        && !a.ok
    {
        extra_headers.push(GitExtraHeader {
            key: PSEUDO_AUTHOR_RAW.to_vec(),
            value: pc.header(b"author").unwrap_or_default().to_vec(),
        });
    }
    if let Some(c) = &committer {
        if !c.ok {
            extra_headers.push(GitExtraHeader {
                key: PSEUDO_COMMITTER_RAW.to_vec(),
                value: pc.header(b"committer").unwrap_or_default().to_vec(),
            });
        }
        let same = author
            .as_ref()
            .is_some_and(|a| a.name == c.name && a.email == c.email);
        if !same {
            extra_headers.push(GitExtraHeader {
                key: PSEUDO_COMMITTER.to_vec(),
                value: c.name_email.clone(),
            });
        }
    }
    if !msg_utf8 {
        extra_headers.push(GitExtraHeader {
            key: PSEUDO_MESSAGE_HASH.to_vec(),
            value: hex::encode(blake3::hash(&pc.message).as_bytes()).into_bytes(),
        });
    }

    let mut unusual_modes = unusual.to_vec();
    unusual_modes.sort_by(|a, b| a.path.cmp(&b.path));
    let mut empty_dir_paths = empties.to_vec();
    empty_dir_paths.sort();
    CanonicalGitExtra {
        raw_gpg_headers: (!gpg.is_empty()).then_some(gpg),
        non_utf8_encoding,
        extra_headers,
        unusual_modes,
        empty_dir_paths,
    }
}

// ── identities, change IDs, `by` ────────────────────────────────────────────

/// Deterministic UUIDv7-shaped change ID for an imported commit (re-importing is idempotent).
#[must_use]
pub fn derive_change_id(repo: &str, git_oid: &GitOid, commit_secs: i64) -> ChangeId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wot-git-change-id-v1\0");
    hasher.update(repo.as_bytes());
    hasher.update(b"\0");
    hasher.update(git_oid.as_bytes());
    let h = *hasher.finalize().as_bytes();
    let ms = u64::try_from(commit_secs.max(0))
        .unwrap_or(0)
        .saturating_mul(1000)
        & 0xFFFF_FFFF_FFFF;
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    b[6] = 0x70 | (h[0] & 0x0f);
    b[7] = h[1];
    b[8] = 0x80 | (h[2] & 0x3f);
    b[9..].copy_from_slice(&h[3..10]);
    ChangeId::from_bytes(b)
}

/// Deterministic change ID for brain-made revisions (reconciliation merges).
#[must_use]
pub fn derive_change_id_from(seed: &[u8]) -> ChangeId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"wot-git-brain-change-id-v1\0");
    hasher.update(seed);
    let h = *hasher.finalize().as_bytes();
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = 0x70 | (b[6] & 0x0f);
    b[8] = 0x80 | (b[8] & 0x3f);
    ChangeId::from_bytes(b)
}

/// Who imports are attributed to: the repository's root owner, via the `wot-git` machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportIdentity {
    pub owner_user_id: String,
    pub owner_name: String,
    pub owner_email: String,
    pub machine_id: String,
}

impl Default for ImportIdentity {
    fn default() -> Self {
        Self {
            owner_user_id: "root".into(),
            owner_name: "Wot Root".into(),
            owner_email: "root@wot.local".into(),
            machine_id: WOT_GIT_MACHINE_ID.into(),
        }
    }
}

impl ImportIdentity {
    /// The `by` chain stamped on imported revisions.
    #[must_use]
    pub fn by_chain(&self) -> ByChain {
        ByChain {
            user_id: self.owner_user_id.clone(),
            via: vec![ViaEntry {
                kind: PrincipalKind::Machine,
                id: self.machine_id.clone(),
            }],
            name: self.owner_name.clone(),
            email: self.owner_email.clone(),
        }
    }
}

/// LFS pointer detection: such blobs round-trip verbatim (the large file is never fetched).
#[must_use]
pub fn is_lfs_pointer(blob: &[u8]) -> bool {
    blob.len() < 1024 && blob.starts_with(b"version https://git-lfs.github.com/spec/v1\n")
}

// ── trailers ────────────────────────────────────────────────────────────────

fn clean_ident_part(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '<' | '>' | '\n' | '\r' | '\0'))
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `Name <email>` safe for a git identity or trailer.
#[must_use]
pub fn format_name_email(name: &str, email: &str) -> String {
    format!("{} <{}>", clean_ident_part(name), clean_ident_part(email))
}

fn is_trailer_line(line: &str) -> bool {
    let Some((k, v)) = line.split_once(": ") else {
        return false;
    };
    !v.trim().is_empty()
        && k.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Append `Co-authored-by:` / `Wot-Session:` style trailers to a commit message.
///
/// The result always ends with exactly one `\n`; trailers are appended to an existing trailing
/// trailer block, otherwise separated by one blank line; exact duplicates are skipped, so the
/// operation is idempotent.
#[must_use]
pub fn format_message_with_trailers(description: &str, trailers: &[(String, String)]) -> String {
    let body = description.trim_end_matches(['\n', '\r', ' ', '\t']);
    let mut lines: Vec<String> = Vec::new();
    for (k, v) in trailers {
        let l = format!("{k}: {}", v.replace(['\n', '\r'], " "));
        if !lines.contains(&l) {
            lines.push(l);
        }
    }
    let existing: BTreeSet<&str> = body.lines().collect();
    lines.retain(|l| !existing.contains(l.as_str()));
    if lines.is_empty() {
        return if body.is_empty() {
            String::new()
        } else {
            format!("{body}\n")
        };
    }
    let last_para = body.rsplit("\n\n").next().unwrap_or("");
    let has_block =
        body.contains("\n\n") && !last_para.is_empty() && last_para.lines().all(is_trailer_line);
    let mut out = String::from(body);
    if body.is_empty() {
        // trailers only
    } else if has_block {
        out.push('\n');
    } else {
        out.push_str("\n\n");
    }
    out.push_str(&lines.join("\n"));
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_map_keys_match_spec_layout() {
        let oid = GitOid::from([7u8; 20]);
        let k = git_map_forward_key("repo", &oid).unwrap();
        assert_eq!(k[0], 0x01);
        assert_eq!(&k[1..3], &[0, 4]);
        assert_eq!(&k[3..7], b"repo");
        assert_eq!(&k[7..], oid.as_bytes());
        let wid = ObjectId::hash_bytes(b"x");
        let r = git_map_reverse_key("repo", &wid, &oid).unwrap();
        assert_eq!(r[0], 0x02);
        assert_eq!(&r[7..39], wid.as_bytes());
        assert_eq!(&r[39..], oid.as_bytes());
        assert!(r.starts_with(&git_map_reverse_prefix("repo", &wid).unwrap()));
        assert!(git_map_forward_key("a\0b", &oid).is_err());

        let oid256 = GitOid::from([8u8; 32]);
        let k256 = git_map_forward_key("repo", &oid256).unwrap();
        assert_eq!(&k256[7..], oid256.as_bytes());
        assert_ne!(k, k256);
    }

    #[test]
    fn git_map_entry_cbor_roundtrip() {
        let e = GitMapEntry {
            wot_id: ObjectId::hash_bytes(b"rev"),
            git_kind: GIT_KIND_COMMIT,
            raw_headers: b"author A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n".to_vec(),
            unusual_modes: vec![GitUnusualMode {
                path: b"a/b".to_vec(),
                mode: 0o100_664,
            }],
            empty_dirs: vec![b"d".to_vec()],
            raw_message: Some(vec![0xff, b'\n']),
            raw_commit_blake3: Some(ObjectId::hash_bytes(b"raw commit")),
        };
        let bytes = e.to_cbor_bytes().unwrap();
        assert_eq!(GitMapEntry::from_cbor_bytes(&bytes).unwrap(), e);
        let minimal = GitMapEntry {
            unusual_modes: vec![],
            empty_dirs: vec![],
            raw_message: None,
            raw_commit_blake3: None,
            ..e
        };
        let b2 = minimal.to_cbor_bytes().unwrap();
        assert_eq!(GitMapEntry::from_cbor_bytes(&b2).unwrap(), minimal);
    }

    #[test]
    fn modes_map_per_spec() {
        assert_eq!(classify_mode(0o100_644), Some((EntryKind::File, false)));
        assert_eq!(classify_mode(0o100_755), Some((EntryKind::Exec, false)));
        assert_eq!(classify_mode(0o120_000), Some((EntryKind::Symlink, false)));
        assert_eq!(classify_mode(0o160_000), Some((EntryKind::Gitlink, false)));
        assert_eq!(classify_mode(0o040_000), Some((EntryKind::Tree, false)));
        assert_eq!(classify_mode(0o100_664), Some((EntryKind::File, true)));
        assert_eq!(classify_mode(0o100_775), Some((EntryKind::Exec, true)));
        assert_eq!(classify_mode(0o020_000), None);
    }

    #[test]
    fn tree_roundtrip_and_zero_padded_rejected() {
        let entries = vec![
            RawTreeEntry {
                mode: 0o100_644,
                name: b"a".to_vec(),
                oid: GitOid::from([1; 20]),
            },
            RawTreeEntry {
                mode: 0o040_000,
                name: b"d".to_vec(),
                oid: GitOid::from([2; 20]),
            },
        ];
        let raw = encode_tree(&entries);
        assert_eq!(parse_tree(&raw).unwrap(), entries);
        let mut padded = b"040000 d\0".to_vec();
        padded.extend_from_slice(&[0; 20]);
        assert!(parse_tree(&padded).is_err());

        let entries256 = vec![
            RawTreeEntry {
                mode: 0o100_644,
                name: b"a".to_vec(),
                oid: GitOid::from([3; 32]),
            },
            RawTreeEntry {
                mode: 0o160_000,
                name: b"sub".to_vec(),
                oid: GitOid::from([4; 32]),
            },
        ];
        let raw256 = encode_tree(&entries256);
        assert_eq!(
            parse_tree_with(&raw256, GitHashKind::Sha256).unwrap(),
            entries256
        );
    }

    #[test]
    fn commit_parse_encode_exact() {
        let raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
parent 1111111111111111111111111111111111111111\n\
author A <a@x> 1700000000 +0100\n\
committer B <b@x> 1700000100 -0530\n\
gpgsig -----BEGIN-----\n \n abc\n -----END-----\n\
x-extra v\n\nmsg\n\ntrailer: 1\n";
        let pc = parse_commit(raw).unwrap();
        assert_eq!(pc.parents.len(), 1);
        assert_eq!(pc.headers.len(), 4);
        assert_eq!(
            pc.header(b"gpgsig").unwrap(),
            b"-----BEGIN-----\n\nabc\n-----END-----"
        );
        assert_eq!(
            encode_commit(&pc.tree, &pc.parents, &pc.raw_headers, &pc.message),
            raw
        );
        let a = parse_ident(pc.header(b"author").unwrap());
        assert!(a.ok);
        assert_eq!((a.secs, a.tz_min), (1_700_000_000, 60));
        let c = parse_ident(pc.header(b"committer").unwrap());
        assert_eq!(c.tz_min, -330);
        assert_eq!(format_tz(-330), "-0530");
        let extra = canonical_extra_for_commit(&pc, &[], &[]);
        assert!(extra.raw_gpg_headers.is_some());
        assert!(extra.extra_headers.iter().any(|h| h.key == b"x-extra"));
        assert!(
            extra
                .extra_headers
                .iter()
                .any(|h| h.key == PSEUDO_COMMITTER)
        );
        assert!(extra.git_meta_hash().unwrap().is_some());
    }

    #[test]
    fn plain_commit_has_no_meta_hash() {
        let raw = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
author A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nhi\n";
        let pc = parse_commit(raw).unwrap();
        assert!(
            canonical_extra_for_commit(&pc, &[], &[])
                .git_meta_hash()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn trailers_format_and_idempotent() {
        let t = vec![
            (
                "Co-authored-by".to_owned(),
                "Bob <bob@example.com>".to_owned(),
            ),
            ("Wot-Session".to_owned(), "s123".to_owned()),
        ];
        let m = format_message_with_trailers("Fix bug\n\nDetails here.\n", &t);
        assert_eq!(
            m,
            "Fix bug\n\nDetails here.\n\nCo-authored-by: Bob <bob@example.com>\nWot-Session: s123\n"
        );
        assert_eq!(format_message_with_trailers(&m, &t), m);
        let m2 =
            format_message_with_trailers("subject\n\nbody\n\nSigned-off-by: X <x@y>\n", &t[1..]);
        assert_eq!(
            m2,
            "subject\n\nbody\n\nSigned-off-by: X <x@y>\nWot-Session: s123\n"
        );
    }

    #[test]
    fn commit_parse_encode_sha256_and_reject_mixed() {
        let raw256 = b"tree 6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321\n\
parent 1111111111111111111111111111111111111111111111111111111111111111\n\
author A <a@x> 1700000000 +0000\n\
committer A <a@x> 1700000000 +0000\n\nsha256 msg\n";
        let pc = parse_commit(raw256).unwrap();
        assert_eq!(pc.tree.kind(), GitHashKind::Sha256);
        assert_eq!(
            encode_commit(&pc.tree, &pc.parents, &pc.raw_headers, &pc.message),
            raw256
        );

        let mixed = b"tree 6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321\n\
parent 1111111111111111111111111111111111111111\n\
author A <a@x> 1 +0000\ncommitter A <a@x> 1 +0000\n\nbad\n";
        assert!(parse_commit(mixed).is_err());
    }

    #[test]
    fn change_id_is_deterministic_v7() {
        let oid1 = GitOid::from([1; 20]);
        let oid2 = GitOid::from([2; 20]);
        let a = derive_change_id("r", &oid1, 1_700_000_000);
        assert_eq!(a, derive_change_id("r", &oid1, 1_700_000_000));
        assert_ne!(a, derive_change_id("r", &oid2, 1_700_000_000));
        assert_eq!(a.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn lfs_pointers_detected() {
        assert!(is_lfs_pointer(
            b"version https://git-lfs.github.com/spec/v1\noid sha256:ab\nsize 1\n"
        ));
        assert!(!is_lfs_pointer(b"hello"));
    }
}
