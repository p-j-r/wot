//! Unified Forge Model (`ForgeItems`, `ForgePosts`, `ExternalMedia`) & Change↔Issue automation (§4).
//!
//! All Markdown bodies live as standard CAS `BlobObject`s (`body_blob_id`); primary `ForgeItems`
//! metadata rows stay strictly bounded (`<= 4 KiB`) so list/filter queries stay fast and compact.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wot_merge::read_blob_bytes;
use wot_model::{CborValue, ChangeId, IntKeyMap, PrincipalKind, RESERVED_BRAIN_USER_ID, SessionContext};
use wot_proto::{ObjectId, WireErrorCode};
use wot_store::fjall_kv::{
    external_media_blake3_idx_key, external_media_primary_key, external_media_s3_outbox_key,
    external_media_sha256_idx_key, forge_items_counter_key, forge_items_primary_key,
    forge_items_sort_key, forge_items_uuid_key, forge_posts_key,
};
use wot_store::{KvPartition, StoreBackend, StoreError, WriteBatch};

use crate::api::{WotVcsEngine, cid_str, norm_path, principal_of, status_str};
use crate::traits::{VcsError, VcsResult, bytes, oid, reader, req, text};

/// Hard ceiling on primary `ForgeItems` CBOR metadata value (bodies live in CAS).
pub const MAX_FORGE_ITEM_META_BYTES: usize = 4096;
/// Max labels per item so metadata fits comfortably inside 4 KiB.
pub const MAX_FORGE_LABELS: usize = 32;
/// Max title byte length (§4.2).
pub const MAX_FORGE_TITLE_BYTES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ForgeKind {
    Issue = 0,
    Discussion = 1,
}

impl ForgeKind {
    pub fn from_str_arg(s: &str) -> VcsResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "issue" => Ok(Self::Issue),
            "discussion" => Ok(Self::Discussion),
            other => Err(VcsError::invalid(format!("invalid thread kind `{other}` (expected issue or discussion)"))),
        }
    }

    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::Issue),
            1 => Ok(Self::Discussion),
            _ => Err(VcsError::corrupt("invalid ForgeKind tag")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Discussion => "discussion",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ForgeStatus {
    Open = 0,
    InProgress = 1,
    Closed = 2,
    Locked = 3,
    Answered = 4,
}

impl ForgeStatus {
    pub fn from_str_arg(s: &str) -> VcsResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "in_progress" => Ok(Self::InProgress),
            "closed" => Ok(Self::Closed),
            "locked" => Ok(Self::Locked),
            "answered" => Ok(Self::Answered),
            other => Err(VcsError::invalid(format!("invalid thread status `{other}`"))),
        }
    }

    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::Open),
            1 => Ok(Self::InProgress),
            2 => Ok(Self::Closed),
            3 => Ok(Self::Locked),
            4 => Ok(Self::Answered),
            _ => Err(VcsError::corrupt("invalid ForgeStatus tag")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InProgress => "in_progress",
            Self::Closed => "closed",
            Self::Locked => "locked",
            Self::Answered => "answered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CloseReason {
    Landed = 0,
    NotPlanned = 1,
    Duplicate = 2,
}

impl CloseReason {
    pub fn from_str_arg(s: &str) -> VcsResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "landed" => Ok(Self::Landed),
            "not_planned" => Ok(Self::NotPlanned),
            "duplicate" => Ok(Self::Duplicate),
            other => Err(VcsError::invalid(format!("invalid close reason `{other}`"))),
        }
    }

    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::Landed),
            1 => Ok(Self::NotPlanned),
            2 => Ok(Self::Duplicate),
            _ => Err(VcsError::corrupt("invalid CloseReason tag")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Landed => "landed",
            Self::NotPlanned => "not_planned",
            Self::Duplicate => "duplicate",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ChangeEdgeKind {
    Resolves = 0,
    References = 1,
}

impl ChangeEdgeKind {
    pub fn from_str_arg(s: &str) -> VcsResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "resolves" => Ok(Self::Resolves),
            "references" => Ok(Self::References),
            other => Err(VcsError::invalid(format!("invalid edge kind `{other}` (expected resolves or references)"))),
        }
    }

    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::Resolves),
            1 => Ok(Self::References),
            _ => Err(VcsError::corrupt("invalid ChangeEdgeKind tag")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolves => "resolves",
            Self::References => "references",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaOwnerKind {
    None = 0,
    Issue = 1,
    ForgePost = 2,
    ReviewComment = 3,
}

impl MediaOwnerKind {
    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Issue),
            2 => Ok(Self::ForgePost),
            3 => Ok(Self::ReviewComment),
            _ => Err(VcsError::corrupt("invalid MediaOwnerKind tag")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MediaState {
    Pending = 0,
    Attached = 1,
    Purged = 2,
}

impl MediaState {
    pub fn from_u8(v: u8) -> VcsResult<Self> {
        match v {
            0 => Ok(Self::Pending),
            1 => Ok(Self::Attached),
            2 => Ok(Self::Purged),
            _ => Err(VcsError::corrupt("invalid MediaState tag")),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Attached => "attached",
            Self::Purged => "purged",
        }
    }
}

/// Canonical `AttachmentRefMap` stored inside `ForgeItems`, `ForgePosts`, `ReviewComments[7]`,
/// and `ExternalMedia` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRef {
    pub storage_kind_u8: u8,
    pub attachment_id: [u8; 16],
    pub sha256: [u8; 32],
    pub blob_id: Option<ObjectId>,
    pub s3_key: Option<String>,
    pub filename: String,
    pub content_type: String,
    pub byte_len: u64,
    pub uploaded_by: String,
    pub uploaded_ns: i64,
}

impl AttachmentRef {
    #[must_use]
    pub fn to_cbor_value(&self) -> CborValue {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(u64::from(self.storage_kind_u8)));
        m.insert(1, CborValue::bytes(&self.attachment_id[..]));
        m.insert(2, CborValue::bytes(&self.sha256[..]));
        m.insert_opt(3, self.blob_id, |id| CborValue::bytes(id.as_bytes().as_slice()));
        m.insert_opt(4, self.s3_key.as_deref(), CborValue::text);
        m.insert(5, CborValue::text(&self.filename));
        m.insert(6, CborValue::text(&self.content_type));
        m.insert(7, CborValue::uint(self.byte_len));
        m.insert(8, CborValue::text(&self.uploaded_by));
        m.insert(9, CborValue::sint(self.uploaded_ns));
        m.into_value()
    }

    pub fn from_cbor_value(v: &CborValue) -> VcsResult<Self> {
        let mut r = reader(v)?;
        let storage_kind_u8 = req(&mut r, 0)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?;
        let att_vec = bytes(req(&mut r, 1)?)?;
        let attachment_id: [u8; 16] = att_vec
            .try_into()
            .map_err(|_| VcsError::corrupt("attachment_id must be 16 bytes"))?;
        let sha_vec = bytes(req(&mut r, 2)?)?;
        let sha256: [u8; 32] = sha_vec
            .try_into()
            .map_err(|_| VcsError::corrupt("sha256 must be 32 bytes"))?;
        let blob_id = r.take_opt(3).map(oid).transpose()?;
        let s3_key = r.take_opt(4).map(text).transpose()?;
        let filename = text(req(&mut r, 5)?)?;
        let content_type = text(req(&mut r, 6)?)?;
        let byte_len = req(&mut r, 7)?.as_u64().map_err(|e| VcsError::corrupt(e.to_string()))?;
        let uploaded_by = text(req(&mut r, 8)?)?;
        let uploaded_ns = req(&mut r, 9)?.as_i64().map_err(|e| VcsError::corrupt(e.to_string()))?;
        crate::traits::finish(r)?;
        Ok(Self {
            storage_kind_u8,
            attachment_id,
            sha256,
            blob_id,
            s3_key,
            filename,
            content_type,
            byte_len,
            uploaded_by,
            uploaded_ns,
        })
    }
}

#[must_use]
pub fn encode_attachment_refs_array(refs: &[AttachmentRef]) -> CborValue {
    CborValue::Array(refs.iter().map(AttachmentRef::to_cbor_value).collect())
}

pub fn decode_attachment_refs_array(v: &CborValue) -> VcsResult<Vec<AttachmentRef>> {
    let CborValue::Array(items) = v else {
        return Err(VcsError::corrupt("attachments must be CBOR array"));
    };
    items.iter().map(AttachmentRef::from_cbor_value).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedChangeEdge {
    pub change_id: ChangeId,
    pub kind: ChangeEdgeKind,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalMediaRecord {
    pub attachment: AttachmentRef,
    pub state: MediaState,
    pub owner_kind: MediaOwnerKind,
    pub owner_key: Option<Vec<u8>>,
    pub immutable_acl_path: Option<String>,
    pub expires_ns: Option<i64>,
    pub purge_meta: Option<(i64, u64)>,
    pub s3_enc_meta: Option<Vec<u8>>,
}

impl ExternalMediaRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, self.attachment.to_cbor_value());
        m.insert(1, CborValue::uint(u64::from(self.state as u8)));
        m.insert(2, CborValue::uint(u64::from(self.owner_kind as u8)));
        m.insert_opt(3, self.owner_key.as_deref(), CborValue::bytes);
        m.insert_opt(4, self.immutable_acl_path.as_deref(), |s| CborValue::bytes(s.as_bytes()));
        m.insert_opt(5, self.expires_ns, CborValue::sint);
        if let Some((ns, epoch)) = self.purge_meta {
            let mut pm = IntKeyMap::new();
            pm.insert(0, CborValue::sint(ns));
            pm.insert(1, CborValue::uint(epoch));
            m.insert(6, pm.into_value());
        }
        m.insert_opt(7, self.s3_enc_meta.as_deref(), CborValue::bytes);
        Ok(m.encode()?)
    }

    pub fn decode(raw: &[u8]) -> VcsResult<Self> {
        let val = CborValue::decode(raw)?;
        let mut r = reader(&val)?;
        let attachment = AttachmentRef::from_cbor_value(req(&mut r, 0)?)?;
        let state = MediaState::from_u8(req(&mut r, 1)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?)?;
        let owner_kind = MediaOwnerKind::from_u8(req(&mut r, 2)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?)?;
        let owner_key = r.take_opt(3).map(bytes).transpose()?;
        let immutable_acl_path = r
            .take_opt(4)
            .map(bytes)
            .transpose()?
            .map(|b| String::from_utf8(b).map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let expires_ns = r
            .take_opt(5)
            .map(|x| x.as_i64().map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let purge_meta = if let Some(pv) = r.take_opt(6) {
            let mut pr = reader(pv)?;
            let ns = req(&mut pr, 0)?.as_i64().map_err(|e| VcsError::corrupt(e.to_string()))?;
            let ep = req(&mut pr, 1)?.as_u64().map_err(|e| VcsError::corrupt(e.to_string()))?;
            crate::traits::finish(pr)?;
            Some((ns, ep))
        } else {
            None
        };
        let s3_enc_meta = r.take_opt(7).map(bytes).transpose()?;
        crate::traits::finish(r)?;
        Ok(Self {
            attachment,
            state,
            owner_kind,
            owner_key,
            immutable_acl_path,
            expires_ns,
            purge_meta,
            s3_enc_meta,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeItemRecord {
    pub kind: ForgeKind,
    pub uuid: [u8; 16],
    pub title: String,
    pub body_blob_id: ObjectId,
    pub by_principal: String,
    pub status: ForgeStatus,
    pub close_reason: Option<CloseReason>,
    pub labels: Vec<String>,
    pub assignees: Vec<String>,
    pub linked_changes: Vec<LinkedChangeEdge>,
    pub created_ns: i64,
    pub updated_ns: i64,
    pub closed_ns: Option<i64>,
    pub closed_by: Option<String>,
    pub category: Option<String>,
    pub answer_post_seq: Option<u32>,
    pub attachments: Vec<AttachmentRef>,
    pub path_scope: Option<String>,
    pub via_agent: bool,
}

impl ForgeItemRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::uint(u64::from(self.kind as u8)));
        m.insert(1, CborValue::bytes(&self.uuid[..]));
        m.insert(2, CborValue::text(&self.title));
        m.insert(3, CborValue::bytes(self.body_blob_id.as_bytes().as_slice()));
        m.insert(4, CborValue::text(&self.by_principal));
        m.insert(5, CborValue::uint(u64::from(self.status as u8)));
        m.insert_opt(6, self.close_reason, |r| CborValue::uint(u64::from(r as u8)));
        m.insert(
            7,
            CborValue::Array(self.labels.iter().map(CborValue::text).collect()),
        );
        m.insert(
            8,
            CborValue::Array(self.assignees.iter().map(CborValue::text).collect()),
        );
        m.insert(
            9,
            CborValue::Array(
                self.linked_changes
                    .iter()
                    .map(|e| {
                        let mut lm = IntKeyMap::new();
                        lm.insert(0, CborValue::bytes(e.change_id.as_bytes().as_slice()));
                        lm.insert(1, CborValue::uint(u64::from(e.kind as u8)));
                        lm.insert(2, CborValue::Bool(e.active));
                        lm.into_value()
                    })
                    .collect(),
            ),
        );
        m.insert(10, CborValue::sint(self.created_ns));
        m.insert(11, CborValue::sint(self.updated_ns));
        m.insert_opt(12, self.closed_ns, CborValue::sint);
        m.insert_opt(13, self.closed_by.as_deref(), CborValue::text);
        m.insert_opt(14, self.category.as_deref(), CborValue::text);
        m.insert_opt(15, self.answer_post_seq, |s| CborValue::uint(u64::from(s)));
        if !self.attachments.is_empty() {
            m.insert(16, encode_attachment_refs_array(&self.attachments));
        }
        m.insert_opt(17, self.path_scope.as_deref(), |p| CborValue::bytes(p.as_bytes()));
        if self.via_agent {
            m.insert(18, CborValue::Bool(true));
        }
        let encoded = m.encode()?;
        if encoded.len() > MAX_FORGE_ITEM_META_BYTES {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("forge item metadata {}B exceeds 4 KiB cap", encoded.len()),
            ));
        }
        Ok(encoded)
    }

    pub fn decode(raw: &[u8]) -> VcsResult<Self> {
        let val = CborValue::decode(raw)?;
        let mut r = reader(&val)?;
        let kind = ForgeKind::from_u8(req(&mut r, 0)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?)?;
        let uuid_b = bytes(req(&mut r, 1)?)?;
        let uuid: [u8; 16] = uuid_b
            .try_into()
            .map_err(|_| VcsError::corrupt("forge item uuid must be 16 bytes"))?;
        let title = text(req(&mut r, 2)?)?;
        let body_blob_id = oid(req(&mut r, 3)?)?;
        let by_principal = text(req(&mut r, 4)?)?;
        let status = ForgeStatus::from_u8(req(&mut r, 5)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?)?;
        let close_reason = r
            .take_opt(6)
            .map(|x| x.as_u8().map_err(|e| VcsError::corrupt(e.to_string())).and_then(CloseReason::from_u8))
            .transpose()?;
        let labels = match req(&mut r, 7)? {
            CborValue::Array(a) => a.iter().map(text).collect::<VcsResult<Vec<_>>>()?,
            _ => return Err(VcsError::corrupt("labels must be array")),
        };
        let assignees = match req(&mut r, 8)? {
            CborValue::Array(a) => a.iter().map(text).collect::<VcsResult<Vec<_>>>()?,
            _ => return Err(VcsError::corrupt("assignees must be array")),
        };
        let mut linked_changes = Vec::new();
        let CborValue::Array(links) = req(&mut r, 9)? else {
            return Err(VcsError::corrupt("linked_changes must be array"));
        };
        for l in links {
            let mut lr = reader(l)?;
            let cid_b = bytes(req(&mut lr, 0)?)?;
            let cid_arr: [u8; 16] = cid_b
                .try_into()
                .map_err(|_| VcsError::corrupt("linked change_id must be 16 bytes"))?;
            let edge_u8 = req(&mut lr, 1)?.as_u8().map_err(|e| VcsError::corrupt(e.to_string()))?;
            let active = matches!(req(&mut lr, 2)?, CborValue::Bool(true));
            crate::traits::finish(lr)?;
            linked_changes.push(LinkedChangeEdge {
                change_id: ChangeId::from(Uuid::from_bytes(cid_arr)),
                kind: ChangeEdgeKind::from_u8(edge_u8)?,
                active,
            });
        }
        let created_ns = req(&mut r, 10)?.as_i64().map_err(|e| VcsError::corrupt(e.to_string()))?;
        let updated_ns = req(&mut r, 11)?.as_i64().map_err(|e| VcsError::corrupt(e.to_string()))?;
        let closed_ns = r
            .take_opt(12)
            .map(|x| x.as_i64().map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let closed_by = r.take_opt(13).map(text).transpose()?;
        let category = r.take_opt(14).map(text).transpose()?;
        let answer_post_seq = r
            .take_opt(15)
            .map(|x| x.as_u32().map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let attachments = r
            .take_opt(16)
            .map(decode_attachment_refs_array)
            .transpose()?
            .unwrap_or_default();
        let path_scope = r
            .take_opt(17)
            .map(bytes)
            .transpose()?
            .map(|b| String::from_utf8(b).map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let via_agent = matches!(r.take_opt(18), Some(CborValue::Bool(true)));
        crate::traits::finish(r)?;
        Ok(Self {
            kind,
            uuid,
            title,
            body_blob_id,
            by_principal,
            status,
            close_reason,
            labels,
            assignees,
            linked_changes,
            created_ns,
            updated_ns,
            closed_ns,
            closed_by,
            category,
            answer_post_seq,
            attachments,
            path_scope,
            via_agent,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgePostRecord {
    pub by_principal: String,
    pub body_blob_id: ObjectId,
    pub created_ns: i64,
    pub edited_ns: Option<i64>,
    pub deleted: bool,
    pub reply_to_seq: Option<u32>,
    pub attachments: Vec<AttachmentRef>,
    pub via_agent: bool,
}

impl ForgePostRecord {
    pub fn encode(&self) -> VcsResult<Vec<u8>> {
        let mut m = IntKeyMap::new();
        m.insert(0, CborValue::text(&self.by_principal));
        m.insert(1, CborValue::bytes(self.body_blob_id.as_bytes().as_slice()));
        m.insert(2, CborValue::sint(self.created_ns));
        m.insert_opt(3, self.edited_ns, CborValue::sint);
        if self.deleted {
            m.insert(4, CborValue::Bool(true));
        }
        m.insert_opt(5, self.reply_to_seq, |s| CborValue::uint(u64::from(s)));
        if !self.attachments.is_empty() {
            m.insert(6, encode_attachment_refs_array(&self.attachments));
        }
        if self.via_agent {
            m.insert(7, CborValue::Bool(true));
        }
        Ok(m.encode()?)
    }

    pub fn decode(raw: &[u8]) -> VcsResult<Self> {
        let val = CborValue::decode(raw)?;
        let mut r = reader(&val)?;
        let by_principal = text(req(&mut r, 0)?)?;
        let body_blob_id = oid(req(&mut r, 1)?)?;
        let created_ns = req(&mut r, 2)?.as_i64().map_err(|e| VcsError::corrupt(e.to_string()))?;
        let edited_ns = r
            .take_opt(3)
            .map(|x| x.as_i64().map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let deleted = matches!(r.take_opt(4), Some(CborValue::Bool(true)));
        let reply_to_seq = r
            .take_opt(5)
            .map(|x| x.as_u32().map_err(|e| VcsError::corrupt(e.to_string())))
            .transpose()?;
        let attachments = r
            .take_opt(6)
            .map(decode_attachment_refs_array)
            .transpose()?
            .unwrap_or_default();
        let via_agent = matches!(r.take_opt(7), Some(CborValue::Bool(true)));
        crate::traits::finish(r)?;
        Ok(Self {
            by_principal,
            body_blob_id,
            created_ns,
            edited_ns,
            deleted,
            reply_to_seq,
            attachments,
            via_agent,
        })
    }
}

fn parse_att_id(raw: &str) -> VcsResult<[u8; 16]> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("att_")
        .or_else(|| trimmed.strip_prefix("upload_"))
        .unwrap_or(trimmed);
    if let Ok(u) = Uuid::parse_str(stripped) {
        return Ok(*u.as_bytes());
    }
    let decoded = hex::decode(stripped).map_err(|_| VcsError::invalid("invalid attachment/upload ID"))?;
    decoded
        .try_into()
        .map_err(|_| VcsError::invalid("attachment/upload ID must be 16 bytes"))
}

fn format_att_id(id: &[u8; 16]) -> String {
    Uuid::from_bytes(*id).to_string()
}

fn validate_category(cat: Option<&str>) -> VcsResult<Option<String>> {
    let Some(c) = cat.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let lower = c.to_ascii_lowercase();
    match lower.as_str() {
        "q_and_a" | "rfc" | "general" => Ok(Some(lower)),
        other => Err(VcsError::invalid(format!("invalid discussion category `{other}` (expected q_and_a, rfc, or general)"))),
    }
}

/// Inspect attachment purge status directly against `ExternalMedia` and `PurgeEpochs`.
#[must_use]
pub fn attachment_json_with_live_purge(
    store: &dyn StoreBackend,
    repo: &str,
    att: &AttachmentRef,
) -> Value {
    let em_rec = store
        .kv_get(
            KvPartition::ExternalMedia,
            &external_media_primary_key(repo, &att.attachment_id),
        )
        .ok()
        .flatten()
        .and_then(|b| ExternalMediaRecord::decode(&b).ok());

    let blob_purged = att
        .blob_id
        .is_some_and(|bid| store.is_purged(&bid).unwrap_or(false));
    let purged = blob_purged || em_rec.as_ref().is_some_and(|r| r.state == MediaState::Purged);

    json!({
        "attachment_id": format_att_id(&att.attachment_id),
        "storage_kind": if att.storage_kind_u8 == 0 { "cas" } else { "s3" },
        "blob_id": att.blob_id.map(|id| id.to_string()),
        "s3_key": att.s3_key,
        "sha256": format!("sha256:{}", hex::encode(att.sha256)),
        "filename": att.filename,
        "content_type": att.content_type,
        "byte_len": att.byte_len,
        "uploaded_by": att.uploaded_by,
        "uploaded_ns": att.uploaded_ns,
        "purged": purged,
        "purge_meta": em_rec.and_then(|r| r.purge_meta.map(|(ns, ep)| json!({"purged_ns": ns, "epoch": ep}))),
    })
}

/// Validate single-use principal-bound `upload_ids`, transition `ExternalMedia` `pending -> attached`,
/// lock `immutable_acl_path`, and return resolved `AttachmentRef` list.
#[allow(clippy::too_many_arguments)]
pub fn validate_pending_leases(
    store: &dyn StoreBackend,
    repo: &str,
    caller_principal: &str,
    upload_ids: &[String],
    now_ns: i64,
) -> VcsResult<Vec<(Vec<u8>, ExternalMediaRecord)>> {
    let mut recs = Vec::with_capacity(upload_ids.len());
    for raw_id in upload_ids {
        let att_id = parse_att_id(raw_id)?;
        let pk = external_media_primary_key(repo, &att_id);
        let Some(raw) = store.kv_get(KvPartition::ExternalMedia, &pk)? else {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("attachment upload `{raw_id}` not found"),
            ));
        };
        let rec = ExternalMediaRecord::decode(&raw)?;
        if rec.state == MediaState::Purged {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("attachment `{raw_id}` has been purged"),
            ));
        }
        if rec.state != MediaState::Pending {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{raw_id}` was already attached"),
            ));
        }
        if rec.attachment.uploaded_by != caller_principal {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{raw_id}` belongs to another principal"),
            ));
        }
        if let Some(exp) = rec.expires_ns
            && now_ns >= exp
        {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{raw_id}` lease expired"),
            ));
        }
        recs.push((pk, rec));
    }
    Ok(recs)
}

pub fn finalize_validated_leases(
    mut recs: Vec<(Vec<u8>, ExternalMediaRecord)>,
    owner_kind: MediaOwnerKind,
    owner_key: Vec<u8>,
    immutable_acl_path: Option<&str>,
    batch: &mut WriteBatch,
) -> VcsResult<Vec<AttachmentRef>> {
    let mut out = Vec::with_capacity(recs.len());
    for (pk, rec) in &mut recs {
        rec.state = MediaState::Attached;
        rec.owner_kind = owner_kind;
        rec.owner_key = Some(owner_key.clone());
        if let Some(p) = immutable_acl_path {
            rec.immutable_acl_path = Some(p.to_owned());
        }
        rec.expires_ns = None;
        batch.put(KvPartition::ExternalMedia, pk.clone(), rec.encode()?);
        out.push(rec.attachment.clone());
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn consume_attachment_leases(
    store: &dyn StoreBackend,
    repo: &str,
    caller_principal: &str,
    owner_kind: MediaOwnerKind,
    owner_key: Vec<u8>,
    immutable_acl_path: Option<&str>,
    upload_ids: &[String],
    now_ns: i64,
    batch: &mut WriteBatch,
) -> VcsResult<Vec<AttachmentRef>> {
    let recs = validate_pending_leases(store, repo, caller_principal, upload_ids, now_ns)?;
    finalize_validated_leases(recs, owner_kind, owner_key, immutable_acl_path, batch)
}

fn read_cas_markdown(store: &dyn StoreBackend, id: &ObjectId) -> VcsResult<(Option<String>, bool)> {
    match read_blob_bytes(store, id).map_err(VcsError::from) {
        Ok(b) => Ok((Some(String::from_utf8_lossy(&b).into_owned()), false)),
        Err(VcsError { code: WireErrorCode::Purged, .. }) => Ok((None, true)),
        Err(e) => Err(e),
    }
}

fn forge_scope_allowed(c: &SessionContext, scope: &str, mutates: bool) -> bool {
    if !matches!(c.principal_kind, PrincipalKind::AgentSession) && c.via.is_empty() {
        return true;
    }
    let Some(allow) = &c.grant.cli_allow else {
        // Explicit least-privilege: gated admin scopes still require explicit grant for agents.
        return !matches!(
            scope,
            "issue:triage"
                | "issue:close"
                | "issue:reopen"
                | "discussion:lock"
                | "discussion:accept_answer"
                | "attachment:purge"
        );
    };
    if matches!(scope, "attachment:purge") {
        return false;
    }
    if allow.contains(scope) || allow.contains("*") {
        return true;
    }
    let _ = mutates;
    forge_scope_method_alias_allowed(allow, scope)
}

pub(crate) fn forge_scope_method_alias_allowed(
    allow: &std::collections::BTreeSet<String>,
    scope: &str,
) -> bool {
    match scope {
        "issue:read" | "discussion:read" => {
            allow.contains("thread_list") || allow.contains("thread_get")
        }
        "attachment:read" => {
            allow.contains("attachment_info") || allow.contains("attachment_s3_read_meta")
        }
        "issue:create" => allow.contains("thread_create"),
        "issue:comment" | "discussion:comment" => allow.contains("thread_post_create"),
        "issue:link" => allow.contains("thread_link_change"),
        "issue:triage" => allow.contains("thread_edit") || allow.contains("thread_promote"),
        "issue:close" => allow.contains("thread_close"),
        "issue:reopen" => allow.contains("thread_reopen"),
        "discussion:accept_answer" => allow.contains("thread_accept_answer"),
        "discussion:lock" => allow.contains("thread_lock"),
        "attachment:upload" => {
            allow.contains("attachment_stage")
                || allow.contains("attachment_upload_init")
                || allow.contains("attachment_upload_chunk")
                || allow.contains("attachment_upload_finish")
                || allow.contains("attachment_s3_stage")
                || allow.contains("attachment_s3_complete")
        }
        _ => false,
    }
}

#[derive(Debug)]
struct StagedAttachmentUpload {
    repo: String,
    filename: String,
    content_type: String,
    uploaded_by: String,
    total_len: usize,
    expires_ns: i64,
    buf: Vec<u8>,
}

const MAX_PENDING_STAGING_BYTES: usize = 256 * 1024 * 1024;
const MAX_CHUNK_FRAME_BYTES: usize = 2 * 1024 * 1024;

fn pending_attachment_uploads() -> &'static Mutex<HashMap<String, StagedAttachmentUpload>> {
    static MAP: OnceLock<Mutex<HashMap<String, StagedAttachmentUpload>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn evict_expired_staged_uploads(map: &mut HashMap<String, StagedAttachmentUpload>, now_ns: i64) {
    map.retain(|_, v| now_ns < v.expires_ns);
}

fn validate_stage_filename(filename: &str) -> VcsResult<&str> {
    let clean = filename.trim();
    if clean.is_empty()
        || clean.len() > 256
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains('\0')
    {
        return Err(VcsError::invalid("invalid attachment filename"));
    }
    Ok(clean)
}

fn ensure_forge_scope(c: &SessionContext, scope: &str, mutates: bool) -> VcsResult<()> {
    if !forge_scope_allowed(c, scope, mutates) {
        return Err(VcsError::new(
            WireErrorCode::GrantDenied,
            format!("agent session grant does not include scope `{scope}`"),
        ));
    }
    Ok(())
}

impl WotVcsEngine<'_> {
    /// Stage an attachment into CAS `BlobObject` + `ExternalMedia (pending)` computing BLAKE3 &
    /// SHA-256 server-side (zero client digest trust).
    pub fn attachment_stage(
        &self,
        c: &SessionContext,
        repo: &str,
        filename: &str,
        content_type: &str,
        data: &[u8],
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        if data.len() as u64 > self.cfg.max_blob_bytes {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                format!("attachment {}B exceeds max {}B", data.len(), self.cfg.max_blob_bytes),
            ));
        }
        let clean_name = filename.trim();
        if clean_name.is_empty() || clean_name.len() > 256 || clean_name.contains('/') || clean_name.contains('\\') || clean_name.contains('\0') {
            return Err(VcsError::invalid("invalid attachment filename"));
        }

        let (blob_id, size) = wot_merge::write_blob_bytes(self.store, data)?;
        let sha256: [u8; 32] = Sha256::digest(data).into();
        let blake3_raw: [u8; 32] = *blob_id.as_bytes();
        let att_uuid = Uuid::now_v7();
        let att_id = *att_uuid.as_bytes();
        let now_ns = self.now();
        let expires_ns = now_ns.saturating_add(900_000_000_000); // 15 minutes
        let who = principal_of(c);

        let att_ref = AttachmentRef {
            storage_kind_u8: 0,
            attachment_id: att_id,
            sha256,
            blob_id: Some(blob_id),
            s3_key: None,
            filename: clean_name.to_owned(),
            content_type: content_type.trim().to_owned(),
            byte_len: size,
            uploaded_by: who.clone(),
            uploaded_ns: now_ns,
        };

        let rec = ExternalMediaRecord {
            attachment: att_ref,
            state: MediaState::Pending,
            owner_kind: MediaOwnerKind::None,
            owner_key: None,
            immutable_acl_path: None,
            expires_ns: Some(expires_ns),
            purge_meta: None,
            s3_enc_meta: None,
        };

        let mut batch = WriteBatch::new();
        batch.put(
            KvPartition::ExternalMedia,
            external_media_primary_key(repo, &att_id),
            rec.encode()?,
        );
        batch.put(
            KvPartition::ExternalMedia,
            external_media_blake3_idx_key(&blake3_raw, repo, &att_id),
            Vec::new(),
        );
        batch.put(
            KvPartition::ExternalMedia,
            external_media_sha256_idx_key(&sha256, repo, &att_id),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        let upload_id = format!("att_{}", hex::encode(att_id));
        Ok(json!({
            "upload_id": upload_id,
            "attachment_id": att_uuid.to_string(),
            "blob_id": blob_id.to_string(),
            "sha256": format!("sha256:{}", hex::encode(sha256)),
            "filename": clean_name,
            "content_type": content_type.trim(),
            "byte_len": size,
            "expires_ns": expires_ns,
        }))
    }

    pub fn attachment_upload_init(
        &self,
        c: &SessionContext,
        repo: &str,
        filename: &str,
        content_type: &str,
        total_len: u64,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        let clean_name = validate_stage_filename(filename)?;
        if total_len > self.cfg.max_blob_bytes {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                format!(
                    "attachment {}B exceeds max {}B",
                    total_len, self.cfg.max_blob_bytes
                ),
            ));
        }
        let total_usize = usize::try_from(total_len).map_err(|_| {
            VcsError::new(WireErrorCode::SizeLimitExceeded, "attachment size overflows address space")
        })?;
        let now_ns = self.now();
        let expires_ns = now_ns.saturating_add(900_000_000_000);
        let stage_id = format!("stg_{}", hex::encode(Uuid::now_v7().as_bytes()));
        let mut guard = pending_attachment_uploads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_expired_staged_uploads(&mut guard, now_ns);
        let cur_total: usize = guard.values().map(|s| s.total_len).sum();
        if cur_total.saturating_add(total_usize) > MAX_PENDING_STAGING_BYTES {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                "server attachment staging buffer capacity temporarily full",
            ));
        }
        guard.insert(
            stage_id.clone(),
            StagedAttachmentUpload {
                repo: repo.to_owned(),
                filename: clean_name.to_owned(),
                content_type: content_type.trim().to_owned(),
                uploaded_by: principal_of(c),
                total_len: total_usize,
                expires_ns,
                buf: Vec::with_capacity(total_usize.min(1024 * 1024)),
            },
        );
        Ok(json!({
            "stage_id": stage_id,
            "chunk_max_bytes": 1024 * 1024,
            "expires_ns": expires_ns,
        }))
    }

    pub fn attachment_upload_chunk(
        &self,
        c: &SessionContext,
        repo: &str,
        stage_id: &str,
        offset: u64,
        chunk: &[u8],
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        if chunk.len() > MAX_CHUNK_FRAME_BYTES {
            return Err(VcsError::new(
                WireErrorCode::FrameTooLarge,
                "upload chunk exceeds 2 MiB frame limit",
            ));
        }
        let now_ns = self.now();
        let who = principal_of(c);
        let mut guard = pending_attachment_uploads()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        evict_expired_staged_uploads(&mut guard, now_ns);
        let Some(entry) = guard.get_mut(stage_id) else {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload stage `{stage_id}` not found or expired"),
            ));
        };
        if entry.repo != repo || entry.uploaded_by != who {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload stage `{stage_id}` belongs to another repo or principal"),
            ));
        }
        let cur_len = entry.buf.len() as u64;
        if offset != cur_len {
            return Err(VcsError::invalid(format!(
                "expected chunk offset {cur_len}, got {offset}"
            )));
        }
        if entry.buf.len().saturating_add(chunk.len()) > entry.total_len {
            return Err(VcsError::new(
                WireErrorCode::SizeLimitExceeded,
                "upload chunks exceed declared total_len",
            ));
        }
        entry.buf.extend_from_slice(chunk);
        Ok(json!({
            "stage_id": stage_id,
            "received": entry.buf.len() as u64,
        }))
    }

    pub fn attachment_upload_finish(
        &self,
        c: &SessionContext,
        repo: &str,
        stage_id: &str,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        let now_ns = self.now();
        let who = principal_of(c);
        let entry = {
            let mut guard = pending_attachment_uploads()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            evict_expired_staged_uploads(&mut guard, now_ns);
            let Some(existing) = guard.get(stage_id) else {
                return Err(VcsError::new(
                    WireErrorCode::LeaseRejected,
                    format!("upload stage `{stage_id}` not found or expired"),
                ));
            };
            if existing.repo != repo || existing.uploaded_by != who {
                return Err(VcsError::new(
                    WireErrorCode::LeaseRejected,
                    format!("upload stage `{stage_id}` belongs to another repo or principal"),
                ));
            }
            guard.remove(stage_id).expect("checked present")
        };
        if entry.buf.len() != entry.total_len {
            return Err(VcsError::invalid(format!(
                "upload incomplete: received {}B of {}B",
                entry.buf.len(),
                entry.total_len
            )));
        }
        self.attachment_stage(c, repo, &entry.filename, &entry.content_type, &entry.buf)
    }

    pub fn attachment_info(&self, c: &SessionContext, repo: &str, id_str: &str) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:read", false)?;
        let att_id = parse_att_id(id_str)?;
        let Some(raw) = self
            .store
            .kv_get(KvPartition::ExternalMedia, &external_media_primary_key(repo, &att_id))?
        else {
            return Err(VcsError::not_found(format!("attachment `{id_str}` not found")));
        };
        let rec = ExternalMediaRecord::decode(&raw)?;
        self.check_attachment_record_acl(c, repo, &rec)?;
        let mut out = attachment_json_with_live_purge(self.store, repo, &rec.attachment);
        if let Some(obj) = out.as_object_mut() {
            obj.insert("state".to_owned(), json!(rec.state.as_str()));
            obj.insert("acl_path".to_owned(), json!(rec.immutable_acl_path));
        }
        Ok(out)
    }

    pub fn attachment_read_cas(&self, c: &SessionContext, repo: &str, id_str: &str) -> VcsResult<(AttachmentRef, Vec<u8>)> {
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:read", false)?;
        let att_id = parse_att_id(id_str)?;
        let Some(raw) = self
            .store
            .kv_get(KvPartition::ExternalMedia, &external_media_primary_key(repo, &att_id))?
        else {
            return Err(VcsError::not_found(format!("attachment `{id_str}` not found")));
        };
        let rec = ExternalMediaRecord::decode(&raw)?;
        self.check_attachment_record_acl(c, repo, &rec)?;
        if rec.state == MediaState::Purged {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("attachment `{id_str}` has been physically purged"),
            ));
        }
        let Some(blob_id) = rec.attachment.blob_id else {
            return Err(VcsError::not_found("attachment has no CAS blob digest"));
        };
        let bytes = read_blob_bytes(self.store, &blob_id)?;
        Ok((rec.attachment, bytes))
    }

    fn check_attachment_record_acl(
        &self,
        c: &SessionContext,
        repo: &str,
        rec: &ExternalMediaRecord,
    ) -> VcsResult<()> {
        if let Some(path) = &rec.immutable_acl_path {
            self.check_read(c, repo, path)?;
        } else {
            match (&rec.owner_kind, &rec.owner_key) {
                (MediaOwnerKind::Issue, Some(okey)) => {
                    if let Some(iraw) = self.store.kv_get(KvPartition::ForgeItems, okey)?
                        && let Ok(item) = ForgeItemRecord::decode(&iraw)
                        && let Some(ps) = &item.path_scope
                    {
                        self.check_read(c, repo, ps)?;
                    }
                }
                (MediaOwnerKind::ForgePost, Some(okey)) => {
                    // `forge_posts` key: `repo_len_u16 | repo | item_num_u64/big | post_seq_u32/big`.
                    let pfx_len = 2 + repo.len();
                    if okey.len() == pfx_len + 12 {
                        let num = u64::from_be_bytes(okey[pfx_len..pfx_len + 8].try_into().expect("8"));
                        let ikey = forge_items_primary_key(repo, num);
                        if let Some(iraw) = self.store.kv_get(KvPartition::ForgeItems, &ikey)?
                            && let Ok(item) = ForgeItemRecord::decode(&iraw)
                            && let Some(ps) = &item.path_scope
                        {
                            self.check_read(c, repo, ps)?;
                        }
                    }
                }
                (MediaOwnerKind::ReviewComment, Some(okey)) if okey.len() >= 4 => {
                    let mut root_key = okey[..okey.len() - 4].to_vec();
                    root_key.extend_from_slice(&0u32.to_be_bytes());
                    if let Some(craw) = self.store.kv_get(KvPartition::ReviewComments, &root_key)?
                        && let Ok(cval) = CborValue::decode(&craw)
                        && let Ok(mut cr) = reader(&cval)
                        && let Some(Ok(pb)) = cr.take_opt(1).map(bytes)
                        && let Ok(pstr) = String::from_utf8(pb)
                    {
                        self.check_read(c, repo, &pstr)?;
                    }
                }
                _ => {}
            }
        }
        if rec.state == MediaState::Pending
            && rec.attachment.uploaded_by != principal_of(c)
            && c.user_id != RESERVED_BRAIN_USER_ID
        {
            return Err(VcsError::new(
                WireErrorCode::AclDenied,
                "pending unattached upload belongs to another principal",
            ));
        }
        Ok(())
    }

    fn external_media_records_for_blob(
        &self,
        blob_id: &ObjectId,
        filter_repo: Option<&str>,
    ) -> VcsResult<Vec<(String, ExternalMediaRecord)>> {
        let mut idx_prefix = Vec::with_capacity(33);
        idx_prefix.push(0x02);
        idx_prefix.extend_from_slice(blob_id.as_bytes());
        let mut out = Vec::new();
        for (k, _) in self
            .store
            .kv_prefix_scan(KvPartition::ExternalMedia, &idx_prefix)?
        {
            if k.len() < 33 + 2 + 16 {
                continue;
            }
            let rlen = u16::from_be_bytes([k[33], k[34]]) as usize;
            if k.len() != 35 + rlen + 16 {
                continue;
            }
            let Ok(r_name) = std::str::from_utf8(&k[35..35 + rlen]) else {
                continue;
            };
            if let Some(want) = filter_repo
                && r_name != want
            {
                continue;
            }
            let att_id: [u8; 16] = k[35 + rlen..].try_into().expect("16");
            if let Some(raw) = self
                .store
                .kv_get(KvPartition::ExternalMedia, &external_media_primary_key(r_name, &att_id))?
                && let Ok(rec) = ExternalMediaRecord::decode(&raw)
            {
                out.push((r_name.to_owned(), rec));
            }
        }
        Ok(out)
    }

    fn blob_exists_at_readable_repo_path(
        &self,
        c: &SessionContext,
        repo: &str,
        blob_id: &ObjectId,
    ) -> VcsResult<bool> {
        let mut tree_roots = Vec::new();
        if let Some((_, tip_entry)) = crate::traits::main_tip(self.store, repo)? {
            tree_roots.push(tip_entry.tree);
        }
        for (_, meta) in crate::traits::scan_change_metas(self.store, repo)? {
            if let Some(tip_rev_id) = meta.tip()
                && let Ok(rev) = self.rev(&tip_rev_id)
                && !tree_roots.contains(&rev.tree)
            {
                tree_roots.push(rev.tree);
            }
        }
        for root in tree_roots {
            let mut found_readable = false;
            crate::api::walk_leaves(self.store, &root, "", &mut |path, ent| {
                if crate::api::entry_oid(ent) == Some(*blob_id) && self.can_read(c, repo, path) {
                    found_readable = true;
                    return Ok(false);
                }
                Ok(true)
            })?;
            if found_readable {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Authenticate and authorize a `stream_blob` request against session liveness, repository
    /// ACLs, attachment metadata (`KvPartition::ExternalMedia`), `attachment:read` grant scopes,
    /// and `path_scope` / directory ACL restrictions.
    pub fn authorize_stream_blob(
        &self,
        c: &SessionContext,
        repo: Option<&str>,
        blob_id: &ObjectId,
        attachment_id: Option<&str>,
    ) -> VcsResult<()> {
        self.ensure_active(c)?;

        if let Some(att_str) = attachment_id {
            let Some(repo) = repo else {
                return Err(VcsError::invalid(
                    "stream_blob with `attachment_id` requires `repo`",
                ));
            };
            self.check_repo(c, repo)?;
            ensure_forge_scope(c, "attachment:read", false)?;
            let att_id = parse_att_id(att_str)?;
            let Some(raw) = self
                .store
                .kv_get(KvPartition::ExternalMedia, &external_media_primary_key(repo, &att_id))?
            else {
                return Err(VcsError::not_found(format!(
                    "attachment `{att_str}` not found"
                )));
            };
            let rec = ExternalMediaRecord::decode(&raw)?;
            self.check_attachment_record_acl(c, repo, &rec)?;
            if rec.state == MediaState::Purged {
                return Err(VcsError::new(
                    WireErrorCode::Purged,
                    format!("attachment `{att_str}` has been physically purged"),
                ));
            }
            if rec.attachment.blob_id != Some(*blob_id) {
                return Err(VcsError::new(
                    WireErrorCode::AclDenied,
                    "attachment blob digest mismatch",
                ));
            }
            return Ok(());
        }

        let Some(repo) = repo else {
            if crate::api::is_agent(c) {
                return Err(VcsError::new(
                    WireErrorCode::GrantDenied,
                    "agent_token stream_blob requires explicit `repo` scope",
                ));
            }
            let att_recs = self.external_media_records_for_blob(blob_id, None)?;
            if !att_recs.is_empty() {
                let mut last_err = None;
                for (att_repo, rec) in &att_recs {
                    let res = (|| -> VcsResult<()> {
                        self.check_repo(c, att_repo)?;
                        ensure_forge_scope(c, "attachment:read", false)?;
                        self.check_attachment_record_acl(c, att_repo, rec)?;
                        if rec.state == MediaState::Purged {
                            return Err(VcsError::new(
                                WireErrorCode::Purged,
                                "attachment has been physically purged",
                            ));
                        }
                        Ok(())
                    })();
                    match res {
                        Ok(()) => return Ok(()),
                        Err(e) => last_err = Some(e),
                    }
                }
                if let Some(e) = last_err {
                    return Err(e);
                }
            }
            if !self.cfg.acls.repos.is_empty() && c.user_id != wot_model::RESERVED_BRAIN_USER_ID {
                return Err(VcsError::new(
                    WireErrorCode::GrantDenied,
                    "stream_blob requires explicit `repo` scope when repository ACLs are configured",
                ));
            }
            return Ok(());
        };

        self.check_repo(c, repo)?;
        let att_recs = self.external_media_records_for_blob(blob_id, Some(repo))?;
        if !att_recs.is_empty() {
            let mut last_err = None;
            for (_, rec) in &att_recs {
                let res = (|| -> VcsResult<()> {
                    ensure_forge_scope(c, "attachment:read", false)?;
                    self.check_attachment_record_acl(c, repo, rec)?;
                    if rec.state == MediaState::Purged {
                        return Err(VcsError::new(
                            WireErrorCode::Purged,
                            "attachment has been physically purged",
                        ));
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => return Ok(()),
                    Err(e) => last_err = Some(e),
                }
            }
            if !self.blob_exists_at_readable_repo_path(c, repo, blob_id)?
                && let Some(e) = last_err
            {
                return Err(e);
            }
            return Ok(());
        }

        let has_repo_acl_rules = self
            .cfg
            .acls
            .repos
            .get(repo)
            .is_some_and(|rules| !rules.is_empty());
        let has_narrow_grant = crate::api::is_agent(c)
            || !c.grant.deny_prefixes.is_empty()
            || (!c.grant.ro_prefixes.contains("") && !c.grant.rw_prefixes.contains(""));
        if c.user_id != RESERVED_BRAIN_USER_ID && (has_repo_acl_rules || has_narrow_grant)
            && !self.blob_exists_at_readable_repo_path(c, repo, blob_id)?
        {
            let code = if crate::api::is_agent(c) || has_narrow_grant {
                WireErrorCode::GrantDenied
            } else {
                WireErrorCode::AclDenied
            };
            return Err(VcsError::new(
                code,
                format!("blob {blob_id} is not readable under `{repo}` path permissions"),
            ));
        }
        Ok(())
    }

    // ── Pure-Metadata S3/R2 Encrypted Attachment Ops (§5.2) ────────────────

    fn ensure_s3_owner(&self, c: &SessionContext, repo_opt: Option<&str>) -> VcsResult<()> {
        self.ensure_active(c)?;
        if crate::api::is_agent(c)
            || !c.is_user_own_session()
            || c.principal_kind != PrincipalKind::User
        {
            return Err(VcsError::new(
                WireErrorCode::UserSessionRequired,
                "S3 media management operations require a human owner session",
            ));
        }
        if c.user_id == RESERVED_BRAIN_USER_ID
            || self.brain_owners()?.iter().any(|o| o == &c.user_id)
        {
            return Ok(());
        }
        if let Some(repo) = repo_opt
            && let Ok(tc) = self.tip_config(repo)
            && self.is_root_owner(&tc, &c.user_id)?
        {
            return Ok(());
        }
        Err(VcsError::new(
            WireErrorCode::AclDenied,
            "owner privileges required for external media operation",
        ))
    }

    fn latest_purge_epoch(&self) -> VcsResult<u64> {
        let mut max_epoch = 0u64;
        for (k, _) in self.store.kv_prefix_scan(KvPartition::PurgeEpochs, &[0x01])? {
            if k.len() >= 9
                && let Ok(arr) = k[1..9].try_into()
            {
                max_epoch = max_epoch.max(u64::from_be_bytes(arr));
            }
        }
        for (_, v) in self.store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x01])? {
            if let Ok(rec) = ExternalMediaRecord::decode(&v)
                && let Some((_, ep)) = rec.purge_meta
            {
                max_epoch = max_epoch.max(ep);
            }
        }
        Ok(max_epoch)
    }

    /// Stage a pure-metadata S3 encrypted attachment (`storage_kind_u8 = 1`, `blob_id = None`).
    /// Never stored in `FjallPackStore` or indexed in `collect_all_gc_roots`.
    #[allow(clippy::too_many_arguments)]
    pub fn attachment_s3_stage(
        &self,
        c: &SessionContext,
        repo: &str,
        filename: &str,
        content_type: &str,
        byte_len: u64,
        sha256_hex: Option<&str>,
        s3_key_opt: Option<&str>,
        s3_prefix_opt: Option<&str>,
        s3_enc_meta: Option<&[u8]>,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        let clean_name = validate_stage_filename(filename)?;
        let clean_ct = content_type.trim();
        if clean_ct.is_empty() || clean_ct.len() > 256 {
            return Err(VcsError::invalid("invalid attachment content_type"));
        }
        if let Some(meta) = s3_enc_meta
            && (meta.is_empty() || meta.len() > 4096)
        {
            return Err(VcsError::invalid("s3_enc_meta length must be 1..=4096 bytes"));
        }

        let sha256 = match sha256_hex {
            Some(s) if !s.trim().is_empty() => parse_sha256_hex_32(s)?,
            _ => [0u8; 32],
        };
        let att_uuid = Uuid::now_v7();
        let att_id = *att_uuid.as_bytes();
        let s3_key = match s3_key_opt {
            Some(k) => validate_s3_key(k)?,
            None => {
                let pfx = normalize_s3_prefix(s3_prefix_opt.unwrap_or(""));
                format!("{pfx}enc/{att_uuid}")
            }
        };

        let now_ns = self.now();
        let expires_ns = now_ns.saturating_add(900_000_000_000); // 15 minutes
        let who = principal_of(c);

        let att_ref = AttachmentRef {
            storage_kind_u8: 1,
            attachment_id: att_id,
            sha256,
            blob_id: None,
            s3_key: Some(s3_key.clone()),
            filename: clean_name.to_owned(),
            content_type: clean_ct.to_owned(),
            byte_len,
            uploaded_by: who,
            uploaded_ns: now_ns,
        };
        let rec = ExternalMediaRecord {
            attachment: att_ref,
            state: MediaState::Pending,
            owner_kind: MediaOwnerKind::None,
            owner_key: None,
            immutable_acl_path: None,
            expires_ns: Some(expires_ns),
            purge_meta: None,
            s3_enc_meta: s3_enc_meta.map(|b| b.to_vec()),
        };

        let mut batch = WriteBatch::new();
        batch.put(
            KvPartition::ExternalMedia,
            external_media_primary_key(repo, &att_id),
            rec.encode()?,
        );
        if sha256 != [0u8; 32] {
            batch.put(
                KvPartition::ExternalMedia,
                external_media_sha256_idx_key(&sha256, repo, &att_id),
                Vec::new(),
            );
        }
        self.store.kv_write_batch(batch)?;
        let upload_id = format!("att_{}", hex::encode(att_id));
        Ok(json!({
            "upload_id": upload_id,
            "attachment_id": att_uuid.to_string(),
            "storage_kind": "s3",
            "s3_key": s3_key,
            "sha256": format!("sha256:{}", hex::encode(sha256)),
            "filename": clean_name,
            "content_type": clean_ct,
            "byte_len": byte_len,
            "expires_ns": expires_ns,
        }))
    }

    /// Finalize a staged S3 upload (`direct_encrypted` or streamed `proxy`) with verified
    /// length, SHA-256, and wrapped `S3EncMeta` bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn attachment_s3_complete(
        &self,
        c: &SessionContext,
        repo: &str,
        id_str: &str,
        byte_len: u64,
        sha256_hex: Option<&str>,
        s3_enc_meta: &[u8],
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:upload", true)?;
        if byte_len == 0 {
            return Err(VcsError::invalid("S3 attachment byte_len must be > 0"));
        }
        if s3_enc_meta.is_empty() || s3_enc_meta.len() > 4096 {
            return Err(VcsError::invalid("s3_enc_meta length must be 1..=4096 bytes"));
        }

        let att_id = parse_att_id(id_str)?;
        let pk = external_media_primary_key(repo, &att_id);
        let Some(raw) = self.store.kv_get(KvPartition::ExternalMedia, &pk)? else {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("S3 upload `{id_str}` not found"),
            ));
        };
        let mut rec = ExternalMediaRecord::decode(&raw)?;
        if rec.attachment.storage_kind_u8 != 1 {
            return Err(VcsError::invalid("attachment is not S3-backed"));
        }
        if rec.state == MediaState::Purged {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("attachment `{id_str}` has been purged"),
            ));
        }
        if rec.state != MediaState::Pending {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{id_str}` is no longer pending"),
            ));
        }
        if rec.attachment.uploaded_by != principal_of(c) {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{id_str}` belongs to another principal"),
            ));
        }
        let now_ns = self.now();
        if let Some(exp) = rec.expires_ns
            && now_ns >= exp
        {
            return Err(VcsError::new(
                WireErrorCode::LeaseRejected,
                format!("upload `{id_str}` lease expired"),
            ));
        }

        let old_sha = rec.attachment.sha256;
        if let Some(sh) = sha256_hex
            && !sh.trim().is_empty()
        {
            rec.attachment.sha256 = parse_sha256_hex_32(sh)?;
        }
        rec.attachment.byte_len = byte_len;
        rec.s3_enc_meta = Some(s3_enc_meta.to_vec());

        let mut batch = WriteBatch::new();
        if old_sha != [0u8; 32] && old_sha != rec.attachment.sha256 {
            batch.delete(
                KvPartition::ExternalMedia,
                external_media_sha256_idx_key(&old_sha, repo, &att_id),
            );
        }
        if rec.attachment.sha256 != [0u8; 32] {
            batch.put(
                KvPartition::ExternalMedia,
                external_media_sha256_idx_key(&rec.attachment.sha256, repo, &att_id),
                Vec::new(),
            );
        }
        batch.put(KvPartition::ExternalMedia, pk, rec.encode()?);
        self.store.kv_write_batch(batch)?;

        let upload_id = format!("att_{}", hex::encode(att_id));
        Ok(json!({
            "upload_id": upload_id,
            "attachment_id": format_att_id(&att_id),
            "storage_kind": "s3",
            "s3_key": rec.attachment.s3_key,
            "sha256": format!("sha256:{}", hex::encode(rec.attachment.sha256)),
            "filename": rec.attachment.filename,
            "content_type": rec.attachment.content_type,
            "byte_len": rec.attachment.byte_len,
            "expires_ns": rec.expires_ns,
        }))
    }

    /// Read ACL-gated S3 metadata including wrapped `s3_enc_meta_b64` for `wot-web` decryption.
    pub fn attachment_s3_read_meta(
        &self,
        c: &SessionContext,
        repo: &str,
        id_str: &str,
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "attachment:read", false)?;
        let att_id = parse_att_id(id_str)?;
        let Some(raw) = self
            .store
            .kv_get(KvPartition::ExternalMedia, &external_media_primary_key(repo, &att_id))?
        else {
            return Err(VcsError::not_found(format!("attachment `{id_str}` not found")));
        };
        let rec = ExternalMediaRecord::decode(&raw)?;
        if rec.attachment.storage_kind_u8 != 1 {
            return Err(VcsError::invalid("attachment is not S3-backed"));
        }
        if let Some(path) = &rec.immutable_acl_path {
            self.check_read(c, repo, path)?;
        }
        if rec.state == MediaState::Purged {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("attachment `{id_str}` has been physically purged"),
            ));
        }
        let meta = rec.s3_enc_meta.as_deref().ok_or_else(|| {
            VcsError::new(
                WireErrorCode::MissingObject,
                format!("S3 attachment `{id_str}` has no encryption metadata"),
            )
        })?;
        Ok(json!({
            "repo": repo,
            "attachment_id": format_att_id(&att_id),
            "storage_kind": "s3",
            "s3_key": rec.attachment.s3_key,
            "filename": rec.attachment.filename,
            "content_type": rec.attachment.content_type,
            "byte_len": rec.attachment.byte_len,
            "sha256": format!("sha256:{}", hex::encode(rec.attachment.sha256)),
            "state": rec.state.as_str(),
            "s3_enc_meta_b64": base64::engine::general_purpose::STANDARD.encode(meta),
        }))
    }

    /// Synchronously crypto-shred an S3 attachment by wiping `s3_enc_meta`, flipping
    /// `ExternalMedia.state = Purged`, and enqueueing a durable `[0x04]` S3 delete outbox row.
    pub fn attachment_s3_purge(
        &self,
        c: &SessionContext,
        repo: &str,
        id_str: &str,
        epoch_opt: Option<u64>,
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        self.ensure_s3_owner(c, Some(repo))?;
        let att_id = parse_att_id(id_str)?;
        let pk = external_media_primary_key(repo, &att_id);
        let Some(raw) = self.store.kv_get(KvPartition::ExternalMedia, &pk)? else {
            return Err(VcsError::not_found(format!("attachment `{id_str}` not found")));
        };
        let mut rec = ExternalMediaRecord::decode(&raw)?;
        if rec.attachment.storage_kind_u8 != 1 {
            return Err(VcsError::invalid(
                "attachment is CAS-backed; use `wot purge <repo> <blob_id>` instead",
            ));
        }

        let now_ns = self.now();
        let next_epoch = match epoch_opt {
            Some(ep) if ep > 0 => ep,
            _ => self.latest_purge_epoch()?.saturating_add(1),
        };
        let s3_key = rec.attachment.s3_key.clone().unwrap_or_default();

        rec.state = MediaState::Purged;
        rec.s3_enc_meta = None; // Synchronous cryptographic erasure.
        rec.purge_meta = Some((now_ns, next_epoch));

        let mut batch = WriteBatch::new();
        batch.put(KvPartition::ExternalMedia, pk, rec.encode()?);
        if !s3_key.is_empty() {
            batch.put(
                KvPartition::ExternalMedia,
                external_media_s3_outbox_key(repo, &att_id),
                s3_key.as_bytes().to_vec(),
            );
        }
        self.store.kv_write_batch(batch)?;
        self.audit(
            "attachment_s3_purge",
            Some(repo),
            c,
            json!({
                "attachment_id": format_att_id(&att_id),
                "s3_key": s3_key,
                "epoch": next_epoch,
            }),
        )?;

        Ok(json!({
            "repo": repo,
            "attachment_id": format_att_id(&att_id),
            "s3_key": s3_key,
            "purged": true,
            "purged_ns": now_ns,
            "epoch": next_epoch,
        }))
    }

    /// List durable pending S3 delete outbox entries (`0x04`).
    pub fn attachment_s3_purge_outbox_list(&self, c: &SessionContext) -> VcsResult<Value> {
        self.ensure_s3_owner(c, None)?;
        let mut items = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x04])? {
            if let Some((repo, att_id)) = parse_external_media_repo_and_att_id(&k, 0x04) {
                items.push(json!({
                    "repo": repo,
                    "attachment_id": format_att_id(&att_id),
                    "s3_key": String::from_utf8_lossy(&v),
                }));
            }
        }
        Ok(json!({ "items": items }))
    }

    /// Acknowledge completion of S3 `DeleteObject` for a purged or reaped attachment.
    pub fn attachment_s3_purge_outbox_ack(
        &self,
        c: &SessionContext,
        repo: &str,
        id_str: &str,
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        self.ensure_s3_owner(c, Some(repo))?;
        let att_id = parse_att_id(id_str)?;
        let key = external_media_s3_outbox_key(repo, &att_id);
        let existed = self.store.kv_get(KvPartition::ExternalMedia, &key)?.is_some();
        if existed {
            let mut batch = WriteBatch::new();
            batch.delete(KvPartition::ExternalMedia, key);
            self.store.kv_write_batch(batch)?;
        }
        Ok(json!({
            "repo": repo,
            "attachment_id": format_att_id(&att_id),
            "acked": existed,
        }))
    }

    /// List wrapped S3 DEK metadata records for offline `wot kek rewrap` without exposing plaintext.
    pub fn attachment_s3_list_deks(
        &self,
        c: &SessionContext,
        old_kek_id: Option<u32>,
    ) -> VcsResult<Value> {
        self.ensure_s3_owner(c, None)?;
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut items = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x01])? {
            let Some((repo, att_id)) = parse_external_media_repo_and_att_id(&k, 0x01) else {
                continue;
            };
            let Ok(rec) = ExternalMediaRecord::decode(&v) else {
                continue;
            };
            if rec.attachment.storage_kind_u8 != 1 || rec.state == MediaState::Purged {
                continue;
            }
            let Some(meta_bytes) = rec.s3_enc_meta else {
                continue;
            };
            let kek_id = extract_s3_enc_meta_kek_id(&meta_bytes);
            if let Some(want_kek) = old_kek_id
                && kek_id != Some(want_kek)
            {
                continue;
            }
            items.push(json!({
                "repo": repo,
                "attachment_id": format_att_id(&att_id),
                "kek_id": kek_id,
                "s3_enc_meta_b64": b64.encode(&meta_bytes),
            }));
        }
        Ok(json!({ "items": items }))
    }

    /// Atomically replace wrapped DEK metadata (`s3_enc_meta`) during `wot kek rewrap`.
    pub fn attachment_s3_rewrap(
        &self,
        c: &SessionContext,
        repo: &str,
        id_str: &str,
        new_s3_enc_meta: &[u8],
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        self.ensure_s3_owner(c, None)?;
        if new_s3_enc_meta.is_empty() || new_s3_enc_meta.len() > 4096 {
            return Err(VcsError::invalid("s3_enc_meta length must be 1..=4096 bytes"));
        }
        let att_id = parse_att_id(id_str)?;
        let pk = external_media_primary_key(repo, &att_id);
        let Some(raw) = self.store.kv_get(KvPartition::ExternalMedia, &pk)? else {
            return Err(VcsError::not_found(format!("attachment `{id_str}` not found")));
        };
        let mut rec = ExternalMediaRecord::decode(&raw)?;
        if rec.attachment.storage_kind_u8 != 1 {
            return Err(VcsError::invalid("attachment is not S3-backed"));
        }
        if rec.state == MediaState::Purged {
            return Err(VcsError::new(
                WireErrorCode::Purged,
                format!("attachment `{id_str}` has been purged"),
            ));
        }
        rec.s3_enc_meta = Some(new_s3_enc_meta.to_vec());
        let mut batch = WriteBatch::new();
        batch.put(KvPartition::ExternalMedia, pk, rec.encode()?);
        self.store.kv_write_batch(batch)?;
        Ok(json!({
            "repo": repo,
            "attachment_id": format_att_id(&att_id),
            "kek_id": extract_s3_enc_meta_kek_id(new_s3_enc_meta),
            "rewrapped": true,
        }))
    }

    /// Sweep expired pending S3 records (`> 1h` total age by default: 15m TTL + 45m grace) and
    /// enqueue their `s3_key`s into the durable `[0x04]` delete outbox.
    pub fn attachment_s3_reap_orphans(
        &self,
        c: &SessionContext,
        min_expired_age_secs: Option<u64>,
    ) -> VcsResult<Value> {
        self.ensure_s3_owner(c, None)?;
        let now_ns = self.now();
        // Default 2700s past 900s lease TTL = 3600s (`> 1h`).
        let grace_secs = min_expired_age_secs.unwrap_or(2700);
        let grace_ns = i64::try_from(grace_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000_000);

        let mut batch = WriteBatch::new();
        let mut reaped = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ExternalMedia, &[0x01])? {
            let Some((repo_s, att_id)) = parse_external_media_repo_and_att_id(&k, 0x01) else {
                continue;
            };
            let repo = repo_s.to_owned();
            let Ok(rec) = ExternalMediaRecord::decode(&v) else {
                continue;
            };
            if rec.attachment.storage_kind_u8 != 1 || rec.state != MediaState::Pending {
                continue;
            }
            let Some(exp_ns) = rec.expires_ns else {
                continue;
            };
            if now_ns < exp_ns.saturating_add(grace_ns) {
                continue;
            }
            batch.delete(KvPartition::ExternalMedia, k);
            if rec.attachment.sha256 != [0u8; 32] {
                batch.delete(
                    KvPartition::ExternalMedia,
                    external_media_sha256_idx_key(&rec.attachment.sha256, &repo, &att_id),
                );
            }
            if let Some(s3_key) = &rec.attachment.s3_key
                && !s3_key.is_empty()
            {
                batch.put(
                    KvPartition::ExternalMedia,
                    external_media_s3_outbox_key(&repo, &att_id),
                    s3_key.as_bytes().to_vec(),
                );
            }
            reaped.push(json!({
                "repo": repo,
                "attachment_id": format_att_id(&att_id),
                "s3_key": rec.attachment.s3_key,
            }));
        }
        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(json!({ "reaped": reaped }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn thread_create(
        &self,
        c: &SessionContext,
        repo: &str,
        kind: ForgeKind,
        title: &str,
        body_md: &str,
        labels: Vec<String>,
        assignees: Vec<String>,
        category: Option<&str>,
        path_scope: Option<&str>,
        upload_ids: &[String],
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(
            c,
            if kind == ForgeKind::Issue { "issue:create" } else { "discussion:comment" },
            true,
        )?;
        if !labels.is_empty() || !assignees.is_empty() {
            // Setting labels/assignees on creation from an agent requires issue:triage when agent.
            if matches!(c.principal_kind, PrincipalKind::AgentSession) {
                ensure_forge_scope(c, "issue:triage", true)?;
            }
        }
        let clean_title = title.trim();
        if clean_title.is_empty() || clean_title.len() > MAX_FORGE_TITLE_BYTES {
            return Err(VcsError::invalid("thread title must be 1..=256 bytes"));
        }
        if labels.len() > MAX_FORGE_LABELS {
            return Err(VcsError::invalid("too many labels"));
        }
        let norm_scope = match path_scope.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => {
                let n = norm_path(p)?;
                self.check_read(c, repo, &n)?;
                Some(n)
            }
            None => None,
        };
        let cat = if kind == ForgeKind::Discussion {
            Some(validate_category(category)?.unwrap_or_else(|| "general".to_owned()))
        } else {
            validate_category(category)?
        };

        let _g = self.lock();
        let now_ns = self.now();
        let validated_leases =
            validate_pending_leases(self.store, repo, &principal_of(c), upload_ids, now_ns)?;
        let preview_attachments: Vec<AttachmentRef> = validated_leases
            .iter()
            .map(|(_, r)| r.attachment.clone())
            .collect();

        let uuid = Uuid::now_v7();
        let via_agent = matches!(c.principal_kind, PrincipalKind::AgentSession) || !c.via.is_empty();
        let mut item = ForgeItemRecord {
            kind,
            uuid: *uuid.as_bytes(),
            title: clean_title.to_owned(),
            body_blob_id: ObjectId::ZERO,
            by_principal: principal_of(c),
            status: ForgeStatus::Open,
            close_reason: None,
            labels,
            assignees,
            linked_changes: Vec::new(),
            created_ns: now_ns,
            updated_ns: now_ns,
            closed_ns: None,
            closed_by: None,
            category: cat,
            answer_post_seq: None,
            attachments: preview_attachments,
            path_scope: norm_scope.clone(),
            via_agent,
        };
        // Validate <= 4 KiB metadata limit BEFORE bumping repo counter or writing CAS objects.
        let _ = item.encode()?;

        let (body_blob_id, _) = wot_merge::write_blob_bytes(self.store, body_md.as_bytes())?;
        item.body_blob_id = body_blob_id;
        let encoded_item = item.encode()?;
        let num = self.allocate_next_thread_num(repo)?;
        let pk = forge_items_primary_key(repo, num);
        let mut batch = WriteBatch::new();
        let _attachments = finalize_validated_leases(
            validated_leases,
            MediaOwnerKind::Issue,
            pk.clone(),
            norm_scope.as_deref(),
            &mut batch,
        )?;
        batch.put(KvPartition::ForgeItems, pk, encoded_item);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_uuid_key(&item.uuid).to_vec(),
            encode_uuid_ref(repo, num),
        );
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;

        let event = if kind == ForgeKind::Issue { "issue_created" } else { "discussion_created" };
        self.audit(
            event,
            Some(repo),
            c,
            json!({"num": num, "uuid": uuid.to_string(), "kind": kind.as_str()}),
        )?;
        Ok(json!({
            "repo": repo,
            "num": num,
            "uuid": uuid.to_string(),
            "kind": kind.as_str(),
            "status": item.status.as_str(),
            "title": item.title,
            "by": item.by_principal,
            "via_agent": item.via_agent,
            "path_scope": item.path_scope,
            "created_ns": item.created_ns,
        }))
    }

    pub fn thread_list(
        &self,
        c: &SessionContext,
        repo: &str,
        kind: Option<ForgeKind>,
        status: Option<ForgeStatus>,
        limit: Option<usize>,
    ) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let cap = limit.unwrap_or(50).clamp(1, 200);
        if kind != Some(ForgeKind::Discussion) {
            ensure_forge_scope(c, "issue:read", false)?;
        }
        if kind != Some(ForgeKind::Issue) {
            ensure_forge_scope(c, "discussion:read", false)?;
        }

        let mut prefix = vec![0x01];
        let rlen = u16::try_from(repo.len()).map_err(|_| VcsError::invalid("repo too long"))?;
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(repo.as_bytes());

        let mut items = Vec::new();
        for (k, v) in self.store.kv_prefix_scan(KvPartition::ForgeItems, &prefix)? {
            if k.len() != prefix.len() + 8 {
                continue;
            }
            let num = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8"));
            let Ok(item) = ForgeItemRecord::decode(&v) else {
                continue;
            };
            if let Some(wk) = kind
                && item.kind != wk
            {
                continue;
            }
            if let Some(ws) = status
                && item.status != ws
            {
                continue;
            }
            if let Some(scope) = &item.path_scope
                && !self.can_read(c, repo, scope)
            {
                continue;
            }
            items.push(self.item_summary_json(repo, num, &item));
        }
        items.sort_by(|a, b| {
            let ua = a["updated_ns"].as_i64().unwrap_or(0);
            let ub = b["updated_ns"].as_i64().unwrap_or(0);
            ub.cmp(&ua)
        });
        let truncated = items.len() > cap;
        items.truncate(cap);
        Ok(json!({ "repo": repo, "items": items, "truncated": truncated }))
    }

    pub fn thread_get(&self, c: &SessionContext, repo: &str, num: u64) -> VcsResult<Value> {
        self.check_repo(c, repo)?;
        let item = self.load_thread(repo, num)?;
        ensure_forge_scope(
            c,
            if item.kind == ForgeKind::Issue { "issue:read" } else { "discussion:read" },
            false,
        )?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }

        let (body_md, body_purged) = read_cas_markdown(self.store, &item.body_blob_id)?;
        let posts_prefix = forge_posts_key(repo, num, 0);
        let posts_scan_prefix = &posts_prefix[..posts_prefix.len() - 4];
        let mut posts_out = Vec::new();
        for (pk, pv) in self.store.kv_prefix_scan(KvPartition::ForgePosts, posts_scan_prefix)? {
            if pk.len() != posts_scan_prefix.len() + 4 {
                continue;
            }
            let seq = u32::from_be_bytes(pk[posts_scan_prefix.len()..].try_into().expect("4"));
            let post = ForgePostRecord::decode(&pv)?;
            let (p_body, p_purged) = if post.deleted {
                (None, false)
            } else {
                read_cas_markdown(self.store, &post.body_blob_id)?
            };
            let atts: Vec<Value> = post
                .attachments
                .iter()
                .map(|a| attachment_json_with_live_purge(self.store, repo, a))
                .collect();
            posts_out.push(json!({
                "seq": seq,
                "by": post.by_principal,
                "body": p_body,
                "body_purged": p_purged,
                "deleted": post.deleted,
                "reply_to_seq": post.reply_to_seq,
                "created_ns": post.created_ns,
                "edited_ns": post.edited_ns,
                "via_agent": post.via_agent,
                "attachments": atts,
            }));
        }

        let mut links_out = Vec::with_capacity(item.linked_changes.len());
        for edge in &item.linked_changes {
            let k_to_z = edge.change_id.to_k_to_z()[..8].to_owned();
            let ch_status = crate::traits::read_change_meta(self.store, repo, &edge.change_id)?
                .map(|m| status_str(m.status).to_owned())
                .unwrap_or_else(|| "unknown".to_owned());
            links_out.push(json!({
                "change_id": cid_str(&edge.change_id),
                "k_to_z": k_to_z,
                "kind": edge.kind.as_str(),
                "active": edge.active,
                "change_status": ch_status,
            }));
        }

        let item_atts: Vec<Value> = item
            .attachments
            .iter()
            .map(|a| attachment_json_with_live_purge(self.store, repo, a))
            .collect();

        Ok(json!({
            "repo": repo,
            "num": num,
            "uuid": Uuid::from_bytes(item.uuid).to_string(),
            "kind": item.kind.as_str(),
            "title": item.title,
            "body": body_md,
            "body_purged": body_purged,
            "by": item.by_principal,
            "via_agent": item.via_agent,
            "status": item.status.as_str(),
            "close_reason": item.close_reason.map(CloseReason::as_str),
            "labels": item.labels,
            "assignees": item.assignees,
            "category": item.category,
            "answer_post_seq": item.answer_post_seq,
            "path_scope": item.path_scope,
            "linked_changes": links_out,
            "attachments": item_atts,
            "posts": posts_out,
            "created_ns": item.created_ns,
            "updated_ns": item.updated_ns,
            "closed_ns": item.closed_ns,
            "closed_by": item.closed_by,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn thread_edit(
        &self,
        c: &SessionContext,
        repo: &str,
        num: u64,
        title: Option<&str>,
        body_md: Option<&str>,
        labels: Option<Vec<String>>,
        assignees: Option<Vec<String>>,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        let has_triage_edit = labels.is_some() || assignees.is_some();
        if has_triage_edit {
            ensure_forge_scope(c, "issue:triage", true)?;
        } else {
            ensure_forge_scope(
                c,
                if item.kind == ForgeKind::Issue { "issue:create" } else { "discussion:comment" },
                true,
            )?;
            if principal_of(c) != item.by_principal && !c.grant.allow_owners_approval {
                return Err(VcsError::new(
                    WireErrorCode::AclDenied,
                    "only the thread author or an owner may edit title/body",
                ));
            }
        }

        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        if let Some(t) = title {
            let ct = t.trim();
            if ct.is_empty() || ct.len() > MAX_FORGE_TITLE_BYTES {
                return Err(VcsError::invalid("title must be 1..=256 bytes"));
            }
            item.title = ct.to_owned();
        }
        if let Some(b) = body_md {
            let (bid, _) = wot_merge::write_blob_bytes(self.store, b.as_bytes())?;
            item.body_blob_id = bid;
        }
        if let Some(ls) = labels {
            if ls.len() > MAX_FORGE_LABELS {
                return Err(VcsError::invalid("too many labels"));
            }
            item.labels = ls;
        }
        if let Some(asg) = assignees {
            item.assignees = asg;
        }
        item.updated_ns = self.now();

        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_updated", Some(repo), c, json!({"num": num}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    pub fn thread_post_create(
        &self,
        c: &SessionContext,
        repo: &str,
        num: u64,
        body_md: &str,
        reply_to_seq: Option<u32>,
        upload_ids: &[String],
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        ensure_forge_scope(
            c,
            if item.kind == ForgeKind::Issue { "issue:comment" } else { "discussion:comment" },
            true,
        )?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        if item.status == ForgeStatus::Locked && !c.grant.allow_owners_approval {
            return Err(VcsError::new(
                WireErrorCode::AclDenied,
                "thread is locked",
            ));
        }
        if body_md.trim().is_empty() && upload_ids.is_empty() {
            return Err(VcsError::invalid("post cannot be empty"));
        }

        let now_ns = self.now();
        let validated_leases =
            validate_pending_leases(self.store, repo, &principal_of(c), upload_ids, now_ns)?;
        let post_seq = self.next_post_seq(repo, num)?;
        let post_key = forge_posts_key(repo, num, post_seq);
        let (body_blob_id, _) = wot_merge::write_blob_bytes(self.store, body_md.as_bytes())?;
        let mut batch = WriteBatch::new();
        let atts = finalize_validated_leases(
            validated_leases,
            MediaOwnerKind::ForgePost,
            post_key.clone(),
            item.path_scope.as_deref(),
            &mut batch,
        )?;
        let via_agent = matches!(c.principal_kind, PrincipalKind::AgentSession) || !c.via.is_empty();
        let post = ForgePostRecord {
            by_principal: principal_of(c),
            body_blob_id,
            created_ns: now_ns,
            edited_ns: None,
            deleted: false,
            reply_to_seq,
            attachments: atts,
            via_agent,
        };
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.updated_ns = now_ns;
        batch.put(KvPartition::ForgePosts, post_key, post.encode()?);
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;

        let event = if item.kind == ForgeKind::Issue { "issue_commented" } else { "discussion_commented" };
        self.audit(event, Some(repo), c, json!({"num": num, "post_seq": post_seq}))?;
        Ok(json!({
            "repo": repo,
            "num": num,
            "kind": item.kind.as_str(),
            "post_seq": post_seq,
            "by": post.by_principal,
            "via_agent": post.via_agent,
            "path_scope": item.path_scope,
            "created_ns": post.created_ns,
        }))
    }

    pub fn thread_link_change(
        &self,
        c: &SessionContext,
        repo: &str,
        num: u64,
        cid: &ChangeId,
        edge_kind: ChangeEdgeKind,
        active: bool,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "issue:link", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        let (meta, _) = self.change_tip(repo, cid)?;
        if matches!(c.principal_kind, PrincipalKind::AgentSession) && meta.owner_user_id != c.user_id {
            return Err(VcsError::new(
                WireErrorCode::GrantDenied,
                "agent can only link Changes owned by its delegating user",
            ));
        }

        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.linked_changes.retain(|e| e.change_id != *cid);
        if active {
            item.linked_changes.push(LinkedChangeEdge {
                change_id: *cid,
                kind: edge_kind,
                active: true,
            });
        }
        item.updated_ns = self.now();
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_updated", Some(repo), c, json!({"num": num, "linked_change": cid_str(cid), "kind": edge_kind.as_str()}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    pub fn thread_close(
        &self,
        c: &SessionContext,
        repo: &str,
        num: u64,
        reason: CloseReason,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "issue:close", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        let now_ns = self.now();
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.status = ForgeStatus::Closed;
        item.close_reason = Some(reason);
        item.closed_ns = Some(now_ns);
        item.closed_by = Some(principal_of(c));
        item.updated_ns = now_ns;
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_updated", Some(repo), c, json!({"num": num, "status": "closed", "reason": reason.as_str()}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    pub fn thread_reopen(&self, c: &SessionContext, repo: &str, num: u64) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "issue:reopen", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        let now_ns = self.now();
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.status = ForgeStatus::Open;
        item.close_reason = None;
        item.closed_ns = None;
        item.closed_by = None;
        item.updated_ns = now_ns;
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_updated", Some(repo), c, json!({"num": num, "status": "open"}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    /// Losslessly promote a Discussion to an Issue in place, keeping `#num`, UUID, URL, and posts intact (§4.1).
    pub fn thread_promote(&self, c: &SessionContext, repo: &str, num: u64) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "issue:triage", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        if item.kind == ForgeKind::Issue {
            return Ok(self.item_summary_json(repo, num, &item));
        }
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.kind = ForgeKind::Issue;
        if item.status == ForgeStatus::Answered {
            item.status = ForgeStatus::Open;
        }
        item.updated_ns = self.now();
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_created", Some(repo), c, json!({"num": num, "promoted_from": "discussion"}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    pub fn thread_accept_answer(
        &self,
        c: &SessionContext,
        repo: &str,
        num: u64,
        post_seq: u32,
    ) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "discussion:accept_answer", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        if item.kind != ForgeKind::Discussion {
            return Err(VcsError::invalid("only discussions support accepted answers"));
        }
        let pk = forge_posts_key(repo, num, post_seq);
        if self.store.kv_get(KvPartition::ForgePosts, &pk)?.is_none() {
            return Err(VcsError::not_found(format!("post #{post_seq} not found on discussion #{num}")));
        }
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.answer_post_seq = Some(post_seq);
        item.status = ForgeStatus::Answered;
        item.updated_ns = self.now();
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("discussion_commented", Some(repo), c, json!({"num": num, "answer_post_seq": post_seq}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    pub fn thread_lock(&self, c: &SessionContext, repo: &str, num: u64, locked: bool) -> VcsResult<Value> {
        self.ensure_active(c)?;
        self.check_repo(c, repo)?;
        ensure_forge_scope(c, "discussion:lock", true)?;
        let _g = self.lock();
        let mut item = self.load_thread(repo, num)?;
        if let Some(scope) = &item.path_scope {
            self.check_read(c, repo, scope)?;
        }
        let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
        item.status = if locked { ForgeStatus::Locked } else { ForgeStatus::Open };
        item.updated_ns = self.now();
        let mut batch = WriteBatch::new();
        batch.delete(KvPartition::ForgeItems, old_sort);
        batch.put(KvPartition::ForgeItems, forge_items_primary_key(repo, num), item.encode()?);
        batch.put(
            KvPartition::ForgeItems,
            forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
            Vec::new(),
        );
        self.store.kv_write_batch(batch)?;
        self.audit("issue_updated", Some(repo), c, json!({"num": num, "locked": locked}))?;
        Ok(self.item_summary_json(repo, num, &item))
    }

    /// Automatically transition every `open`/`in_progress` issue with an active `resolves` edge
    /// to `cid` when `cid` lands at `main@main_seq` (§4.3). Requires zero `issue:close` scope
    /// on the author's token because landing gates already authorized landing.
    pub fn on_change_landed_auto_close_issues(
        &self,
        repo: &str,
        cid: &ChangeId,
        main_seq: u64,
        landed_ns: i64,
    ) -> VcsResult<Vec<u64>> {
        let mut prefix = vec![0x01];
        let rlen = u16::try_from(repo.len()).map_err(|_| VcsError::invalid("repo too long"))?;
        prefix.extend_from_slice(&rlen.to_be_bytes());
        prefix.extend_from_slice(repo.as_bytes());

        let ktz = cid.to_k_to_z()[..8].to_owned();
        let mut closed_nums = Vec::new();
        let mut batch = WriteBatch::new();

        let rows = self.store.kv_prefix_scan(KvPartition::ForgeItems, &prefix)?;
        let mut max_post_cache: HashMap<u64, u32> = HashMap::new();

        for (k, v) in rows {
            if k.len() != prefix.len() + 8 {
                continue;
            }
            let num = u64::from_be_bytes(k[prefix.len()..].try_into().expect("8"));
            let Ok(mut item) = ForgeItemRecord::decode(&v) else {
                continue;
            };
            if item.kind != ForgeKind::Issue
                || !matches!(item.status, ForgeStatus::Open | ForgeStatus::InProgress)
            {
                continue;
            }
            let resolves_this = item
                .linked_changes
                .iter()
                .any(|e| e.active && e.kind == ChangeEdgeKind::Resolves && e.change_id == *cid);
            if !resolves_this {
                continue;
            }

            let old_sort = forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num);
            item.status = ForgeStatus::Closed;
            item.close_reason = Some(CloseReason::Landed);
            item.closed_ns = Some(landed_ns);
            item.closed_by = Some(format!("change:{ktz}"));
            item.updated_ns = landed_ns;

            batch.delete(KvPartition::ForgeItems, old_sort);
            batch.put(KvPartition::ForgeItems, k, item.encode()?);
            batch.put(
                KvPartition::ForgeItems,
                forge_items_sort_key(repo, item.kind as u8, item.status as u8, item.updated_ns, num),
                Vec::new(),
            );

            let msg = format!("Closed by Change {ktz} landing at main@{main_seq}.");
            let (body_blob_id, _) = wot_merge::write_blob_bytes(self.store, msg.as_bytes())?;
            let seq = match max_post_cache.get(&num) {
                Some(&s) => s + 1,
                None => self.next_post_seq(repo, num)?,
            };
            max_post_cache.insert(num, seq);
            let post = ForgePostRecord {
                by_principal: "system:landing_train".to_owned(),
                body_blob_id,
                created_ns: landed_ns,
                edited_ns: None,
                deleted: false,
                reply_to_seq: None,
                attachments: Vec::new(),
                via_agent: false,
            };
            batch.put(KvPartition::ForgePosts, forge_posts_key(repo, num, seq), post.encode()?);
            closed_nums.push(num);
        }

        if !batch.is_empty() {
            self.store.kv_write_batch(batch)?;
        }
        Ok(closed_nums)
    }

    fn allocate_next_thread_num(&self, repo: &str) -> VcsResult<u64> {
        let key = forge_items_counter_key(repo);
        loop {
            let cur_opt = self.store.kv_get(KvPartition::ForgeItems, &key)?;
            let next = match &cur_opt {
                Some(b) if b.len() == 8 => u64::from_be_bytes(b.as_slice().try_into().expect("8")) + 1,
                Some(_) => return Err(VcsError::corrupt("corrupt forge_items counter")),
                None => 1,
            };
            let new_bytes = next.to_be_bytes();
            match self
                .store
                .kv_cas(KvPartition::ForgeItems, &key, cur_opt.as_deref(), Some(&new_bytes))
            {
                Ok(()) => return Ok(next),
                Err(StoreError::CasMismatch { .. }) => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn next_post_seq(&self, repo: &str, num: u64) -> VcsResult<u32> {
        let base = forge_posts_key(repo, num, 0);
        let prefix = &base[..base.len() - 4];
        let mut max_seq = 0u32;
        for (k, _) in self.store.kv_prefix_scan(KvPartition::ForgePosts, prefix)? {
            if k.len() == prefix.len() + 4 {
                let s = u32::from_be_bytes(k[prefix.len()..].try_into().expect("4"));
                max_seq = max_seq.max(s);
            }
        }
        Ok(max_seq + 1)
    }

    fn load_thread(&self, repo: &str, num: u64) -> VcsResult<ForgeItemRecord> {
        let pk = forge_items_primary_key(repo, num);
        let Some(raw) = self.store.kv_get(KvPartition::ForgeItems, &pk)? else {
            return Err(VcsError::not_found(format!("thread #{num} not found in `{repo}`")));
        };
        ForgeItemRecord::decode(&raw)
    }

    fn item_summary_json(&self, repo: &str, num: u64, item: &ForgeItemRecord) -> Value {
        json!({
            "repo": repo,
            "num": num,
            "uuid": Uuid::from_bytes(item.uuid).to_string(),
            "kind": item.kind.as_str(),
            "title": item.title,
            "by": item.by_principal,
            "via_agent": item.via_agent,
            "status": item.status.as_str(),
            "close_reason": item.close_reason.map(CloseReason::as_str),
            "labels": item.labels,
            "assignees": item.assignees,
            "category": item.category,
            "answer_post_seq": item.answer_post_seq,
            "path_scope": item.path_scope,
            "linked_changes": item.linked_changes.iter().map(|e| json!({
                "change_id": cid_str(&e.change_id),
                "k_to_z": &e.change_id.to_k_to_z()[..8],
                "kind": e.kind.as_str(),
                "active": e.active,
            })).collect::<Vec<_>>(),
            "created_ns": item.created_ns,
            "updated_ns": item.updated_ns,
            "closed_ns": item.closed_ns,
            "closed_by": item.closed_by,
        })
    }
}

fn encode_uuid_ref(repo: &str, num: u64) -> Vec<u8> {
    let rlen = u16::try_from(repo.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(2 + repo.len() + 8);
    out.extend_from_slice(&rlen.to_be_bytes());
    out.extend_from_slice(repo.as_bytes());
    out.extend_from_slice(&num.to_be_bytes());
    out
}

fn parse_external_media_repo_and_att_id(key: &[u8], expected_tag: u8) -> Option<(&str, [u8; 16])> {
    if key.len() < 1 + 2 + 16 || key[0] != expected_tag {
        return None;
    }
    let rlen = u16::from_be_bytes(key[1..3].try_into().ok()?) as usize;
    if key.len() != 3 + rlen + 16 {
        return None;
    }
    let repo = std::str::from_utf8(&key[3..3 + rlen]).ok()?;
    let att_id: [u8; 16] = key[3 + rlen..].try_into().ok()?;
    Some((repo, att_id))
}

fn parse_sha256_hex_32(raw: &str) -> VcsResult<[u8; 32]> {
    let trimmed = raw.trim();
    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    let decoded = hex::decode(hex_part).map_err(|_| VcsError::invalid("invalid sha256 hex digest"))?;
    decoded
        .try_into()
        .map_err(|_| VcsError::invalid("sha256 digest must be 32 bytes"))
}

fn validate_s3_key(raw: &str) -> VcsResult<String> {
    let k = raw.trim();
    if k.is_empty()
        || k.len() > 512
        || k.starts_with('/')
        || k.contains('\\')
        || k.contains('\0')
        || k.contains('\r')
        || k.contains('\n')
        || k.split('/').any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(VcsError::invalid("invalid S3 object key"));
    }
    Ok(k.to_owned())
}

fn normalize_s3_prefix(raw: &str) -> String {
    let clean = raw.trim().trim_matches('/');
    if clean.is_empty() {
        String::new()
    } else {
        format!("{clean}/")
    }
}

fn extract_s3_enc_meta_kek_id(meta_bytes: &[u8]) -> Option<u32> {
    let cv = CborValue::decode(meta_bytes).ok()?;
    let mut r = reader(&cv).ok()?;
    let val = r.take_opt(0)?;
    u32::try_from(val.as_u64().ok()?).ok()
}
