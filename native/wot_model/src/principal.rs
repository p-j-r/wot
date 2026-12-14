//! Principals, `ByChain` (`via`), `@brain`, delegation grant narrowing,
//! attribution verification, and owner-action requirement checks (§9.1, §14.2, §22.2 item 5).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wot_proto::{SK_FLAG_USER_PRESENCE, WireErrorCode};

use crate::paths::ProtectedPathMatcher;

/// Reserved user ID for revisions created autonomously by the landing service (e.g. Mode B reverts).
pub const RESERVED_BRAIN_USER_ID: &str = "@brain";

/// Default freshness window (`900` seconds = `15` minutes) for hardware-key owner actions (§9.1, §22.1).
pub const DEFAULT_HARDWARE_LOGIN_FRESH_SECS: u64 = 900;

/// Principal kind (§19.1): `0 = user`, `1 = agent_session`, `2 = machine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PrincipalKind {
    User = 0,
    AgentSession = 1,
    Machine = 2,
}

impl PrincipalKind {
    /// Numeric CBOR discriminant (`0..=2`).
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    /// Parse from numeric CBOR discriminant.
    pub fn from_u8(v: u8) -> Result<Self, PrincipalError> {
        match v {
            0 => Ok(Self::User),
            1 => Ok(Self::AgentSession),
            2 => Ok(Self::Machine),
            other => Err(PrincipalError::InvalidPrincipalKind(other)),
        }
    }
}

/// One hop in a `by.via` delegation/execution chain (§19.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ViaEntry {
    pub kind: PrincipalKind,
    pub id: String,
}

/// Revision author attribution chain stamped by the brain (§9.1, §19.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ByChain {
    /// Root user ID (or reserved `@brain`).
    pub user_id: String,
    /// Outermost-first chain of agent sessions and machines between the user and revision.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<ViaEntry>,
    /// Snapshot of the user's display name at creation time.
    pub name: String,
    /// Snapshot of the user's email at creation time.
    pub email: String,
}

impl ByChain {
    /// Construct a direct user `ByChain` with empty `via`.
    #[must_use]
    pub fn user(
        user_id: impl Into<String>,
        name: impl Into<String>,
        email: impl Into<String>,
    ) -> Self {
        Self {
            user_id: user_id.into(),
            via: Vec::new(),
            name: name.into(),
            email: email.into(),
        }
    }

    /// Construct the reserved `@brain` author chain for autonomous brain revisions.
    #[must_use]
    pub fn brain() -> Self {
        Self {
            user_id: RESERVED_BRAIN_USER_ID.to_owned(),
            via: Vec::new(),
            name: "Wot Brain".to_owned(),
            email: "brain@wot.local".to_owned(),
        }
    }

    /// True if this revision was created autonomously by `@brain`.
    #[must_use]
    pub fn is_brain(&self) -> bool {
        self.user_id == RESERVED_BRAIN_USER_ID && self.via.is_empty()
    }

    /// True if this revision came directly from a user's own session without any agent/machine hops.
    #[must_use]
    pub fn is_direct_user_session(&self) -> bool {
        self.via.is_empty() && self.user_id != RESERVED_BRAIN_USER_ID
    }

    /// True if any hop in `via` is an `AgentSession`.
    #[must_use]
    pub fn has_agent_session(&self) -> bool {
        self.via
            .iter()
            .any(|v| v.kind == PrincipalKind::AgentSession)
    }

    /// Format as canonical principal string (§19.1, e.g. `user:alice` or `session:s123<user:alice`).
    #[must_use]
    pub fn to_principal_string(&self) -> String {
        let root = if self.user_id == RESERVED_BRAIN_USER_ID {
            RESERVED_BRAIN_USER_ID.to_owned()
        } else {
            format!("user:{}", self.user_id)
        };
        if self.via.is_empty() {
            return root;
        }
        let mut parts: Vec<String> = self
            .via
            .iter()
            .rev()
            .map(|hop| match hop.kind {
                PrincipalKind::User => format!("user:{}", hop.id),
                PrincipalKind::AgentSession => format!("session:{}", hop.id),
                PrincipalKind::Machine => format!("machine:{}", hop.id),
            })
            .collect();
        parts.push(root);
        parts.join("<")
    }
}

impl fmt::Display for ByChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_principal_string())
    }
}

/// Errors produced by principal, delegation, attribution, or owner checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PrincipalError {
    /// Invalid numeric principal kind.
    #[error("invalid principal kind code {0}")]
    InvalidPrincipalKind(u8),

    /// Session is revoked or expired.
    #[error("session is revoked or expired")]
    SessionInactive,

    /// Requested delegation grant exceeds parent's effective rights.
    #[error("requested delegation grant exceeds caller's effective rights: {0}")]
    GrantNotSubset(String),

    /// Revision `by` matches neither pushing session nor any predecessor (§9.1).
    #[error("attribution mismatch: revision `by` does not match session or predecessors")]
    AttributionMismatch,

    /// Owner action attempted from an agent session or `tokens_file` token (§9.1).
    #[error("owner action requires a user's own session")]
    UserSessionRequired,

    /// Caller lacks required repository/root/directory owner permission.
    #[error("caller lacks required permission for owner action")]
    AclDenied,

    /// Owner action requires a fresh FIDO2 hardware-key sign-in with `UP = 0x01` (§9.1).
    #[error("owner action requires a recent hardware security key sign-in with user presence")]
    HardwareKeyRequired,
}

impl PrincipalError {
    /// Map to §21.2 `WireErrorCode`.
    #[must_use]
    pub const fn wire_error_code(&self) -> WireErrorCode {
        match self {
            Self::InvalidPrincipalKind(_) | Self::SessionInactive => {
                WireErrorCode::Unauthenticated
            }
            Self::GrantNotSubset(_) => WireErrorCode::GrantDenied,
            Self::AttributionMismatch => WireErrorCode::AttributionMismatch,
            Self::UserSessionRequired => WireErrorCode::UserSessionRequired,
            Self::AclDenied => WireErrorCode::AclDenied,
            Self::HardwareKeyRequired => WireErrorCode::HardwareKeyRequired,
        }
    }
}

/// Repository scope inside a delegation grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepoScope {
    /// Unrestricted within the user's ACLs.
    All,
    /// Restricted to an explicit set of repository IDs.
    Allow(BTreeSet<String>),
}

/// Narrowable delegation grant (`session_delegate`, §14.2, §22.2 item 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationGrant {
    /// Allowed repositories.
    pub repos: RepoScope,
    /// Read-only path prefixes (empty means none unless covered by `rw` or `full_user_rights`).
    /// For path matching, `""` represents repository root (all paths).
    pub ro_prefixes: BTreeSet<String>,
    /// Read-write path prefixes (`""` represents repository root, excluding protected paths for agents).
    pub rw_prefixes: BTreeSet<String>,
    /// Explicitly denied path prefixes (always wins over `ro` and `rw`).
    pub deny_prefixes: BTreeSet<String>,
    /// Allowed CLI/API operations (empty means unrestricted within role, `Some` restricts to set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_allow: Option<BTreeSet<String>>,
    /// Whether `OWNERS` approval rights are retained (always `false` for agent sessions).
    pub allow_owners_approval: bool,
}

impl DelegationGrant {
    /// Full grant for a user's own direct session (bounded by repository ACLs).
    #[must_use]
    pub fn full_user_grant() -> Self {
        Self {
            repos: RepoScope::All,
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::from([String::new()]),
            deny_prefixes: BTreeSet::new(),
            cli_allow: None,
            allow_owners_approval: true,
        }
    }

    /// Check whether `path` is covered by a set of directory/root prefixes (`""` covers everything).
    fn prefix_covers(prefixes: &BTreeSet<String>, candidate: &str) -> bool {
        prefixes.iter().any(|p| prefix_contains(p, candidate))
    }

    /// Check if every item in `child` is covered by `parent` (with `deny` respected).
    fn set_is_subset(child: &BTreeSet<String>, parent: &BTreeSet<String>) -> bool {
        child
            .iter()
            .all(|c| parent.iter().any(|p| prefix_contains(p, c)))
    }

    /// Verify that `self` is strictly a subset of `parent`'s rights (§22.2 item 5).
    pub fn verify_subset_of(&self, parent: &Self) -> Result<(), PrincipalError> {
        match (&self.repos, &parent.repos) {
            (_, RepoScope::All) => {}
            (RepoScope::All, RepoScope::Allow(_)) => {
                return Err(PrincipalError::GrantNotSubset(
                    "cannot widen repo scope from allowlist to all".to_owned(),
                ));
            }
            (RepoScope::Allow(child), RepoScope::Allow(par)) => {
                if !child.is_subset(par) {
                    return Err(PrincipalError::GrantNotSubset(
                        "child grant contains repository outside parent scope".to_owned(),
                    ));
                }
            }
        }

        // Every rw prefix in child must be within parent's rw prefixes and not denied by parent.
        if !Self::set_is_subset(&self.rw_prefixes, &parent.rw_prefixes) {
            return Err(PrincipalError::GrantNotSubset(
                "child rw_prefixes widen parent rw_prefixes".to_owned(),
            ));
        }
        for rw in &self.rw_prefixes {
            if Self::prefix_covers(&parent.deny_prefixes, rw) {
                return Err(PrincipalError::GrantNotSubset(format!(
                    "child rw prefix `{rw}` is denied by parent"
                )));
            }
        }

        // Every ro prefix in child must be within parent's (ro ∪ rw) and not denied by parent.
        let mut parent_read: BTreeSet<String> = parent.ro_prefixes.clone();
        parent_read.extend(parent.rw_prefixes.iter().cloned());
        if !Self::set_is_subset(&self.ro_prefixes, &parent_read) {
            return Err(PrincipalError::GrantNotSubset(
                "child ro_prefixes widen parent read rights".to_owned(),
            ));
        }
        for ro in &self.ro_prefixes {
            if Self::prefix_covers(&parent.deny_prefixes, ro) {
                return Err(PrincipalError::GrantNotSubset(format!(
                    "child ro prefix `{ro}` is denied by parent"
                )));
            }
        }

        // Deny prefixes can only grow (parent's denials must still be denied in child,
        // or are enforced by intersection in attenuate).
        for p_deny in &parent.deny_prefixes {
            if !Self::prefix_covers(&self.deny_prefixes, p_deny) {
                return Err(PrincipalError::GrantNotSubset(format!(
                    "child grant dropped parent deny prefix `{p_deny}`"
                )));
            }
        }

        // cli_allow can only narrow.
        match (&self.cli_allow, &parent.cli_allow) {
            (_, None) => {}
            (None, Some(_)) => {
                return Err(PrincipalError::GrantNotSubset(
                    "child grant dropped parent cli_allow restriction".to_owned(),
                ));
            }
            (Some(child), Some(par)) => {
                if !child.is_subset(par) {
                    return Err(PrincipalError::GrantNotSubset(
                        "child cli_allow widens parent cli_allow".to_owned(),
                    ));
                }
            }
        }

        if self.allow_owners_approval && !parent.allow_owners_approval {
            return Err(PrincipalError::GrantNotSubset(
                "cannot grant allow_owners_approval when parent lacks it".to_owned(),
            ));
        }

        Ok(())
    }

    /// Compute the attenuated (narrowed) intersection of `self` (parent) and `requested` (child).
    /// Always strips `allow_owners_approval` for agent sessions.
    #[must_use]
    pub fn attenuate(&self, requested: &Self, for_agent_session: bool) -> Self {
        let repos = match (&self.repos, &requested.repos) {
            (RepoScope::All, r) => r.clone(),
            (l, RepoScope::All) => l.clone(),
            (RepoScope::Allow(a), RepoScope::Allow(b)) => {
                RepoScope::Allow(a.intersection(b).cloned().collect())
            }
        };

        let rw_prefixes = intersect_prefixes(&self.rw_prefixes, &requested.rw_prefixes);

        let mut self_read = self.ro_prefixes.clone();
        self_read.extend(self.rw_prefixes.iter().cloned());
        let mut req_read = requested.ro_prefixes.clone();
        req_read.extend(requested.rw_prefixes.iter().cloned());
        let ro_prefixes = intersect_prefixes(&self_read, &req_read);

        let mut deny_prefixes = self.deny_prefixes.clone();
        deny_prefixes.extend(requested.deny_prefixes.iter().cloned());

        let cli_allow = match (&self.cli_allow, &requested.cli_allow) {
            (None, r) => r.clone(),
            (l, None) => l.clone(),
            (Some(a), Some(b)) => Some(a.intersection(b).cloned().collect()),
        };

        let allow_owners_approval = if for_agent_session {
            false
        } else {
            self.allow_owners_approval && requested.allow_owners_approval
        };

        Self {
            repos,
            ro_prefixes,
            rw_prefixes,
            deny_prefixes,
            cli_allow,
            allow_owners_approval,
        }
    }

    /// Check if this grant allows reading `path` in `repo`.
    #[must_use]
    pub fn allows_read(&self, repo: &str, path: &str) -> bool {
        if !self.allows_repo(repo) || Self::prefix_covers(&self.deny_prefixes, path) {
            return false;
        }
        Self::prefix_covers(&self.ro_prefixes, path)
            || Self::prefix_covers(&self.rw_prefixes, path)
    }

    /// Check if this grant (and agent protected-path rule §4.3/§9.2) allows writing `path` in `repo`.
    #[must_use]
    pub fn allows_write(
        &self,
        repo: &str,
        path: &str,
        is_agent_session: bool,
        protected: &ProtectedPathMatcher,
    ) -> bool {
        if !self.allows_repo(repo) || Self::prefix_covers(&self.deny_prefixes, path) {
            return false;
        }
        if is_agent_session && protected.is_protected(path) {
            return false;
        }
        Self::prefix_covers(&self.rw_prefixes, path)
    }

    fn allows_repo(&self, repo: &str) -> bool {
        match &self.repos {
            RepoScope::All => true,
            RepoScope::Allow(set) => set.contains(repo),
        }
    }
}

fn normalize_prefix(raw: &str) -> Option<&str> {
    if raw.is_empty() {
        return Some("");
    }
    if raw.contains('\\') || raw.contains('\0') {
        return None;
    }
    let trimmed = raw
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    if trimmed.is_empty() {
        // Explicit root prefix must be encoded as `""`, never `/` or `.` / `./`.
        return None;
    }
    if trimmed
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return None;
    }
    Some(trimmed)
}

fn prefix_contains(parent_prefix: &str, candidate: &str) -> bool {
    if parent_prefix.is_empty() {
        return !candidate.contains('\\')
            && !candidate.contains('\0')
            && !candidate.split('/').any(|c| c == "." || c == "..");
    }
    let Some(norm_p) = normalize_prefix(parent_prefix) else {
        return false;
    };
    let norm_c = match normalize_prefix(candidate) {
        Some(c) => c,
        None if candidate.is_empty() => "",
        None => return false,
    };
    norm_c == norm_p || norm_c.starts_with(&format!("{norm_p}/"))
}

fn intersect_prefixes(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for pa in a {
        for pb in b {
            if prefix_contains(pa, pb) {
                out.insert(pb.clone());
            } else if prefix_contains(pb, pa) {
                out.insert(pa.clone());
            }
        }
    }
    out
}

/// Authenticated session record mirroring `sessions` (§20.1, §22.2 item 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionContext {
    pub principal_kind: PrincipalKind,
    pub user_id: String,
    pub user_name: String,
    pub user_email: String,
    pub via: Vec<ViaEntry>,
    pub grant: DelegationGrant,
    pub expires_ns: i64,
    pub revoked: bool,
    pub login_key_fp: [u8; 32],
    pub login_ns: i64,
    pub hw_flags: u8,
}

impl SessionContext {
    /// Build a `ByChain` stamped by the brain from this session (§9.1, §19.2).
    #[must_use]
    pub fn to_by_chain(&self) -> ByChain {
        ByChain {
            user_id: self.user_id.clone(),
            via: self.via.clone(),
            name: self.user_name.clone(),
            email: self.user_email.clone(),
        }
    }

    /// True if this session belongs directly to a user (`PrincipalKind::User` and empty `via`).
    #[must_use]
    pub fn is_user_own_session(&self) -> bool {
        self.principal_kind == PrincipalKind::User && self.via.is_empty()
    }

    /// Delegate a narrowed child agent session (`session_delegate`, §21.2, §22.2 item 5).
    ///
    /// Fails if the parent session is inactive or if `requested_grant` is not a subset of
    /// the caller's grant. Always clears `allow_owners_approval`, copies `login_key_fp`,
    /// `login_ns`, and `hw_flags` from the root user session, and appends `new_session_id`
    /// to `via`.
    pub fn delegate(
        &self,
        new_session_id: impl Into<String>,
        requested_grant: &DelegationGrant,
        ttl_secs: u64,
        now_ns: i64,
    ) -> Result<Self, PrincipalError> {
        if self.revoked || now_ns >= self.expires_ns {
            return Err(PrincipalError::SessionInactive);
        }
        requested_grant.verify_subset_of(&self.grant)?;
        let narrowed = self.grant.attenuate(requested_grant, true);

        let ttl_ns = i64::try_from(ttl_secs)
            .unwrap_or(i64::MAX / 1_000_000_000)
            .saturating_mul(1_000_000_000);
        let child_exp = now_ns.saturating_add(ttl_ns).min(self.expires_ns);

        let mut via = self.via.clone();
        via.push(ViaEntry {
            kind: PrincipalKind::AgentSession,
            id: new_session_id.into(),
        });

        Ok(Self {
            principal_kind: PrincipalKind::AgentSession,
            user_id: self.user_id.clone(),
            user_name: self.user_name.clone(),
            user_email: self.user_email.clone(),
            via,
            grant: narrowed,
            expires_ns: child_exp,
            revoked: false,
            login_key_fp: self.login_key_fp,
            login_ns: self.login_ns,
            hw_flags: self.hw_flags,
        })
    }
}

/// Verify revision attribution (§9.1, §22.2 item 5):
/// A pushed revision is valid only if its `by` matches `session_by` OR one of `predecessor_bys`.
pub fn verify_attribution(
    revision_by: &ByChain,
    session_by: &ByChain,
    predecessor_bys: &[&ByChain],
) -> Result<(), PrincipalError> {
    if revision_by == session_by || predecessor_bys.contains(&revision_by) {
        return Ok(());
    }
    Err(PrincipalError::AttributionMismatch)
}

/// Check owner-action preconditions in strict §22.2 item 5 order:
/// 1. `principal_kind == User` and empty `via` (else `UserSessionRequired`)
/// 2. Session active (else `SessionInactive`)
/// 3. Caller has required owner permission (`has_permission`, else `AclDenied`)
/// 4. If `hw_key_required`: `hw_flags & UP != 0` and `now_ns - login_ns <= hw_fresh_secs * 1e9` (else `HardwareKeyRequired`)
pub fn check_owner_action(
    session: &SessionContext,
    has_permission: bool,
    hw_key_required: bool,
    hw_fresh_secs: u64,
    now_ns: i64,
) -> Result<(), PrincipalError> {
    if !session.is_user_own_session() {
        return Err(PrincipalError::UserSessionRequired);
    }
    if session.revoked || now_ns >= session.expires_ns {
        return Err(PrincipalError::SessionInactive);
    }
    if !has_permission {
        return Err(PrincipalError::AclDenied);
    }
    if hw_key_required {
        let has_up = (session.hw_flags & SK_FLAG_USER_PRESENCE) != 0;
        let fresh_ns = i64::try_from(hw_fresh_secs)
            .unwrap_or(i64::MAX / 1_000_000_000)
            .saturating_mul(1_000_000_000);
        let within_window =
            now_ns >= session.login_ns && now_ns.saturating_sub(session.login_ns) <= fresh_ns;
        if !has_up || !within_window {
            return Err(PrincipalError::HardwareKeyRequired);
        }
    }
    Ok(())
}

/// Check whether `submit` treats an owner's own change as self-approved (§9.1, §22.2 item 5).
///
/// Requires: `self_approve_enabled`, `is_owner_for_all_dirs`, `submitter` is the user's own session,
/// and `change_by` has no agent session in `via` and belongs to `submitter.user_id`.
#[must_use]
pub fn can_self_approve(
    change_by: &ByChain,
    submitter: &SessionContext,
    is_owner_for_all_dirs: bool,
    self_approve_enabled: bool,
) -> bool {
    self_approve_enabled
        && is_owner_for_all_dirs
        && submitter.is_user_own_session()
        && change_by.is_direct_user_session()
        && change_by.user_id == submitter.user_id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alice_user_session(hw_flags: u8, login_ns: i64) -> SessionContext {
        SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: "alice".to_owned(),
            user_name: "Alice".to_owned(),
            user_email: "alice@example.com".to_owned(),
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: login_ns + 3600 * 1_000_000_000,
            revoked: false,
            login_key_fp: [0x11; 32],
            login_ns,
            hw_flags,
        }
    }

    #[test]
    fn delegation_narrows_rights_and_blocks_widening_or_protected_writes() {
        let now = 1_000_000_000_000;
        let alice = alice_user_session(SK_FLAG_USER_PRESENCE, now);
        let child_grant = DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["wot".to_owned()])),
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::from(["src".to_owned()]),
            deny_prefixes: BTreeSet::from(["secrets".to_owned()]),
            cli_allow: Some(BTreeSet::from(["read".to_owned(), "commit".to_owned()])),
            allow_owners_approval: false,
        };
        let agent = alice
            .delegate("s123", &child_grant, 600, now + 1_000_000_000)
            .unwrap();
        assert_eq!(agent.principal_kind, PrincipalKind::AgentSession);
        assert_eq!(
            agent.to_by_chain().to_principal_string(),
            "session:s123<user:alice"
        );
        assert!(!agent.grant.allow_owners_approval);

        // Agent can read protected paths, cannot write them
        let protected = ProtectedPathMatcher::default();
        assert!(agent.grant.allows_read("wot", ".wot/config.toml"));
        assert!(!agent
            .grant
            .allows_write("wot", ".wot/config.toml", true, &protected));
        assert!(!agent.grant.allows_write("wot", "OWNERS", true, &protected));
        assert!(agent
            .grant
            .allows_write("wot", "src/main.rs", true, &protected));
        assert!(!agent.grant.allows_read("wot", "secrets/key"));
        assert!(!agent.grant.allows_read("other_repo", "src/main.rs"));

        // Sub-delegation cannot widen beyond `agent.grant`
        let wider = DelegationGrant {
            repos: RepoScope::Allow(BTreeSet::from(["wot".to_owned()])),
            ro_prefixes: BTreeSet::from([String::new()]),
            rw_prefixes: BTreeSet::from(["apps".to_owned()]),
            deny_prefixes: BTreeSet::from(["secrets".to_owned()]),
            cli_allow: Some(BTreeSet::from(["read".to_owned()])),
            allow_owners_approval: false,
        };
        assert!(matches!(
            agent.delegate("s456", &wider, 60, now + 2_000_000_000),
            Err(PrincipalError::GrantNotSubset(_))
        ));

        // Sub-delegation cannot drop deny_prefixes
        let dropped_deny = DelegationGrant {
            deny_prefixes: BTreeSet::new(),
            ..child_grant.clone()
        };
        assert!(matches!(
            agent.delegate("s456", &dropped_deny, 60, now + 2_000_000_000),
            Err(PrincipalError::GrantNotSubset(_))
        ));
    }

    #[test]
    fn owner_action_hardware_key_and_attribution_checks() {
        let t0 = 1_000_000_000_000;
        let user_no_hw = alice_user_session(0, t0);
        let user_hw = alice_user_session(SK_FLAG_USER_PRESENCE, t0);
        let agent = user_hw
            .delegate(
                "s1",
                &DelegationGrant {
                    allow_owners_approval: false,
                    ..DelegationGrant::full_user_grant()
                },
                300,
                t0,
            )
            .unwrap();

        // Agent gets UserSessionRequired
        assert_eq!(
            check_owner_action(&agent, true, false, 900, t0 + 10),
            Err(PrincipalError::UserSessionRequired)
        );
        // Non-owner gets AclDenied
        assert_eq!(
            check_owner_action(&user_hw, false, true, 900, t0 + 10),
            Err(PrincipalError::AclDenied)
        );
        // Missing UP gets HardwareKeyRequired when required
        assert_eq!(
            check_owner_action(&user_no_hw, true, true, 900, t0 + 10),
            Err(PrincipalError::HardwareKeyRequired)
        );
        // Stale hw login (> 900s) gets HardwareKeyRequired
        assert_eq!(
            check_owner_action(&user_hw, true, true, 900, t0 + 901 * 1_000_000_000),
            Err(PrincipalError::HardwareKeyRequired)
        );
        // Fresh hw login succeeds
        check_owner_action(&user_hw, true, true, 900, t0 + 899 * 1_000_000_000).unwrap();

        // Attribution checks
        let alice_by = user_hw.to_by_chain();
        let agent_by = agent.to_by_chain();
        let bob_by = ByChain::user("bob", "Bob", "bob@example.com");
        let brain_by = ByChain::brain();
        assert!(brain_by.is_brain());

        verify_attribution(&alice_by, &alice_by, &[]).unwrap();
        verify_attribution(&bob_by, &alice_by, &[&bob_by]).unwrap();
        assert_eq!(
            verify_attribution(&bob_by, &alice_by, &[]),
            Err(PrincipalError::AttributionMismatch)
        );
        assert_eq!(
            verify_attribution(&alice_by, &agent_by, &[]),
            Err(PrincipalError::AttributionMismatch)
        );

        // Self-approval: never allowed for agent's change even if owner submits it
        assert!(can_self_approve(&alice_by, &user_hw, true, true));
        assert!(!can_self_approve(&agent_by, &user_hw, true, true));
        assert!(!can_self_approve(&alice_by, &user_hw, true, false));
    }
}
