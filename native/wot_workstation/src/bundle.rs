//! Offline `GRVBNDL1` bundle creation and import (§8.1, §9.1, §21.2, §22.2 item 5).
//!
//! Wraps `wot_vcs::sync::{bundle_create, bundle_import_changes}` with revset resolution,
//! atomic file writing, and BLAKE3-verified bundle loading.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use wot_model::{ChangeId, SessionContext};
use wot_proto::WireErrorCode;
use wot_revset::{EvalContext, eval_revset};
use wot_vcs::WotVcsEngine;
use wot_vcs::sync::{
    BundleCreateOptions, ImportedChangeResult, bundle_create_with_opts,
    bundle_import_changes_with_opts,
};

use crate::{Result, WorkstationError};

/// Summary returned by [`create_bundle_file`] / [`create_bundle_from_revset`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BundleCreateReport {
    pub path: PathBuf,
    pub bytes_written: usize,
    pub change_ids: Vec<ChangeId>,
    pub signed: bool,
    #[serde(default)]
    pub shallow: bool,
}

/// Summary returned by [`import_bundle_file`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BundleImportReport {
    pub path: PathBuf,
    pub imported: Vec<ImportedChangeResult>,
    pub verified: bool,
    pub source_brain_id: Option<String>,
}

/// Create a `GRVBNDL1` bundle file for explicit `change_ids` and write it atomically to `out_path`.
pub fn create_bundle_file(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    change_ids: &[ChangeId],
    out_path: &Path,
    signing_key: Option<&SigningKey>,
) -> Result<BundleCreateReport> {
    create_bundle_file_with_opts(
        engine,
        caller,
        repo,
        change_ids,
        out_path,
        signing_key,
        &BundleCreateOptions::default(),
    )
}

/// Like [`create_bundle_file`], with `opts` controlling shallow / `--base` omission.
pub fn create_bundle_file_with_opts(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    change_ids: &[ChangeId],
    out_path: &Path,
    signing_key: Option<&SigningKey>,
    opts: &BundleCreateOptions,
) -> Result<BundleCreateReport> {
    if change_ids.is_empty() {
        return Err(WorkstationError::domain(
            WireErrorCode::NotFound,
            "specify at least one change or revset to export into a bundle",
        ));
    }
    let bytes = bundle_create_with_opts(engine, caller, repo, change_ids, signing_key, opts)?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp = out_path.with_extension("wotbundle.tmp");
    let _ = fs::remove_file(&tmp);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, out_path)?;
    Ok(BundleCreateReport {
        path: out_path.to_path_buf(),
        bytes_written: bytes.len(),
        change_ids: change_ids.to_vec(),
        signed: signing_key.is_some(),
        shallow: opts.exclude_main || !opts.base_revs.is_empty(),
    })
}

/// Resolve `revset` against `engine.store` and export the matched changes into a `GRVBNDL1`
/// bundle file at `out_path`.
pub fn create_bundle_from_revset(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    revset: &str,
    out_path: &Path,
    signing_key: Option<&SigningKey>,
) -> Result<BundleCreateReport> {
    create_bundle_from_revset_with_opts(
        engine,
        caller,
        repo,
        revset,
        out_path,
        signing_key,
        &BundleCreateOptions::default(),
    )
}

/// Like [`create_bundle_from_revset`], with `opts` controlling shallow / `--base` omission.
pub fn create_bundle_from_revset_with_opts(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    revset: &str,
    out_path: &Path,
    signing_key: Option<&SigningKey>,
    opts: &BundleCreateOptions,
) -> Result<BundleCreateReport> {
    let ctx = EvalContext::new(repo).with_user(&caller.user_id);
    create_bundle_from_revset_with_ctx(engine, caller, &ctx, revset, out_path, signing_key, opts)
}

/// Like [`create_bundle_from_revset_with_opts`], evaluating `revset` with an explicit [`EvalContext`]
/// (e.g., carrying workspace `@` revision/change context for `@`, `main..@`, or `parents(@)`).
pub fn create_bundle_from_revset_with_ctx(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    ctx: &EvalContext<'_>,
    revset: &str,
    out_path: &Path,
    signing_key: Option<&SigningKey>,
    opts: &BundleCreateOptions,
) -> Result<BundleCreateReport> {
    let rev_ids = eval_revset(engine.store, ctx, revset)?;
    let mut cids = Vec::new();
    for rid in rev_ids {
        let rev = wot_merge::load_revision(engine.store, &rid)?;
        if !cids.contains(&rev.change_id) {
            cids.push(rev.change_id);
        }
    }
    // Eval returns newest-first; reverse so stack parents appear before dependents.
    cids.reverse();
    create_bundle_file_with_opts(engine, caller, ctx.repo, &cids, out_path, signing_key, opts)
}

/// Load a `GRVBNDL1` bundle file and import its changes into `repo` (never directly onto `main`).
pub fn import_bundle_file(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    in_path: &Path,
) -> Result<BundleImportReport> {
    import_bundle_file_with_opts(engine, caller, repo, in_path, false)
}

/// Like [`import_bundle_file`], with `allow_unrelated` controlling whether bundles created from
/// a different repository are accepted (`false` rejects cross-repo bundles with `CasMismatch`).
pub fn import_bundle_file_with_opts(
    engine: &WotVcsEngine<'_>,
    caller: &SessionContext,
    repo: &str,
    in_path: &Path,
    allow_unrelated: bool,
) -> Result<BundleImportReport> {
    let bytes = fs::read(in_path)?;
    let imported = bundle_import_changes_with_opts(engine, caller, repo, &bytes, allow_unrelated)?;
    let verified = imported
        .first()
        .is_some_and(|r| r.imported_from.verified);
    let source_brain_id = imported
        .first()
        .map(|r| r.imported_from.source_brain_id.clone());
    Ok(BundleImportReport {
        path: in_path.to_path_buf(),
        imported,
        verified,
        source_brain_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use wot_model::{DelegationGrant, PrincipalKind};
    use wot_store::{KvPartition, LooseStore, StoreBackend};
    use wot_vcs::traits::{TrustedBrain, UserRecord, VcsConfig};
    use wot_vcs::{CommitRequest, Content, Edit};

    fn seed_user(store: &dyn StoreBackend, user_id: &str) -> SessionContext {
        let rec = UserRecord {
            display_name: user_id.to_owned(),
            email: format!("{user_id}@example.com"),
            login_keys: Vec::new(),
            brain_owner: true,
            disabled: false,
        };
        store
            .kv_put(KvPartition::Users, user_id.as_bytes(), &rec.encode().unwrap())
            .unwrap();
        SessionContext {
            principal_kind: PrincipalKind::User,
            user_id: user_id.to_owned(),
            user_name: user_id.to_owned(),
            user_email: format!("{user_id}@example.com"),
            via: Vec::new(),
            grant: DelegationGrant::full_user_grant(),
            expires_ns: i64::MAX,
            revoked: false,
            login_key_fp: [1u8; 32],
            login_ns: 1,
            hw_flags: 0,
        }
    }

    #[test]
    fn offline_bundle_moves_stack_between_two_brains_with_by_preserved() {
        let td1 = tempfile::tempdir().unwrap();
        let td2 = tempfile::tempdir().unwrap();
        let store1 = LooseStore::open(td1.path().join("brain1")).unwrap();
        let store2 = LooseStore::open(td2.path().join("brain2")).unwrap();

        let alice = seed_user(&store1, "alice");
        let bob = seed_user(&store2, "bob");

        let brain1_key = SigningKey::from_bytes(&[7u8; 32]);
        let cfg1 = VcsConfig {
            brain_id: "brain-airgap-a".into(),
            ..VcsConfig::default()
        };
        let eng1 = WotVcsEngine::new(&store1, cfg1);

        let c1 = eng1
            .commit(
                &alice,
                &CommitRequest {
                    repo: "proj".into(),
                    base_rev: None,
                    change_id: None,
                    expected_change_rev: None,
                    edits: vec![Edit::WriteBytes {
                        path: "src/a.rs".into(),
                        content: Content::Bytes(b"pub fn a() -> i32 { 1 }\n".to_vec()),
                        executable: None,
                    }],
                    description: "part 1".into(),
                    provenance: Default::default(),
                },
            )
            .unwrap();
        let cid1: ChangeId = c1.change_id.parse().unwrap();

        let c2 = eng1
            .commit(
                &alice,
                &CommitRequest {
                    repo: "proj".into(),
                    base_rev: Some(c1.rev_id),
                    change_id: None,
                    expected_change_rev: None,
                    edits: vec![Edit::WriteBytes {
                        path: "src/b.rs".into(),
                        content: Content::Bytes(b"pub fn b() -> i32 { 2 }\n".to_vec()),
                        executable: None,
                    }],
                    description: "part 2".into(),
                    provenance: Default::default(),
                },
            )
            .unwrap();
        let cid2: ChangeId = c2.change_id.parse().unwrap();

        let bundle_path = td1.path().join("transfer.wotbundle");
        let rep = create_bundle_file(
            &eng1,
            &alice,
            "proj",
            &[cid1, cid2],
            &bundle_path,
            Some(&brain1_key),
        )
        .unwrap();
        assert!(rep.signed);
        assert!(rep.bytes_written > 0);

        // Brain 2 trusts brain 1's key -> imported_from.verified == true, and foreign `by` kept!
        let cfg2 = VcsConfig {
            brain_id: "brain-airgap-b".into(),
            trusted_bundle_brains: vec![TrustedBrain {
                brain_id: "brain-airgap-a".into(),
                pubkey: brain1_key.verifying_key().to_bytes(),
            }],
            ..VcsConfig::default()
        };
        let eng2 = WotVcsEngine::new(&store2, cfg2);
        let imp = import_bundle_file(&eng2, &bob, "proj", &bundle_path).unwrap();
        assert_eq!(imp.imported.len(), 2);
        assert!(imp.verified);
        assert_eq!(imp.source_brain_id.as_deref(), Some("brain-airgap-a"));
        assert_eq!(imp.imported[0].by.user_id, "alice");
        assert_eq!(imp.imported[1].by.user_id, "alice");
        // Never directly on main.
        assert!(wot_vcs::main_tip(&store2, "proj").unwrap().is_none());
    }
}
