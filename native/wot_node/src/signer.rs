//! The result signer (§5.1, §9.1, §10): Ed25519 over
//! `"wot-action-result-v1" || deterministic_cbor(core_map)`.
//!
//! Signing is gated three ways:
//!
//! 1. the machine's pairing must have granted **`sign_results`** (re-checked on every call,
//!    so a revoked capability takes effect immediately);
//! 2. the action must have run in a **fresh single-use sandbox or ephemeral VM**, proven by a
//!    [`SandboxReceipt`] that only the sandbox runner can mint and that is consumed by the
//!    signing call (a persistent shared VM, a laptop, or a re-used sandbox cannot produce one);
//! 3. the sandbox must have actually enforced `fs.deny` (or be an ephemeral VM), so the signing
//!    key — which lives only in this process, never in the sandbox — could not have been read
//!    or influenced by the build.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, RwLock};

use ed25519_dalek::SigningKey;
use thiserror::Error;
use wot_model::{ActionResultCore, ActionResultObject};
use wot_proto::{MachineCapability, WireErrorCode};

use crate::sandbox::SandboxReceipt;

/// Shared, live view of this machine's granted capabilities.
pub type CapabilitySet = Arc<RwLock<HashSet<MachineCapability>>>;

/// Why signing was refused.
#[derive(Debug, Error)]
pub enum SignerError {
    /// The pairing did not grant `sign_results`.
    #[error("capability_missing: machine was not paired with sign_results")]
    CapabilityMissing,
    /// The action did not run in a fresh single-use sandbox or ephemeral VM.
    #[error("refusing to sign: action did not run in a fresh single-use sandbox / ephemeral VM")]
    NotSingleUse,
    /// The sandbox did not enforce `fs.deny`, so the run cannot be trusted.
    #[error("refusing to sign: sandbox backend `{0}` did not enforce fs.deny")]
    FsDenyNotEnforced(String),
    /// The signing key could not be loaded.
    #[error("exec signing key: {0}")]
    Key(String),
    /// Encoding failure.
    #[error("encoding: {0}")]
    Encode(String),
}

impl SignerError {
    /// Map to the §21.2 wire error code.
    #[must_use]
    pub fn wire_code(&self) -> WireErrorCode {
        match self {
            Self::CapabilityMissing | Self::NotSingleUse | Self::FsDenyNotEnforced(_) => {
                WireErrorCode::CapabilityMissing
            }
            _ => WireErrorCode::GrantDenied,
        }
    }
}

/// Parse an Ed25519 private key from file bytes: raw 32 bytes, 64 hex characters, base64
/// text of 32 bytes, or PKCS#8 DER.
pub fn parse_signing_key(bytes: &[u8]) -> Result<SigningKey, SignerError> {
    use base64::Engine as _;
    if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
        return Ok(SigningKey::from_bytes(&arr));
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let t = text.trim();
        if let Ok(raw) = hex::decode(t)
            && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
        {
            return Ok(SigningKey::from_bytes(&arr));
        }
        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(t)
            && let Ok(arr) = <[u8; 32]>::try_from(raw.as_slice())
        {
            return Ok(SigningKey::from_bytes(&arr));
        }
    }
    {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        if let Ok(k) = SigningKey::from_pkcs8_der(bytes) {
            return Ok(k);
        }
    }
    Err(SignerError::Key(
        "expected 32 raw bytes, 64 hex chars, base64, or PKCS#8 DER".into(),
    ))
}

/// Load a key file, refusing group/world-accessible files on Unix (like `ssh`).
pub fn load_signing_key(path: &Path) -> Result<SigningKey, SignerError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| SignerError::Key(format!("{}: {e}", path.display())))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(SignerError::Key(format!(
                "{} is accessible by group/others (mode {:o}); chmod 600",
                path.display(),
                meta.permissions().mode() & 0o777
            )));
        }
    }
    let bytes = std::fs::read(path).map_err(|e| SignerError::Key(format!("{}: {e}", path.display())))?;
    parse_signing_key(&bytes)
}

/// The result signer. Holds the exec signing key; lives only in the `wot-node` process.
pub struct ResultSigner {
    key: SigningKey,
    caps: CapabilitySet,
}

impl std::fmt::Debug for ResultSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResultSigner")
            .field("executor_pubkey", &hex::encode(self.key.verifying_key().to_bytes()))
            .finish_non_exhaustive()
    }
}

impl ResultSigner {
    /// Create a signer. Fails unless `caps` currently contains `sign_results`.
    pub fn new(key: SigningKey, caps: CapabilitySet) -> Result<Self, SignerError> {
        let s = Self { key, caps };
        s.check_capability()?;
        Ok(s)
    }

    /// Load the key from `exec_signing_key_path` (only used if the pairing granted
    /// `sign_results`).
    pub fn from_key_file(path: &Path, caps: CapabilitySet) -> Result<Self, SignerError> {
        // Check the capability *before* touching the key file at all.
        let probe = caps
            .read()
            .map(|g| g.contains(&MachineCapability::SignResults))
            .unwrap_or(false);
        if !probe {
            return Err(SignerError::CapabilityMissing);
        }
        Self::new(load_signing_key(path)?, caps)
    }

    fn check_capability(&self) -> Result<(), SignerError> {
        let ok = self
            .caps
            .read()
            .map(|g| g.contains(&MachineCapability::SignResults))
            .unwrap_or(false);
        if ok { Ok(()) } else { Err(SignerError::CapabilityMissing) }
    }

    /// The executor public key results are verified against.
    #[must_use]
    pub fn executor_pubkey(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Sign `core` for an action that ran in the sandbox described by `receipt`.
    /// The receipt is consumed: one sandbox run yields at most one signature.
    pub fn sign(
        &self,
        core: &ActionResultCore,
        duration_ms: u64,
        receipt: SandboxReceipt,
    ) -> Result<ActionResultObject, SignerError> {
        self.check_capability()?;
        if !receipt.single_use() {
            return Err(SignerError::NotSingleUse);
        }
        if !receipt.trusted_for_signing() {
            return Err(SignerError::FsDenyNotEnforced(receipt.backend().to_string()));
        }
        core.sign(&self.key, duration_ms)
            .map_err(|e| SignerError::Encode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wot_proto::ObjectId;

    fn core() -> ActionResultCore {
        ActionResultCore {
            action_id: ObjectId::hash_bytes(b"action"),
            exit_code: 0,
            stdout: ObjectId::hash_bytes(b"out"),
            stderr: ObjectId::hash_bytes(b"err"),
            output_tree: ObjectId::hash_bytes(b"tree"),
            diagnostics: None,
            produced_ns: 1_700_000_000_000_000_000,
        }
    }

    fn caps(list: &[MachineCapability]) -> CapabilitySet {
        Arc::new(RwLock::new(list.iter().copied().collect()))
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn requires_sign_results_capability() {
        assert!(matches!(
            ResultSigner::new(key(), caps(&[MachineCapability::Host])),
            Err(SignerError::CapabilityMissing)
        ));
        assert!(ResultSigner::new(key(), caps(&[MachineCapability::Host, MachineCapability::SignResults])).is_ok());
    }

    #[test]
    fn signature_covers_domain_and_core_cbor_and_verifies() {
        use ed25519_dalek::Verifier;
        let c = caps(&[MachineCapability::SignResults]);
        let s = ResultSigner::new(key(), c).unwrap();
        let signed = s.sign(&core(), 1234, SandboxReceipt::for_tests_enforced()).unwrap();
        assert_eq!(signed.executor_pubkey, key().verifying_key().to_bytes());
        assert_eq!(signed.duration_ms, 1234);
        signed.verify_signature().unwrap();

        // Independently reconstruct "wot-action-result-v1" || deterministic_cbor(core_map).
        let mut msg = b"wot-action-result-v1".to_vec();
        msg.extend_from_slice(&core().to_cbor_bytes().unwrap());
        let sig = ed25519_dalek::Signature::from_bytes(&signed.ed25519_sig);
        key().verifying_key().verify(&msg, &sig).unwrap();

        // Tampering with the core, or signing under another domain, fails verification.
        let mut tampered = signed.clone();
        tampered.core.exit_code = 1;
        assert!(tampered.verify_signature().is_err());
        let sig_wrong_domain = key().sign_raw_for_test(&core().to_cbor_bytes().unwrap());
        assert_ne!(sig_wrong_domain, signed.ed25519_sig);
        // duration_ms is outside the signature.
        let mut d = signed.clone();
        d.duration_ms = 1;
        d.verify_signature().unwrap();
    }

    trait RawSign {
        fn sign_raw_for_test(&self, m: &[u8]) -> [u8; 64];
    }
    impl RawSign for SigningKey {
        fn sign_raw_for_test(&self, m: &[u8]) -> [u8; 64] {
            use ed25519_dalek::Signer;
            self.sign(m).to_bytes()
        }
    }

    #[test]
    fn capability_revocation_takes_effect_immediately() {
        let c = caps(&[MachineCapability::SignResults]);
        let s = ResultSigner::new(key(), Arc::clone(&c)).unwrap();
        s.sign(&core(), 1, SandboxReceipt::for_tests_enforced()).unwrap();
        c.write().unwrap().remove(&MachineCapability::SignResults);
        assert!(matches!(
            s.sign(&core(), 1, SandboxReceipt::for_tests_enforced()),
            Err(SignerError::CapabilityMissing)
        ));
    }

    #[test]
    fn refuses_non_single_use_or_unenforced_sandboxes() {
        let c = caps(&[MachineCapability::SignResults]);
        let s = ResultSigner::new(key(), c).unwrap();
        assert!(matches!(
            s.sign(&core(), 1, SandboxReceipt::for_tests_reused()),
            Err(SignerError::NotSingleUse)
        ));
        assert!(matches!(
            s.sign(&core(), 1, SandboxReceipt::for_tests_unenforced()),
            Err(SignerError::FsDenyNotEnforced(_))
        ));
        // An ephemeral VM is trusted without host-side fs.deny.
        assert!(s.sign(&core(), 1, SandboxReceipt::ephemeral_vm("vm-1")).is_ok());
    }

    #[test]
    fn key_file_loading_formats_and_permissions() {
        use base64::Engine as _;
        let td = tempfile::tempdir().unwrap();
        let k = key();
        let formats: Vec<(&str, Vec<u8>)> = vec![
            ("raw", k.to_bytes().to_vec()),
            ("hex", hex::encode(k.to_bytes()).into_bytes()),
            ("b64", base64::engine::general_purpose::STANDARD.encode(k.to_bytes()).into_bytes()),
        ];
        for (name, bytes) in formats {
            let p = td.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            assert_eq!(load_signing_key(&p).unwrap().to_bytes(), k.to_bytes(), "{name}");
        }
        {
            // RFC 8410 PKCS#8 v1 Ed25519 DER: 16-byte prefix + 32-byte seed.
            let mut der = vec![
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
                0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
            ];
            der.extend_from_slice(&k.to_bytes());
            assert_eq!(parse_signing_key(&der).unwrap().to_bytes(), k.to_bytes());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = td.path().join("loose");
            std::fs::write(&p, k.to_bytes()).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_signing_key(&p).is_err(), "world-readable key refused");
        }
        assert!(parse_signing_key(b"nonsense").is_err());
        // A machine without sign_results never even opens the key file.
        let missing = td.path().join("does-not-exist");
        assert!(matches!(
            ResultSigner::from_key_file(&missing, caps(&[MachineCapability::Host])),
            Err(SignerError::CapabilityMissing)
        ));
    }
}
