//! SSHSIG verification (`wot-login-v1`, `sha256`) for user and FIDO2 `sk-ssh-ed25519` login.
//!
//! Uses `ssh-key 0.7.0`. For `sk-ssh-ed25519@openssh.com`, `ssh-key`'s `Signature` stores
//! the 64-byte Ed25519 signature followed by the 5-byte FIDO2 trailer `[flags:u8, counter:u32/big]`.

use sha2::Sha256;
use ssh_key::{Algorithm, HashAlg, PublicKey, SshSig};
use thiserror::Error;

/// Canonical SSHSIG namespace for Wot user sign-ins (§9.1, §21.2).
pub const LOGIN_NAMESPACE: &str = "wot-login-v1";

/// FIDO2 authenticator data flag: User Presence (`UP = 0x01`).
pub const SK_FLAG_USER_PRESENCE: u8 = 0x01;

/// FIDO2 authenticator data flag: User Verification (`UV = 0x04`).
pub const SK_FLAG_USER_VERIFICATION: u8 = 0x04;

const SK_ED25519_SIG_LEN: usize = 64 + 1 + 4;

/// Supported SSH login key algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshKeyKind {
    /// Standard software `ssh-ed25519` key.
    Ed25519,
    /// FIDO2 hardware `sk-ssh-ed25519@openssh.com` security key.
    SkEd25519,
}

/// Verified SSHSIG login result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSigResult {
    /// Public key algorithm verified.
    pub key_kind: SshKeyKind,
    /// FIDO2 hardware flags (`0` for software `ssh-ed25519`; `UP=0x01`, `UV=0x04` for `sk-ssh-ed25519`).
    pub hw_flags: u8,
    /// FIDO2 signature counter when `key_kind == SshKeyKind::SkEd25519`.
    pub sk_counter: Option<u32>,
    /// OpenSSH SHA-256 fingerprint bytes of the verified public key.
    pub fingerprint_sha256: [u8; 32],
}

impl SshSigResult {
    /// Whether this sign-in used a FIDO2 hardware key with User Presence (`UP = 0x01`).
    #[must_use]
    pub const fn has_user_presence(&self) -> bool {
        matches!(self.key_kind, SshKeyKind::SkEd25519)
            && (self.hw_flags & SK_FLAG_USER_PRESENCE) != 0
    }

    /// Whether this sign-in also performed User Verification (`UV = 0x04`, PIN/biometric).
    #[must_use]
    pub const fn has_user_verification(&self) -> bool {
        matches!(self.key_kind, SshKeyKind::SkEd25519)
            && (self.hw_flags & SK_FLAG_USER_VERIFICATION) != 0
    }
}

/// Errors returned during SSHSIG parsing or verification.
#[derive(Debug, Error)]
pub enum SshSigError {
    /// Invalid OpenSSH public key text or binary format.
    #[error("invalid SSH public key: {0}")]
    InvalidPublicKey(String),

    /// Invalid PEM or binary SSHSIG signature format.
    #[error("invalid SSHSIG signature: {0}")]
    InvalidSignature(String),

    /// Unsupported SSH key or signature algorithm (only `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`).
    #[error("unsupported SSH key algorithm `{0}`")]
    UnsupportedAlgorithm(String),

    /// Signature `hash_alg` was not in `{sha256, sha512}`.
    #[error("unsupported SSHSIG hash algorithm `{0}`, expected `sha256` or `sha512`")]
    UnsupportedHashAlg(String),

    /// Signature namespace did not match expected namespace.
    #[error("SSHSIG namespace mismatch: expected `{expected}`, got `{actual}`")]
    NamespaceMismatch { expected: String, actual: String },

    /// Signature public key did not match caller's public key.
    #[error("SSHSIG embedded public key does not match expected public key")]
    PublicKeyMismatch,

    /// Cryptographic signature verification failed.
    #[error("SSHSIG signature verification failed")]
    VerificationFailed,
}

/// Parse an OpenSSH public key (`ssh-ed25519 ...` or `sk-ssh-ed25519@openssh.com ...`).
pub fn parse_openssh_pubkey(pubkey_openssh: &str) -> Result<PublicKey, SshSigError> {
    PublicKey::from_openssh(pubkey_openssh.trim())
        .map_err(|e| SshSigError::InvalidPublicKey(e.to_string()))
}

/// Parse an SSHSIG signature from PEM armor, base64-wrapped PEM/binary, or raw SSHSIG bytes.
pub fn parse_sshsig(sig_bytes: &[u8]) -> Result<SshSig, SshSigError> {
    decode_sshsig_input(sig_bytes)
}

/// Verify an SSHSIG login signature using namespace `"wot-login-v1"` and hash algorithm in `{sha256, sha512}`.
pub fn verify_login_sshsig(
    pubkey_openssh: &str,
    message: &[u8],
    sig_pem_or_base64_or_raw: &[u8],
) -> Result<SshSigResult, SshSigError> {
    verify_sshsig(pubkey_openssh, LOGIN_NAMESPACE, message, sig_pem_or_base64_or_raw)
}

/// Verify an SSHSIG signature against an OpenSSH public key, requiring `expected_namespace`
/// and `HashAlg::Sha256 | HashAlg::Sha512`, and returning `(key_kind, hw_flags, sk_counter, fingerprint)`.
pub fn verify_sshsig(
    pubkey_openssh: &str,
    expected_namespace: &str,
    message: &[u8],
    sig_pem_or_raw: &[u8],
) -> Result<SshSigResult, SshSigError> {
    let public_key = parse_openssh_pubkey(pubkey_openssh)?;
    let key_kind = classify_algorithm(&public_key.algorithm())?;

    let ssh_sig = decode_sshsig_input(sig_pem_or_raw)?;

    if ssh_sig.version() != SshSig::VERSION {
        return Err(SshSigError::InvalidSignature(format!(
            "unsupported SSHSIG version {}",
            ssh_sig.version()
        )));
    }
    if ssh_sig.namespace() != expected_namespace {
        return Err(SshSigError::NamespaceMismatch {
            expected: expected_namespace.to_owned(),
            actual: ssh_sig.namespace().to_owned(),
        });
    }
    if !matches!(ssh_sig.hash_alg(), HashAlg::Sha256 | HashAlg::Sha512) {
        return Err(SshSigError::UnsupportedHashAlg(
            ssh_sig.hash_alg().as_str().to_owned(),
        ));
    }
    if public_key.key_data() != ssh_sig.public_key() {
        return Err(SshSigError::PublicKeyMismatch);
    }
    let sig_kind = classify_algorithm(&ssh_sig.algorithm())?;
    if sig_kind != key_kind {
        return Err(SshSigError::PublicKeyMismatch);
    }

    public_key
        .verify(expected_namespace, message, &ssh_sig)
        .map_err(|_| SshSigError::VerificationFailed)?;

    let (hw_flags, sk_counter) = match key_kind {
        SshKeyKind::Ed25519 => (0u8, None),
        SshKeyKind::SkEd25519 => {
            let raw = ssh_sig.signature_bytes();
            if raw.len() != SK_ED25519_SIG_LEN {
                return Err(SshSigError::InvalidSignature(format!(
                    "expected {SK_ED25519_SIG_LEN} bytes for SkEd25519 signature, got {}",
                    raw.len()
                )));
            }
            let flags = raw[64];
            let counter = u32::from_be_bytes(raw[65..69].try_into().expect("4 bytes"));
            (flags, Some(counter))
        }
    };

    let fp = public_key.fingerprint(HashAlg::Sha256);
    let fingerprint_sha256: [u8; 32] = fp
        .as_bytes()
        .try_into()
        .map_err(|_| SshSigError::InvalidPublicKey("fingerprint is not 32 bytes".to_owned()))?;

    Ok(SshSigResult {
        key_kind,
        hw_flags,
        sk_counter,
        fingerprint_sha256,
    })
}

fn classify_algorithm(alg: &Algorithm) -> Result<SshKeyKind, SshSigError> {
    match alg {
        Algorithm::Ed25519 => Ok(SshKeyKind::Ed25519),
        Algorithm::SkEd25519 => Ok(SshKeyKind::SkEd25519),
        other => Err(SshSigError::UnsupportedAlgorithm(other.as_str().to_owned())),
    }
}

fn decode_sshsig_input(input: &[u8]) -> Result<SshSig, SshSigError> {
    let trimmed = trim_ascii_whitespace(input);
    if trimmed.starts_with(b"-----BEGIN") {
        return SshSig::from_pem(trimmed).map_err(|e| SshSigError::InvalidSignature(e.to_string()));
    }
    // Also support base64-encoded PEM or base64-encoded raw SSHSIG (for `sig_b64` wire field).
    if let Ok(text) = std::str::from_utf8(trimmed) {
        use base64::Engine as _;
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(text) {
            if trim_ascii_whitespace(&decoded).starts_with(b"-----BEGIN") {
                return SshSig::from_pem(&decoded)
                    .map_err(|e| SshSigError::InvalidSignature(e.to_string()));
            }
            if let Ok(sig) = decode_binary_sshsig(&decoded) {
                return Ok(sig);
            }
        }
    }
    decode_binary_sshsig(trimmed)
}

/// Parse raw unarmored SSHSIG binary wire bytes by armoring them as PEM for `SshSig::from_pem`.
fn decode_binary_sshsig(raw: &[u8]) -> Result<SshSig, SshSigError> {
    if !raw.starts_with(b"SSHSIG") {
        return Err(SshSigError::InvalidSignature(
            "expected PEM SSH SIGNATURE or SSHSIG magic".to_owned(),
        ));
    }
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut pem = String::from("-----BEGIN SSH SIGNATURE-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END SSH SIGNATURE-----\n");
    SshSig::from_pem(&pem).map_err(|e| SshSigError::InvalidSignature(e.to_string()))
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Compute the SHA-256 fingerprint bytes of an OpenSSH public key.
pub fn pubkey_sha256_fingerprint(pubkey_openssh: &str) -> Result<[u8; 32], SshSigError> {
    let pk = parse_openssh_pubkey(pubkey_openssh)?;
    pk.fingerprint(HashAlg::Sha256)
        .as_bytes()
        .try_into()
        .map_err(|_| SshSigError::InvalidPublicKey("fingerprint is not 32 bytes".to_owned()))
}

/// Helper for computing the raw SHA-256 digest of a message (matching `HashAlg::Sha256`).
#[must_use]
pub fn sha256_bytes(msg: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    Sha256::digest(msg).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey as DalekSigningKey};
    use sha2::Digest as _;
    use ssh_key::PrivateKey;
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};
    use ssh_key::{LineEnding, Signature};

    fn software_keypair(seed: [u8; 32]) -> (PrivateKey, PublicKey) {
        let sk = DalekSigningKey::from_bytes(&seed);
        let kp = Ed25519Keypair::from_bytes(&sk.to_keypair_bytes()).unwrap();
        let priv_key = PrivateKey::from(kp);
        let pub_key = priv_key.public_key().clone();
        (priv_key, pub_key)
    }

    fn build_sk_ed25519_sshsig(
        seed: [u8; 32],
        application: &str,
        namespace: &str,
        message: &[u8],
        flags: u8,
        counter: u32,
    ) -> (String, String) {
        let signing_key = DalekSigningKey::from_bytes(&seed);
        let ed_pub = Ed25519PublicKey(signing_key.verifying_key().to_bytes());
        let sk_pub = SkEd25519::new(ed_pub, application);
        let pub_key = PublicKey::new(KeyData::SkEd25519(sk_pub), "fido2@test");
        let pub_openssh = pub_key.to_openssh().unwrap();

        // Build SSHSIG inner signed data: "SSHSIG" || namespace || reserved || "sha256" || sha256(message)
        let inner_signed_data =
            SshSig::signed_data(namespace, HashAlg::Sha256, message).unwrap();

        // FIDO2/U2F signed payload per OpenSSH PROTOCOL.u2f and ssh-key 0.7.0:
        // sha256(application) || flags(u8) || counter(u32/big) || sha256(inner_signed_data)
        let mut sk_payload = Vec::with_capacity(32 + 1 + 4 + 32);
        sk_payload.extend_from_slice(&Sha256::digest(application.as_bytes()));
        sk_payload.push(flags);
        sk_payload.extend_from_slice(&counter.to_be_bytes());
        sk_payload.extend_from_slice(&Sha256::digest(&inner_signed_data));

        let raw_sig = signing_key.sign(&sk_payload).to_bytes();
        let mut sig_blob = Vec::with_capacity(SK_ED25519_SIG_LEN);
        sig_blob.extend_from_slice(&raw_sig);
        sig_blob.push(flags);
        sig_blob.extend_from_slice(&counter.to_be_bytes());

        let ssh_signature = Signature::new(Algorithm::SkEd25519, sig_blob).unwrap();
        let sshsig = SshSig::new(
            pub_key.key_data().clone(),
            namespace,
            HashAlg::Sha256,
            ssh_signature,
        )
        .unwrap();
        let pem = sshsig.to_pem(LineEnding::LF).unwrap();
        (pub_openssh, pem)
    }

    #[test]
    fn software_ed25519_sshsig_verifies_and_rejects_bad_inputs() {
        let (priv_key, pub_key) = software_keypair([0x11; 32]);
        let pub_openssh = pub_key.to_openssh().unwrap();
        let msg = b"wot-auth-v1 challenge payload";

        let sig = priv_key
            .sign(LOGIN_NAMESPACE, HashAlg::Sha256, msg)
            .unwrap();
        let pem = sig.to_pem(LineEnding::LF).unwrap();

        let verified = verify_login_sshsig(&pub_openssh, msg, pem.as_bytes()).unwrap();
        assert_eq!(verified.key_kind, SshKeyKind::Ed25519);
        assert_eq!(verified.hw_flags, 0);
        assert_eq!(verified.sk_counter, None);
        assert!(!verified.has_user_presence());
        assert!(!verified.has_user_verification());

        // Base64-wrapped PEM also decodes cleanly
        use base64::Engine as _;
        let b64_pem = base64::engine::general_purpose::STANDARD.encode(pem.as_bytes());
        let verified_b64 = verify_login_sshsig(&pub_openssh, msg, b64_pem.as_bytes()).unwrap();
        assert_eq!(verified_b64, verified);

        // Wrong message fails
        assert!(matches!(
            verify_login_sshsig(&pub_openssh, b"tampered", pem.as_bytes()),
            Err(SshSigError::VerificationFailed)
        ));

        // Wrong namespace fails
        let wrong_ns = priv_key.sign("wrong-ns", HashAlg::Sha256, msg).unwrap();
        let wrong_ns_pem = wrong_ns.to_pem(LineEnding::LF).unwrap();
        assert!(matches!(
            verify_login_sshsig(&pub_openssh, msg, wrong_ns_pem.as_bytes()),
            Err(SshSigError::NamespaceMismatch { .. })
        ));

        // SHA-512 hash algorithm is also permitted (older OpenSSH default)
        let sha512_sig = priv_key
            .sign(LOGIN_NAMESPACE, HashAlg::Sha512, msg)
            .unwrap();
        let sha512_pem = sha512_sig.to_pem(LineEnding::LF).unwrap();
        assert_eq!(
            verify_login_sshsig(&pub_openssh, msg, sha512_pem.as_bytes()).unwrap(),
            verified
        );

        // Weak/unknown hash algorithm strings fail decoding cleanly
        assert!(HashAlg::new("sha1").is_err());

        // Mismatched public key fails
        let (_, other_pub) = software_keypair([0x22; 32]);
        assert!(matches!(
            verify_login_sshsig(&other_pub.to_openssh().unwrap(), msg, pem.as_bytes()),
            Err(SshSigError::PublicKeyMismatch)
        ));
    }

    #[test]
    fn fido2_sk_ed25519_sshsig_extracts_up_and_uv_flags() {
        let msg = b"wot-auth-v1 challenge with fido2";

        // UP only (0x01)
        let (pub_up, pem_up) = build_sk_ed25519_sshsig(
            [0x33; 32],
            "ssh:",
            LOGIN_NAMESPACE,
            msg,
            SK_FLAG_USER_PRESENCE,
            42,
        );
        let res_up = verify_login_sshsig(&pub_up, msg, pem_up.as_bytes()).unwrap();
        assert_eq!(res_up.key_kind, SshKeyKind::SkEd25519);
        assert_eq!(res_up.hw_flags, 0x01);
        assert_eq!(res_up.sk_counter, Some(42));
        assert!(res_up.has_user_presence());
        assert!(!res_up.has_user_verification());

        // UP + UV (0x05)
        let (pub_uv, pem_uv) = build_sk_ed25519_sshsig(
            [0x44; 32],
            "ssh:",
            LOGIN_NAMESPACE,
            msg,
            SK_FLAG_USER_PRESENCE | SK_FLAG_USER_VERIFICATION,
            9001,
        );
        let res_uv = verify_login_sshsig(&pub_uv, msg, pem_uv.as_bytes()).unwrap();
        assert_eq!(res_uv.key_kind, SshKeyKind::SkEd25519);
        assert_eq!(res_uv.hw_flags, 0x05);
        assert_eq!(res_uv.sk_counter, Some(9001));
        assert!(res_uv.has_user_presence());
        assert!(res_uv.has_user_verification());

        // Flags = 0x00 (no UP) still verifies cryptographically, with has_user_presence() == false
        let (pub_zero, pem_zero) =
            build_sk_ed25519_sshsig([0x55; 32], "ssh:", LOGIN_NAMESPACE, msg, 0x00, 1);
        let res_zero = verify_login_sshsig(&pub_zero, msg, pem_zero.as_bytes()).unwrap();
        assert_eq!(res_zero.hw_flags, 0x00);
        assert!(!res_zero.has_user_presence());

        // Tampered flags bit inside PEM causes cryptographic verification failure
        let mut parsed = SshSig::from_pem(&pem_up).unwrap();
        let mut tampered_bytes = parsed.signature_bytes().to_vec();
        tampered_bytes[64] |= SK_FLAG_USER_VERIFICATION;
        let bad_sig = Signature::new(Algorithm::SkEd25519, tampered_bytes).unwrap();
        parsed = SshSig::new(
            parsed.public_key().clone(),
            LOGIN_NAMESPACE,
            HashAlg::Sha256,
            bad_sig,
        )
        .unwrap();
        let bad_pem = parsed.to_pem(LineEnding::LF).unwrap();
        assert!(matches!(
            verify_login_sshsig(&pub_up, msg, bad_pem.as_bytes()),
            Err(SshSigError::VerificationFailed)
        ));
    }
}
