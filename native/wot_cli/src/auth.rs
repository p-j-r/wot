//! User authentication (`wot auth login|status|logout`), `sk-` FIDO2 hardware keys via
//! `ssh-keygen -Y sign -n wot-login-v1`, `brain_spki_sha256` binding, and `WOT_AGENT_TOKEN` refusal
//! (§9.1, §21.1, §21.2, §21.3, §24.2).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wot_model::ChangeId;
use wot_proto::ops::{AuthChallengeResp, AuthVerifyResp};
use wot_proto::{
    AUTH_CHALLENGE_DOMAIN, Frame, FrameLimits, LOGIN_NAMESPACE, SK_FLAG_USER_PRESENCE,
    SK_FLAG_USER_VERIFICATION, WireError, WireErrorCode, WireOp, WireReply, WireRequest,
    try_decode_frame,
};
use wot_workstation::{WorkstationConfig, expand_user_path};

use crate::CliError;

/// Stored user login session persisted in `<state_dir>/session.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSession {
    pub user_id: String,
    pub session_token: String,
    pub expires_ns: i64,
    pub hw_flags: u8,
    pub brain_spki_sha256: String,
    pub key_kind: String,
    pub pubkey_openssh: String,
    pub key_fp_hex: String,
    pub brain_addr: String,
    pub login_ns: i64,
}

impl StoredSession {
    /// Whether this session was opened with a FIDO2 hardware key (`UP = 0x01`).
    #[must_use]
    pub const fn has_user_presence(&self) -> bool {
        (self.hw_flags & SK_FLAG_USER_PRESENCE) != 0
    }

    /// Whether this session also verified User Verification (`UV = 0x04`).
    #[must_use]
    pub const fn has_user_verification(&self) -> bool {
        (self.hw_flags & SK_FLAG_USER_VERIFICATION) != 0
    }
}

/// Refuse agent session credentials (`WOT_AGENT_TOKEN`) on user-only auth / owner commands (§9.1, §24.2).
pub fn ensure_not_agent_token(action: &str) -> Result<(), CliError> {
    if let Some(val) = env::var_os("WOT_AGENT_TOKEN")
        && !val.is_empty()
    {
        return Err(CliError::permission(
            WireErrorCode::UserSessionRequired,
            format!(
                "Refusing '{action}': WOT_AGENT_TOKEN is set in this environment. Agent sessions cannot open or impersonate a user login session."
            ),
            vec![
                "credential: WOT_AGENT_TOKEN (agent session)".to_owned(),
                format!("Command `{action}` is restricted when WOT_AGENT_TOKEN is set."),
            ],
            format!("env -u WOT_AGENT_TOKEN {action}"),
        ));
    }
    Ok(())
}

/// Path to persisted session file (`<state_dir>/session.json`).
#[must_use]
pub fn session_file_path(cfg: &WorkstationConfig) -> PathBuf {
    cfg.state_dir().join("session.json")
}

/// Load persisted session if present.
pub fn load_stored_session(cfg: &WorkstationConfig) -> Result<Option<StoredSession>, CliError> {
    let p = session_file_path(cfg);
    if !p.exists() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(&p)?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CliError::permission(
                WireErrorCode::Unauthenticated,
                format!(
                    "Refusing session file '{}' with insecure permissions {mode:04o} (must be 0600).",
                    p.display()
                ),
                vec![p.display().to_string()],
                "wot auth logout && wot auth login",
            ));
        }
    }
    let text = fs::read_to_string(&p)?;
    let sess: StoredSession = serde_json::from_str(&text).map_err(|e| {
        CliError::domain(
            format!("Corrupt session file '{}': {e}", p.display()),
            vec![p.display().to_string()],
            "wot auth logout && wot auth login",
        )
    })?;
    Ok(Some(sess))
}

/// Save session atomically with `0600` permissions on Unix.
pub fn save_stored_session(cfg: &WorkstationConfig, session: &StoredSession) -> Result<(), CliError> {
    let p = session_file_path(cfg);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = p.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp);
    let body = serde_json::to_string_pretty(session).map_err(|e| {
        CliError::domain(
            format!("Failed to serialize session: {e}"),
            Vec::new(),
            "wot auth login",
        )
    })?;
    {
        use std::io::Write;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &p)?;
    Ok(())
}

/// Delete local session file (`wot auth logout`).
pub fn logout(cfg: &WorkstationConfig) -> Result<bool, CliError> {
    let p = session_file_path(cfg);
    if p.exists() {
        fs::remove_file(&p)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Compute lowercase hex SHA-256 of the X.509 Ed25519 SubjectPublicKeyInfo DER for a 32-byte key.
#[must_use]
pub fn ed25519_spki_sha256_hex(pubkey_32: &[u8; 32]) -> String {
    // RFC 8410 Ed25519 SubjectPublicKeyInfo header (12 bytes) + 32-byte raw key.
    let mut spki = Vec::with_capacity(44);
    spki.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    spki.extend_from_slice(pubkey_32);
    hex::encode(Sha256::digest(&spki))
}

/// Build the domain-separated login challenge payload bound to `brain_spki_sha256` (§21.1).
#[must_use]
pub fn build_auth_challenge_payload(
    brain_spki_sha256: &str,
    user_id: &str,
    pubkey: &str,
    nonce_b64: &str,
    challenge_id: &str,
) -> Vec<u8> {
    serde_json::json!([
        AUTH_CHALLENGE_DOMAIN,
        brain_spki_sha256,
        user_id,
        pubkey,
        nonce_b64,
        challenge_id,
    ])
    .to_string()
    .into_bytes()
}

/// Resolve the SSH key path (`--ssh-key`, `workstation.toml`, or `~/.ssh/id_ed25519` /
/// `~/.config/wot/user.key`).
pub fn resolve_login_key_path(
    cfg: &WorkstationConfig,
    explicit: Option<&Path>,
) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        if !p.exists() {
            return Err(CliError::domain(
                format!("SSH login key '{}' does not exist.", p.display()),
                vec![p.display().to_string()],
                "wot auth login --ssh-key ~/.ssh/id_ed25519",
            ));
        }
        return Ok(p.to_path_buf());
    }
    let configured = expand_user_path(&cfg.user.login_key_path);
    if configured.exists() {
        return Ok(configured);
    }
    let fallback = expand_user_path("~/.config/wot/user.key");
    if fallback.exists() {
        return Ok(fallback);
    }
    Err(CliError::from_wire(
        WireErrorCode::Unauthenticated,
        format!(
            "No SSH login key found at '{}' or '{}'.",
            configured.display(),
            fallback.display()
        ),
        vec![configured.display().to_string()],
        "wot auth login --ssh-key ~/.ssh/id_ed25519",
    ))
}

/// Read the OpenSSH public key line corresponding to `private_key_path` and classify `sk-` vs
/// software key.
pub fn read_openssh_pubkey_for_key(private_key_path: &Path) -> Result<(String, bool), CliError> {
    let pub_path = PathBuf::from(format!("{}.pub", private_key_path.display()));
    let pub_text = if pub_path.exists() {
        fs::read_to_string(&pub_path)?
    } else {
        let bin = env::var_os("WOT_SSH_KEYGEN_BIN").unwrap_or_else(|| "ssh-keygen".into());
        let out = Command::new(&bin)
            .arg("-y")
            .arg("-f")
            .arg(private_key_path)
            .output()
            .map_err(|e| {
                CliError::domain(
                    format!(
                        "Failed to invoke '{}' to read public key: {e}",
                        bin.to_string_lossy()
                    ),
                    vec![private_key_path.display().to_string()],
                    "wot auth login --ssh-key <path>",
                )
            })?;
        if !out.status.success() {
            return Err(CliError::domain(
                format!(
                    "Failed to derive public key from '{}': {}",
                    private_key_path.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                vec![private_key_path.display().to_string()],
                "wot auth login --ssh-key <path>",
            ));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    let line = pub_text.trim().to_owned();
    let is_sk = line.starts_with("sk-ssh-ed25519")
        || private_key_path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().contains("sk"));
    if !line.starts_with("ssh-ed25519 ") && !line.starts_with("sk-ssh-ed25519@openssh.com ") {
        return Err(CliError::domain(
            format!(
                "Unsupported SSH key type in '{}': expected ssh-ed25519 or sk-ssh-ed25519@openssh.com.",
                private_key_path.display()
            ),
            vec![private_key_path.display().to_string()],
            "ssh-keygen -t ed25519",
        ));
    }
    Ok((line, is_sk))
}

/// Sign `challenge_payload` using `ssh-keygen -Y sign -n wot-login-v1 -f <key_path> <file>`,
/// supporting both software Ed25519 keys and `sk-` FIDO2 hardware security keys (§9.1).
pub fn sign_login_challenge_with_ssh_keygen(
    key_path: &Path,
    challenge_payload: &[u8],
) -> Result<String, CliError> {
    let tmp_dir = env::temp_dir();
    let nonce_id = ChangeId::new_v7().as_uuid();
    let challenge_file = tmp_dir.join(format!("wot-login-{nonce_id}.bin"));
    let sig_file = PathBuf::from(format!("{}.sig", challenge_file.display()));
    let _ = fs::remove_file(&sig_file);
    fs::write(&challenge_file, challenge_payload)?;

    let bin = env::var_os("WOT_SSH_KEYGEN_BIN").unwrap_or_else(|| "ssh-keygen".into());
    let output = Command::new(&bin)
        .arg("-Y")
        .arg("sign")
        .arg("-f")
        .arg(key_path)
        .arg("-n")
        .arg(LOGIN_NAMESPACE)
        .arg(&challenge_file)
        .output();

    let _ = fs::remove_file(&challenge_file);
    let output = match output {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(&sig_file);
            return Err(CliError::domain(
                format!(
                    "Failed to invoke '{}' for SSHSIG signing: {e}",
                    bin.to_string_lossy()
                ),
                vec![key_path.display().to_string()],
                "wot auth login --ssh-key <path>",
            ));
        }
    };

    if !output.status.success() {
        let _ = fs::remove_file(&sig_file);
        return Err(CliError::permission(
            WireErrorCode::Unauthenticated,
            format!(
                "ssh-keygen -Y sign failed for '{}': {}",
                key_path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            ),
            vec![
                key_path.display().to_string(),
                "Touch your FIDO2 security key or verify your SSH key passphrase before retrying."
                    .to_owned(),
            ],
            "wot auth login",
        ));
    }

    let sig_bytes = if sig_file.exists() {
        let bytes = fs::read(&sig_file)?;
        let _ = fs::remove_file(&sig_file);
        bytes
    } else if !output.stdout.is_empty() {
        output.stdout
    } else {
        return Err(CliError::domain(
            "ssh-keygen produced no SSHSIG signature output.",
            vec![key_path.display().to_string()],
            "wot auth login",
        ));
    };

    Ok(base64::engine::general_purpose::STANDARD.encode(sig_bytes))
}

/// Authenticate the user against the brain (`wot auth login`, §9.1, §21.1).
pub async fn login(
    cfg: &WorkstationConfig,
    ssh_key: Option<&Path>,
    user_override: Option<&str>,
    brain_override: Option<&str>,
) -> Result<StoredSession, CliError> {
    // §9.1 / §24.2: Never allow WOT_AGENT_TOKEN agent sessions to run `wot auth login` (exit 3).
    ensure_not_agent_token("wot auth login")?;

    let user_id = user_override
        .filter(|s| !s.is_empty())
        .unwrap_or(&cfg.user.user_id)
        .to_owned();
    let brain_addr = brain_override
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| env::var("WOT_BRAIN_SOCK").ok().filter(|s| !s.is_empty()))
        .or_else(|| cfg.workstation.brain_addr.clone())
        .ok_or_else(|| {
            CliError::from_wire(
                WireErrorCode::BrainUnreachable,
                "No brain address configured (set workstation.brain_addr or WOT_BRAIN_ADDR).",
                Vec::new(),
                "wot auth login --brain 127.0.0.1:9443",
            )
        })?;
    let pinned_pubkey = cfg.pinned_brain_pubkey().map_err(|e| {
        CliError::permission(
            WireErrorCode::Unauthenticated,
            format!("Brain Ed25519 public key is missing or invalid in workstation.toml: {e}"),
            vec!["Set user.brain_ed25519_pubkey in ~/.config/wot/workstation.toml.".to_owned()],
            "wot auth login",
        )
    })?;
    let expected_spki = ed25519_spki_sha256_hex(&pinned_pubkey);

    let key_path = resolve_login_key_path(cfg, ssh_key)?;
    let (pubkey_openssh, is_sk) = read_openssh_pubkey_for_key(&key_path)?;
    if is_sk {
        eprintln!(
            "Touch your FIDO2 security key ({}) to sign in...",
            key_path.display()
        );
    }

    let (chal_val, _) = call_brain_op(
        &brain_addr,
        None,
        "auth_challenge",
        WireOp::AuthChallenge {
            user_id: user_id.clone(),
            pubkey: pubkey_openssh.clone(),
        },
        Vec::new(),
    )
    .await?;
    let chal: AuthChallengeResp = serde_json::from_value(chal_val).map_err(|e| {
        CliError::domain(
            format!("Invalid auth_challenge response from brain: {e}"),
            vec![brain_addr.clone()],
            "wot auth login",
        )
    })?;

    if !chal.brain_spki_sha256.eq_ignore_ascii_case(&expected_spki) {
        return Err(CliError::permission(
            WireErrorCode::Unauthenticated,
            format!(
                "Brain SPKI fingerprint mismatch: expected {expected_spki}, got {}.",
                chal.brain_spki_sha256
            ),
            vec![
                format!("brain: {brain_addr}"),
                "Verify user.brain_ed25519_pubkey in ~/.config/wot/workstation.toml.".to_owned(),
            ],
            "wot auth login",
        ));
    }

    let payload = build_auth_challenge_payload(
        &chal.brain_spki_sha256,
        &user_id,
        &pubkey_openssh,
        &chal.nonce_b64,
        &chal.challenge_id,
    );
    let sig_b64 = sign_login_challenge_with_ssh_keygen(&key_path, &payload)?;

    let (verify_val, _) = call_brain_op(
        &brain_addr,
        None,
        "auth_verify",
        WireOp::AuthVerify {
            challenge_id: chal.challenge_id,
            pubkey: pubkey_openssh.clone(),
            sig_b64,
        },
        Vec::new(),
    )
    .await?;
    let verify: AuthVerifyResp = serde_json::from_value(verify_val).map_err(|e| {
        CliError::domain(
            format!("Invalid auth_verify response from brain: {e}"),
            vec![brain_addr.clone()],
            "wot auth login",
        )
    })?;

    let fp_hex = match wot_proto::sshsig::pubkey_sha256_fingerprint(&pubkey_openssh) {
        Ok(fp) => hex::encode(fp),
        Err(_) => hex::encode(Sha256::digest(pubkey_openssh.as_bytes())),
    };
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(1);

    let session = StoredSession {
        user_id,
        session_token: verify.session_token,
        expires_ns: verify.expires_ns,
        hw_flags: verify.hw_flags,
        brain_spki_sha256: expected_spki,
        key_kind: if is_sk {
            "sk-ssh-ed25519@openssh.com".to_owned()
        } else {
            "ssh-ed25519".to_owned()
        },
        pubkey_openssh,
        key_fp_hex: fp_hex,
        brain_addr,
        login_ns: now_ns,
    };
    save_stored_session(cfg, &session)?;
    Ok(session)
}

// ─────────────────────────────── Framed Brain Control Call ───────────────────────────────

/// Send one [`WireOp`] over a framed brain Unix socket (`unix:` / existing socket path) or TCP
/// control endpoint.
pub async fn call_brain_op(
    addr: &str,
    token: Option<&str>,
    action_name: &str,
    op: WireOp,
    payload: Vec<u8>,
) -> Result<(serde_json::Value, Vec<u8>), CliError> {
    let limits = FrameLimits::default();
    let req_id = ChangeId::new_v7().as_uuid().to_string();
    let req = WireRequest::new(req_id, token.map(str::to_owned), op);
    let frame = Frame::from_header(&req, payload, limits).map_err(|e| {
        CliError::from_wire(
            WireErrorCode::FrameTooLarge,
            format!("Failed to encode request frame: {e}"),
            Vec::new(),
            "wot st",
        )
    })?;
    let encoded = frame.encode(limits).map_err(|e| {
        CliError::from_wire(
            WireErrorCode::FrameTooLarge,
            format!("Request frame exceeded limit: {e}"),
            Vec::new(),
            "wot st",
        )
    })?;

    let unix_path = addr
        .strip_prefix("unix://")
        .or_else(|| addr.strip_prefix("unix:"))
        .map(PathBuf::from)
        .or_else(|| {
            let p = Path::new(addr);
            if addr.contains('/') || p.exists() {
                Some(p.to_path_buf())
            } else {
                None
            }
        });

    let resp = if let Some(sock_path) = unix_path {
        #[cfg(unix)]
        {
            let mut stream = tokio::net::UnixStream::connect(&sock_path).await.map_err(|e| {
                CliError::from_wire(
                    WireErrorCode::BrainUnreachable,
                    format!(
                        "Cannot reach Wot brain socket '{}' for '{action_name}': {e}",
                        sock_path.display()
                    ),
                    vec![format!("brain: {}", sock_path.display())],
                    format!("wot {action_name}"),
                )
            })?;
            stream.write_all(&encoded).await?;
            stream.flush().await?;
            let mut buf = Vec::new();
            read_framed(&mut stream, &mut buf, limits).await?
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            return Err(CliError::from_wire(
                WireErrorCode::BrainUnreachable,
                "Unix sockets are unsupported on this platform.".to_owned(),
                vec!["Set workstation.brain_addr in ~/.config/wot/workstation.toml.".to_owned()],
                "wot auth status",
            ));
        }
    } else {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| {
            CliError::from_wire(
                WireErrorCode::BrainUnreachable,
                format!("Cannot reach Wot brain at '{addr}' for '{action_name}': {e}"),
                vec![format!("brain: {addr}")],
                format!("wot {action_name}"),
            )
        })?;
        stream.write_all(&encoded).await?;
        stream.flush().await?;
        let mut buf = Vec::new();
        read_framed(&mut stream, &mut buf, limits).await?
    };

    let resp = resp.ok_or_else(|| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("Brain '{addr}' closed connection before replying to '{action_name}'."),
            vec![format!("brain: {addr}")],
            format!("wot {action_name}"),
        )
    })?;
    let reply: WireReply<serde_json::Value> = resp.header_as().map_err(|e| {
        CliError::from_wire(
            WireErrorCode::BrainUnreachable,
            format!("Malformed brain reply: {e}"),
            Vec::new(),
            "wot st",
        )
    })?;
    if !reply.ok {
        let err = reply
            .err
            .unwrap_or_else(|| WireError::new(WireErrorCode::BrainUnreachable, "unknown error"));
        let next = crate::suggested_next_command(err.code, &err.msg);
        return Err(CliError::from_wire(
            err.code,
            err.msg,
            vec![format!("brain: {addr}")],
            next,
        ));
    }
    Ok((
        reply.data.unwrap_or(serde_json::Value::Null),
        resp.raw_payload,
    ))
}

async fn read_framed<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    limits: FrameLimits,
) -> Result<Option<Frame>, CliError> {
    loop {
        if let Some((frame, _consumed)) = try_decode_frame(buf, limits).map_err(|e| {
            CliError::from_wire(
                WireErrorCode::FrameTooLarge,
                format!("Wire frame decode error: {e}"),
                Vec::new(),
                "wot st",
            )
        })? {
            return Ok(Some(frame));
        }
        let mut tmp = [0u8; 8192];
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}
