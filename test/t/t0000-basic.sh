#!/usr/bin/env bash
TEST_DESCRIPTION='Basic CLI surface, help, version, completions, manpages, exit codes 0..5, JSON/dry-run, 3-part errors, nested cwd, bare overview'
. "$(dirname "$0")/test-lib.sh"

test_expect_success 'wot --help and -h show usage and exit 0 without git conflict terms' '
  wot --help >help.out 2>help.err &&
  wot -h >h.out 2>h.err &&
  test_cmp help.out h.out &&
  test_grep "open" help.out &&
  test_grep "start" help.out &&
  test_grep "verify" help.out &&
  test_grep "resolve" help.out &&
  test_assert_clean_wot_language help.out
'

test_expect_success 'wot --version and -V report binary version and exit 0' '
  wot --version >ver.out &&
  wot -V >v.out &&
  test_cmp ver.out v.out &&
  test_grep "^wot " ver.out
'

test_expect_success 'wot completions generate bash, zsh, fish, and powershell scripts' '
  wot completions bash >comp.bash &&
  wot completions zsh >comp.zsh &&
  wot completions fish >comp.fish &&
  wot completions powershell >comp.ps1 &&
  test -s comp.bash &&
  test -s comp.zsh &&
  test -s comp.fish &&
  test -s comp.ps1 &&
  test_grep "wot" comp.bash &&
  test_grep "wot" comp.zsh &&
  test_grep "wot" comp.fish &&
  test_grep "wot" comp.ps1 &&
  test_expect_code 2 wot completions tcsh 2>comp.err
'

test_expect_success 'wot manpages generates wot.1 and subcommand roff manpages' '
  wot manpages --out "$TRASH_DIRECTORY/man" &&
  test_path_is_file "$TRASH_DIRECTORY/man/wot.1" &&
  test_path_is_file "$TRASH_DIRECTORY/man/wot-st.1" &&
  test_path_is_file "$TRASH_DIRECTORY/man/wot-verify.1" &&
  test_grep "wot" "$TRASH_DIRECTORY/man/wot.1"
'

test_expect_success 'unknown git verbs and syntax errors exit with code 2' '
  for verb in clone add checkout stash; do
    test_expect_code 2 wot "$verb" >git.out 2>git.err &&
    test_grep "unrecognized subcommand" git.err &&
    test_assert_clean_wot_language git.err || exit 1
  done &&
  test_expect_code 2 wot --definitely-unknown-flag 2>flag.err &&
  test_expect_code 2 wot verify --brain --local 2>combo.err &&
  test_grep "Run:" combo.err
'

test_expect_success 'wot st outside any workspace exits 1 with 3-part fix message' '
  mkdir -p "$TRASH_DIRECTORY/outside" &&
  (
    cd "$TRASH_DIRECTORY/outside" &&
    test_expect_code 1 wot st >out 2>err &&
    test_grep "^  " err &&
    test_grep "^Run: " err &&
    test_assert_clean_wot_language err
  )
'

test_expect_success 'open plain workspace, check bare wot overview, --json, and nested cwd' '
  wot open --plain demo "$TRASH_DIRECTORY/work/ws0" &&
  test_path_is_dir ws0/.wot-ws &&
  test_path_is_missing ws0/.git &&
  (
    cd ws0 &&
    wot >"$TRASH_DIRECTORY/overview.out" 2>"$TRASH_DIRECTORY/overview.err" &&
    test_grep "repo: demo" "$TRASH_DIRECTORY/overview.out" &&
    test_grep "main@1" "$TRASH_DIRECTORY/overview.out" &&
    test_grep "Touched files" "$TRASH_DIRECTORY/overview.out" &&
    test_grep "Stack & main@N:" "$TRASH_DIRECTORY/overview.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/overview.out" &&

    wot --json st >"$TRASH_DIRECTORY/st.json" &&
    test_json_check "$TRASH_DIRECTORY/st.json" "data[\"repo\"] == \"demo\" and isinstance(data[\"files\"], list)" &&

    mkdir -p sub/deep/dir &&
    printf "hello nested\n" >sub/deep/dir/file.txt &&
    cd sub/deep/dir &&
    wot --json st >"$TRASH_DIRECTORY/nested_st.json" &&
    test_json_check "$TRASH_DIRECTORY/nested_st.json" "any(e[\"path\"] == \"sub/deep/dir/file.txt\" for e in data[\"files\"])" &&
    wot start -m "nested change" &&
    wot --json graph >"$TRASH_DIRECTORY/nested_graph.json" &&
    test_json_check "$TRASH_DIRECTORY/nested_graph.json" "len(data[\"entries\"]) >= 2"
  ) &&
  wot --ws "$TRASH_DIRECTORY/work/ws0" --json st >ws_override.json &&
  test_json_check ws_override.json "data[\"repo\"] == \"demo\""
'

test_expect_success 'domain error (exit 1) emits Run: fix message and zero ours/theirs' '
  (
    cd ws0 &&
    test_expect_code 1 wot switch zzzzzzzz >"$TRASH_DIRECTORY/dom.out" 2>"$TRASH_DIRECTORY/dom.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/dom.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/dom.err"
  )
'

test_expect_success 'WOT_AGENT_TOKEN causes exit 3 refusal on wot auth login' '
  test_expect_code 3 env WOT_AGENT_TOKEN=agent-session-tok wot auth login >auth.out 2>auth.err &&
  test_grep "WOT_AGENT_TOKEN" auth.err &&
  test_grep "^Run: " auth.err &&
  test_assert_clean_wot_language auth.err
'

test_expect_success 'offline plain sync and inspect exit 5 with Run: fix message' '
  (
    cd ws0 &&
    test_expect_code 5 wot sync >"$TRASH_DIRECTORY/sync.out" 2>"$TRASH_DIRECTORY/sync.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/sync.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/sync.err" &&
    test_expect_code 5 wot inspect nonexistent-ws >"$TRASH_DIRECTORY/insp.out" 2>"$TRASH_DIRECTORY/insp.err" &&
    test_grep "^Run: " "$TRASH_DIRECTORY/insp.err" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/insp.err"
  )
'

test_expect_success PYTHON3,OPENSSL_ED25519 'budget/quota wire error (enospc) maps to CLI exit code 4' '
  python3 - "$WOT_STATE_DIR" "$TRASH_DIRECTORY/enospc.toml" <<\PYEOF
import hashlib, json, os, socket, ssl, struct, subprocess, sys, threading

state_dir, cfg_path = sys.argv[1], sys.argv[2]
work_dir = os.path.dirname(cfg_path)
os.makedirs(state_dir, exist_ok=True)

key_pem = os.path.join(work_dir, "enospc_key.pem")
cert_pem = os.path.join(work_dir, "enospc_cert.pem")
subprocess.run(
    ["openssl", "genpkey", "-algorithm", "ed25519", "-out", key_pem],
    check=True,
    capture_output=True,
)
subprocess.run(
    [
        "openssl", "req", "-x509", "-new",
        "-key", key_pem,
        "-out", cert_pem,
        "-days", "1",
        "-subj", "/CN=wot-brain",
        "-addext", "subjectAltName=DNS:wot-brain",
    ],
    check=True,
    capture_output=True,
)
spki_der = subprocess.check_output(
    ["openssl", "pkey", "-in", key_pem, "-pubout", "-outform", "DER"],
    stderr=subprocess.DEVNULL,
)
assert len(spki_der) == 44, f"expected 44-byte Ed25519 SPKI DER, got {len(spki_der)}"
pub_hex = spki_der[-32:].hex()
spki_sha256 = hashlib.sha256(spki_der).hexdigest()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(1)
port = srv.getsockname()[1]

sess_path = os.path.join(state_dir, "session.json")
with open(sess_path, "w", encoding="utf-8") as f:
    json.dump({
        "user_id": "alice",
        "session_token": "tok-mock",
        "expires_ns": 4000000000000000000,
        "hw_flags": 0,
        "brain_spki_sha256": spki_sha256,
        "key_kind": "ssh-ed25519",
        "pubkey_openssh": "ssh-ed25519 AAAA",
        "key_fp_hex": "00",
        "brain_addr": f"127.0.0.1:{port}",
        "login_ns": 1,
    }, f)
os.chmod(sess_path, 0o600)

with open(cfg_path, "w", encoding="utf-8") as f:
    f.write(
        "[user]\n"
        "user_id = \"alice\"\n"
        "name = \"Alice Author\"\n"
        "email = \"alice@example.com\"\n"
        f"brain_ed25519_pubkey = \"{pub_hex}\"\n\n"
        "[workstation]\n"
        f"brain_addr = \"127.0.0.1:{port}\"\n"
        f"local_store_dir = \"{state_dir}/local_store\"\n"
        "change_notify_hint = false\n"
    )

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["wot-v1"])
ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

serve_err = []

def serve_once():
    try:
        conn, _ = srv.accept()
        with conn, ctx.wrap_socket(conn, server_side=True) as tls:
            hdr = b""
            while len(hdr) < 8:
                chunk = tls.recv(8 - len(hdr))
                if not chunk:
                    return
                hdr += chunk
            frame_len, json_len = struct.unpack(">II", hdr)
            body = b""
            need = frame_len - 4
            while len(body) < need:
                chunk = tls.recv(need - len(body))
                if not chunk:
                    return
                body += chunk
            req = json.loads(body[:json_len].decode("utf-8"))
            reply = {
                "v": 1,
                "req_id": req["req_id"],
                "ok": False,
                "err": {"code": "enospc", "msg": "brain disk quota exceeded"},
            }
            rb = json.dumps(reply).encode("utf-8")
            frame = struct.pack(">II", 4 + len(rb), len(rb)) + rb
            tls.sendall(frame)
            try:
                tls.unwrap()
            except OSError:
                pass
    except BaseException as exc:
        serve_err.append(repr(exc))

t = threading.Thread(target=serve_once, daemon=True)
t.start()
proc = subprocess.run(
    ["wot", "--config", cfg_path, "pin", "goal-1", "blake3:" + "00" * 32],
    cwd=work_dir,
    capture_output=True,
    text=True,
)
t.join(timeout=5)
srv.close()
assert not serve_err, f"TLS mock server error: {serve_err}"
assert proc.returncode == 4, f"expected rc=4, got {proc.returncode}: stdout={proc.stdout!r} stderr={proc.stderr!r}"
assert "Run:" in proc.stderr, f"expected 3-part Run: hint in stderr: {proc.stderr!r}"
assert "ours" not in proc.stderr.lower() and "theirs" not in proc.stderr.lower()
PYEOF
'

test_expect_success PYTHON3 'dry-run mode preserves workspace stack state without mutation' '
  (
    cd ws0 &&
    printf "dry\n" >dry.txt &&
    wot st >/dev/null &&
    wot --json graph >"$TRASH_DIRECTORY/before_dry.json" &&
    wot --json fold --dry-run >"$TRASH_DIRECTORY/dry.json" &&
    test_json_check "$TRASH_DIRECTORY/dry.json" "data[\"dry_run\"][\"would_mutate\"] is False" &&
    wot --json graph >"$TRASH_DIRECTORY/after_dry.json" &&
    test_cmp "$TRASH_DIRECTORY/before_dry.json" "$TRASH_DIRECTORY/after_dry.json" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/dry.json"
  )
'

test_done
