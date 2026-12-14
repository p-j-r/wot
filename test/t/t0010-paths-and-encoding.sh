#!/usr/bin/env bash
TEST_DESCRIPTION='Paths, binary NUL files, empty files, UTF-8/deep paths, >4 MiB FastCDC chunks, symlinks, .git rejection, case_collision/windows_unsafe'
. "$(dirname "$0")/test-lib.sh"

must_fail_nonzero() {
  local rc=0
  "$@" || rc=$?
  [ "$rc" -gt 0 ] && [ "$rc" -lt 128 ]
}

test_expect_success PYTHON3 'binary NUL, empty file, UTF-8 path, deep path, and >4 MiB FastCDC round-trip' '
  wot open --plain pathsrepo "$TRASH_DIRECTORY/work/ws" &&
  (
    cd ws &&
    python3 - <<\PYEOF &&
import hashlib, os

os.makedirs("a/b/c/d/e", exist_ok=True)
os.makedirs("日本語", exist_ok=True)

with open("bin.dat", "wb") as f:
    f.write(b"\x00\x01\x02\xfe\xffhello\x00world\n")

with open("empty.txt", "wb") as f:
    pass

with open("a/b/c/d/e/f.txt", "w", encoding="utf-8") as f:
    f.write("deep path content\n")

with open("日本語/中文-αβγ-🚀.txt", "w", encoding="utf-8") as f:
    f.write("unicode content: αβγ 日本語\n")

# > 4 MiB deterministic non-trivial payload to exercise FastCDC chunking
size = 5 * 1024 * 1024 + 12345
buf = bytearray(size)
state = 0x12345678
for i in range(0, size, 4):
    state = (1664525 * state + 1013904223) & 0xffffffff
    chunk = state.to_bytes(4, "little")
    end = min(i + 4, size)
    buf[i:end] = chunk[: end - i]
with open("big.bin", "wb") as f:
    f.write(buf)
with open("../big.sha256", "w", encoding="utf-8") as f:
    f.write(hashlib.sha256(buf).hexdigest())
PYEOF

    wot --json st >"$TRASH_DIRECTORY/st1.json" &&
    test_json_check "$TRASH_DIRECTORY/st1.json" "any(e[\"path\"] == \"bin.dat\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st1.json" "any(e[\"path\"] == \"empty.txt\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st1.json" "any(e[\"path\"] == \"a/b/c/d/e/f.txt\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st1.json" "any(e[\"path\"] == \"big.bin\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/st1.json" "any(\"日本語\" in e[\"path\"] for e in data[\"files\"])" &&

    first_id="$(wot --json st | python3 -c "import json,sys; print(json.load(sys.stdin)[\"current_change_id\"])")" &&
    wot start -m "empty sibling" &&
    printf "sibling\n" >sibling.txt &&
    wot st >/dev/null &&
    wot switch "$first_id" &&

    python3 - <<\PYEOF &&
import hashlib, os
with open("bin.dat", "rb") as f:
    assert f.read() == b"\x00\x01\x02\xfe\xffhello\x00world\n"
assert os.path.getsize("empty.txt") == 0
with open("a/b/c/d/e/f.txt", "r", encoding="utf-8") as f:
    assert f.read() == "deep path content\n"
with open("日本語/中文-αβγ-🚀.txt", "r", encoding="utf-8") as f:
    assert f.read() == "unicode content: αβγ 日本語\n"
with open("../big.sha256", "r", encoding="utf-8") as f:
    want_sha = f.read().strip()
with open("big.bin", "rb") as f:
    got_sha = hashlib.sha256(f.read()).hexdigest()
assert got_sha == want_sha, f"big.bin sha mismatch: {got_sha} != {want_sha}"
PYEOF

    wot verify --strict --full --json >"$TRASH_DIRECTORY/ver10.json" &&
    test_json_check "$TRASH_DIRECTORY/ver10.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&
    test_path_is_missing "$TRASH_DIRECTORY/work/ws/.git"
  )
'

test_expect_success PYTHON3 'valid in-tree symlinks are tracked while escaping symlinks and .git components are excluded' '
  wot open --plain symrepo "$TRASH_DIRECTORY/work/ws_sym" &&
  (
    cd ws_sym &&
    printf "target data\n" >root.txt &&
    mkdir -p sub &&
    ln -s ../root.txt sub/rel_ok &&
    ln -s root.txt top_ok &&
    ln -s ../outside_escape bad_escape &&
    ln -s /etc/passwd bad_abs &&
    mkdir -p .git .GIT &&
    printf "evil\n" >.git/config &&
    printf "evil2\n" >.GIT/HEAD &&

    wot --json st >"$TRASH_DIRECTORY/sym_st.json" &&
    test_json_check "$TRASH_DIRECTORY/sym_st.json" "any(e[\"path\"] == \"sub/rel_ok\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/sym_st.json" "any(e[\"path\"] == \"top_ok\" for e in data[\"files\"])" &&
    test_json_check "$TRASH_DIRECTORY/sym_st.json" "not any(e[\"path\"] in (\".git/config\", \".GIT/HEAD\", \"bad_escape\", \"bad_abs\") for e in data[\"files\"])" &&
    rm -rf .git .GIT &&

    c1="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/sym_st.json\"))[\"current_change_id\"])")" &&
    wot start -m "other" &&
    wot switch "$c1" &&
    python3 - <<\PYEOF &&
import os
assert os.readlink("sub/rel_ok") == "../root.txt"
assert os.readlink("top_ok") == "root.txt"
PYEOF
    test_path_is_missing .git &&
    test_path_is_missing "$TRASH_DIRECTORY/work/ws_sym/.git"
  )
'

test_expect_success GIT,PYTHON3 'wot-git inspect flags and wot-git import rejects escaping symlinks and .git paths in git trees' '
  git_clean init --bare bad_git.git &&
  python3 - bad_git.git <<\PYEOF &&
import hashlib, os, sys, zlib
repo = sys.argv[1]
def write_obj(kind, body):
    raw = f"{kind} {len(body)}\0".encode("utf-8") + body
    oid = hashlib.sha1(raw).hexdigest()
    p = os.path.join(repo, "objects", oid[:2], oid[2:])
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(zlib.compress(raw))
    return oid, bytes.fromhex(oid)
_, evil_b = write_obj("blob", b"evil\n")
_, sym_b = write_obj("blob", b"../escaped")
_, dotgit_t = write_obj("tree", b"100644 config\0" + evil_b)
root_t_hex, _ = write_obj("tree", b"40000 .git\0" + dotgit_t + b"120000 esc_link\0" + sym_b)
commit_body = (
    f"tree {root_t_hex}\n"
    "author Alice <alice@example.com> 1700000000 +0000\n"
    "committer Alice <alice@example.com> 1700000000 +0000\n\n"
    "bad git tree\n"
).encode("utf-8")
commit_hex, _ = write_obj("commit", commit_body)
os.makedirs(os.path.join(repo, "refs", "heads"), exist_ok=True)
with open(os.path.join(repo, "refs", "heads", "main"), "w", encoding="utf-8") as f:
    f.write(commit_hex + "\n")
with open(os.path.join(repo, "HEAD"), "w", encoding="utf-8") as f:
    f.write("ref: refs/heads/main\n")
PYEOF
  wot-git inspect bad_git.git >"$TRASH_DIRECTORY/insp.json" 2>"$TRASH_DIRECTORY/insp.err" &&
  test_json_check "$TRASH_DIRECTORY/insp.json" "any(v[\"kind\"] == \"forbidden_component\" for v in data[\"violations\"]) and any(v[\"kind\"] == \"escaping_symlink\" for v in data[\"violations\"])" &&
  must_fail_nonzero wot-git import --store bad_loose --repo badrepo --source bad_git.git >"$TRASH_DIRECTORY/imp.out" 2>"$TRASH_DIRECTORY/imp.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/insp.json" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/imp.err"
'

test_expect_success GIT,PYTHON3 'case_collision and windows_unsafe detected via wot-git import and wot verify non-strict vs strict' '
  git_clean init --bare warn_git.git &&
  python3 - "$REAL_GIT" warn_git.git <<\PYEOF &&
import subprocess, sys
git_bin, repo_dir = sys.argv[1], sys.argv[2]
base_cmd = [git_bin, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.fsmonitor=false", "-C", repo_dir]
blob_oid = subprocess.run(base_cmd + ["hash-object", "-w", "--stdin"], input=b"hello\n", capture_output=True, check=True).stdout.decode().strip()
tree_lines = f"100644 blob {blob_oid}\tFoo.txt\n100644 blob {blob_oid}\taux.txt\n100644 blob {blob_oid}\tbad?.txt\n100644 blob {blob_oid}\tfoo.txt\n".encode("utf-8")
tree_oid = subprocess.run(base_cmd + ["mktree"], input=tree_lines, capture_output=True, check=True).stdout.decode().strip()
env = dict(__import__("os").environ)
env.update({"GIT_AUTHOR_NAME": "Alice", "GIT_AUTHOR_EMAIL": "alice@example.com", "GIT_AUTHOR_DATE": "1700000000 +0000", "GIT_COMMITTER_NAME": "Alice", "GIT_COMMITTER_EMAIL": "alice@example.com", "GIT_COMMITTER_DATE": "1700000000 +0000"})
commit_oid = subprocess.run(base_cmd + ["commit-tree", tree_oid, "-m", "collision + unsafe"], capture_output=True, env=env, check=True).stdout.decode().strip()
subprocess.run(base_cmd + ["update-ref", "refs/heads/main", commit_oid], check=True)
PYEOF
  wot-git inspect warn_git.git >"$TRASH_DIRECTORY/warn_insp.json" 2>"$TRASH_DIRECTORY/warn_insp.err" &&
  wot-git import --store warn_loose --repo warnrepo --source warn_git.git >"$TRASH_DIRECTORY/warn_imp.out" &&

  wot verify --store warn_loose --repo warnrepo --json >"$TRASH_DIRECTORY/v_nonstrict.json" &&
  test_json_check "$TRASH_DIRECTORY/v_nonstrict.json" "data[\"ok\"] is True and data[\"warning_count\"] >= 3" &&
  test_json_check "$TRASH_DIRECTORY/v_nonstrict.json" "any(f[\"check\"] == \"case_collision\" and f[\"severity\"] == \"warn\" for f in data[\"findings\"])" &&
  test_json_check "$TRASH_DIRECTORY/v_nonstrict.json" "any(f[\"check\"] == \"windows_unsafe\" and f[\"severity\"] == \"warn\" for f in data[\"findings\"])" &&

  must_fail_nonzero wot verify --store warn_loose --repo warnrepo --strict --json >"$TRASH_DIRECTORY/v_strict.json" &&
  test_json_check "$TRASH_DIRECTORY/v_strict.json" "data[\"ok\"] is False and data[\"error_count\"] >= 3" &&
  test_json_check "$TRASH_DIRECTORY/v_strict.json" "any(f[\"check\"] == \"case_collision\" and f[\"severity\"] == \"error\" for f in data[\"findings\"])" &&
  test_json_check "$TRASH_DIRECTORY/v_strict.json" "any(f[\"check\"] == \"windows_unsafe\" and f[\"severity\"] == \"error\" for f in data[\"findings\"])" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/v_strict.json"
'

test_done
