#!/usr/bin/env bash
# Black-box TAP tests for wot-git import/export/inspect/check-push/map, the 4 hermetic
# git bundles, Git data-model torture cases, and wot verify --strict / --check overrides.

test_description="wot-git hermetic bundle suite, Git torture round-trip, quarantine, leases, and verify"

. "$(dirname "$0")/test-lib.sh"

FIX_DIR="$WOT_ROOT/test/fixtures/git"

test_expect_success GIT 'basic_history.bundle round-trips through wot-git, wot verify --strict --full, and git fsck --strict' '
  STORE="$TRASH_DIRECTORY/st_basic" &&
  EXP="$TRASH_DIRECTORY/exp_basic.git" &&
  BUNDLE="$FIX_DIR/basic_history.bundle" &&

  wot-git inspect "$BUNDLE" >"$TRASH_DIRECTORY/basic_inspect.json" &&
  test_json_check "$TRASH_DIRECTORY/basic_inspect.json" "
    data[\"commits\"] == 8 and
    data[\"violations\"] == [] and
    data[\"warnings\"][\"case_collisions\"] == [] and
    data[\"warnings\"][\"windows_unsafe\"] == []
  " &&

  wot-git import --store "$STORE" --repo basic --source "$BUNDLE" >"$TRASH_DIRECTORY/basic_import.json" &&
  test_json_check "$TRASH_DIRECTORY/basic_import.json" "
    data[\"imported\"] == 8 and
    data[\"main_seq_first\"] == 1 and
    data[\"main_seq_last\"] == 6 and
    data[\"diverged\"] is None
  " &&

  wot verify --store "$STORE" --strict --full --json >"$TRASH_DIRECTORY/basic_verify.json" &&
  test_json_check "$TRASH_DIRECTORY/basic_verify.json" "
    data[\"ok\"] is True and
    data[\"error_count\"] == 0 and
    data[\"warning_count\"] == 0
  " &&

  wot-git export --store "$STORE" --repo basic --target "$EXP" >"$TRASH_DIRECTORY/basic_export.json" &&
  test_json_check "$TRASH_DIRECTORY/basic_export.json" "
    data[\"reused_imported\"] == 8 and
    data[\"synthesized\"] == 0
  " &&

  TIP_IMPORTED="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/basic_import.json")" &&
  TIP_EXPORTED="$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" &&
  [ "$TIP_IMPORTED" = "$TIP_EXPORTED" ] &&
  [ "$(git_clean --git-dir="$EXP" rev-list --count refs/heads/main)" = "8" ] &&
  git_clean --git-dir="$EXP" fsck --strict --full --no-dangling &&

  wot-git map --store "$STORE" --repo basic "$TIP_IMPORTED" >"$TRASH_DIRECTORY/basic_map.json" &&
  test_json_check "$TRASH_DIRECTORY/basic_map.json" "data[\"found\"] is True"
'

test_expect_success GIT 'signed_modes_empty.bundle preserves gpgsig, extra headers, odd modes, empty dir, LFS pointer, and SHA-1' '
  STORE="$TRASH_DIRECTORY/st_signed" &&
  EXP="$TRASH_DIRECTORY/exp_signed.git" &&
  BUNDLE="$FIX_DIR/signed_modes_empty.bundle" &&

  wot-git inspect "$BUNDLE" >"$TRASH_DIRECTORY/signed_inspect.json" &&
  test_json_check "$TRASH_DIRECTORY/signed_inspect.json" "
    data[\"commits\"] == 4 and
    data[\"violations\"] == [] and
    any(w[\"kind\"] == \"non_utf8_path\" for w in data[\"warnings\"][\"case_collisions\"])
  " &&

  wot-git import --store "$STORE" --repo signed --source "$BUNDLE" >"$TRASH_DIRECTORY/signed_import.json" &&
  test_json_check "$TRASH_DIRECTORY/signed_import.json" "
    data[\"imported\"] == 4 and
    data[\"lfs_pointers\"] == 1 and
    data[\"commits_with_unusual_modes\"] >= 1
  " &&

  # Non-strict passes with non-blocking case_collision (NonUtf8Path) warning; --strict --check case_collision=warn passes too.
  wot verify --store "$STORE" --full --json >"$TRASH_DIRECTORY/signed_verify_warn.json" &&
  test_json_check "$TRASH_DIRECTORY/signed_verify_warn.json" "
    data[\"ok\"] is True and
    data[\"error_count\"] == 0 and
    data[\"warning_count\"] > 0 and
    all(f[\"check\"] == \"case_collision\" for f in data[\"findings\"])
  " &&
  wot verify --store "$STORE" --strict --full --check case_collision=warn --json >"$TRASH_DIRECTORY/signed_verify_strict_ov.json" &&
  test_json_check "$TRASH_DIRECTORY/signed_verify_strict_ov.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&

  wot-git export --store "$STORE" --repo signed --target "$EXP" >"$TRASH_DIRECTORY/signed_export.json" &&
  TIP_IMPORTED="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/signed_import.json")" &&
  TIP_EXPORTED="$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" &&
  [ "$TIP_IMPORTED" = "$TIP_EXPORTED" ] &&
  git_clean --git-dir="$EXP" fsck --strict --full --no-dangling
'

test_expect_success GIT 'hostile_paths.bundle inspect, import refusal without side effects, and check-push quarantine' '
  BUNDLE="$FIX_DIR/hostile_paths.bundle" &&
  python3 -c "import json, os, subprocess, sys
bundle, tmp = sys.argv[1], sys.argv[2]
cases = [
  (\"hostile-dotgit\", \"forbidden_component\"),
  (\"hostile-dotgit-upper\", \"forbidden_component\"),
  (\"hostile-dos-git\", \"forbidden_component\"),
  (\"hostile-wot-ws\", \"forbidden_component\"),
  (\"hostile-ntfs-stream\", \"forbidden_component\"),
  (\"hostile-escape-link\", \"escaping_symlink\"),
  (\"hostile-abs-link\", \"escaping_symlink\"),
  (\"hostile-nested-link\", \"escaping_symlink\"),
  (\"hostile-dotdot\", \"invalid_path\"),
  (\"hostile-dot\", \"invalid_path\"),
  (\"hostile-empty-name\", \"invalid_path\"),
  (\"hostile-slash-name\", \"invalid_path\"),
]
for idx, (branch, want_kind) in enumerate(cases):
    ins = subprocess.run([\"wot-git\", \"inspect\", bundle, \"--branch\", branch], capture_output=True, text=True, check=True)
    data = json.loads(ins.stdout)
    assert len(data[\"violations\"]) >= 1, (branch, data)
    assert data[\"violations\"][0][\"kind\"] == want_kind, (branch, data[\"violations\"])

    st_dir = os.path.join(tmp, f\"hostile_st_{idx}\")
    imp = subprocess.run([\"wot-git\", \"import\", \"--store\", st_dir, \"--repo\", \"h\", \"--source\", bundle, \"--branch\", branch], capture_output=True, text=True)
    assert imp.returncode != 0, f\"{branch} unexpectedly imported\"
    # Store must have zero objects written on rejection.
    objs_root = os.path.join(st_dir, \"objects\")
    if os.path.isdir(objs_root):
        for _r, _d, files in os.walk(objs_root):
            assert not files, f\"side effect objects left behind for {branch}: {files}\"
" "$BUNDLE" "$TRASH_DIRECTORY" &&

  # Clean main branch of hostile_paths.bundle imports cleanly.
  CLEAN_STORE="$TRASH_DIRECTORY/st_hostile_clean" &&
  wot-git import --store "$CLEAN_STORE" --repo clean --source "$BUNDLE" >"$TRASH_DIRECTORY/hostile_clean.json" &&
  test_json_check "$TRASH_DIRECTORY/hostile_clean.json" "data[\"imported\"] == 1" &&
  wot verify --store "$CLEAN_STORE" --strict --full --json >"$TRASH_DIRECTORY/hostile_clean_verify.json" &&
  test_json_check "$TRASH_DIRECTORY/hostile_clean_verify.json" "data[\"ok\"] is True" &&
  CLEAN_OID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/hostile_clean.json")" &&

  # check-push quarantines hostile push and outputs safe --force-with-lease remediation; clean branch is not quarantined.
  wot-git check-push --source "$BUNDLE" --branch hostile-dotgit --known-good "$CLEAN_OID" --store "$CLEAN_STORE" --repo clean >"$TRASH_DIRECTORY/qp_bad.json" &&
  test_json_check "$TRASH_DIRECTORY/qp_bad.json" "
    data[\"quarantined\"] is True and
    data[\"pause_exports\"] is True and
    len(data[\"commits\"]) == 1 and
    data[\"commits\"][0][\"violations\"][0][\"kind\"] == \"forbidden_component\" and
    \"git push --force-with-lease=refs/heads/hostile-dotgit:\" in data[\"remediation\"]
  " &&
  wot-git check-push --source "$BUNDLE" --branch main --known-good "$CLEAN_OID" --store "$CLEAN_STORE" --repo clean >"$TRASH_DIRECTORY/qp_good.json" &&
  test_json_check "$TRASH_DIRECTORY/qp_good.json" "data[\"quarantined\"] is False and data[\"remediation\"] is None"
'

test_expect_success GIT 'case_collision.bundle inspect, verify strict vs non-strict, and forbidden_path verify overrides' '
  BUNDLE="$FIX_DIR/case_collision.bundle" &&
  STORE="$TRASH_DIRECTORY/st_case" &&
  EXP="$TRASH_DIRECTORY/exp_case.git" &&

  wot-git inspect "$BUNDLE" >"$TRASH_DIRECTORY/case_inspect.json" &&
  test_json_check "$TRASH_DIRECTORY/case_inspect.json" "
    data[\"violations\"] == [] and
    len(data[\"warnings\"][\"case_collisions\"]) == 3 and
    len(data[\"warnings\"][\"windows_unsafe\"]) == 3
  " &&

  wot-git import --store "$STORE" --repo cc --source "$BUNDLE" >"$TRASH_DIRECTORY/case_import.json" &&
  test_json_check "$TRASH_DIRECTORY/case_import.json" "data[\"imported\"] == 1" &&

  test_expect_code 1 wot verify --store "$STORE" --strict --json >"$TRASH_DIRECTORY/case_v_strict.json" &&
  test_json_check "$TRASH_DIRECTORY/case_v_strict.json" "data[\"ok\"] is False and data[\"error_count\"] == 6" &&

  wot verify --store "$STORE" --json >"$TRASH_DIRECTORY/case_v_warn.json" &&
  test_json_check "$TRASH_DIRECTORY/case_v_warn.json" "data[\"ok\"] is True and data[\"error_count\"] == 0 and data[\"warning_count\"] == 6" &&

  wot verify --store "$STORE" --strict --check case_collision=ignore --check windows_unsafe=ignore --json >"$TRASH_DIRECTORY/case_v_override.json" &&
  test_json_check "$TRASH_DIRECTORY/case_v_override.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&

  wot-git export --store "$STORE" --repo cc --target "$EXP" &&
  git_clean --git-dir="$EXP" fsck --strict --full --no-dangling &&
  TIP_IMP="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/case_import.json")" &&
  [ "$TIP_IMP" = "$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" ] &&

  # Also exercise wot verify --strict vs non-strict vs --check forbidden_path=ignore directly on a LooseStore with a .git tree entry.
  FORBID_STORE="$TRASH_DIRECTORY/st_forbidden" &&
  python3 -c "import json, os, struct, sys

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
def rotr(x, n): return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
def g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF; s[d] = rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF; s[d] = rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = rotr(s[b] ^ s[c], 7)
def compress(cv, block, counter, blen, flags):
    m = list(struct.unpack(\"<16I\", block.ljust(64, b\"\\x00\")))
    s = list(cv) + IV[:4] + [counter & 0xFFFFFFFF, counter >> 32, blen, flags]
    for _ in range(7):
        g(s,0,4,8,12,m[0],m[1]); g(s,1,5,9,13,m[2],m[3]); g(s,2,6,10,14,m[4],m[5]); g(s,3,7,11,15,m[6],m[7])
        g(s,0,5,10,15,m[8],m[9]); g(s,1,6,11,12,m[10],m[11]); g(s,2,7,8,13,m[12],m[13]); g(s,3,4,9,14,m[14],m[15])
        m = [m[i] for i in MSG_PERM]
    return [(s[i] ^ s[i+8]) for i in range(8)] + [(s[i+8] ^ cv[i]) for i in range(8)]
def blake3_short(data):
    assert len(data) <= 1024
    cv, off = list(IV), 0
    while len(data) - off > 64:
        cv = compress(cv, data[off:off+64], 0, 64, 1 if off == 0 else 0)[:8]
        off += 64
    return struct.pack(\"<8I\", *compress(cv, data[off:], 0, len(data) - off, (1 if off == 0 else 0) | 2 | 8)[:8])
def cbor_uint(mt, n):
    if n < 24: return bytes([(mt << 5) | n])
    if n < 256: return bytes([(mt << 5) | 24, n])
    return bytes([(mt << 5) | 25]) + struct.pack(\">H\", n)
def cbor_bytes(b): return cbor_uint(2, len(b)) + b

st, vec_path = sys.argv[1], sys.argv[2]
for sub in (\"objects\", \"kv\", \"tmp\"):
    os.makedirs(os.path.join(st, sub), exist_ok=True)
bvec = json.load(open(vec_path))
bcbor = bytes.fromhex(bvec[\"cbor_hex\"])
bhex = bvec[\"object_id\"].split(\":\")[1]
os.makedirs(os.path.join(st, \"objects\", bhex[:2]), exist_ok=True)
open(os.path.join(st, \"objects\", bhex[:2], bhex[2:]), \"wb\").write(bcbor)
entry = b\"\\xa4\\x00\" + cbor_bytes(b\".git\") + b\"\\x01\\x00\\x02\" + cbor_bytes(bytes.fromhex(bhex)) + b\"\\x03\" + cbor_uint(0, 41)
tcbor = b\"\\x82\\x02\\xa1\\x00\\x81\" + entry
thex = blake3_short(tcbor).hex()
os.makedirs(os.path.join(st, \"objects\", thex[:2]), exist_ok=True)
open(os.path.join(st, \"objects\", thex[:2], thex[2:]), \"wb\").write(tcbor)
" "$FORBID_STORE" "$WOT_ROOT/test/vectors/blob_inline.json" &&

  test_expect_code 1 wot verify --store "$FORBID_STORE" --strict --json >"$TRASH_DIRECTORY/forbid_strict.json" &&
  test_json_check "$TRASH_DIRECTORY/forbid_strict.json" "
    data[\"ok\"] is False and
    any(f[\"check\"] == \"forbidden_path\" and f[\"severity\"] == \"error\" for f in data[\"findings\"])
  " &&
  wot verify --store "$FORBID_STORE" --json >"$TRASH_DIRECTORY/forbid_warn.json" &&
  test_json_check "$TRASH_DIRECTORY/forbid_warn.json" "
    data[\"ok\"] is True and
    data[\"warning_count\"] == 1 and
    data[\"findings\"][0][\"check\"] == \"forbidden_path\" and
    data[\"findings\"][0][\"severity\"] == \"warn\"
  " &&
  wot verify --store "$FORBID_STORE" --strict --check forbidden_path=ignore --json >"$TRASH_DIRECTORY/forbid_ignore.json" &&
  test_json_check "$TRASH_DIRECTORY/forbid_ignore.json" "
    data[\"ok\"] is True and
    data[\"error_count\"] == 0 and
    data[\"warning_count\"] == 0
  "
'

test_expect_success GIT 'Git torture repo: octopus, orphans, empty tree/commit, mode flips, NUL binary, >4 MiB FastCDC, renames, 160000 gitlink, gpgsig/mergetag, non-UTF-8 msgs round-trip byte-identically' '
  TORTURE_SRC="$TRASH_DIRECTORY/torture_src" &&
  TORTURE_STORE="$TRASH_DIRECTORY/st_torture" &&
  TORTURE_EXP="$TRASH_DIRECTORY/torture_exp.git" &&

  python3 -c "import os, random, subprocess, sys
repo = sys.argv[1]
os.makedirs(repo)
env = {
    **os.environ,
    \"GIT_CONFIG_GLOBAL\": \"/dev/null\",
    \"GIT_CONFIG_SYSTEM\": \"/dev/null\",
    \"GIT_CONFIG_NOSYSTEM\": \"1\",
    \"GIT_AUTHOR_NAME\": \"Alice Torture\",
    \"GIT_AUTHOR_EMAIL\": \"alice@example.com\",
    \"GIT_COMMITTER_NAME\": \"Alice Torture\",
    \"GIT_COMMITTER_EMAIL\": \"alice@example.com\",
}
def git(args, input_bytes=None, extra_env=None):
    e = {**env, **(extra_env or {})}
    return subprocess.run(
        [\"git\", \"-c\", \"core.hooksPath=/dev/null\", \"-c\", \"commit.gpgsign=false\", \"-c\", \"init.defaultBranch=main\", \"-c\", \"core.autocrlf=false\"] + args,
        cwd=repo, env=e, input=input_bytes, capture_output=True, check=True
    ).stdout

ts = [1700000000]
def tick():
    ts[0] += 60
    return {\"GIT_AUTHOR_DATE\": f\"{ts[0]} +0000\", \"GIT_COMMITTER_DATE\": f\"{ts[0]} +0000\"}

git([\"init\", \"-q\", \".\"])

# 1. Empty root commit (empty root tree)
empty_tree = git([\"hash-object\", \"-w\", \"-t\", \"tree\", \"/dev/null\"]).decode().strip()
c_root = git([\"commit-tree\", empty_tree, \"-m\", \"root with empty tree\"], extra_env=tick()).decode().strip()
git([\"update-ref\", \"refs/heads/main\", c_root])
git([\"checkout\", \"-q\", \"main\"])

# 2. Empty commit (unchanged tree)
git([\"commit\", \"--allow-empty\", \"-q\", \"-m\", \"empty commit\"], extra_env=tick())

# 3. NUL binary blob, >4 MiB FastCDC blob (4.5 MiB), 160000 gitlink, .gitmodules, deep file, 100644 tool.sh
open(os.path.join(repo, \"tool.sh\"), \"wb\").write(b\"#!/bin/sh\\necho v1\\n\")
open(os.path.join(repo, \"binary_nul.bin\"), \"wb\").write(b\"\\x00\\x01\\x02\\xff\\x00\\xfe\\x00wot\\x00\")
open(os.path.join(repo, \"fastcdc_big.bin\"), \"wb\").write(random.Random(42).randbytes(4_500_000))
os.makedirs(os.path.join(repo, \"d1/d2/d3\"), exist_ok=True)
open(os.path.join(repo, \"d1/d2/d3/chain.txt\"), \"wb\").write(b\"deep rename payload line 1\\nline 2\\nline 3\\n\")
open(os.path.join(repo, \".gitmodules\"), \"wb\").write(b\"[submodule \\\"sub\\\"]\\n\\tpath = sub\\n\\turl = https://example.com/sub.git\\n\")
git([\"add\", \"-A\"])
git([\"update-index\", \"--add\", \"--cacheinfo\", \"160000\", \"2222222222222222222222222222222222222222\", \"sub\"])
git([\"commit\", \"-q\", \"-m\", \"binary NUL, >4 MiB FastCDC blob, gitlink, deep path\"], extra_env=tick())

# 4. Mode transitions: 100644 -> 100755 -> 120000 -> 100644 + deep rename chain
os.chmod(os.path.join(repo, \"tool.sh\"), 0o755)
git([\"add\", \"tool.sh\"])
git([\"mv\", \"d1/d2/d3/chain.txt\", \"d1/d2/hop1.txt\"])
git([\"commit\", \"-q\", \"-m\", \"mode 100644->100755 and rename hop 1\"], extra_env=tick())

os.remove(os.path.join(repo, \"tool.sh\"))
os.symlink(\"binary_nul.bin\", os.path.join(repo, \"tool.sh\"))
git([\"add\", \"tool.sh\"])
git([\"mv\", \"d1/d2/hop1.txt\", \"hop2.txt\"])
git([\"commit\", \"-q\", \"-m\", \"mode 100755->120000 and rename hop 2\"], extra_env=tick())

os.remove(os.path.join(repo, \"tool.sh\"))
open(os.path.join(repo, \"tool.sh\"), \"wb\").write(b\"back to regular 100644\\n\")
git([\"add\", \"tool.sh\"])
git([\"mv\", \"hop2.txt\", \"final_renamed.txt\"])
git([\"commit\", \"-q\", \"-m\", \"mode 120000->100644 and rename hop 3\"], extra_env=tick())

# 5. Orphan root commit merged via --allow-unrelated-histories
git([\"checkout\", \"-q\", \"--orphan\", \"orphan_side\"])
git([\"rm\", \"-rf\", \"-q\", \".\"])
open(os.path.join(repo, \"orphan.txt\"), \"wb\").write(b\"orphan root branch\\n\")
git([\"add\", \"orphan.txt\"])
git([\"commit\", \"-q\", \"-m\", \"orphan root commit\"], extra_env=tick())
git([\"checkout\", \"-q\", \"main\"])
git([\"merge\", \"-q\", \"--no-ff\", \"--allow-unrelated-histories\", \"orphan_side\", \"-m\", \"merge orphan root\"], extra_env=tick())

# 6. 3-branch octopus merge (4 parents)
base_octopus = git([\"rev-parse\", \"main\"]).decode().strip()
for br in (\"oct1\", \"oct2\", \"oct3\"):
    git([\"checkout\", \"-q\", \"-b\", br, base_octopus])
    open(os.path.join(repo, f\"{br}.txt\"), \"wb\").write(f\"{br} content\\n\".encode())
    git([\"add\", f\"{br}.txt\"])
    git([\"commit\", \"-q\", \"-m\", f\"branch {br}\"], extra_env=tick())
git([\"checkout\", \"-q\", \"main\"])
git([\"merge\", \"-q\", \"--no-ff\", \"oct1\", \"oct2\", \"oct3\", \"-m\", \"octopus merge 3 branches\"], extra_env=tick())

# 7. Empty subdir tree + gpgsig + extra headers + mergetag + differing committer + non-UTF-8 messages
tip_now = git([\"rev-parse\", \"main\"]).decode().strip()
base_tree = git([\"rev-parse\", \"main^{tree}\"]).decode().strip()
tree_with_empty = git([\"mktree\", \"-z\"], input_bytes=git([\"ls-tree\", \"-z\", base_tree]) + f\"040000 tree {empty_tree}\\tempty_subdir\\0\".encode()).decode().strip()
c_signed = git([\"hash-object\", \"-t\", \"commit\", \"-w\", \"--literally\", \"--stdin\"], input_bytes=(
    f\"tree {tree_with_empty}\\nparent {tip_now}\\n\"
    f\"author Alice Torture <alice@example.com> {ts[0]+60} +0100\\n\"
    f\"committer Carol Committer <carol@example.com> {ts[0]+120} -0500\\n\"
    f\"x-torture-hdr torture-extra-val\\n\"
    f\"gpgsig -----BEGIN PGP SIGNATURE-----\\n iQEzfake\\n -----END PGP SIGNATURE-----\\n\"
    f\"mergetag object {tip_now}\\n type commit\\n tag v1.0\\n tagger Alice <alice@example.com> {ts[0]+30} +0000\\n \\n tag msg\\n\"
    f\"\\nsigned + mergetag + extra header + empty subdir\\n\"
).encode()).decode().strip()
c_latin1 = git([\"hash-object\", \"-t\", \"commit\", \"-w\", \"--literally\", \"--stdin\"], input_bytes=(
    f\"tree {tree_with_empty}\\nparent {c_signed}\\n\"
    f\"author Alice Torture <alice@example.com> {ts[0]+180} +0000\\n\"
    f\"committer Alice Torture <alice@example.com> {ts[0]+180} +0000\\n\"
    f\"encoding ISO-8859-1\\n\\n\".encode() + b\"Caf\\xe9 ISO-8859-1 commit msg\\n\"
)).decode().strip()
c_nonutf8 = git([\"hash-object\", \"-t\", \"commit\", \"-w\", \"--literally\", \"--stdin\"], input_bytes=(
    f\"tree {tree_with_empty}\\nparent {c_latin1}\\n\"
    f\"author Alice Torture <alice@example.com> {ts[0]+240} +0000\\n\"
    f\"committer Alice Torture <alice@example.com> {ts[0]+240} +0000\\n\\n\".encode() + b\"raw \\xff\\xfe non-utf8 commit msg\\n\"
)).decode().strip()
git([\"update-ref\", \"refs/heads/main\", c_nonutf8])
" "$TORTURE_SRC" &&

  git_clean -C "$TORTURE_SRC" rev-list --topo-order refs/heads/main >"$TRASH_DIRECTORY/torture_src_commits.txt" &&
  wot-git import --store "$TORTURE_STORE" --repo torture --source "$TORTURE_SRC" >"$TRASH_DIRECTORY/torture_import.json" &&
  test_json_check "$TRASH_DIRECTORY/torture_import.json" "data[\"imported\"] == 15" &&

  wot verify --store "$TORTURE_STORE" --strict --full --json >"$TRASH_DIRECTORY/torture_verify.json" &&
  test_json_check "$TRASH_DIRECTORY/torture_verify.json" "data[\"ok\"] is True and data[\"error_count\"] == 0 and data[\"warning_count\"] == 0" &&

  wot-git export --store "$TORTURE_STORE" --repo torture --target "$TORTURE_EXP" >"$TRASH_DIRECTORY/torture_export.json" &&
  git_clean --git-dir="$TORTURE_EXP" fsck --strict --full --no-dangling &&
  git_clean --git-dir="$TORTURE_EXP" rev-list --topo-order refs/heads/main >"$TRASH_DIRECTORY/torture_exp_commits.txt" &&
  test_cmp "$TRASH_DIRECTORY/torture_src_commits.txt" "$TRASH_DIRECTORY/torture_exp_commits.txt"
'

test_expect_success GIT 'incremental import, --until, --dry-run, and --expect lease mismatch rejection' '
  BUNDLE="$FIX_DIR/basic_history.bundle" &&
  STORE="$TRASH_DIRECTORY/st_inc" &&
  EXP="$TRASH_DIRECTORY/exp_inc.git" &&

  # Discover 3rd commit OID from full basic_history import report
  STORE_REF="$TRASH_DIRECTORY/st_inc_ref" &&
  wot-git import --store "$STORE_REF" --repo inc --source "$BUNDLE" >"$TRASH_DIRECTORY/inc_full.json" &&
  C3_OID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"commits\"][2][\"git\"])" "$TRASH_DIRECTORY/inc_full.json")" &&
  TIP_OID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_git_oid\"])" "$TRASH_DIRECTORY/inc_full.json")" &&
  TIP_REV="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[\"tip_rev\"])" "$TRASH_DIRECTORY/inc_full.json")" &&

  # --until imports only prefix
  wot-git import --store "$STORE" --repo inc --source "$BUNDLE" --until "$C3_OID" >"$TRASH_DIRECTORY/inc_step1.json" &&
  test_json_check "$TRASH_DIRECTORY/inc_step1.json" "data[\"imported\"] == 3 and data[\"tip_git_oid\"] == \"$C3_OID\"" &&

  # Incremental resume imports remaining 5 commits and matches tip_rev
  wot-git import --store "$STORE" --repo inc --source "$BUNDLE" >"$TRASH_DIRECTORY/inc_step2.json" &&
  test_json_check "$TRASH_DIRECTORY/inc_step2.json" "
    data[\"imported\"] == 5 and
    data[\"already_known\"] == 1 and
    data[\"tip_rev\"] == \"$TIP_REV\"
  " &&

  # Repeat incremental import is an idempotent no-op
  wot-git import --store "$STORE" --repo inc --source "$BUNDLE" >"$TRASH_DIRECTORY/inc_step3.json" &&
  test_json_check "$TRASH_DIRECTORY/inc_step3.json" "data[\"imported\"] == 0 and data[\"tip_rev\"] == \"$TIP_REV\"" &&

  # --dry-run prints tip_git_oid without creating target repository
  DRY_TARGET="$TRASH_DIRECTORY/dry_should_not_exist.git" &&
  wot-git export --store "$STORE" --repo inc --target "$DRY_TARGET" --dry-run >"$TRASH_DIRECTORY/inc_dry.json" &&
  test_path_is_missing "$DRY_TARGET" &&
  test_json_check "$TRASH_DIRECTORY/inc_dry.json" "data[\"tip_git_oid\"] == \"$TIP_OID\" and data[\"tip_rev\"] == \"$TIP_REV\"" &&

  # Real export, then test --expect mismatch rejection and FastForward alien commit refusal
  wot-git export --store "$STORE" --repo inc --target "$EXP" &&
  BAD_OID="9999999999999999999999999999999999999999" &&
  test_must_fail wot-git export --store "$STORE" --repo inc --target "$EXP" --expect "$BAD_OID" &&
  [ "$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" = "$TIP_OID" ] &&

  # Advance target ref to an alien commit; plain FastForward must refuse and preserve alien ref, while exact --expect restores tip
  TREE_OID="$(git_clean --git-dir="$EXP" rev-parse "refs/heads/main^{tree}")" &&
  ALIEN_OID="$(printf "tree %s\nauthor Alien <a@example.com> 1700009999 +0000\ncommitter Alien <a@example.com> 1700009999 +0000\n\nalien push\n" "$TREE_OID" | git_clean --git-dir="$EXP" hash-object -t commit -w --stdin)" &&
  git_clean --git-dir="$EXP" update-ref refs/heads/main "$ALIEN_OID" "$TIP_OID" &&
  test_must_fail wot-git export --store "$STORE" --repo inc --target "$EXP" &&
  [ "$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" = "$ALIEN_OID" ] &&
  wot-git export --store "$STORE" --repo inc --target "$EXP" --expect "$ALIEN_OID" &&
  [ "$(git_clean --git-dir="$EXP" rev-parse refs/heads/main)" = "$TIP_OID" ]
'

test_expect_success PYTHON3,GIT 'Git SHA-256 repository and v3 @object-format=sha256 bundle round-trip with SHA-256 gitlink' '
  REPO256="$TRASH_DIRECTORY/repo_sha256" &&
  BUNDLE256="$TRASH_DIRECTORY/sha256.bundle" &&
  STORE_REPO256="$TRASH_DIRECTORY/st_sha256_repo" &&
  STORE_BND256="$TRASH_DIRECTORY/st_sha256_bundle" &&
  EXP256="$TRASH_DIRECTORY/exp_sha256.git" &&

  mkdir -p "$REPO256" &&
  git_clean -C "$REPO256" -c init.defaultBranch=main init --object-format=sha256 -q &&
  printf "hello sha256\n" >"$REPO256/README.md" &&
  printf "#!/bin/sh\necho hi\n" >"$REPO256/run.sh" &&
  chmod +x "$REPO256/run.sh" &&
  ln -s README.md "$REPO256/README.link" &&
  git_clean -C "$REPO256" add README.md run.sh README.link &&
  git_clean -C "$REPO256" update-index --add --cacheinfo 160000 2222222222222222222222222222222222222222222222222222222222222222 vendor/sha256dep &&
  git_clean -C "$REPO256" -c user.name="Alice Sha256" -c user.email="alice@example.com" commit -q -m "sha256 root" &&
  TIP_SHA256="$(git_clean -C "$REPO256" rev-parse main)" &&
  [ "${#TIP_SHA256}" -eq 64 ] &&
  git_clean -C "$REPO256" bundle create "$BUNDLE256" main &&

  wot-git inspect "$REPO256" >"$TRASH_DIRECTORY/sha256_inspect_repo.json" &&
  wot-git inspect "$BUNDLE256" >"$TRASH_DIRECTORY/sha256_inspect_bnd.json" &&

  wot-git import --store "$STORE_REPO256" --repo sha256_r --source "$REPO256" >"$TRASH_DIRECTORY/sha256_imp_repo.json" &&
  wot-git import --store "$STORE_BND256" --repo sha256_b --source "$BUNDLE256" >"$TRASH_DIRECTORY/sha256_imp_bnd.json" &&

  test_json_check "$TRASH_DIRECTORY/sha256_imp_repo.json" "
    data[\"object_format\"] == \"sha256\" and
    data[\"tip_git_oid\"] == \"$TIP_SHA256\" and
    data[\"tip_rev\"].startswith(\"blake3:\")
  " &&
  test_json_check "$TRASH_DIRECTORY/sha256_imp_bnd.json" "
    data[\"object_format\"] == \"sha256\" and
    data[\"tip_git_oid\"] == \"$TIP_SHA256\" and
    data[\"tip_rev\"].startswith(\"blake3:\")
  " &&

  wot verify --store "$STORE_REPO256" --strict --full --json >"$TRASH_DIRECTORY/sha256_ver_repo.json" &&
  wot verify --store "$STORE_BND256" --strict --full --json >"$TRASH_DIRECTORY/sha256_ver_bnd.json" &&
  test_json_check "$TRASH_DIRECTORY/sha256_ver_repo.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&
  test_json_check "$TRASH_DIRECTORY/sha256_ver_bnd.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&

  wot-git export --store "$STORE_BND256" --repo sha256_b --target "$EXP256" &&
  git_clean --git-dir="$EXP256" fsck --strict --full --no-dangling &&
  [ "$(git_clean --git-dir="$EXP256" rev-parse --show-object-format)" = "sha256" ] &&
  [ "$(git_clean --git-dir="$EXP256" rev-parse refs/heads/main)" = "$TIP_SHA256" ]
'

test_expect_success PYTHON3,GIT 'SHA-1 bridge hardening rejects tampered loose Git object on wot-git import' '
  TAMPER_REPO="$TRASH_DIRECTORY/repo_tamper" &&
  STORE_TAMPER="$TRASH_DIRECTORY/st_tamper" &&

  mkdir -p "$TAMPER_REPO" &&
  git_clean -C "$TAMPER_REPO" -c init.defaultBranch=main init -q &&
  printf "hello\n" >"$TAMPER_REPO/hello.txt" &&
  git_clean -C "$TAMPER_REPO" add hello.txt &&
  git_clean -C "$TAMPER_REPO" -c user.name="Alice Hardened" -c user.email="alice@example.com" commit -q -m "initial" &&
  BLOB_OID="$(git_clean -C "$TAMPER_REPO" rev-parse main:hello.txt)" &&

  python3 - "$TAMPER_REPO/.git/objects/${BLOB_OID:0:2}/${BLOB_OID:2}" <<\PYEOF &&
import os, sys, zlib
obj_path = sys.argv[1]
os.chmod(obj_path, 0o644)
with open(obj_path, "wb") as f:
    f.write(zlib.compress(b"blob 6\0TAMPER"))
PYEOF

  test_must_fail wot-git import --store "$STORE_TAMPER" --repo tamper --source "$TAMPER_REPO" >"$TRASH_DIRECTORY/tamper.out" 2>"$TRASH_DIRECTORY/tamper.err" &&
  grep -Eqi "collision|mismatch|digest|corrupt|cas" "$TRASH_DIRECTORY/tamper.err"
'

test_done
