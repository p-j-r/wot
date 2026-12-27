#!/usr/bin/env bash
TEST_DESCRIPTION='Store & graph integrity verification (wot verify): FjallPackStore, LooseStore, --strict, --full, --unreachable, --check, fatal downgrade refusal, bit-flips, GREC truncation, missing objects, broken ref_logs, and purge tombstones'
. "$(dirname "$0")/test-lib.sh"

must_fail_nonzero() {
  local rc=0
  "$@" || rc=$?
  [ "$rc" -gt 0 ] && [ "$rc" -lt 128 ]
}

test_expect_success PYTHON3 'clean FjallPackStore passes wot verify, --json, --full, and --strict with Bao coverage' '
  wot open --plain packrepo "$TRASH_DIRECTORY/work/ws_pack" &&
  (
    cd ws_pack &&
    python3 - <<\PYEOF &&
with open("small.txt", "w", encoding="utf-8") as f:
    f.write("clean small object\n")
# >= 64 KiB triggers Bao outboard generation and --full bao_checked verification
with open("large.bin", "wb") as f:
    f.write(bytes((i % 251 for i in range(80 * 1024))))
PYEOF
    wot st >/dev/null &&
    wot verify >"$TRASH_DIRECTORY/ver_pack.out" &&
    test_grep "Verified fjall_pack store" "$TRASH_DIRECTORY/ver_pack.out" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/ver_pack.out" &&

    wot verify --full --strict --json >"$TRASH_DIRECTORY/ver_full.json" &&
    test_json_check "$TRASH_DIRECTORY/ver_full.json" "data[\"ok\"] is True and data[\"store_kind\"] == \"fjall_pack\"" &&
    test_json_check "$TRASH_DIRECTORY/ver_full.json" "data[\"error_count\"] == 0 and data[\"bao_checked\"] >= 1 and data[\"segments_checked\"] >= 1" &&
    test_json_check "$TRASH_DIRECTORY/ver_full.json" "data[\"refs_checked\"] >= 1 and data[\"ref_log_entries_checked\"] >= 2"
  )
'

test_expect_success PYTHON3 'unreachable objects detected by --unreachable, promoted under --strict, and suppressible via --check' '
  (
    cd ws_pack &&
    printf "amended content\n" >small2.txt &&
    wot st >/dev/null &&

    wot verify --unreachable --json >"$TRASH_DIRECTORY/unreach_warn.json" &&
    test_json_check "$TRASH_DIRECTORY/unreach_warn.json" "data[\"ok\"] is True and len(data[\"unreachable_objects\"]) >= 1" &&
    test_json_check "$TRASH_DIRECTORY/unreach_warn.json" "any(f[\"check\"] == \"unreachable_object\" and f[\"severity\"] == \"warn\" for f in data[\"findings\"])" &&

    must_fail_nonzero wot verify --strict --unreachable --json >"$TRASH_DIRECTORY/unreach_strict.json" 2>"$TRASH_DIRECTORY/unreach.err" &&
    test_json_check "$TRASH_DIRECTORY/unreach_strict.json" "data[\"ok\"] is False and data[\"error_count\"] >= 1" &&
    test_json_check "$TRASH_DIRECTORY/unreach.err" "data[\"ok\"] is False and isinstance(data[\"exit_code\"], int) and \"next_cmd\" in data" &&
    test_assert_clean_wot_language "$TRASH_DIRECTORY/unreach.err" &&

    wot verify --strict --unreachable --check unreachable_object=ignore --json >"$TRASH_DIRECTORY/unreach_ign.json" &&
    test_json_check "$TRASH_DIRECTORY/unreach_ign.json" "data[\"ok\"] is True and data[\"error_count\"] == 0"
  )
'

test_expect_success GIT 'clean and warning LooseStore via wot-git import and fatal downgrade refusals' '
  has_prereq PYTHON3 &&
  git_clean init --bare clean.git &&
  python3 - <<\PYEOF | git_clean -C clean.git fast-import --quiet &&
import sys
def blk(s):
    b = s.encode("utf-8")
    return f"data {len(b)}\n".encode("utf-8") + b + b"\n"
sys.stdout.buffer.write(
    b"blob\nmark :1\n" + blk("verify_loose_blob_payload") +
    b"commit refs/heads/main\nmark :2\n"
    b"author Alice <alice@example.com> 1700000000 +0000\n"
    b"committer Alice <alice@example.com> 1700000000 +0000\n" +
    blk("clean commit\n") +
    b"M 100644 :1 notes.txt\n"
)
PYEOF
  mkdir -p loose_clean/objects &&
  wot-git import --store loose_clean --repo lclean --source clean.git >"$TRASH_DIRECTORY/imp1.out" &&
  wot verify --store loose_clean --full --strict --json >"$TRASH_DIRECTORY/lclean.json" &&
  test_json_check "$TRASH_DIRECTORY/lclean.json" "data[\"ok\"] is True and data[\"store_kind\"] == \"loose\"" &&
  test_json_check "$TRASH_DIRECTORY/lclean.json" "data[\"objects_scanned\"] == 3 and data[\"reachable_objects\"] == 3" &&

  # Fresh wot-git import defaults to FjallPackStore, and split-brain layouts fail closed.
  wot-git import --store pack_from_git --repo pclean --source clean.git >"$TRASH_DIRECTORY/imp_pack.out" &&
  wot verify --store pack_from_git --full --strict --json >"$TRASH_DIRECTORY/pclean.json" &&
  test_json_check "$TRASH_DIRECTORY/pclean.json" "data[\"ok\"] is True and data[\"store_kind\"] == \"fjall_pack\"" &&
  cp -R pack_from_git split_brain_store &&
  mkdir -p split_brain_store/objects &&
  must_fail_nonzero wot verify --store split_brain_store 2>"$TRASH_DIRECTORY/split_brain.err" &&
  test_grep "split-brain" "$TRASH_DIRECTORY/split_brain.err" &&

  git_clean init --bare coll.git &&
  python3 - "$REAL_GIT" coll.git <<\PYEOF &&
import os, subprocess, sys
git_bin, repo_dir = sys.argv[1], sys.argv[2]
base_cmd = [git_bin, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.fsmonitor=false", "-C", repo_dir]
blob_oid = subprocess.run(base_cmd + ["hash-object", "-w", "--stdin"], input=b"same\n", capture_output=True, check=True).stdout.decode().strip()
tree_lines = f"100644 blob {blob_oid}\tCase.txt\n100644 blob {blob_oid}\tcase.txt\n".encode("utf-8")
tree_oid = subprocess.run(base_cmd + ["mktree"], input=tree_lines, capture_output=True, check=True).stdout.decode().strip()
env = dict(os.environ)
env.update({"GIT_AUTHOR_NAME": "Alice", "GIT_AUTHOR_EMAIL": "alice@example.com", "GIT_AUTHOR_DATE": "1700000000 +0000", "GIT_COMMITTER_NAME": "Alice", "GIT_COMMITTER_EMAIL": "alice@example.com", "GIT_COMMITTER_DATE": "1700000000 +0000"})
commit_oid = subprocess.run(base_cmd + ["commit-tree", tree_oid, "-m", "collision"], capture_output=True, env=env, check=True).stdout.decode().strip()
subprocess.run(base_cmd + ["update-ref", "refs/heads/main", commit_oid], check=True)
PYEOF
  mkdir -p loose_coll/objects &&
  wot-git import --store loose_coll --repo lcoll --source coll.git >"$TRASH_DIRECTORY/imp2.out" &&
  must_fail_nonzero wot verify --store loose_coll --strict --json >"$TRASH_DIRECTORY/lcoll_strict.json" &&
  test_json_check "$TRASH_DIRECTORY/lcoll_strict.json" "data[\"ok\"] is False and any(f[\"check\"] == \"case_collision\" for f in data[\"findings\"])" &&

  wot verify --store loose_coll --strict --check case_collision=ignore --json >"$TRASH_DIRECTORY/lcoll_ign.json" &&
  test_json_check "$TRASH_DIRECTORY/lcoll_ign.json" "data[\"ok\"] is True and data[\"error_count\"] == 0" &&

  # Fatal integrity checks must reject any attempt to downgrade
  test_expect_code 2 wot verify --store loose_clean --check bad_blake3=warn 2>"$TRASH_DIRECTORY/df1.err" &&
  test_grep "^Run: " "$TRASH_DIRECTORY/df1.err" &&
  test_expect_code 2 wot verify --store loose_clean --check missing_object=ignore 2>"$TRASH_DIRECTORY/df2.err" &&
  test_expect_code 2 wot verify --store loose_clean --check broken_ref_log_chain=ignore 2>"$TRASH_DIRECTORY/df3.err" &&
  test_assert_clean_wot_language "$TRASH_DIRECTORY/df1.err"
'

test_expect_success PYTHON3 'FjallPackStore corruption: GREC CRC bit-flip, sealed footer bit-flip, and truncated GREC record' '
  python3 - ws_pack/.wot-ws/local_store "$TRASH_DIRECTORY/pack_crc" "$TRASH_DIRECTORY/pack_ftr" "$TRASH_DIRECTORY/pack_trunc" <<\PYEOF &&
import glob, os, shutil, struct

src, dst_crc, dst_ftr, dst_trunc = sys_args = __import__("sys").argv[1:5]

def non_empty_pack(store_dir):
    packs = sorted(glob.glob(os.path.join(store_dir, "packs", "shard_*", "seg_*.pack")))
    for p in packs:
        data = open(p, "rb").read()
        if len(data) > 32 + 48:
            idx_off, count = struct.unpack(">QQ", data[-48:-32])
            if count > 0 and idx_off > 32:
                return p
    raise RuntimeError(f"no non-empty sealed pack found in {store_dir}")

# 1. Flip a byte inside last GREC payload/CRC before index_offset
shutil.copytree(src, dst_crc)
p1 = non_empty_pack(dst_crc)
b1 = bytearray(open(p1, "rb").read())
idx_off, _ = struct.unpack(">QQ", b1[-48:-32])
b1[idx_off - 5] ^= 0x42
open(p1, "wb").write(b1)

# 2. Flip a byte in the 32-byte sealed pack footer BLAKE3 checksum
shutil.copytree(src, dst_ftr)
p2 = non_empty_pack(dst_ftr)
b2 = bytearray(open(p2, "rb").read())
b2[-1] ^= 0xff
open(p2, "wb").write(b2)

# 3. Chop 5 bytes off last GREC record while updating footer index_offset so recovery keeps it
shutil.copytree(src, dst_trunc)
p3 = non_empty_pack(dst_trunc)
b3 = open(p3, "rb").read()
idx_off3, cnt3 = struct.unpack(">QQ", b3[-48:-32])
idx_bytes = b3[idx_off3 : idx_off3 + cnt3 * 48]
new_idx_off = idx_off3 - 5
assert new_idx_off > 32
new_footer = struct.pack(">QQ", new_idx_off, cnt3) + b3[-32:]
open(p3, "wb").write(b3[:new_idx_off] + idx_bytes + new_footer)
PYEOF

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/pack_crc" --json >crc.json 2>crc.err &&
  test_json_check crc.json "data[\"ok\"] is False and any(f[\"check\"] == \"bad_record_crc\" for f in data[\"findings\"])" &&
  test_assert_clean_wot_language crc.err &&

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/pack_ftr" --full --json >ftr.json &&
  test_json_check ftr.json "data[\"ok\"] is False and any(f[\"check\"] == \"bad_pack_footer\" for f in data[\"findings\"])" &&

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/pack_trunc" --json >trunc.json &&
  test_json_check trunc.json "data[\"ok\"] is False and any(f[\"check\"] == \"bad_record_crc\" and \"truncated\" in f[\"message\"].lower() for f in data[\"findings\"])"
'

test_expect_success GIT 'LooseStore corruption: bit-flip (BadBlake3 + MissingObject), missing child object, and broken ref_logs chain' '
  has_prereq PYTHON3 &&
  python3 - loose_clean "$TRASH_DIRECTORY/loose_bit" "$TRASH_DIRECTORY/loose_miss" "$TRASH_DIRECTORY/loose_reflog" <<\PYEOF &&
import glob, os, shutil, sys

src, dst_bit, dst_miss, dst_rl = sys.argv[1:5]

def find_blob_file(store_dir):
    for p in glob.glob(os.path.join(store_dir, "objects", "*", "*")):
        if os.path.isfile(p) and b"verify_loose_blob_payload" in open(p, "rb").read():
            return p
    raise RuntimeError("target loose blob not found")

# 1. Bit-flip last payload byte of loose blob -> BadBlake3 + MissingObject from parent tree
shutil.copytree(src, dst_bit)
bp1 = find_blob_file(dst_bit)
b1 = bytearray(open(bp1, "rb").read())
b1[-1] ^= 0x01
open(bp1, "wb").write(b1)

# 2. Delete loose child blob -> MissingObject
shutil.copytree(src, dst_miss)
bp2 = find_blob_file(dst_miss)
os.unlink(bp2)

# 3. Write malformed ref_logs entry directly into LooseStore kv/ref_logs.cbor -> BrokenRefLogChain
shutil.copytree(src, dst_rl)
os.makedirs(os.path.join(dst_rl, "kv"), exist_ok=True)
import hashlib, struct
repo = "lclean"
ref_name = "main"
h = hashlib.sha256(struct.pack(">H", len(repo.encode())) + repo.encode() + ref_name.encode()).digest()
shard = h[0] & 63
key1 = bytes([shard]) + struct.pack(">H", len(repo.encode())) + repo.encode() + struct.pack(">H", len(ref_name.encode())) + ref_name.encode() + struct.pack(">Q", 1)
def cbor_bstr(b):
    return (bytes([0x40 + len(b)]) if len(b) < 24 else bytes([0x58, len(b)])) + b
open(os.path.join(dst_rl, "kv", "ref_logs.cbor"), "wb").write(bytes([0x81, 0x82]) + cbor_bstr(key1) + cbor_bstr(b"\xa1\x00\x01"))
PYEOF

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/loose_bit" --json >lbit.json &&
  test_json_check lbit.json "data[\"ok\"] is False and any(f[\"check\"] == \"bad_blake3\" for f in data[\"findings\"]) and any(f[\"check\"] == \"missing_object\" for f in data[\"findings\"])" &&

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/loose_miss" --json >lmiss.json &&
  test_json_check lmiss.json "data[\"ok\"] is False and any(f[\"check\"] == \"missing_object\" for f in data[\"findings\"])" &&

  must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/loose_reflog" --json >lrl.json &&
  test_json_check lrl.json "data[\"ok\"] is False and any(f[\"check\"] == \"broken_ref_log_chain\" for f in data[\"findings\"])"
'

test_expect_success PYTHON3 'FjallPackStore broken ref_logs chain and purge_blob tombstone compatibility' '
  wot open --plain purgerepo "$TRASH_DIRECTORY/work/ws_purge" &&
  (
    cd ws_purge &&
    printf "secret to purge\n" >secret.txt &&
    wot --json st >"$TRASH_DIRECTORY/purge_st.json" &&
    cid="$(python3 -c "import json; print(json.load(open(\"$TRASH_DIRECTORY/purge_st.json\"))[\"current_change_id\"])")" &&

    # First copy store to corrupt ref_logs via wot-engine kv_put
    python3 - .wot-ws/local_store "$TRASH_DIRECTORY/pack_reflog" "$cid" <<\PYEOF &&
import base64, hashlib, json, shutil, struct, subprocess, sys

src, bad_rl_dir, cid = sys.argv[1:4]

def encode_frame(obj):
    jb = json.dumps(obj).encode("utf-8")
    return struct.pack(">II", 4 + len(jb), len(jb)) + jb

def decode_replies(buf):
    out = []
    pos = 0
    while pos + 8 <= len(buf):
        flen, jlen = struct.unpack(">II", buf[pos:pos + 8])
        pos += 8
        out.append(json.loads(buf[pos:pos + jlen].decode("utf-8")))
        pos += flen - 4
    return out

# Compute shard_for_ref("purgerepo", "main") & ref_logs_key(..., seq=1)
repo = "purgerepo"
ref_name = "main"
h = hashlib.sha256(struct.pack(">H", len(repo.encode())) + repo.encode() + ref_name.encode()).digest()
shard = h[0] & 63
key1 = bytes([shard]) + struct.pack(">H", len(repo.encode())) + repo.encode() + struct.pack(">H", len(ref_name.encode())) + ref_name.encode() + struct.pack(">Q", 1)

shutil.copytree(src, bad_rl_dir)
p_rl = subprocess.Popen(["wot-engine", "--store", bad_rl_dir], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
bad_frame = encode_frame({
    "v": 1,
    "req_id": "rl-bad",
    "op": "kv_put",
    "part": "ref_logs",
    "key_b64": base64.b64encode(key1).decode("ascii"),
    "val_b64": base64.b64encode(b"\xa1\x00\x01").decode("ascii"),
})
out1, err1 = p_rl.communicate(bad_frame, timeout=15)
assert p_rl.returncode == 0, err1.decode()
assert decode_replies(out1)[0]["ok"] is True

# Now list tree entries of change:<cid> to locate secret.txt blob_id and purge_blob on src
session_ctx = json.dumps({
    "principal_kind": "User",
    "user_id": "alice",
    "user_name": "Alice Author",
    "user_email": "alice@example.com",
    "via": [],
    "grant": {"repos": "All", "ro_prefixes": [""], "rw_prefixes": [""], "deny_prefixes": [], "cli_allow": None, "allow_owners_approval": True},
    "expires_ns": 4000000000000000000,
    "revoked": False,
    "login_key_fp": [0] * 32,
    "login_ns": 1,
    "hw_flags": 0,
})
p_list = subprocess.Popen(["wot-engine", "--store", src], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
f_list = encode_frame({
    "v": 1,
    "req_id": "list-1",
    "op": "api_call",
    "method": "list",
    "caller_principal": session_ctx,
    "args": {"repo": "purgerepo", "dir": "", "at": f"k_to_z:{cid}"},
})
out2, err2 = p_list.communicate(f_list, timeout=15)
assert p_list.returncode == 0, err2.decode()
entries = decode_replies(out2)[0]["data"]["entries"]
blob_id = next(e["id"] for e in entries if e["name"] == "secret.txt")

p_purge = subprocess.Popen(["wot-engine", "--store", src], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
f_purge = encode_frame({
    "v": 1,
    "req_id": "purge-1",
    "op": "purge_blob",
    "repo": "purgerepo",
    "blob_id": blob_id,
    "epoch": 1,
    "purged_ns": 1700000000000000000,
})
out3, err3 = p_purge.communicate(f_purge, timeout=15)
assert p_purge.returncode == 0, err3.decode()
assert decode_replies(out3)[0]["ok"] is True
PYEOF

    must_fail_nonzero wot verify --store "$TRASH_DIRECTORY/pack_reflog" --json >"$TRASH_DIRECTORY/prl.json" &&
    test_json_check "$TRASH_DIRECTORY/prl.json" "data[\"ok\"] is False and any(f[\"check\"] == \"broken_ref_log_chain\" for f in data[\"findings\"])" &&

    wot verify --store .wot-ws/local_store --strict --full --json >"$TRASH_DIRECTORY/purged_ok.json" &&
    test_json_check "$TRASH_DIRECTORY/purged_ok.json" "data[\"ok\"] is True and data[\"purged_tombstones\"] >= 1 and data[\"error_count\"] == 0"
  )
'

test_done
