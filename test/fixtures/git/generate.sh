#!/usr/bin/env bash
# Regenerates the four hermetic git bundles used by `cargo test -p wot_git`.
#
# Everything runs against throw-away repositories under `mktemp -d` with an empty
# global/system config, `core.hooksPath=/dev/null`, fixed identities and fixed
# dates, so the *commit graph and every object ID is reproducible* (only the pack
# byte layout inside a bundle may differ between git versions).
#
#   basic_history.bundle      merges, renames, symlink, exec bit + mode flip
#   signed_modes_empty.bundle gpgsig + extra headers, 100664/100775, gitlink,
#                             empty dir, LFS pointer, latin-1 + non-UTF-8 names/messages
#   hostile_paths.bundle      raw trees violating §4.3 (one branch per violation)
#   case_collision.bundle     Foo.txt / foo.txt, Dir / dir, Windows-unsafe names
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0
export GIT_AUTHOR_NAME="Alice Author" GIT_AUTHOR_EMAIL="alice@example.com"
export GIT_COMMITTER_NAME="Alice Author" GIT_COMMITTER_EMAIL="alice@example.com"
G=(/usr/bin/git -c core.hooksPath=/dev/null -c commit.gpgsign=false -c init.defaultBranch=main -c core.autocrlf=false -c core.fsmonitor=false)

T0=1700000000
tick=0
at() { # at <n>: fix author+committer date to T0 + n*60s (UTC)
  local ts=$((T0 + $1 * 60))
  export GIT_AUTHOR_DATE="$ts +0000" GIT_COMMITTER_DATE="$ts +0000"
}
commit() { tick=$((tick + 1)); at "$tick"; "${G[@]}" commit -q -m "$1"; }

hex2raw() { printf '%s' "$1" | xxd -r -p; }
blob() { printf '%b' "$1" | "${G[@]}" hash-object -w --stdin; }
rawtree() { # rawtree "mode name oid" ...   (no sorting / validation: hostile on purpose)
  local e mode name oid
  for e in "$@"; do
    mode=${e%% *}; e=${e#* }; oid=${e##* }; name=${e% *}
    printf '%s %s\0' "$mode" "$name"; hex2raw "$oid"
  done | "${G[@]}" hash-object -t tree -w --literally --stdin
}

# ── 1. basic_history ────────────────────────────────────────────────────────
mkdir "$WORK/basic" && cd "$WORK/basic"
"${G[@]}" init -q .
printf 'hello\n' > README.md
mkdir src bin
printf 'fn a() {}\n' > src/a.txt
printf '#!/bin/sh\necho hi\n' > bin/run.sh && chmod +x bin/run.sh
ln -s README.md link
"${G[@]}" add -A && commit "initial import"
printf 'hello world\n' > README.md
"${G[@]}" add -A && commit "update readme"
"${G[@]}" mv src/a.txt src/b.txt && commit "rename a to b"
"${G[@]}" checkout -q -b feature
printf 'feature work\n' > feature.txt
"${G[@]}" add -A && commit "feature: add feature.txt"
printf 'more feature\n' >> feature.txt
mkdir -p docs && printf '# docs\n' > docs/guide.md
"${G[@]}" add -A && commit "feature: docs"
"${G[@]}" checkout -q main
printf '#!/bin/sh\necho hi there\n' > bin/run.sh
"${G[@]}" add -A && commit "main: tweak run.sh"
tick=$((tick + 1)); at "$tick"
"${G[@]}" merge -q --no-ff feature -m "Merge branch 'feature'"
chmod -x bin/run.sh
"${G[@]}" add -A && commit "drop exec bit"
"${G[@]}" bundle create "$HERE/basic_history.bundle" main feature >/dev/null 2>&1

# ── 2. signed_modes_empty ───────────────────────────────────────────────────
mkdir "$WORK/signed" && cd "$WORK/signed"
"${G[@]}" init -q .
b_hello=$(blob 'hello\n')
b_lfs=$(blob 'version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n')
empty_tree=$("${G[@]}" hash-object -w -t tree /dev/null)
sub_oid=1111111111111111111111111111111111111111
tree1=$(rawtree \
  "100644 $(printf 'caf\351.txt') $b_hello" \
  "40000 emptydir $empty_tree" \
  "120000 link $(blob 'mode664.txt')" \
  "100664 mode664.txt $b_hello" \
  "100775 mode775.txt $b_hello" \
  "100644 model.bin $b_lfs" \
  "160000 submod $sub_oid")
c1=$({
  printf 'tree %s\n' "$tree1"
  printf 'author Alice Author <alice@example.com> 1700000000 +0100\n'
  printf 'committer Carol Committer <carol@example.com> 1700000100 -0500\n'
  printf 'x-wot-test extra header value\n continued line\n'
  printf 'gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEfakefakefakefakefakefakefakefakeAQJ\n =abcd\n -----END PGP SIGNATURE-----\n'
  printf '\nSigned commit with unusual modes\n\nCo-authored-by: Bob Builder <bob@example.com>\nWot-Session: s-fixture-1\n'
} | "${G[@]}" hash-object -t commit -w --literally --stdin)

tree2=$(rawtree \
  "100644 $(printf 'caf\351.txt') $b_hello" \
  "40000 emptydir $empty_tree" \
  "100664 mode664.txt $b_hello" \
  "100775 mode775.txt $b_hello" \
  "100644 model.bin $b_lfs" \
  "100644 newfile.txt $(blob 'new\n')" \
  "160000 submod $sub_oid")
c2=$({
  printf 'tree %s\nparent %s\n' "$tree2" "$c1"
  printf 'author Alice Author <alice@example.com> 1700000200 +0000\n'
  printf 'committer Alice Author <alice@example.com> 1700000200 +0000\n'
  printf 'encoding ISO-8859-1\n'
  printf '\nCaf\351 latin-1 message\n'
} | "${G[@]}" hash-object -t commit -w --literally --stdin)

c3=$({
  printf 'tree %s\nparent %s\n' "$tree2" "$c2"
  printf 'author Dana \304uthor <dana@example.com> 1700000300 +0530\n'
  printf 'committer Dana \304uthor <dana@example.com> 1700000300 +0530\n'
  printf '\nnon-utf8 \377 message without encoding header\n'
} | "${G[@]}" hash-object -t commit -w --literally --stdin)

c4=$({
  printf 'tree %s\nparent %s\n' "$tree1" "$c3"
  printf 'author Alice Author <alice@example.com> 1700000400 +0000\n'
  printf 'committer Alice Author <alice@example.com> 1700000400 +0000\n'
  printf 'mergetag object %s\n type commit\n tag fixture-tag\n tagger Alice <alice@example.com> 1700000390 +0000\n \n fixture tag message\n' "$c1"
  printf '\nplain tip with mergetag header\n'
} | "${G[@]}" hash-object -t commit -w --literally --stdin)
"${G[@]}" update-ref refs/heads/main "$c4"
"${G[@]}" bundle create "$HERE/signed_modes_empty.bundle" main >/dev/null 2>&1

# ── 3. hostile_paths ────────────────────────────────────────────────────────
mkdir "$WORK/hostile" && cd "$WORK/hostile"
"${G[@]}" init -q .
b_x=$(blob 'x\n')
clean_tree=$(rawtree "100644 README.md $b_x")
at 1
clean=$(printf 'tree %s\nauthor Alice Author <alice@example.com> 1700000000 +0000\ncommitter Alice Author <alice@example.com> 1700000000 +0000\n\nclean base\n' "$clean_tree" | "${G[@]}" hash-object -t commit -w --literally --stdin)
"${G[@]}" update-ref refs/heads/main "$clean"
hostile_branch() { # hostile_branch <name> <tree>
  local c
  c=$(printf 'tree %s\nparent %s\nauthor Mallory <m@example.com> 1700000500 +0000\ncommitter Mallory <m@example.com> 1700000500 +0000\n\nhostile: %s\n' "$2" "$clean" "$1" | "${G[@]}" hash-object -t commit -w --literally --stdin)
  "${G[@]}" update-ref "refs/heads/hostile-$1" "$c"
}
evil=$(rawtree "100755 evil $b_x");  hooks=$(rawtree "40000 hooks $evil")
hostile_branch dotgit        "$(rawtree "40000 .git $hooks" "100644 README.md $b_x")"
hostile_branch dotgit-upper  "$(rawtree "40000 .GIT $hooks" "100644 README.md $b_x")"
hostile_branch dos-git       "$(rawtree "100644 .git~1 $b_x" "100644 README.md $b_x")"
hostile_branch wot-ws        "$(rawtree "100644 .wot-ws $b_x" "100644 README.md $b_x")"
hostile_branch escape-link   "$(rawtree "100644 README.md $b_x" "120000 escape $(blob '../escape')")"
hostile_branch abs-link      "$(rawtree "100644 README.md $b_x" "120000 passwd $(blob '/etc/passwd')")"
hostile_branch nested-link   "$(rawtree "100644 README.md $b_x" "40000 a $(rawtree "120000 up $(blob '../../x')")")"
hostile_branch dotdot        "$(rawtree "100644 README.md $b_x" "40000 a $(rawtree "100644 .. $b_x")")"
hostile_branch dot           "$(rawtree "100644 . $b_x" "100644 README.md $b_x")"
hostile_branch empty-name    "$(rawtree "100644  $b_x" "100644 README.md $b_x")"
hostile_branch slash-name    "$(rawtree "100644 README.md $b_x" "100644 x/y $b_x")"
hostile_branch ntfs-stream   "$(rawtree "100644 .git::\$INDEX_ALLOCATION $b_x" "100644 README.md $b_x")"
# `git bundle create` walks trees and refuses e.g. empty names, so assemble the bundle by hand:
# v2 header + a pack of *every* object (pack-objects never walks trees when given explicit IDs).
{
  printf '# v2 git bundle\n'
  "${G[@]}" for-each-ref --format='%(objectname) %(refname)' refs/heads
  printf '\n'
  "${G[@]}" cat-file --batch-all-objects --batch-check='%(objectname)' \
    | "${G[@]}" pack-objects --stdout --window=0 --depth=0 -q
} > "$HERE/hostile_paths.bundle"

# ── 4. case_collision ───────────────────────────────────────────────────────
mkdir "$WORK/case" && cd "$WORK/case"
"${G[@]}" init -q .
b_a=$(blob 'upper\n'); b_b=$(blob 'lower\n')
d1=$({ printf '100644 blob %s\ta.txt\0' "$b_a"; } | "${G[@]}" mktree -z)
d2=$({ printf '100644 blob %s\tb.txt\0' "$b_b"; } | "${G[@]}" mktree -z)
ctree=$({
  printf '100644 blob %s\tFoo.txt\0' "$b_a"
  printf '100644 blob %s\tfoo.txt\0' "$b_b"
  printf '040000 tree %s\tDir\0' "$d1"
  printf '040000 tree %s\tdir\0' "$d2"
  printf '100644 blob %s\tCaf\303\251.txt\0' "$b_a"
  printf '100644 blob %s\tcafe\314\201.txt\0' "$b_b"
  printf '100644 blob %s\tnul.txt\0' "$b_a"
  printf '100644 blob %s\twhat?.txt\0' "$b_a"
  printf '100644 blob %s\ttrailing.\0' "$b_a"
  printf '100644 blob %s\tok.txt\0' "$b_a"
} | "${G[@]}" mktree -z)
at 1
cc=$(printf 'tree %s\nauthor Alice Author <alice@example.com> 1700000000 +0000\ncommitter Alice Author <alice@example.com> 1700000000 +0000\n\ncase collisions\n' "$ctree" | "${G[@]}" hash-object -t commit -w --literally --stdin)
"${G[@]}" update-ref refs/heads/main "$cc"
"${G[@]}" bundle create "$HERE/case_collision.bundle" main >/dev/null 2>&1

ls -l "$HERE"/*.bundle
