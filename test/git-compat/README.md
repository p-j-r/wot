# Project Wot — Upstream Git Interoperability Corpus

`test/git-compat/` verifies `wot-git`, `wot verify`, and `wot-git-shim` against both a hermetic multi-feature smoke repository and arbitrary real-world upstream Git repositories (such as `https://github.com/git/git.git`).

## Usage

```bash
# 1. Hermetic offline smoke corpus (fast, zero network, strict 100% pass):
./test/git-compat/run-upstream-corpus.sh --smoke

# 2. Local Git repository or bundle:
./test/git-compat/run-upstream-corpus.sh --repo /path/to/repo --ref main

# 3. Upstream Git repository (e.g., git/git):
./test/git-compat/run-upstream-corpus.sh \
  --url https://github.com/git/git.git \
  --ref v2.45.0 \
  --allow-format-warnings
```

## What It Checks

1. **§4.3 Sanitization (`wot-git inspect`)**: Scans reachable commits/trees before writing anything and rejects `.git*` / `.wot-ws` components, escaping symlinks, invalid tree modes, unsorted trees, or oversized blobs (`> 256 MiB`).
2. **Import (`wot-git import`)**: Converts blobs (chunking `> 4 MiB` blobs with FastCDC), trees, gitlinks (`160000`), symlinks (`120000`), executable modes (`100755`), unusual modes, empty directories, `gpgsig`/`mergetag`/extra headers, and non-UTF-8 commit messages into an isolated Wot store.
3. **Store Verification (`wot verify --store ... --full`)**:
   - In `--smoke` / `--strict-check` mode (default), runs `wot verify --strict --full` and fails on any warning or error.
   - In `--allow-format-warnings` mode, passes `--check case_collision=warn --check windows_unsafe=warn` so upstream repositories containing intentional case-folding or Windows-reserved filenames in historical fixtures still pass while fatal integrity errors, `forbidden_path`, and `escaping_symlink` remain strict errors.
4. **Export (`wot-git export`)**: Reconstructs a bare Git repository on `refs/heads/main`.
5. **Git Integrity (`git fsck --strict --full --no-dangling`)**: Verifies every exported Git object and connectivity check using upstream `git`.
6. **Commit SHA-1 Identity**: Confirms `git rev-list --topo-order` matches byte-for-byte between the source history and exported history.
7. **Read-Only Shim Compatibility (`wot-git-shim`)**: Materializes a `.wot-ws` workspace without `.git` and runs differential checks against real `git` for `rev-parse`, `status --porcelain`, `log`, `show`, `describe --always`, `ls-files`, `diff`, and mutating-verb refusal.

## Notes on Large Upstream Repositories & Shallow Clones

- **Shallow clones (`--depth`)**: `wot-git import` resolves every commit's parent objects directly from the Git object database without relying on `.git/shallow` grafts. When cloning a branch/tag from a large remote for full round-trip testing, prefer `--ref <tag-or-branch>` without `--depth` (single-branch full history) or ensure `--depth` reaches the root commit of the tested range.
- **Historical fixtures**: Some upstream repos (including `git/git`) contain `.gitmodules` (permitted by Wot) as well as test fixtures with case collisions or Windows-unsafe filenames; pass `--allow-format-warnings` when inspecting such repositories, and inspect any reported §4.3 `violations` if historical trees contain `.git` test entries.
