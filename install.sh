#!/bin/sh
set -eu

# Client-only installer for Project Wot (`wot` and `wot-git-shim`).
# Downloads a prebuilt `wot-client` release archive (or installs from `--from-archive`),
# verifies SHA-256 checksums, and installs binaries, shell completions, and manpages
# without requiring git clone, Rust, Erlang, or server/node binaries.

DEFAULT_REPO="p-j-r/wot"
WORK_DIR=""

cleanup() {
  if [ -n "${WORK_DIR:-}" ] && [ -d "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT INT TERM

log() {
  printf '%s\n' "$*"
}

warn() {
  printf 'warning: %s\n' "$*" >&2
}

die() {
  printf 'error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install the Wot client CLI (`wot`, `wot-git-shim`), shell completions, and manpages.

Options:
  --version <tag>        Release version or tag to install (default: latest; env: WOT_VERSION)
  --prefix <dir>         Installation prefix (default: $HOME/.local; env: WOT_PREFIX)
  --repo <owner/name>    GitHub repository slug (default: p-j-r/wot; env: WOT_REPO)
  --from-archive <path>  Install offline from a local wot-client-*.tar.gz archive
                         (verifies <path>.sha256 if present alongside the archive)
  --no-completions       Skip installing bash/zsh/fish shell completions
  --no-manpages          Skip installing roff manpages
  --dry-run              Show resolved target, URLs, and install paths without modifying prefix
  -h, --help             Show this help message and exit
EOF
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os:$arch" in
    Darwin:arm64 | Darwin:aarch64)
      printf 'aarch64-apple-darwin\n'
      ;;
    Darwin:x86_64)
      printf 'x86_64-apple-darwin\n'
      ;;
    Linux:x86_64 | Linux:amd64)
      printf 'x86_64-unknown-linux-gnu\n'
      ;;
    Linux:aarch64 | Linux:arm64)
      printf 'aarch64-unknown-linux-gnu\n'
      ;;
    MINGW*:* | MSYS*:* | CYGWIN*:*)
      die "Detected Windows shell ($os $arch). Run the PowerShell installer instead: irm https://raw.githubusercontent.com/p-j-r/wot/main/install.ps1 | iex"
      ;;
    *)
      die "Unsupported OS/architecture for prebuilt binaries: $os $arch (supported: macOS/Linux x86_64 and aarch64). Install from source with: cargo install --git https://github.com/p-j-r/wot wot_cli"
      ;;
  esac
}

fetch_text() {
  url="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -H "Accept: application/vnd.github+json" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$url"
  else
    die "Neither curl nor wget found; please install one or use --from-archive."
  fi
}

download_file() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL -o "$dest" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    die "Neither curl nor wget found; please install one or use --from-archive."
  fi
}

resolve_latest_tag() {
  repo="$1"
  api_url="https://api.github.com/repos/${repo}/releases/latest"
  json=$(fetch_text "$api_url") || die "Failed to query latest release from $api_url (try --version <tag> or --from-archive)."
  tag=$(printf '%s' "$json" | tr '{},' '\n\n\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)
  if [ -z "$tag" ]; then
    die "Could not determine latest release tag from $api_url (try --version <tag> or --from-archive)."
  fi
  printf '%s\n' "$tag"
}

verify_sha256() {
  archive_path="$1"
  sha_path="$2"

  [ -f "$sha_path" ] || die "Missing checksum file: $sha_path"
  expected=$(awk 'NF >= 1 { print $1; exit }' "$sha_path" | tr '[:upper:]' '[:lower:]')
  if [ "${#expected}" -ne 64 ] || printf '%s' "$expected" | grep -q '[^0-9a-f]'; then
    die "Invalid SHA-256 checksum format in $sha_path"
  fi

  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$archive_path" | awk '{print $1}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$archive_path" | awk '{print $1}')
  else
    die "Neither sha256sum nor shasum found; cannot verify SHA-256 checksum."
  fi
  actual=$(printf '%s' "$actual" | tr '[:upper:]' '[:lower:]')

  if [ "$actual" != "$expected" ]; then
    die "SHA-256 checksum mismatch for $archive_path (expected $expected, got $actual)"
  fi
  log "Verified SHA-256 checksum: $actual"
}

find_archive_root() {
  extract_dir="$1"
  if [ -f "$extract_dir/bin/wot" ]; then
    printf '%s\n' "$extract_dir"
    return 0
  fi
  for candidate in "$extract_dir"/wot-client-*; do
    if [ -d "$candidate" ] && [ -f "$candidate/bin/wot" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  for candidate in "$extract_dir"/*; do
    if [ -d "$candidate" ] && [ -f "$candidate/bin/wot" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# Stage to a sibling temporary file before mv -f so running binaries are never overwritten in place
# (avoids ETXTBSY on Linux and Mach-O signature invalidation on macOS).
install_atomic() {
  src="$1"
  dest="$2"
  mode="$3"
  dest_dir=$(dirname "$dest")
  mkdir -p "$dest_dir"
  tmp=$(mktemp "${dest}.tmp.XXXXXX")
  if ! cp "$src" "$tmp" || ! chmod "$mode" "$tmp" || ! mv -f "$tmp" "$dest"; then
    rm -f "$tmp"
    return 1
  fi
}

install_from_root() {
  root_dir="$1"
  prefix="$2"
  install_completions="$3"
  install_manpages="$4"
  dry_run="$5"

  [ -f "$root_dir/bin/wot" ] || die "Archive is missing bin/wot"
  [ -f "$root_dir/bin/wot-git-shim" ] || die "Archive is missing bin/wot-git-shim"

  if [ "$dry_run" = "1" ]; then
    log "[dry-run] Would install $root_dir/bin/wot -> $prefix/bin/wot"
    log "[dry-run] Would install $root_dir/bin/wot-git-shim -> $prefix/bin/wot-git-shim"
  else
    install_atomic "$root_dir/bin/wot" "$prefix/bin/wot" 0755
    install_atomic "$root_dir/bin/wot-git-shim" "$prefix/bin/wot-git-shim" 0755
    log "Installed wot and wot-git-shim to $prefix/bin"
  fi

  if [ "$install_completions" = "1" ] && [ -d "$root_dir/completions" ]; then
    if [ -f "$root_dir/completions/wot.bash" ]; then
      dest="$prefix/share/bash-completion/completions/wot"
      if [ "$dry_run" = "1" ]; then
        log "[dry-run] Would install bash completion -> $dest"
      else
        install_atomic "$root_dir/completions/wot.bash" "$dest" 0644
      fi
    fi
    if [ -f "$root_dir/completions/_wot" ]; then
      dest="$prefix/share/zsh/site-functions/_wot"
      if [ "$dry_run" = "1" ]; then
        log "[dry-run] Would install zsh completion -> $dest"
      else
        install_atomic "$root_dir/completions/_wot" "$dest" 0644
      fi
    fi
    if [ -f "$root_dir/completions/wot.fish" ]; then
      dest="$prefix/share/fish/vendor_completions.d/wot.fish"
      if [ "$dry_run" = "1" ]; then
        log "[dry-run] Would install fish completion -> $dest"
      else
        install_atomic "$root_dir/completions/wot.fish" "$dest" 0644
      fi
    fi
    if [ -f "$root_dir/completions/wot.ps1" ]; then
      dest="$prefix/share/wot/completions/wot.ps1"
      if [ "$dry_run" = "1" ]; then
        log "[dry-run] Would install powershell completion -> $dest"
      else
        install_atomic "$root_dir/completions/wot.ps1" "$dest" 0644
      fi
    fi
  fi

  if [ "$install_manpages" = "1" ] && [ -d "$root_dir/man/man1" ]; then
    man_count=0
    for man_file in "$root_dir/man/man1"/*.1; do
      [ -f "$man_file" ] || continue
      man_count=$((man_count + 1))
      if [ "$dry_run" = "0" ]; then
        install_atomic "$man_file" "$prefix/share/man/man1/$(basename "$man_file")" 0644
      fi
    done
    if [ "$man_count" -gt 0 ]; then
      if [ "$dry_run" = "1" ]; then
        log "[dry-run] Would install $man_count manpage(s) -> $prefix/share/man/man1"
      else
        log "Installed $man_count manpage(s) to $prefix/share/man/man1"
      fi
    fi
  fi

  if [ -f "$root_dir/config/workstation.toml.example" ]; then
    dest="$prefix/share/wot/workstation.toml.example"
    if [ "$dry_run" = "1" ]; then
      log "[dry-run] Would install config template -> $dest"
    else
      install_atomic "$root_dir/config/workstation.toml.example" "$dest" 0644
    fi
  fi
}

dry_run_from_archive() {
  archive_path="$1"
  prefix="$2"
  install_completions="$3"
  install_manpages="$4"

  listing=$(tar -tzf "$archive_path") || die "Failed to inspect archive: $archive_path"
  printf '%s\n' "$listing" | grep -Eq '(^|/)bin/wot$' || die "Could not find bin/wot inside $archive_path"
  printf '%s\n' "$listing" | grep -Eq '(^|/)bin/wot-git-shim$' || die "Archive is missing bin/wot-git-shim"

  log "[dry-run] Would install bin/wot -> $prefix/bin/wot"
  log "[dry-run] Would install bin/wot-git-shim -> $prefix/bin/wot-git-shim"

  if [ "$install_completions" = "1" ]; then
    if printf '%s\n' "$listing" | grep -Eq '(^|/)completions/wot\.bash$'; then
      log "[dry-run] Would install bash completion -> $prefix/share/bash-completion/completions/wot"
    fi
    if printf '%s\n' "$listing" | grep -Eq '(^|/)completions/_wot$'; then
      log "[dry-run] Would install zsh completion -> $prefix/share/zsh/site-functions/_wot"
    fi
    if printf '%s\n' "$listing" | grep -Eq '(^|/)completions/wot\.fish$'; then
      log "[dry-run] Would install fish completion -> $prefix/share/fish/vendor_completions.d/wot.fish"
    fi
    if printf '%s\n' "$listing" | grep -Eq '(^|/)completions/wot\.ps1$'; then
      log "[dry-run] Would install powershell completion -> $prefix/share/wot/completions/wot.ps1"
    fi
  fi

  if [ "$install_manpages" = "1" ]; then
    man_count=$(printf '%s\n' "$listing" | grep -Ec '(^|/)man/man1/[^/]+\.1$' || true)
    if [ "$man_count" -gt 0 ]; then
      log "[dry-run] Would install $man_count manpage(s) -> $prefix/share/man/man1"
    fi
  fi

  if printf '%s\n' "$listing" | grep -Eq '(^|/)config/workstation\.toml\.example$'; then
    log "[dry-run] Would install config template -> $prefix/share/wot/workstation.toml.example"
  fi
}

main() {
  version="${WOT_VERSION:-}"
  prefix="${WOT_PREFIX:-}"
  repo="${WOT_REPO:-$DEFAULT_REPO}"
  from_archive=""
  install_completions=1
  install_manpages=1
  dry_run=0

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --version)
        [ "$#" -ge 2 ] || die "--version requires an argument"
        version="$2"
        shift 2
        ;;
      --version=*)
        version="${1#--version=}"
        shift
        ;;
      --prefix)
        [ "$#" -ge 2 ] || die "--prefix requires an argument"
        prefix="$2"
        shift 2
        ;;
      --prefix=*)
        prefix="${1#--prefix=}"
        shift
        ;;
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires an argument"
        repo="$2"
        shift 2
        ;;
      --repo=*)
        repo="${1#--repo=}"
        shift
        ;;
      --from-archive)
        [ "$#" -ge 2 ] || die "--from-archive requires an argument"
        from_archive="$2"
        shift 2
        ;;
      --from-archive=*)
        from_archive="${1#--from-archive=}"
        shift
        ;;
      --no-completions)
        install_completions=0
        shift
        ;;
      --no-manpages)
        install_manpages=0
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        die "Unknown option: $1 (run with --help for usage)"
        ;;
    esac
  done

  if [ -z "$prefix" ]; then
    if [ -n "${HOME:-}" ]; then
      prefix="$HOME/.local"
    else
      die "HOME is unset; please pass --prefix <dir> or set WOT_PREFIX"
    fi
  fi

  if [ -n "$from_archive" ]; then
    [ -f "$from_archive" ] || die "Archive not found: $from_archive"
    if [ -f "${from_archive}.sha256" ]; then
      verify_sha256 "$from_archive" "${from_archive}.sha256"
    else
      warn "No ${from_archive}.sha256 found alongside local archive; skipping checksum verification."
    fi
    if [ "$dry_run" = "1" ]; then
      dry_run_from_archive "$from_archive" "$prefix" "$install_completions" "$install_manpages"
      exit 0
    fi
    WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wot-install.XXXXXX")
    extract_dir="$WORK_DIR/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$from_archive" -C "$extract_dir"
    root_dir=$(find_archive_root "$extract_dir") || die "Could not find bin/wot inside $from_archive"
    install_from_root "$root_dir" "$prefix" "$install_completions" "$install_manpages" 0
  else
    target=$(detect_target)
    if [ -z "$version" ]; then
      version=$(resolve_latest_tag "$repo")
    fi
    case "$version" in
      v*)
        tag="$version"
        ver="${version#v}"
        ;;
      *)
        tag="v$version"
        ver="$version"
        ;;
    esac

    archive_name="wot-client-${ver}-${target}.tar.gz"
    base_url="https://github.com/${repo}/releases/download/${tag}"
    archive_url="${base_url}/${archive_name}"
    sha_url="${archive_url}.sha256"

    if [ "$dry_run" = "1" ]; then
      log "[dry-run] Target:      $target"
      log "[dry-run] Release tag: $tag (version $ver)"
      log "[dry-run] Archive URL: $archive_url"
      log "[dry-run] SHA-256 URL: $sha_url"
      log "[dry-run] Prefix:      $prefix"
      log "[dry-run] Binaries:    $prefix/bin/wot, $prefix/bin/wot-git-shim"
      if [ "$install_completions" = "1" ]; then
        log "[dry-run] Completions: enabled ($prefix/share/...)"
      else
        log "[dry-run] Completions: skipped (--no-completions)"
      fi
      if [ "$install_manpages" = "1" ]; then
        log "[dry-run] Manpages:    enabled ($prefix/share/man/man1)"
      else
        log "[dry-run] Manpages:    skipped (--no-manpages)"
      fi
      log "[dry-run] Config:      $prefix/share/wot/workstation.toml.example"
      exit 0
    fi

    WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/wot-install.XXXXXX")
    archive_file="$WORK_DIR/$archive_name"
    sha_file="$WORK_DIR/${archive_name}.sha256"
    log "Downloading $archive_url"
    download_file "$archive_url" "$archive_file" || die "Prebuilt release archive unavailable at $archive_url (HTTP error or unsupported release target). Install from source instead: cargo install --git https://github.com/${repo} wot_cli"
    download_file "$sha_url" "$sha_file" || die "Checksum file unavailable at $sha_url."
    verify_sha256 "$archive_file" "$sha_file"

    extract_dir="$WORK_DIR/extract"
    mkdir -p "$extract_dir"
    tar -xzf "$archive_file" -C "$extract_dir"
    root_dir=$(find_archive_root "$extract_dir") || die "Could not find bin/wot inside $archive_name"
    install_from_root "$root_dir" "$prefix" "$install_completions" "$install_manpages" 0
  fi

  if [ "$dry_run" = "0" ]; then
    case ":${PATH:-}:" in
      *":$prefix/bin:"*) ;;
      *)
        log "Note: add '$prefix/bin' to your PATH (e.g., export PATH=\"$prefix/bin:\$PATH\")."
        ;;
    esac
    log "Run 'wot --help' or 'cd <your-project> && wot open --plain .' to get started."
  fi
}

main "$@"
