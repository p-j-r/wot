# Editor & Shell Integration

Pair the `wot` CLI with a sub-5 ms shell prompt, tab completions, and native VSCodium/VS Code or Neovim plugins so `@`, gutter diffs, inline blame, and `wot_radar` teammate collision warnings stay visible while you code.

---

## Shell Prompt Integration

`wot prompt` reads a precomputed binary status file (`prompts/<ws_id>.bin`) in `<= 5 ms` without opening `FjallPackStore` or contacting `wot _daemon`. Outside a Wot workspace it prints nothing and exits `0`:

```bash
# Zsh (~/.zshrc)
setopt PROMPT_SUBST
PROMPT='$(wot prompt) %~ %# '

# Bash (~/.bashrc)
PS1='$(wot prompt) \w \$ '

# Fish (~/.config/fish/config.fish)
function fish_right_prompt
    wot prompt
end
```

Example segment: `wot:my-repo:kmqw@main#12 [*2 !1 ↑1]` (`*` dirty files, `!` conflicts, `↑` unsynced changes, or `offline`). Run `wot watch` in a background terminal (or `wot watch --once`) to refresh snapshots and `prompts/<ws_id>.bin` automatically as files change.

---

## Tab Completions & Manpages

`install.sh` installs `bash`, `zsh`, and `fish` completions plus manpages under `<prefix>/share/...`; `install.ps1` installs PowerShell completions to `<Prefix>\completions\wot.ps1` (and manpages to `<Prefix>\share\man\man1` when bundled in the archive). To generate or refresh them manually:

```bash
wot completions zsh  > "${ZDOTDIR:-$HOME}/.zfunc/_wot"
wot completions bash > ~/.local/share/bash-completion/completions/wot
wot completions fish > ~/.config/fish/completions/wot.fish

wot manpages --out ~/.local/share/man/man1
```

```powershell
# PowerShell ($PROFILE):
wot completions powershell | Out-File -Encoding utf8 "$env:LOCALAPPDATA\wot\completions\wot.ps1"
. "$env:LOCALAPPDATA\wot\completions\wot.ps1"
```

---

## Editor Feature Matrix

Both official plugins operate with **zero `.git` directory**, discovering `.wot-ws` (including standalone `--plain` workspaces) or `.wot` upward from opened files and speaking to `wot _daemon`'s `scm-server`:

| Capability | VSCodium / VS Code (`ide/vscodium-wot`) | Neovim (`ide/neovim-wot`) |
| :--- | :--- | :--- |
| **Status & resource groups** | SCM sidebar with deduplicated `Changed` (`old_path` rename tooltips), `Conflicts` (`your change / base / incoming`), and `Untracked` groups (`wot.refresh`) | Interactive `wot://status` split (`:WotStatus` / `<leader>ws`) showing `Conflicts`, `Changed` (`<- old_path`), `Untracked`, and `Radar` (`:WotRefresh`) |
| **Describe active change (`@`)** | SCM input box (`Ctrl+Enter` / `Cmd+Enter` → `wot.describe`) via `scm_describe` | `:WotDescribe [msg]` via `scm_describe` |
| **Editor gutter & base diffs** | Native QuickDiff gutter decorations + side-by-side `(base ↔ your change)` `wot-base:` diff (`wot.openDiff`) | Signcolumn extmark signs (`+` add, `~` change, `-` delete) |
| **Hunk / file revert & dirty-buffer guard** | `wot.revertHunk` (cursor) and `wot.revertFile` (whole file); prompts to save or refuses if the editor buffer is dirty | `:WotRevertHunk` (`<leader>wr`); prompts to save or refuses when `vim.bo[buf].modified` is set |
| **Inline cursor-line blame** | Active-line decoration (`<by> · <change_prefix> [(main@N)] — <summary>`); toggle with `wot.toggleBlame` | Active-line `eol` virtual text (`<by> · <change_prefix> [(main@N)] — <summary>`); toggle with `:WotToggleBlame` (`<leader>wb`) |
| **`wot_radar` collision warnings** | `Warning` diagnostics on `start_line`..`end_line` ranges in the Problems panel + notifications (`wot.showRadar`) | Deduplicated `vim.notify` warnings + `Radar` section in `wot://status` |
| **Status bar / statusline** | `@ <change> \| main@<N>` (or `main` when `main_seq == 0`), conflict/radar badges, or `Wot: daemon offline` | `require("wot").statusline()` (`@ <change> \| main@<N>`, or `@ <change> \| main` when `main_seq == 0`) |

---

## VSCodium / VS Code

Download `vscodium-wot-<version>.vsix` from [GitHub Releases](https://github.com/p-j-r/wot/releases) and install:

```sh
codium --install-extension vscodium-wot-<version>.vsix
# or for VS Code:
code --install-extension vscodium-wot-<version>.vsix
```

Key settings: `wot.inlineBlame` (`true`), `wot.pollIntervalMs` (`2000`, min `500`), `wot.scmSocketPath` (`""`), and `wot.cookiePath` (`""`). Full command IDs, menus, and build-from-source steps are in [`ide/vscodium-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/vscodium-wot/README.md).

---

## Neovim

Add `ide/neovim-wot` with `lazy.nvim` (or `vim.opt.rtp:prepend("/path/to/wot/ide/neovim-wot")`):

```lua
{
  dir = "/path/to/wot/ide/neovim-wot",
  name = "wot.nvim",
  config = function()
    require("wot").setup()
  end,
}
```

Commands & default normal-mode mappings (`mappings.enabled = true`):
- `:WotStatus` (`<leader>ws`) — open or focus `wot://status` (`<CR>` opens file, `r` refreshes, `q` closes)
- `:WotDescribe [msg]` — update `@`'s change description
- `:WotRevertHunk` (`<leader>wr`) — revert the diff hunk under the cursor (dirty-buffer guarded)
- `:WotToggleBlame` (`<leader>wb`) — toggle inline blame virtual text
- `:WotRefresh` — refresh gutter signs, blame, and `wot_radar` status

Full `setup(opts)` options and highlight groups (`WotSignAdd`, `WotSignChange`, `WotSignDelete`, `WotBlameVirtText`) are documented in [`ide/neovim-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/neovim-wot/README.md).

---

## `scm-server` Binary Framing, `--plain` Discovery & Socket Resolution

Both editor plugins match `wot_workstation::ipc` identically:

- **Wire framing:** Exclusively 8-byte binary length-prefixed JSON frames (`<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary>>`, rejecting Erlang ETF byte `131`). There is no newline-delimited JSON fallback.
- **State directory resolution:**
  1. **`--plain` workspaces:** `<ws_root>/.wot-ws` when `<ws_root>/.wot-ws/workspace.toml` sets `mode = "plain"` (or `dirname(local_store_dir)` when configured in `workspace.toml`) or when `.wot-ws/{scm.sock,daemon.cookie}` is present.
  2. Parent directory of `$WOT_LOCAL_STORE_DIR`, then `$WOT_STATE_DIR`.
  3. `dirname([workstation].local_store_dir)` from `workstation.toml` (`$WOT_CONFIG`, `~/.config/wot/workstation.toml`, or `%APPDATA%\wot\workstation.toml` on Windows).
  4. Platform defaults: `~/.local/state/wot` on Linux / macOS; `%LOCALAPPDATA%\wot` (fallback `~/AppData/Local/wot`) on Windows.
- **Socket / Windows named-pipe path:**
  1. Explicit editor override (`wot.scmSocketPath` in VSCodium / `socket_path` in Neovim) when non-empty.
  2. **Linux / macOS:** `<state_dir>/scm.sock` when `<= 96` UTF-8 bytes; when `> 96` bytes (or `WOT_FORCE_RUNTIME_SOCK=1`), falls back to `$XDG_RUNTIME_DIR/wot/scm-<16-hex-blake3>.sock`, `<tmpdir>/wot-<uid>/scm-<16-hex-blake3>.sock`, or `/tmp/wot-<uid>/scm-<16-hex-blake3>.sock`.
  3. **Windows:** `\\.\pipe\wot-scm-<user>` for the default `%LOCALAPPDATA%\wot` state directory, or `\\.\pipe\wot-scm-<user>-<12-hex-blake3>` for non-default and `--plain` state directories (`<user>` resolves from `$WOT_USER_ID` or `workstation.toml` `[user].user_id`, defaulting to `"user"`).
- **Authentication secret:** Explicit override (`wot.cookiePath` / `cookie_path`), otherwise `<state_dir>/daemon.cookie` (`0600`).
