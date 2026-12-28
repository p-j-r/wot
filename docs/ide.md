# Editor & Shell Integration

Pair the `wot` CLI with your shell prompt, tab completions, and native editor plugins so you can see `@`, diffs, inline blame, and live teammate collision warnings while you code.

---

## Shell Prompt Integration (`wot prompt`)

`wot prompt` reads a precomputed binary status file (`prompts/<ws_id>.bin`) in `<= 5 ms` without opening `FjallPackStore` or touching `wot _daemon`. Outside any Wot workspace it prints nothing and exits `0`.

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

Example prompt segment: `wot:my-repo:kmqw@main#12 [*2 !1 ↑1]` (`*` dirty files, `!` conflicts, `↑` unsynced changes).

Run `wot watch` in a background terminal tab (or `wot watch --once`) to refresh workspace snapshots and your prompt status automatically as files change.

---

## Tab Completions & Manpages

`install.sh` and `install.ps1` install completions automatically. To regenerate or install manually:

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

## VSCodium / VS Code

The native Source Control extension (`ide/vscodium-wot`) works without `.git` by discovering `.wot-ws` or `.wot` folders and talking to `wot _daemon`'s `scm-server`:

- **Source Control sidebar:** `Changed`, `Conflicts` (`your change / base / incoming`), and `Untracked` groups.
- **Editor gutter quick-diff & hunk revert:** See live `+` / `~` / `-` markers against your base revision, open side-by-side `(base ↔ your change)` diffs, and revert individual hunks at your cursor.
- **Inline cursor-line blame:** Shows author, revision (`main@N` or short `k..z` ID), and summary on the current line.
- **Live `wot_radar` diagnostics:** Highlights overlapping active edits from teammates or AI agents directly in the Problems panel and notifications.

### Install from Release `.vsix`

Download `vscodium-wot-<version>.vsix` from [GitHub Releases](https://github.com/p-j-r/wot/releases) and run:

```sh
codium --install-extension vscodium-wot-<version>.vsix
# or for VS Code:
code --install-extension vscodium-wot-<version>.vsix
```

Full extension commands, configuration settings (`wot.inlineBlame`, `wot.pollIntervalMs`, socket discovery), and build-from-source steps are documented in [`ide/vscodium-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/vscodium-wot/README.md).

---

## Neovim

The native Lua plugin (`ide/neovim-wot`) connects asynchronously over `vim.uv` / `vim.loop` to `wot _daemon`:

- **Signcolumn gutter hunks** (`+`, `~`, `-`) and **inline `eol` virtual-text blame**
- **Interactive `wot://status` split (`:WotStatus` / `<leader>ws`)**
- **Cursor hunk revert (`:WotRevertHunk` / `<leader>wr`)**
- **Statusline component (`require("wot").statusline()`)** and **`wot_radar` notifications**

### Install (`lazy.nvim`)

```lua
{
  dir = "/path/to/wot/ide/neovim-wot",
  name = "wot.nvim",
  config = function()
    require("wot").setup()
  end,
}
```

Or add it directly in `init.lua`:

```lua
vim.opt.rtp:prepend("/path/to/wot/ide/neovim-wot")
require("wot").setup()
```

Full Neovim options, highlight groups, keymaps, and socket/Windows named-pipe discovery rules live in [`ide/neovim-wot/README.md`](https://github.com/p-j-r/wot/blob/main/ide/neovim-wot/README.md).
