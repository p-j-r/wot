# Wot Source Control for Neovim

Native Lua Source Control plugin for [Project Wot](https://github.com/p-j-r/wot) (`ide/neovim-wot/lua/wot/init.lua`), connecting asynchronously to `wot _daemon`'s `scm-server` over `vim.uv.new_pipe(false)` (or `vim.loop`).

## Highlights

- **Zero `.git` requirement:** Workspace root discovery (`require("wot").find_workspace_root`) walks upward looking for `.wot-ws` or `.wot` and never relies on `.git`.
- **Gutter Hunk Signs:** Renders signcolumn extmarks (`+` add, `~` change, `-` delete) from `scm_hunk_diff` on `BufEnter`, `BufWritePost`, `FocusGained`, and `:WotRefresh`.
- **Hunk Revert:** Reverts the diff hunk at the current cursor line via `scm_revert_hunk` and reloads the buffer cleanly.
- **Inline Line Blame:** Shows `eol` virtual text attribution (`<by> · <main@N|change_prefix|rev> — <summary>`) via `scm_blame` on `CursorMoved` and `CursorHold`, cached per buffer `changedtick`.
- **Interactive Status Split (`wot://status`):** Opens a `botright 14split` (`filetype = "wotstatus"`) showing `@ <change> | main@<N> — <desc>`, Conflicts (`[!]`, labeled `[your change / base / incoming]`), Changed (`[A]`/`[M]`/`[D]`/`[R]`/`[X]`), Untracked (`[?]`), and Radar Collisions (`[~]`).
- **`wot_radar` Collision Warnings:** Polls `scm_status` on a `uv.new_timer()` interval and notifies once per `path::principal::change_id` via `vim.notify(..., vim.log.levels.WARN, { title = "Wot Radar" })`.
- **Statusline Component:** `require("wot").statusline()` returns `"@ <change> | main@<N>"` (or `""` before the first status response) for native `statusline` or `lualine`.

## Prerequisites

- Neovim with `vim.uv` (or `vim.loop`) and `vim.json` (Lua 5.1 / LuaJIT compatible).
- The `wot` client CLI installed and `wot _daemon` running to serve `scm-server`.

## Installation

Add `ide/neovim-wot` to Neovim's `runtimepath` and call `require("wot").setup()`:

```lua
-- lazy.nvim (from a local checkout or subdirectory)
{
  dir = "/path/to/wot/ide/neovim-wot",
  name = "wot.nvim",
  config = function()
    require("wot").setup()
  end,
}
```

Or add the plugin directory directly in `init.lua`:

```lua
vim.opt.rtp:prepend("/path/to/wot/ide/neovim-wot")
require("wot").setup()
```

## Configuration (`require("wot").setup(opts)`)

Default options:

```lua
require("wot").setup({
  socket_path = nil,      -- Override scm-server Unix socket or Windows pipe path
  cookie_path = nil,      -- Override scm-server authentication cookie token file path
  protocol = "auto",      -- "auto" | "frame" | "jsonl"
  inline_blame = true,    -- Show active-line blame virtual text
  radar_notify = true,    -- Notify via vim.notify on new wot_radar collisions
  poll_interval_ms = 3000,-- Background scm_status poll timer in ms (<= 0 disables timer)
  sign_priority = 20,     -- Extmark priority for gutter hunk signs
  signs = {
    add = { text = "+", hl = "WotSignAdd" },
    change = { text = "~", hl = "WotSignChange" },
    delete = { text = "-", hl = "WotSignDelete" },
  },
  mappings = {
    enabled = true,
    revert_hunk = "<leader>wr",
    status = "<leader>ws",
    toggle_blame = "<leader>wb",
  },
})
```

### Highlight Groups

Default highlight links are registered with `default = true` (and refreshed on `ColorScheme`):

- `WotSignAdd` -> `DiffAdd`
- `WotSignChange` -> `DiffChange`
- `WotSignDelete` -> `DiffDelete`
- `WotBlameVirtText` -> `Comment`

## Commands & Keybindings

### User Commands

| Command | Action |
| :--- | :--- |
| `:WotStatus` | Open (or focus) the `wot://status` split buffer and refresh status |
| `:WotRevertHunk` | Revert the modified diff hunk under the cursor |
| `:WotToggleBlame` | Toggle inline blame virtual text on/off |
| `:WotRefresh` | Refresh gutter hunks, inline blame, and `wot_radar` status |

### Default Keybindings

Global normal-mode mappings (created when `mappings.enabled = true`; set any mapping to `""` to skip it):

| Keymap | Action |
| :--- | :--- |
| `<leader>wr` | Revert hunk under cursor (`M.revert_hunk()`) |
| `<leader>ws` | Open `wot://status` buffer (`M.open_status()`) |
| `<leader>wb` | Toggle inline blame virtual text (`M.toggle_blame()`) |

Buffer-local mappings inside `wot://status` (`filetype = "wotstatus"`):

| Keymap | Action |
| :--- | :--- |
| `<CR>` | Open the file on the current status line |
| `r` | Refresh workspace status |
| `q` | Close the `wot://status` split window |

## `scm-server` Socket & Cookie Discovery

The plugin uses `eh` §2.2 length-prefixed binary framing or newline-delimited JSON (`protocol = "auto"` tries binary frames first, falls back to `jsonl` if the pipe closes, and rejects Erlang ETF byte `131`). Endpoint discovery order:

1. **State directory (`M.resolve_state_dir()`):**
   - `$WOT_STATE_DIR`
   - Windows: `%LOCALAPPDATA%\wot` (fallback `~/AppData/Local/wot`)
   - Linux / macOS: `$XDG_STATE_HOME/wot` (fallback `~/.local/state/wot`)
2. **Socket / pipe path (`M.resolve_socket_path()`):**
   1. `opts.socket_path`
   2. `$WOT_SCM_SOCK`
   3. Windows: `\\.\pipe\wot-scm-<user>` if it exists, otherwise `\\.\pipe\wot-<user>-scm`
   4. Linux / macOS: `<state_dir>/scm.sock` (default `~/.local/state/wot/scm.sock`)
3. **Authentication cookie token (`M.read_cookie()`):**
   1. `opts.cookie_path`
   2. `$WOT_SCM_COOKIE`
   3. First non-empty file among `<state_dir>/daemon.cookie`, `<state_dir>/scm.cookie`, `<state_dir>/cookie`, and `<state_dir>/token`
