# Wot Source Control for Neovim

Native Lua Source Control plugin for [Project Wot](https://github.com/p-j-r/wot) (`ide/neovim-wot/lua/wot/init.lua`), connecting asynchronously to `wot _daemon`'s `scm-server` over `vim.uv.new_pipe(false)` (or `vim.loop`) using 8-byte binary length-prefixed JSON frames.

## Highlights

- **Zero `.git` requirement:** Workspace root discovery (`require("wot").find_workspace_root`) walks upward looking for `.wot-ws` or `.wot` and never relies on `.git`.
- **Gutter Hunk Signs:** Renders signcolumn extmarks (`+` add, `~` change, `-` delete) from `scm_hunk_diff` on `BufEnter`, `BufWritePost`, `FocusGained`, and `:WotRefresh`.
- **Dirty-Buffer-Safe Hunk Revert:** Prompts to save (or safely refuses) when `vim.bo[buf].modified` is set before calling `scm_revert_hunk`, preventing disk reverts from silently clobbering unsaved buffer edits.
- **Inline Line Blame:** Shows `eol` virtual text attribution (`<by> · <change_prefix> [(main@N)] — <summary>`) via `scm_blame` on `CursorMoved` and `CursorHold`, cached per buffer `changedtick`.
- **Interactive Status Split (`wot://status`):** Opens a `botright 14split` (`filetype = "wotstatus"`) showing `@ <change> | main@<N> — <desc>` (or `main` when `main_seq == 0`), deduplicated Conflicts (`[!]`, labeled `[your change / base / incoming]`), Changed (`[A]`/`[M]`/`[D]`/`[R]` with `<- old_path`/`[X]`), Untracked (`[?]`), and Radar Collisions (`[~]`).
- **`wot_radar` Collision Warnings:** Polls `scm_status` on a `uv.new_timer()` interval and notifies once per `path::principal::change_id` via `vim.notify(..., vim.log.levels.WARN, { title = "Wot Radar" })`.
- **Statusline Component:** `require("wot").statusline()` returns `"@ <change> | main@<N>"` when `main_seq > 0` (or `"@ <change> | main"` when `main_seq == 0`, or `""` before the first status response) for native `statusline` or `lualine`.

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
  cookie_path = nil,      -- Override scm-server authentication daemon.cookie file path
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
| `:WotDescribe [msg]` | Update `@`'s change description via `scm_describe` |
| `:WotRevertHunk` | Revert the modified diff hunk under the cursor (saves/guards modified buffers) |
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

## `scm-server` Framing, Socket & Cookie Discovery

The plugin speaks 8-byte binary length-prefixed JSON frames (`<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary>>`) exclusively (rejecting Erlang ETF byte `131`), matching `wot_workstation::ipc`:

1. **State directory (`M.resolve_state_dir(ws_root)`):**
   - `--plain` workspaces: `<ws_root>/.wot-ws` when `<ws_root>/.wot-ws/workspace.toml` sets `mode = "plain"` (or `dirname(local_store_dir)` when configured) or when `.wot-ws/{scm.sock,daemon.cookie}` is present.
   - `$WOT_LOCAL_STORE_DIR` parent directory, then `$WOT_STATE_DIR`.
   - `dirname([workstation].local_store_dir)` from `workstation.toml` (`$WOT_CONFIG`, `~/.config/wot/workstation.toml`, or `%APPDATA%\wot\workstation.toml` on Windows).
   - Platform defaults: `%LOCALAPPDATA%\wot` (fallback `~/AppData/Local/wot`) on Windows; `~/.local/state/wot` on Linux / macOS.
2. **Socket / pipe path (`M.resolve_socket_path(ws_root)`):**
   1. `opts.socket_path` (if non-empty).
   2. Windows: `\\.\pipe\wot-scm-<user>` for the default `%LOCALAPPDATA%\wot` state directory, or `\\.\pipe\wot-scm-<user>-<12-hex-blake3>` for non-default / `--plain` state directories (`<user>` from `$WOT_USER_ID` or `workstation.toml` `[user].user_id`, defaulting to `"user"`).
   3. Linux / macOS: `<state_dir>/scm.sock` when `<= 96` UTF-8 bytes, falling back to `$XDG_RUNTIME_DIR/wot/scm-<16-hex-blake3>.sock`, `<tmpdir>/wot-<uid>/scm-<16-hex-blake3>.sock`, or `/tmp/wot-<uid>/scm-<16-hex-blake3>.sock` when `> 96` bytes (or `WOT_FORCE_RUNTIME_SOCK=1`).
3. **Authentication cookie (`M.read_cookie(ws_root)`):**
   1. `opts.cookie_path` (if non-empty).
   2. `<state_dir>/daemon.cookie`.
