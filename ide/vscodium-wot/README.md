# Wot Source Control for VSCodium / VS Code

Native Source Control provider for [Project Wot](https://github.com/p-j-r/wot) (`ide/vscodium-wot`), compatible with VSCodium, VS Code, and Open VSX.

## Highlights

- **Zero `.git` requirement:** Workspace discovery walks upward from the opened folder looking for `.wot-ws` or `.wot` (and activates on `.wot-ws`, `**/.wot-ws`, or `.wot/config.toml`). It never touches or requires `.git`.
- **Source Control view & `@` Description Input Box:** Shows deduplicated `Changed` (including `old_path` rename tooltips and base diffs), `Conflicts` (labeled `your change / base / incoming`, never legacy Git conflict labels), and `Untracked` resource groups, and wires the SCM input box (`Ctrl+Enter` / `Cmd+Enter` -> `wot.describe`) to update `@`'s description via `scm_describe`.
- **Quick-Diff & Base Diff (`wot-base:`):** Provides editor gutter quick-diff decorations and side-by-side `(base ↔ your change)` diffs using `scm_hunk_diff` and base reconstruction.
- **Dirty-Buffer-Safe Hunk & File Revert:** Prompts to save (or safely refuses) when a buffer has unsaved edits before calling `scm_revert_hunk`, preventing disk reverts from silently overwriting dirty editor changes.
- **Inline Line Blame:** Displays active cursor-line attribution (`<by> · <change_prefix> [(main@N)] — <summary>`) via `scm_blame`.
- **`wot_radar` Collision Warnings:** Polls `scm_status` in the background, publishes `Warning`-level diagnostics (`source = "wot_radar"`) on reported `start_line`..`end_line` ranges in the Problems panel, and shows deduplicated warning notifications when peers touch overlapping paths.
- **Status Bar Indicator:** Shows `@ <change_prefix> | main@<N>` when `main_seq > 0` (or `main` when `main_seq` is `0`) along with conflict (`$(alert)`) and radar (`$(broadcast)`) counts (or `$(warning) Wot: daemon offline` when `scm-server` is unreachable).

## Prerequisites

- The `wot` client CLI installed and a running workstation daemon (`wot _daemon` exposing `scm-server`).
- A Wot workspace containing `.wot-ws` or `.wot`.

## Installation

### From a Release `.vsix`

Download `vscodium-wot-<version>.vsix` from the GitHub Releases page and install it:

```sh
codium --install-extension vscodium-wot-<version>.vsix
# or for VS Code:
code --install-extension vscodium-wot-<version>.vsix
```

### Build & Test from Source

Requires Node.js 22+ (no external `npm install` needed; `src/vscode.d.ts` provides self-contained type declarations):

```sh
cd ide/vscodium-wot
npm run compile
npm test
npx @vscode/vsce package --no-dependencies
```

## Commands & Menus

| Command ID | Title | Menu / Trigger |
| :--- | :--- | :--- |
| `wot.refresh` | **Wot: Refresh Status** | SCM title bar, status bar click, Command Palette |
| `wot.describe` | **Wot: Describe Active Change (@)** | SCM input box accept (`Ctrl+Enter` / `Cmd+Enter`), Command Palette |
| `wot.openDiff` | **Wot: Open Diff Against Base** | `scm/resourceState/context` inline action (`changed` group) |
| `wot.openFile` | **Wot: Open Working File** | `scm/resourceState/context` navigation action |
| `wot.revertHunk` | **Wot: Revert Hunk at Cursor** | Editor context menu (`z_wot@1`), Command Palette |
| `wot.revertFile` | **Wot: Revert All Hunks in File** | `scm/resourceState/context` (`changed` group) |
| `wot.toggleBlame` | **Wot: Toggle Inline Line Blame** | Editor context menu (`z_wot@2`), Command Palette |
| `wot.showRadar` | **Wot: Show Radar Collision Warnings** | SCM title bar, Command Palette |

The extension does not bind global keyboard shortcuts by default (`contributes.keybindings` is empty); you can bind any `wot.*` command in your VSCodium/VS Code `keybindings.json`.

## Configuration Settings

| Setting | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `wot.scmSocketPath` | `string` | `""` | Override path to `wot _daemon` `scm-server` socket or Windows named pipe. |
| `wot.cookiePath` | `string` | `""` | Override path to the local `scm-server` authentication `daemon.cookie` file. |
| `wot.inlineBlame` | `boolean` | `true` | Show inline blame annotation on the active cursor line. |
| `wot.pollIntervalMs` | `number` | `2000` | Background `scm_status` and `wot_radar` polling interval in milliseconds (minimum `500` ms). |

## `scm-server` Framing, Socket & Cookie Discovery

The extension speaks 8-byte binary length-prefixed JSON frames (`<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary>>`) exclusively (rejecting Erlang ETF byte `131`), matching `wot_workstation::ipc`:

1. **State directory:**
   - `--plain` workspaces: `<ws_root>/.wot-ws` when `<ws_root>/.wot-ws/workspace.toml` sets `mode = "plain"` (or `dirname(local_store_dir)` when configured) or when `.wot-ws/{scm.sock,daemon.cookie}` is present.
   - `$WOT_LOCAL_STORE_DIR` parent directory, then `$WOT_STATE_DIR`.
   - `dirname([workstation].local_store_dir)` from `workstation.toml` (`$WOT_CONFIG`, `~/.config/wot/workstation.toml`, or `%APPDATA%\wot\workstation.toml` on Windows).
   - Platform defaults: `%LOCALAPPDATA%\wot` (fallback `~/AppData/Local/wot`) on Windows; `~/.local/state/wot` on Linux / macOS.
2. **Socket / pipe path:**
   1. `wot.scmSocketPath` setting (if non-empty).
   2. Windows: `\\.\pipe\wot-scm-<user>` for the default `%LOCALAPPDATA%\wot` state directory, or `\\.\pipe\wot-scm-<user>-<12-hex-blake3>` for non-default / `--plain` state directories (`<user>` from `$WOT_USER_ID` or `workstation.toml` `[user].user_id`, defaulting to `"user"`).
   3. Linux / macOS: `<state_dir>/scm.sock` when `<= 96` UTF-8 bytes, falling back to `$XDG_RUNTIME_DIR/wot/scm-<16-hex-blake3>.sock`, `<tmpdir>/wot-<uid>/scm-<16-hex-blake3>.sock`, or `/tmp/wot-<uid>/scm-<16-hex-blake3>.sock` when `> 96` bytes (or `WOT_FORCE_RUNTIME_SOCK=1`).
3. **Authentication cookie** (sent as `token` in each RPC request):
   1. `wot.cookiePath` setting (if non-empty).
   2. `<state_dir>/daemon.cookie`.
