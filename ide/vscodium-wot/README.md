# Wot Source Control for VSCodium / VS Code

Native Source Control provider for [Project Wot](https://github.com/p-j-r/wot) (`ide/vscodium-wot`), compatible with VSCodium, VS Code, and Open VSX.

## Highlights

- **Zero `.git` requirement:** Workspace discovery walks upward from the opened folder looking for `.wot-ws` or `.wot` (and activates on `.wot-ws`, `**/.wot-ws`, or `.wot/config.toml`). It never touches or requires `.git`.
- **Source Control view:** Shows `Changed`, `Conflicts` (labeled `your change / base / incoming`, never legacy Git conflict labels), and `Untracked` resource groups.
- **Quick-Diff & Base Diff (`wot-base:`):** Provides editor gutter quick-diff decorations and side-by-side `(base ↔ your change)` diffs using `scm_hunk_diff` and base reconstruction.
- **Hunk & File Revert:** Revert individual hunks at the cursor or all hunks in a modified file via `scm_revert_hunk`.
- **Inline Line Blame:** Displays active cursor-line attribution (`<by> · <main@N|change_prefix|rev> — <summary>`) via `scm_blame`.
- **`wot_radar` Collision Warnings:** Polls `scm_status` in the background, publishes `Warning`-level diagnostics (`source = "wot_radar"`) in the Problems panel, and shows deduplicated warning notifications when peers touch overlapping paths.
- **Status Bar Indicator:** Shows `@ <change_prefix> | main@<N>` (or `main` before `main_seq` is available) along with conflict (`$(alert)`) and radar (`$(broadcast)`) counts (or `$(warning) Wot: daemon offline` when `scm-server` is unreachable).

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

### Build `.vsix` from Source

Requires Node.js 22+ (no external `npm install` needed; `src/vscode.d.ts` provides self-contained type declarations):

```sh
cd ide/vscodium-wot
npx -p typescript@5 tsc -p tsconfig.json
npx @vscode/vsce package --no-dependencies
```

## Commands & Menus

| Command ID | Title | Menu / Trigger |
| :--- | :--- | :--- |
| `wot.refresh` | **Wot: Refresh Status** | SCM title bar, status bar click, Command Palette |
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
| `wot.cookiePath` | `string` | `""` | Override path to the local `scm-server` authentication cookie token file. |
| `wot.protocol` | `"auto" \| "frame" \| "jsonl"` | `"auto"` | Wire framing mode: 8-byte length-prefixed binary frames, newline-delimited JSON, or `auto` (tries binary frames first, falling back to `jsonl` on closed/invalid-frame/EPIPE errors; rejects Erlang ETF byte `131`). |
| `wot.inlineBlame` | `boolean` | `true` | Show inline blame annotation on the active cursor line. |
| `wot.pollIntervalMs` | `number` | `2000` | Background `scm_status` and `wot_radar` polling interval in milliseconds (minimum `500` ms). |

## `scm-server` Socket & Cookie Discovery

The extension resolves the state directory, socket endpoint, and auth cookie in order:

1. **State directory:**
   - `$WOT_STATE_DIR`
   - Windows: `%LOCALAPPDATA%\wot` (fallback `~/AppData/Local/wot`)
   - Linux / macOS: `$XDG_STATE_HOME/wot` (fallback `~/.local/state/wot`)
2. **Socket / pipe path:**
   1. `wot.scmSocketPath` setting
   2. `$WOT_SCM_SOCK` environment variable
   3. Windows: `\\.\pipe\wot-scm-<user>` (connected directly without probing the pipe path)
   4. Linux / macOS: `<state_dir>/scm.sock` (default `~/.local/state/wot/scm.sock`)
3. **Authentication cookie token** (sent as `token` in each RPC request):
   1. `wot.cookiePath` setting
   2. `$WOT_SCM_COOKIE` environment variable
   3. First non-empty file among `<state_dir>/daemon.cookie`, `<state_dir>/scm.cookie`, `<state_dir>/cookie`, and `<state_dir>/token`
