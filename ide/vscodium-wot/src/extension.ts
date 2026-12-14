// VSCodium / VS Code native Source Control extension for Project Wot (`ide/vscodium-wot`).
//
// Connects to `wot _daemon`'s local `scm-server` (`~/.local/state/wot/scm.sock` on Linux/macOS
// or `\\.\pipe\wot-scm-<user>` on Windows) authenticated by local cookie token, with zero `.git`
// dependency and full Open VSX compatibility.

import type {
  Diagnostic,
  DiagnosticCollection,
  Disposable,
  EventEmitter,
  ExtensionContext,
  SourceControl,
  SourceControlResourceGroup,
  SourceControlResourceState,
  StatusBarItem,
  TextEditor,
  TextEditorDecorationType,
  Uri,
  VscodeModule,
} from "vscode";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

export const WIRE_PROTOCOL_VERSION = 1;
export const MAX_CONTROL_FRAME_BYTES = 4 * 1024 * 1024;
export const ERLANG_ETF_MAGIC = 131;
export const WOT_BASE_SCHEME = "wot-base";

export type ProtocolMode = "auto" | "frame" | "jsonl";

export interface ScmChangedItem {
  path: string;
  op: "add" | "mod" | "del" | "mode" | "rename" | string;
  old_path?: string;
}

export interface ScmConflictItem {
  path: string;
  sides?: string[];
}

export interface ScmRadarWarning {
  path?: string;
  paths?: string[];
  principal?: string;
  owner?: string;
  by?: string;
  user?: string;
  prefix?: string;
  change_prefix?: string;
  change_id?: string;
  message?: string;
  start_line?: number;
  end_line?: number;
  line?: number;
}

export interface ScmStatusData {
  change_id?: string;
  change_prefix?: string;
  main_seq?: number;
  description?: string;
  changed?: Array<ScmChangedItem | string>;
  conflicts?: Array<ScmConflictItem | string>;
  untracked?: Array<{ path: string } | string>;
  radar?: ScmRadarWarning[];
  radar_warnings?: ScmRadarWarning[];
}

export interface ScmDiffHunkLine {
  tag: string;
  text: string;
}

export interface ScmDiffHunk {
  hunk_idx?: number;
  old_start: number;
  old_lines?: number;
  old_count?: number;
  new_start: number;
  new_lines?: number;
  new_count?: number;
  kind?: "add" | "mod" | "change" | "del" | "delete" | string;
  removed_lines?: string[];
  added_lines?: string[];
  lines?: Array<ScmDiffHunkLine | string>;
  header?: string;
}

export interface ScmHunkDiffData {
  base_content?: string;
  original_content?: string;
  hunks?: ScmDiffHunk[];
}

export interface ScmBlameLine {
  line_no?: number;
  line?: number;
  main_seq?: number;
  rev?: string;
  change_prefix?: string;
  by: string;
  ts?: number;
  summary?: string;
  desc?: string;
}

export interface ScmBlameData {
  lines?: ScmBlameLine[];
}

export interface WireErrorPayload {
  code: string;
  msg: string;
}

export interface WireReplyEnvelope<T = unknown> {
  v: number;
  req_id: string;
  ok: boolean;
  data?: T;
  err?: WireErrorPayload;
}

export interface ScmEndpointConfig {
  socketPath: string;
  cookie?: string;
  protocol: ProtocolMode;
  timeoutMs?: number;
}

// ── Endpoint, Workspace Root & Cookie Discovery (Zero `.git` Dependency) ─────

export function resolveStateDir(): string {
  const explicit = process.env["WOT_STATE_DIR"];
  if (explicit && explicit.trim().length > 0) {
    return explicit.trim();
  }
  if (process.platform === "win32") {
    const localAppData =
      process.env["LOCALAPPDATA"] ?? path.join(os.homedir(), "AppData", "Local");
    return path.join(localAppData, "wot");
  }
  const xdgState = process.env["XDG_STATE_HOME"];
  if (xdgState && xdgState.trim().length > 0) {
    return path.join(xdgState.trim(), "wot");
  }
  return path.join(os.homedir(), ".local", "state", "wot");
}

function sanitizePipeUser(raw: string): string {
  const sanitized = raw.replace(/[^A-Za-z0-9_-]/g, "_");
  return sanitized.length > 0 ? sanitized : "user";
}

export function resolveDefaultScmSocketPath(): string {
  const envSock = process.env["WOT_SCM_SOCK"];
  if (envSock && envSock.trim().length > 0) {
    return envSock.trim();
  }
  if (process.platform === "win32") {
    const rawUser =
      process.env["USERNAME"] ??
      process.env["USER"] ??
      safeUsername();
    return `\\\\.\\pipe\\wot-scm-${sanitizePipeUser(rawUser)}`;
  }
  return path.join(resolveStateDir(), "scm.sock");
}

function safeUsername(): string {
  try {
    return os.userInfo().username || "user";
  } catch {
    return "user";
  }
}

export function readScmCookie(overrideCookiePath?: string): string | undefined {
  const candidates: string[] = [];
  if (overrideCookiePath && overrideCookiePath.trim().length > 0) {
    candidates.push(overrideCookiePath.trim());
  }
  const envCookie = process.env["WOT_SCM_COOKIE"];
  if (envCookie && envCookie.trim().length > 0) {
    candidates.push(envCookie.trim());
  }
  const stateDir = resolveStateDir();
  for (const name of ["daemon.cookie", "scm.cookie", "cookie", "token"]) {
    candidates.push(path.join(stateDir, name));
  }
  for (const candidate of candidates) {
    try {
      if (fs.existsSync(candidate)) {
        const raw = fs.readFileSync(candidate, "utf8").trim();
        if (raw.length > 0) {
          return raw;
        }
      }
    } catch {
      // Ignore unreadable candidate and continue checking fallbacks.
    }
  }
  return undefined;
}

export function resolveDefaultScmEndpoint(
  socketOverride?: string,
  cookieOverride?: string,
  protocol: ProtocolMode = "auto"
): ScmEndpointConfig {
  const socketPath =
    socketOverride && socketOverride.trim().length > 0
      ? socketOverride.trim()
      : resolveDefaultScmSocketPath();
  const cookie = readScmCookie(cookieOverride);
  return {
    socketPath,
    cookie,
    protocol,
    timeoutMs: 4000,
  };
}

export function findWotWorkspaceRoot(startPath: string): string {
  let cur = path.resolve(startPath);
  while (true) {
    if (
      fs.existsSync(path.join(cur, ".wot-ws")) ||
      fs.existsSync(path.join(cur, ".wot"))
    ) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      return path.resolve(startPath);
    }
    cur = parent;
  }
}

function isWindowsPathStyle(p: string): boolean {
  return (
    process.platform === "win32" ||
    /^[A-Za-z]:[\\/]/.test(p) ||
    p.startsWith("\\\\")
  );
}

export function toWorkspaceRelativePosix(wsRoot: string, filePath: string): string | undefined {
  const winMode = isWindowsPathStyle(wsRoot) || isWindowsPathStyle(filePath);
  const pMod = winMode ? path.win32 : path;
  const rel = pMod.relative(wsRoot, filePath);
  if (
    !rel ||
    rel === "." ||
    rel === ".." ||
    rel.startsWith("../") ||
    rel.startsWith("..\\") ||
    pMod.isAbsolute(rel)
  ) {
    return undefined;
  }
  const resolvedFromRoot = pMod.resolve(wsRoot, rel);
  const resolvedTarget = pMod.resolve(filePath);
  const samePath = winMode
    ? resolvedFromRoot.toLowerCase() === resolvedTarget.toLowerCase()
    : resolvedFromRoot === resolvedTarget;
  if (!samePath) {
    return undefined;
  }
  return rel.split(winMode ? "\\" : pMod.sep).join("/");
}

// ── Binary Framing + JSON-Line Wire Codec ────────────────────────────────────

export function encodeScmFrame(
  headerObj: Record<string, unknown>,
  mode: "frame" | "jsonl" = "frame"
): Buffer {
  const jsonText = JSON.stringify(headerObj);
  if (mode === "jsonl") {
    return Buffer.from(`${jsonText}\n`, "utf8");
  }
  const jsonBytes = Buffer.from(jsonText, "utf8");
  const frameLen = 4 + jsonBytes.length;
  if (frameLen > MAX_CONTROL_FRAME_BYTES) {
    throw new Error(
      `control frame length ${frameLen} exceeds maximum ${MAX_CONTROL_FRAME_BYTES}`
    );
  }
  const out = Buffer.alloc(4 + frameLen);
  out.writeUInt32BE(frameLen, 0);
  out.writeUInt32BE(jsonBytes.length, 4);
  for (let i = 0; i < jsonBytes.length; i += 1) {
    out[8 + i] = jsonBytes[i]!;
  }
  return out;
}

export interface DecodedWireMessage {
  reply: WireReplyEnvelope;
  rawPayload: Buffer;
  consumedBytes: number;
}

export function tryDecodeScmMessage(buf: Buffer): DecodedWireMessage | undefined {
  if (buf.length === 0) {
    return undefined;
  }
  const first = buf[0]!;
  if (first === ERLANG_ETF_MAGIC) {
    throw new Error("rejected Erlang External Term Format (byte 131)");
  }

  // Auto-detect newline-delimited JSON replies (`{...}\n`).
  if (first === 0x7b || first === 0x20 || first === 0x09 || first === 0x0a || first === 0x0d) {
    const nlIdx = findNewline(buf);
    if (nlIdx < 0) {
      if (buf.length > MAX_CONTROL_FRAME_BYTES) {
        throw new Error("JSON-line response exceeded maximum control frame size");
      }
      return undefined;
    }
    const lineText = buf.subarray(0, nlIdx).toString("utf8").trim();
    if (lineText.length === 0) {
      return {
        reply: { v: 1, req_id: "", ok: true },
        rawPayload: Buffer.alloc(0),
        consumedBytes: nlIdx + 1,
      };
    }
    const reply = JSON.parse(lineText) as WireReplyEnvelope;
    return {
      reply,
      rawPayload: Buffer.alloc(0),
      consumedBytes: nlIdx + 1,
    };
  }

  // Binary frame: `<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary, RawPayload/binary>>`.
  if (buf.length < 4) {
    return undefined;
  }
  const frameLen = buf.readUInt32BE(0);
  if (frameLen > MAX_CONTROL_FRAME_BYTES) {
    throw new Error(
      `frame length ${frameLen} exceeds maximum ${MAX_CONTROL_FRAME_BYTES}`
    );
  }
  if (frameLen < 4) {
    throw new Error(`invalid frame length ${frameLen}`);
  }
  if (buf.length >= 5 && buf[4] === ERLANG_ETF_MAGIC) {
    throw new Error("rejected wrapped Erlang External Term Format (byte 131)");
  }
  if (buf.length < 8) {
    return undefined;
  }
  const jsonLen = buf.readUInt32BE(4);
  if (jsonLen === 0 || 4 + jsonLen > frameLen) {
    throw new Error(
      `inconsistent frame header lengths (frameLen=${frameLen}, jsonLen=${jsonLen})`
    );
  }
  const totalLen = 4 + frameLen;
  if (buf.length < totalLen) {
    return undefined;
  }
  const jsonStr = buf.subarray(8, 8 + jsonLen).toString("utf8");
  const reply = JSON.parse(jsonStr) as WireReplyEnvelope;
  const rawPayload = buf.subarray(8 + jsonLen, totalLen);
  return {
    reply,
    rawPayload,
    consumedBytes: totalLen,
  };
}

function findNewline(buf: Buffer): number {
  for (let i = 0; i < buf.length; i += 1) {
    if (buf[i] === 0x0a) {
      return i;
    }
  }
  return -1;
}

// ── Base Content Reconstruction & Hunk Cursor Matching ───────────────────────

export function reconstructBaseFromHunks(
  workingContent: string,
  hunks: readonly ScmDiffHunk[] | undefined
): string {
  if (!hunks || hunks.length === 0) {
    return workingContent;
  }
  const hasTrailingNewline = workingContent.endsWith("\n");
  const workingLines =
    workingContent.length === 0
      ? []
      : hasTrailingNewline
        ? workingContent.slice(0, -1).split("\n")
        : workingContent.split("\n");

  const sorted = [...hunks].sort((a, b) => a.new_start - b.new_start);
  const baseLines: string[] = [];
  let cursor = 0; // 0-based index into `workingLines`

  for (const h of sorted) {
    const newCount = h.new_lines ?? h.new_count ?? 0;
    const newStart0 = Math.max(
      0,
      newCount === 0 ? h.new_start : h.new_start - 1
    );
    while (cursor < newStart0 && cursor < workingLines.length) {
      baseLines.push(workingLines[cursor]!);
      cursor += 1;
    }

    const removed = extractRemovedLines(h);
    for (const rLine of removed) {
      baseLines.push(rLine);
    }
    cursor += newCount;
  }

  while (cursor < workingLines.length) {
    baseLines.push(workingLines[cursor]!);
    cursor += 1;
  }

  if (baseLines.length === 0) {
    return "";
  }
  return hasTrailingNewline || workingContent.length === 0
    ? `${baseLines.join("\n")}\n`
    : baseLines.join("\n");
}

function stripSingleTrailingLf(s: string): string {
  if (s.endsWith("\r\n")) {
    return s.slice(0, -2);
  }
  if (s.endsWith("\n")) {
    return s.slice(0, -1);
  }
  return s;
}

function extractRemovedLines(hunk: ScmDiffHunk): string[] {
  if (Array.isArray(hunk.removed_lines)) {
    return hunk.removed_lines;
  }
  if (Array.isArray(hunk.lines)) {
    const out: string[] = [];
    for (const raw of hunk.lines) {
      if (typeof raw === "string") {
        if (raw.startsWith("-") && !raw.startsWith("---")) {
          out.push(stripSingleTrailingLf(raw.slice(1)));
        } else if (raw.startsWith(" ")) {
          out.push(stripSingleTrailingLf(raw.slice(1)));
        }
      } else if (raw && (raw.tag === "-" || raw.tag === " ")) {
        out.push(stripSingleTrailingLf(raw.text));
      }
    }
    return out;
  }
  return [];
}

export function findHunkIndexAtLine(
  hunks: readonly ScmDiffHunk[],
  zeroBasedLine: number
): number {
  const line1 = zeroBasedLine + 1;
  for (let i = 0; i < hunks.length; i += 1) {
    const h = hunks[i]!;
    const count = h.new_lines ?? h.new_count ?? 0;
    const idx = h.hunk_idx ?? i;
    if (count === 0) {
      if (line1 === h.new_start || line1 === h.new_start + 1) {
        return idx;
      }
    } else if (line1 >= h.new_start && line1 < h.new_start + count) {
      return idx;
    }
  }
  return -1;
}

// ── `scm-server` Local Socket Client ─────────────────────────────────────────

export class ScmSocketClient {
  private endpoint: ScmEndpointConfig;

  constructor(endpoint: ScmEndpointConfig) {
    this.endpoint = endpoint;
  }

  updateEndpoint(endpoint: ScmEndpointConfig): void {
    this.endpoint = endpoint;
  }

  async request<T = unknown>(
    op: string,
    params: Record<string, unknown>
  ): Promise<T> {
    const wireMode: "frame" | "jsonl" =
      this.endpoint.protocol === "jsonl" ? "jsonl" : "frame";
    try {
      return await this.sendOnce<T>(op, params, wireMode);
    } catch (err) {
      if (this.endpoint.protocol === "auto" && wireMode === "frame") {
        const msg = err instanceof Error ? err.message : String(err);
        if (
          msg.includes("closed") ||
          msg.includes("invalid frame") ||
          msg.includes("EPIPE")
        ) {
          return await this.sendOnce<T>(op, params, "jsonl");
        }
      }
      throw err;
    }
  }

  private sendOnce<T>(
    op: string,
    params: Record<string, unknown>,
    wireMode: "frame" | "jsonl"
  ): Promise<T> {
    const reqId = crypto.randomUUID();
    const payload: Record<string, unknown> = {
      v: WIRE_PROTOCOL_VERSION,
      req_id: reqId,
      op,
      ...params,
    };
    if (this.endpoint.cookie && this.endpoint.cookie.length > 0) {
      payload["token"] = this.endpoint.cookie;
    }
    const encoded = encodeScmFrame(payload, wireMode);
    const timeoutMs = this.endpoint.timeoutMs ?? 4000;

    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let acc = Buffer.alloc(0);
      const sock = net.createConnection(this.endpoint.socketPath);

      const finishErr = (err: Error): void => {
        if (!settled) {
          settled = true;
          sock.destroy();
          reject(err);
        }
      };

      const finishOk = (val: T): void => {
        if (!settled) {
          settled = true;
          sock.end();
          resolve(val);
        }
      };

      sock.setTimeout(timeoutMs, () => {
        finishErr(
          new Error(
            `scm-server request '${op}' timed out after ${timeoutMs}ms (${this.endpoint.socketPath})`
          )
        );
      });

      sock.on("connect", () => {
        sock.write(encoded, (writeErr) => {
          if (writeErr) {
            finishErr(writeErr);
          }
        });
      });

      sock.on("data", (chunk: Buffer) => {
        acc = acc.length === 0 ? chunk : Buffer.concat([acc, chunk]);
        try {
          while (acc.length > 0) {
            const decoded = tryDecodeScmMessage(acc);
            if (!decoded) {
              return;
            }
            acc = acc.subarray(decoded.consumedBytes);
            const reply = decoded.reply;
            if (!reply.req_id && !reply.ok) {
              continue;
            }
            if (!reply.ok) {
              const code = reply.err?.code ?? "scm_error";
              const msg = reply.err?.msg ?? "scm-server error";
              finishErr(new Error(`${code}: ${msg}`));
              return;
            }
            finishOk((reply.data ?? ({} as unknown)) as T);
            return;
          }
        } catch (decodeErr) {
          finishErr(
            decodeErr instanceof Error
              ? decodeErr
              : new Error(String(decodeErr))
          );
        }
      });

      sock.on("error", (err: Error) => {
        finishErr(err);
      });

      sock.on("close", () => {
        if (!settled) {
          finishErr(
            new Error(
              `scm-server closed connection before replying to '${op}'`
            )
          );
        }
      });
    });
  }

  scmStatus(wsRoot: string): Promise<ScmStatusData> {
    return this.request<ScmStatusData>("scm_status", { ws_root: wsRoot });
  }

  scmHunkDiff(wsRoot: string, relPath: string): Promise<ScmHunkDiffData> {
    return this.request<ScmHunkDiffData>("scm_hunk_diff", {
      ws_root: wsRoot,
      path: relPath,
    });
  }

  scmRevertHunk(
    wsRoot: string,
    relPath: string,
    hunkIdx: number
  ): Promise<{ ok: boolean }> {
    return this.request<{ ok: boolean }>("scm_revert_hunk", {
      ws_root: wsRoot,
      path: relPath,
      hunk_idx: hunkIdx,
    });
  }

  async scmBlame(wsRoot: string, relPath: string): Promise<ScmBlameData> {
    const raw = await this.request<ScmBlameData | ScmBlameLine[]>("scm_blame", {
      ws_root: wsRoot,
      path: relPath,
    });
    if (Array.isArray(raw)) {
      return { lines: raw };
    }
    return { lines: Array.isArray(raw?.lines) ? raw.lines : [] };
  }
}

// ── VSCodium / VS Code SCM Controller ────────────────────────────────────────

type VscodeApi = VscodeModule;

function encodePathSegments(relPath: string): string {
  const trimmed = relPath.replace(/^\/+/, "");
  return (
    "/" +
    trimmed
      .split("/")
      .map((segment) => encodeURIComponent(segment))
      .join("/")
  );
}

function safeDecodeURIComponent(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function encodeBaseUri(vscode: VscodeApi, wsRoot: string, relPath: string): Uri {
  return vscode.Uri.parse(
    `${WOT_BASE_SCHEME}:${encodePathSegments(relPath)}?ws=${encodeURIComponent(wsRoot)}`
  );
}

function decodeBaseUri(uri: Uri): { wsRoot: string; relPath: string } | undefined {
  const relPath = safeDecodeURIComponent(uri.path).replace(/^\/+/, "");
  const match = /(?:^|&)ws=([^&]+)/.exec(uri.query);
  if (!match || !match[1] || !relPath) {
    return undefined;
  }
  return {
    wsRoot: safeDecodeURIComponent(match[1]),
    relPath,
  };
}

export class WotScmController {
  private readonly vscode: VscodeApi;
  private readonly wsRoot: string;
  private readonly client: ScmSocketClient;
  private readonly scm: SourceControl;
  private readonly changedGroup: SourceControlResourceGroup;
  private readonly conflictsGroup: SourceControlResourceGroup;
  private readonly untrackedGroup: SourceControlResourceGroup;
  private readonly statusBar: StatusBarItem;
  private readonly radarDiagnostics: DiagnosticCollection;
  private readonly blameDecoration: TextEditorDecorationType;
  private readonly baseDocChangeEmitter: EventEmitter<Uri>;
  private readonly disposables: Disposable[] = [];
  private readonly seenRadarKeys = new Set<string>();
  private latestRadar: ScmRadarWarning[] = [];
  private blameEnabled: boolean;
  private pollTimer: ReturnType<typeof setTimeout> | undefined;

  constructor(vscode: VscodeApi, wsRoot: string) {
    this.vscode = vscode;
    this.wsRoot = wsRoot;

    const cfg = vscode.workspace.getConfiguration("wot");
    this.blameEnabled = cfg.get<boolean>("inlineBlame", true);
    this.client = new ScmSocketClient(this.readEndpointFromConfig());

    const rootUri = vscode.Uri.file(wsRoot);
    this.scm = vscode.scm.createSourceControl("wot", "Wot", rootUri);
    this.scm.quickDiffProvider = {
      provideOriginalResource: (uri: Uri): Uri | undefined => {
        if (uri.scheme !== "file") {
          return undefined;
        }
        const rel = toWorkspaceRelativePosix(this.wsRoot, uri.fsPath);
        if (!rel) {
          return undefined;
        }
        return encodeBaseUri(this.vscode, this.wsRoot, rel);
      },
    };
    this.scm.inputBox.placeholder = "Describe @ change (wot desc)";

    this.changedGroup = this.scm.createResourceGroup("changed", "Changed");
    this.changedGroup.hideWhenEmpty = false;
    this.conflictsGroup = this.scm.createResourceGroup("conflicts", "Conflicts");
    this.conflictsGroup.hideWhenEmpty = true;
    this.untrackedGroup = this.scm.createResourceGroup("untracked", "Untracked");
    this.untrackedGroup.hideWhenEmpty = true;

    this.statusBar = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Left,
      100
    );
    this.statusBar.command = "wot.refresh";
    this.statusBar.text = "$(git-branch) @ … | main";
    this.statusBar.tooltip = "Wot workspace status (connecting to scm-server; click to refresh)";
    this.statusBar.show();

    this.radarDiagnostics =
      vscode.languages.createDiagnosticCollection("wot-radar");
    this.blameDecoration = vscode.window.createTextEditorDecorationType({
      after: {
        color: new vscode.ThemeColor("editorCodeLens.foreground"),
        margin: "0 0 0 2em",
        fontStyle: "italic",
      },
      isWholeLine: true,
    });
    this.baseDocChangeEmitter = new vscode.EventEmitter<Uri>();

    this.registerProvidersAndListeners();
    this.startPolling();
    void this.refresh();
  }

  private readEndpointFromConfig(): ScmEndpointConfig {
    const cfg = this.vscode.workspace.getConfiguration("wot");
    const sock = cfg.get<string>("scmSocketPath", "");
    const cookie = cfg.get<string>("cookiePath", "");
    const proto = cfg.get<ProtocolMode>("protocol", "auto");
    return resolveDefaultScmEndpoint(sock, cookie, proto);
  }

  private registerProvidersAndListeners(): void {
    const vscode = this.vscode;

    this.disposables.push(
      vscode.workspace.registerTextDocumentContentProvider(WOT_BASE_SCHEME, {
        onDidChange: this.baseDocChangeEmitter.event,
        provideTextDocumentContent: async (uri: Uri): Promise<string> => {
          const parsed = decodeBaseUri(uri);
          if (!parsed) {
            return "";
          }
          try {
            const diff = await this.client.scmHunkDiff(
              parsed.wsRoot,
              parsed.relPath
            );
            if (typeof diff.base_content === "string") {
              return diff.base_content;
            }
            if (typeof diff.original_content === "string") {
              return diff.original_content;
            }
            const absPath = path.join(parsed.wsRoot, parsed.relPath);
            const workingText = fs.existsSync(absPath)
              ? fs.readFileSync(absPath, "utf8")
              : "";
            return reconstructBaseFromHunks(workingText, diff.hunks);
          } catch {
            return "";
          }
        },
      })
    );

    this.disposables.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (doc.uri.scheme === "file") {
          const rel = toWorkspaceRelativePosix(this.wsRoot, doc.uri.fsPath);
          if (rel) {
            this.baseDocChangeEmitter.fire(
              encodeBaseUri(vscode, this.wsRoot, rel)
            );
            void this.refresh();
          }
        }
      }),
      vscode.window.onDidChangeActiveTextEditor((editor) => {
        void this.updateActiveEditorBlame(editor);
      }),
      vscode.window.onDidChangeTextEditorSelection((ev) => {
        void this.updateActiveEditorBlame(ev.textEditor);
      }),
      vscode.workspace.onDidChangeConfiguration((ev) => {
        if (ev.affectsConfiguration("wot")) {
          const cfg = vscode.workspace.getConfiguration("wot");
          this.blameEnabled = cfg.get<boolean>("inlineBlame", true);
          this.client.updateEndpoint(this.readEndpointFromConfig());
          this.startPolling();
          void this.refresh();
        }
      })
    );
  }

  private startPolling(): void {
    if (this.pollTimer !== undefined) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
    const cfg = this.vscode.workspace.getConfiguration("wot");
    const intervalMs = Math.max(500, cfg.get<number>("pollIntervalMs", 2000));
    this.pollTimer = setInterval(() => {
      void this.refresh();
    }, intervalMs);
  }

  async refresh(): Promise<void> {
    const endpoint = this.readEndpointFromConfig();
    this.client.updateEndpoint(endpoint);
    try {
      const status = await this.client.scmStatus(this.wsRoot);
      this.applyStatus(status);
      await this.updateActiveEditorBlame(this.vscode.window.activeTextEditor);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      this.statusBar.text = "$(warning) Wot: daemon offline";
      this.statusBar.tooltip = `Cannot reach wot _daemon scm-server at ${endpoint.socketPath} (${detail}). Click to refresh.`;
    }
  }

  private applyStatus(status: ScmStatusData): void {
    const vscode = this.vscode;

    // 1. Changed resources
    const changedStates: SourceControlResourceState[] = [];
    for (const raw of status.changed ?? []) {
      const item: ScmChangedItem =
        typeof raw === "string" ? { path: raw, op: "mod" } : raw;
      const abs = path.join(this.wsRoot, item.path);
      const uri = vscode.Uri.file(abs);
      const baseUri = encodeBaseUri(vscode, this.wsRoot, item.path);
      const opLabel = describeOp(item);
      changedStates.push({
        resourceUri: uri,
        contextValue: item.op,
        decorations: {
          strikeThrough: item.op === "del",
          tooltip: opLabel,
        },
        command:
          item.op === "del"
            ? {
                title: "Open Base File",
                command: "vscode.open",
                arguments: [baseUri],
              }
            : {
                title: "Diff Against Base",
                command: "vscode.diff",
                arguments: [
                  baseUri,
                  uri,
                  `${item.path} (base ↔ your change)`,
                ],
              },
      });
    }
    this.changedGroup.resourceStates = changedStates;

    // 2. Conflicted resources (origin labels: your change / base / incoming, never legacy Git labels)
    const conflictStates: SourceControlResourceState[] = [];
    for (const raw of status.conflicts ?? []) {
      const cPath = typeof raw === "string" ? raw : raw.path;
      const sides =
        typeof raw === "string" || !raw.sides || raw.sides.length === 0
          ? "your change / base / incoming"
          : raw.sides.join(" vs ");
      const uri = vscode.Uri.file(path.join(this.wsRoot, cPath));
      conflictStates.push({
        resourceUri: uri,
        contextValue: "conflict",
        decorations: {
          tooltip: `Conflict (${sides})`,
        },
        command: {
          title: "Resolve Conflict",
          command: "vscode.open",
          arguments: [uri],
        },
      });
    }
    this.conflictsGroup.resourceStates = conflictStates;

    // 3. Untracked resources
    const untrackedStates: SourceControlResourceState[] = [];
    for (const raw of status.untracked ?? []) {
      const uPath = typeof raw === "string" ? raw : raw.path;
      const uri = vscode.Uri.file(path.join(this.wsRoot, uPath));
      untrackedStates.push({
        resourceUri: uri,
        contextValue: "untracked",
        decorations: {
          faded: true,
          tooltip: "Untracked",
        },
        command: {
          title: "Open File",
          command: "vscode.open",
          arguments: [uri],
        },
      });
    }
    this.untrackedGroup.resourceStates = untrackedStates;

    this.scm.count =
      changedStates.length + conflictStates.length + untrackedStates.length;

    // 4. Status bar: `@ <k..z> | main@N`
    const changeLabel =
      status.change_prefix ??
      (status.change_id ? status.change_id.slice(0, 8) : "working");
    const mainLabel =
      typeof status.main_seq === "number" ? `main@${status.main_seq}` : "main";
    const radar = status.radar ?? status.radar_warnings ?? [];
    this.latestRadar = radar;
    const conflictBadge =
      conflictStates.length > 0 ? ` $(alert) ${conflictStates.length}` : "";
    const radarBadge = radar.length > 0 ? ` $(broadcast) ${radar.length}` : "";
    this.statusBar.text = `$(git-branch) @ ${changeLabel} | ${mainLabel}${conflictBadge}${radarBadge}`;
    this.statusBar.tooltip = status.description
      ? `@ ${changeLabel} (${mainLabel}): ${status.description}`
      : `@ ${changeLabel} based on ${mainLabel}`;

    // 5. `wot_radar` collision diagnostics + toast warnings
    this.applyRadarWarnings(radar);
  }

  private applyRadarWarnings(warnings: readonly ScmRadarWarning[]): void {
    const vscode = this.vscode;
    this.radarDiagnostics.clear();

    const byPath = new Map<string, Diagnostic[]>();
    for (const w of warnings) {
      const who = w.principal ?? w.by ?? w.owner ?? w.user ?? "peer";
      const cid = w.prefix ?? w.change_prefix ?? w.change_id ?? "active change";
      const startLine = Math.max(0, (w.start_line ?? w.line ?? 1) - 1);
      const endLine = Math.max(startLine, (w.end_line ?? w.line ?? 1) - 1);
      const targetPaths =
        Array.isArray(w.paths) && w.paths.length > 0
          ? w.paths
          : w.path
            ? [w.path]
            : [];

      for (const p of targetPaths) {
        const msg =
          w.message ??
          `wot_radar: ${who} is concurrently editing '${p}' in ${cid}`;
        const diag = new vscode.Diagnostic(
          new vscode.Range(startLine, 0, endLine, 200),
          msg,
          vscode.DiagnosticSeverity.Warning
        );
        diag.source = "wot_radar";
        diag.code = cid;

        const list = byPath.get(p) ?? [];
        list.push(diag);
        byPath.set(p, list);

        const dedupKey = `${p}::${who}::${cid}`;
        if (!this.seenRadarKeys.has(dedupKey)) {
          this.seenRadarKeys.add(dedupKey);
          void vscode.window.showWarningMessage(msg);
        }
      }
    }

    for (const [relPath, diags] of byPath) {
      const uri = vscode.Uri.file(path.join(this.wsRoot, relPath));
      this.radarDiagnostics.set(uri, diags);
    }
  }

  async revertHunkAtCursor(): Promise<void> {
    const editor = this.vscode.window.activeTextEditor;
    if (!editor || editor.document.uri.scheme !== "file") {
      return;
    }
    const relPath = toWorkspaceRelativePosix(
      this.wsRoot,
      editor.document.uri.fsPath
    );
    if (!relPath) {
      return;
    }
    try {
      const diff = await this.client.scmHunkDiff(this.wsRoot, relPath);
      const hunks = diff.hunks ?? [];
      const hunkIdx = findHunkIndexAtLine(
        hunks,
        editor.selection.active.line
      );
      if (hunkIdx < 0) {
        void this.vscode.window.showInformationMessage(
          "Wot: No modified hunk at the current cursor line."
        );
        return;
      }
      await this.client.scmRevertHunk(this.wsRoot, relPath, hunkIdx);
      this.baseDocChangeEmitter.fire(
        encodeBaseUri(this.vscode, this.wsRoot, relPath)
      );
      await this.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      void this.vscode.window.showErrorMessage(
        `Wot: Failed to revert hunk — ${msg}`
      );
    }
  }

  async revertAllHunksInResource(state?: SourceControlResourceState): Promise<void> {
    const uri = state?.resourceUri ?? this.vscode.window.activeTextEditor?.document.uri;
    if (!uri || uri.scheme !== "file") {
      return;
    }
    const relPath = toWorkspaceRelativePosix(this.wsRoot, uri.fsPath);
    if (!relPath) {
      return;
    }
    try {
      const diff = await this.client.scmHunkDiff(this.wsRoot, relPath);
      const count = diff.hunks?.length ?? 0;
      // Revert from last hunk index down to 0 so line offsets of earlier hunks never shift.
      for (let idx = count - 1; idx >= 0; idx -= 1) {
        await this.client.scmRevertHunk(this.wsRoot, relPath, idx);
      }
      this.baseDocChangeEmitter.fire(
        encodeBaseUri(this.vscode, this.wsRoot, relPath)
      );
      await this.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      void this.vscode.window.showErrorMessage(
        `Wot: Failed to revert file '${relPath}' — ${msg}`
      );
    }
  }

  toggleInlineBlame(): void {
    this.blameEnabled = !this.blameEnabled;
    void this.updateActiveEditorBlame(this.vscode.window.activeTextEditor);
  }

  showRadarSummary(): void {
    if (this.latestRadar.length === 0) {
      void this.vscode.window.showInformationMessage(
        "Wot Radar: No overlapping changes detected on touched paths."
      );
      return;
    }
    const summary = this.latestRadar
      .map((w) => {
        const who = w.principal ?? w.by ?? w.owner ?? w.user ?? "peer";
        const cid = w.prefix ?? w.change_prefix ?? w.change_id ?? "change";
        const pathsLabel =
          Array.isArray(w.paths) && w.paths.length > 0
            ? w.paths.join(", ")
            : w.path ?? "(workspace)";
        return `${pathsLabel} (${who} in ${cid})`;
      })
      .join("; ");
    void this.vscode.window.showWarningMessage(`Wot Radar collisions: ${summary}`);
  }

  openResourceDiff(state?: SourceControlResourceState): void {
    if (!state) {
      return;
    }
    const rel = toWorkspaceRelativePosix(this.wsRoot, state.resourceUri.fsPath);
    if (!rel) {
      return;
    }
    const baseUri = encodeBaseUri(this.vscode, this.wsRoot, rel);
    void this.vscode.commands.executeCommand(
      "vscode.diff",
      baseUri,
      state.resourceUri,
      `${rel} (base ↔ your change)`
    );
  }

  openResourceFile(state?: SourceControlResourceState): void {
    if (state) {
      void this.vscode.window.showTextDocument(state.resourceUri);
    }
  }

  private async updateActiveEditorBlame(
    editor: TextEditor | undefined
  ): Promise<void> {
    if (!editor) {
      return;
    }
    if (!this.blameEnabled || editor.document.uri.scheme !== "file") {
      editor.setDecorations(this.blameDecoration, []);
      return;
    }
    const relPath = toWorkspaceRelativePosix(
      this.wsRoot,
      editor.document.uri.fsPath
    );
    if (!relPath) {
      editor.setDecorations(this.blameDecoration, []);
      return;
    }
    const line0 = editor.selection.active.line;
    if (line0 < 0 || line0 >= editor.document.lineCount) {
      editor.setDecorations(this.blameDecoration, []);
      return;
    }
    try {
      const blame = await this.client.scmBlame(this.wsRoot, relPath);
      const lines = blame.lines ?? [];
      const target1 = line0 + 1;
      const entry =
        lines.find((l) => (l.line_no ?? l.line) === target1) ?? lines[line0];
      if (!entry) {
        editor.setDecorations(this.blameDecoration, []);
        return;
      }
      const origin =
        typeof entry.main_seq === "number"
          ? `main@${entry.main_seq}`
          : entry.change_prefix ??
            (entry.rev ? entry.rev.slice(0, 15) : "uncommitted");
      const summary = entry.summary ?? entry.desc;
      const text = summary
        ? `  ${entry.by} · ${origin} — ${summary}`
        : `  ${entry.by} · ${origin}`;
      const lineRange = editor.document.lineAt(line0).range;
      editor.setDecorations(this.blameDecoration, [
        {
          range: lineRange,
          renderOptions: {
            after: {
              contentText: text,
            },
          },
        },
      ]);
    } catch {
      editor.setDecorations(this.blameDecoration, []);
    }
  }

  dispose(): void {
    if (this.pollTimer !== undefined) {
      clearInterval(this.pollTimer);
      this.pollTimer = undefined;
    }
    for (const d of this.disposables) {
      d.dispose();
    }
    this.baseDocChangeEmitter.dispose();
    this.blameDecoration.dispose();
    this.radarDiagnostics.dispose();
    this.statusBar.dispose();
    this.changedGroup.dispose();
    this.conflictsGroup.dispose();
    this.untrackedGroup.dispose();
    this.scm.dispose();
  }
}

function describeOp(item: ScmChangedItem): string {
  switch (item.op) {
    case "add":
      return "Added in your change";
    case "del":
      return "Deleted in your change";
    case "mode":
      return "Executable mode changed";
    case "rename":
      return item.old_path
        ? `Renamed from ${item.old_path}`
        : "Renamed in your change";
    default:
      return "Modified in your change";
  }
}

let activeController: WotScmController | undefined;

export function activateWithVscode(
  context: ExtensionContext,
  vscode: VscodeApi
): WotScmController | undefined {
  const firstFolder = vscode.workspace.workspaceFolders?.[0];
  const startDir = firstFolder ? firstFolder.uri.fsPath : process.cwd();
  const wsRoot = findWotWorkspaceRoot(startDir);

  const controller = new WotScmController(vscode, wsRoot);
  activeController = controller;

  context.subscriptions.push(
    controller,
    vscode.commands.registerCommand("wot.refresh", () => controller.refresh()),
    vscode.commands.registerCommand("wot.revertHunk", () =>
      controller.revertHunkAtCursor()
    ),
    vscode.commands.registerCommand("wot.revertFile", (arg) =>
      controller.revertAllHunksInResource(
        arg as SourceControlResourceState | undefined
      )
    ),
    vscode.commands.registerCommand("wot.toggleBlame", () =>
      controller.toggleInlineBlame()
    ),
    vscode.commands.registerCommand("wot.showRadar", () =>
      controller.showRadarSummary()
    ),
    vscode.commands.registerCommand("wot.openDiff", (arg) =>
      controller.openResourceDiff(
        arg as SourceControlResourceState | undefined
      )
    ),
    vscode.commands.registerCommand("wot.openFile", (arg) =>
      controller.openResourceFile(
        arg as SourceControlResourceState | undefined
      )
    )
  );
  return controller;
}

export function activate(context: ExtensionContext): void {
  const vscode = require("vscode") as VscodeApi;
  activateWithVscode(context, vscode);
}

export function deactivate(): void {
  if (activeController) {
    activeController.dispose();
    activeController = undefined;
  }
}
