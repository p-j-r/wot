// VSCodium / VS Code native Source Control extension for Project Wot (`ide/vscodium-wot`).
//
// Connects to `wot _daemon`'s local `scm-server` (`<ws_root>/.wot-ws/scm.sock` for `--plain`
// workspaces, `~/.local/state/wot/scm.sock` or short runtime socket on Linux/macOS, or
// `\\.\pipe\wot-scm-<user>[-<hash>]` on Windows) authenticated by `daemon.cookie`, using 8-byte
// binary length-prefixed JSON frames exclusively, with zero `.git` dependency.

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
  TextDocument,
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
export const MAX_SAFE_UNIX_SOCK_BYTES = 96;

export interface ScmChangedItem {
  path: string;
  op: "add" | "mod" | "del" | "mode" | "rename" | string;
  is_conflict?: boolean;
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
  main_seq?: number | null;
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

export interface ScmDescribeData {
  ok?: boolean;
  change_id?: string;
  change_prefix?: string;
  description?: string;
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
  timeoutMs?: number;
}

export interface EndpointResolveOptions {
  platform?: string;
  env?: Record<string, string | undefined>;
  homeDir?: string;
  tmpDir?: string;
  uid?: number;
}

// ── Self-Contained BLAKE3 Digest (Matches `blake3::hash` in `ipc.rs`) ────────

const BLAKE3_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);
const BLAKE3_CHUNK_START = 1;
const BLAKE3_CHUNK_END = 2;
const BLAKE3_PARENT = 4;
const BLAKE3_ROOT = 8;
const BLAKE3_MSG_PERM = [
  2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
] as const;

function rotr32(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function blake3G(
  s: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number
): void {
  s[a] = ((s[a]! + s[b]! + mx) >>> 0);
  s[d] = rotr32(s[d]! ^ s[a]!, 16);
  s[c] = ((s[c]! + s[d]!) >>> 0);
  s[b] = rotr32(s[b]! ^ s[c]!, 12);
  s[a] = ((s[a]! + s[b]! + my) >>> 0);
  s[d] = rotr32(s[d]! ^ s[a]!, 8);
  s[c] = ((s[c]! + s[d]!) >>> 0);
  s[b] = rotr32(s[b]! ^ s[c]!, 7);
}

function blake3Compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counterLo: number,
  counterHi: number,
  blockLen: number,
  flags: number
): Uint32Array {
  const s = new Uint32Array([
    cv[0]!, cv[1]!, cv[2]!, cv[3]!, cv[4]!, cv[5]!, cv[6]!, cv[7]!,
    BLAKE3_IV[0]!, BLAKE3_IV[1]!, BLAKE3_IV[2]!, BLAKE3_IV[3]!,
    counterLo >>> 0, counterHi >>> 0, blockLen >>> 0, flags >>> 0,
  ]);
  let m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r += 1) {
    blake3G(s, 0, 4, 8, 12, m[0]!, m[1]!);
    blake3G(s, 1, 5, 9, 13, m[2]!, m[3]!);
    blake3G(s, 2, 6, 10, 14, m[4]!, m[5]!);
    blake3G(s, 3, 7, 11, 15, m[6]!, m[7]!);
    blake3G(s, 0, 5, 10, 15, m[8]!, m[9]!);
    blake3G(s, 1, 6, 11, 12, m[10]!, m[11]!);
    blake3G(s, 2, 7, 8, 13, m[12]!, m[13]!);
    blake3G(s, 3, 4, 9, 14, m[14]!, m[15]!);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i += 1) {
        next[i] = m[BLAKE3_MSG_PERM[i]!]!;
      }
      m = next;
    }
  }
  const out = new Uint32Array(8);
  for (let i = 0; i < 8; i += 1) {
    out[i] = (s[i]! ^ s[i + 8]!) >>> 0;
  }
  return out;
}

function blake3BlockWords(
  bytes: Uint8Array,
  start: number,
  len: number
): Uint32Array {
  const block = new Uint8Array(64);
  for (let i = 0; i < len; i += 1) {
    block[i] = bytes[start + i]!;
  }
  const w = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    const o = i * 4;
    w[i] =
      (block[o]! |
        (block[o + 1]! << 8) |
        (block[o + 2]! << 16) |
        (block[o + 3]! << 24)) >>>
      0;
  }
  return w;
}

function blake3ParentBlock(left: Uint32Array, right: Uint32Array): Uint32Array {
  const w = new Uint32Array(16);
  for (let i = 0; i < 8; i += 1) {
    w[i] = left[i]!;
    w[i + 8] = right[i]!;
  }
  return w;
}

export function blake3Hex(input: Uint8Array | string): string {
  const bytes =
    typeof input === "string" ? Buffer.from(input, "utf8") : input;
  const totalChunks = Math.max(1, Math.ceil(bytes.length / 1024));

  if (totalChunks === 1) {
    let cv: Uint32Array = new Uint32Array(BLAKE3_IV);
    const numBlocks = Math.max(1, Math.ceil(bytes.length / 64));
    for (let b = 0; b < numBlocks; b += 1) {
      const bStart = b * 64;
      const bLen = Math.min(64, Math.max(0, bytes.length - bStart));
      const isLast = b === numBlocks - 1;
      const flags =
        (b === 0 ? BLAKE3_CHUNK_START : 0) |
        (isLast ? BLAKE3_CHUNK_END | BLAKE3_ROOT : 0);
      cv = blake3Compress(
        cv,
        blake3BlockWords(bytes, bStart, bLen),
        0,
        0,
        bLen,
        flags
      );
    }
    return wordsToLeHex(cv);
  }

  const stack: Uint32Array[] = [];
  for (let chunkIdx = 0; chunkIdx < totalChunks; chunkIdx += 1) {
    const chunkStart = chunkIdx * 1024;
    const chunkBytes = Math.min(1024, Math.max(0, bytes.length - chunkStart));
    let cv: Uint32Array = new Uint32Array(BLAKE3_IV);
    const numBlocks = Math.max(1, Math.ceil(chunkBytes / 64));
    const cLo = chunkIdx >>> 0;
    const cHi = Math.floor(chunkIdx / 0x100000000) >>> 0;
    for (let b = 0; b < numBlocks; b += 1) {
      const bStart = chunkStart + b * 64;
      const bLen = Math.min(64, Math.max(0, chunkStart + chunkBytes - bStart));
      const flags =
        (b === 0 ? BLAKE3_CHUNK_START : 0) |
        (b === numBlocks - 1 ? BLAKE3_CHUNK_END : 0);
      cv = blake3Compress(
        cv,
        blake3BlockWords(bytes, bStart, bLen),
        cLo,
        cHi,
        bLen,
        flags
      );
    }
    let totalSoFar = chunkIdx + 1;
    while ((totalSoFar & 1) === 0) {
      if (chunkIdx === totalChunks - 1 && stack.length === 1) {
        break;
      }
      const left = stack.pop()!;
      cv = blake3Compress(
        BLAKE3_IV,
        blake3ParentBlock(left, cv),
        0,
        0,
        64,
        BLAKE3_PARENT
      );
      totalSoFar >>>= 1;
    }
    stack.push(cv);
  }

  while (stack.length > 2) {
    const right = stack.pop()!;
    const left = stack.pop()!;
    stack.push(
      blake3Compress(
        BLAKE3_IV,
        blake3ParentBlock(left, right),
        0,
        0,
        64,
        BLAKE3_PARENT
      )
    );
  }
  const right = stack.pop()!;
  const left = stack.pop()!;
  const rootWords = blake3Compress(
    BLAKE3_IV,
    blake3ParentBlock(left, right),
    0,
    0,
    64,
    BLAKE3_PARENT | BLAKE3_ROOT
  );
  return wordsToLeHex(rootWords);
}

function wordsToLeHex(words: Uint32Array): string {
  const hexChars = "0123456789abcdef";
  let out = "";
  for (let i = 0; i < 8; i += 1) {
    const w = words[i]!;
    for (let shift = 0; shift < 32; shift += 8) {
      const byte = (w >>> shift) & 0xff;
      out += hexChars[byte >>> 4]! + hexChars[byte & 0x0f]!;
    }
  }
  return out;
}

// ── Minimal Section-Aware TOML String Reader (`workstation.toml` / `workspace.toml`) ──

export function parseSimpleToml(
  raw: string
): Record<string, Record<string, string>> {
  const out: Record<string, Record<string, string>> = { "": {} };
  let section = "";
  for (const rawLine of raw.split(/\r?\n/)) {
    const trimmed = stripTomlComment(rawLine).trim();
    if (trimmed.length === 0) {
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      section = trimmed.slice(1, -1).trim();
      if (!out[section]) {
        out[section] = {};
      }
      continue;
    }
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim();
    const valRaw = trimmed.slice(eqIdx + 1).trim();
    const parsedVal = parseTomlStringValue(valRaw);
    if (key.length > 0 && parsedVal !== undefined) {
      if (!out[section]) {
        out[section] = {};
      }
      out[section]![key] = parsedVal;
    }
  }
  return out;
}

function stripTomlComment(line: string): string {
  let inDouble = false;
  let inSingle = false;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    if (inDouble) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inDouble = false;
      }
    } else if (inSingle) {
      if (ch === "'") {
        inSingle = false;
      }
    } else if (ch === '"') {
      inDouble = true;
    } else if (ch === "'") {
      inSingle = true;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseTomlStringValue(valRaw: string): string | undefined {
  if (valRaw.length >= 2 && valRaw.startsWith("'") && valRaw.endsWith("'")) {
    return valRaw.slice(1, -1);
  }
  if (valRaw.length >= 2 && valRaw.startsWith('"') && valRaw.endsWith('"')) {
    const inner = valRaw.slice(1, -1);
    let res = "";
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i]!;
      if (ch === "\\" && i + 1 < inner.length) {
        const next = inner[i + 1]!;
        i += 1;
        switch (next) {
          case "\\":
            res += "\\";
            break;
          case '"':
            res += '"';
            break;
          case "n":
            res += "\n";
            break;
          case "r":
            res += "\r";
            break;
          case "t":
            res += "\t";
            break;
          default:
            res += next;
            break;
        }
      } else {
        res += ch;
      }
    }
    return res;
  }
  return undefined;
}

// ── Endpoint, `--plain` Workspace, & `daemon.cookie` Discovery (`ipc.rs` Parity) ──

function envOf(opts?: EndpointResolveOptions): Record<string, string | undefined> {
  return opts?.env ?? process.env;
}

function platformOf(opts?: EndpointResolveOptions): string {
  return opts?.platform ?? process.platform;
}

function pathModFor(opts?: EndpointResolveOptions): typeof path.posix | typeof path.win32 {
  return platformOf(opts) === "win32" ? path.win32 : path.posix;
}

function homeDirOf(opts?: EndpointResolveOptions): string {
  if (opts?.homeDir && opts.homeDir.length > 0) {
    return opts.homeDir;
  }
  const env = envOf(opts);
  const envHome = env["HOME"] || env["USERPROFILE"];
  if (envHome && envHome.trim().length > 0) {
    return envHome.trim();
  }
  return os.homedir();
}

function expandUserPath(raw: string, opts?: EndpointResolveOptions): string {
  const env = envOf(opts);
  const pMod = pathModFor(opts);
  if (raw.startsWith("~/") || raw.startsWith("~\\")) {
    const home = env["HOME"] || env["USERPROFILE"] || homeDirOf(opts);
    return pMod.join(home, raw.slice(2));
  }
  if (
    raw.startsWith("%LOCALAPPDATA%\\") ||
    raw.startsWith("%LOCALAPPDATA%/")
  ) {
    const base = env["LOCALAPPDATA"];
    if (base && base.length > 0) {
      return pMod.join(base, raw.slice("%LOCALAPPDATA%\\".length));
    }
  }
  if (raw.startsWith("%APPDATA%\\") || raw.startsWith("%APPDATA%/")) {
    const base = env["APPDATA"];
    if (base && base.length > 0) {
      return pMod.join(base, raw.slice("%APPDATA%\\".length));
    }
  }
  if (raw.startsWith("%USERPROFILE%\\") || raw.startsWith("%USERPROFILE%/")) {
    const base = env["USERPROFILE"];
    if (base && base.length > 0) {
      return pMod.join(base, raw.slice("%USERPROFILE%\\".length));
    }
  }
  return raw;
}

export function resolveWorkstationConfigPath(
  opts?: EndpointResolveOptions
): string {
  const env = envOf(opts);
  const pMod = pathModFor(opts);
  const explicit = env["WOT_CONFIG"];
  if (explicit && explicit.trim().length > 0) {
    return explicit.trim();
  }
  const home = env["HOME"] || env["USERPROFILE"] || homeDirOf(opts);
  if (platformOf(opts) === "win32") {
    if (home && home.length > 0) {
      const dotCfg = pMod.join(home, ".config", "wot", "workstation.toml");
      if (fs.existsSync(dotCfg)) {
        return dotCfg;
      }
      const appData = env["APPDATA"];
      if (appData && appData.trim().length > 0) {
        return pMod.join(appData.trim(), "wot", "workstation.toml");
      }
      return dotCfg;
    }
    const appData = env["APPDATA"];
    if (appData && appData.trim().length > 0) {
      return pMod.join(appData.trim(), "wot", "workstation.toml");
    }
    return "workstation.toml";
  }
  if (home && home.length > 0) {
    return pMod.join(home, ".config", "wot", "workstation.toml");
  }
  return "workstation.toml";
}

function loadWorkstationToml(
  opts?: EndpointResolveOptions
): Record<string, Record<string, string>> | undefined {
  const cfgPath = resolveWorkstationConfigPath(opts);
  try {
    if (fs.existsSync(cfgPath)) {
      return parseSimpleToml(fs.readFileSync(cfgPath, "utf8"));
    }
  } catch {
    // Ignore unreadable config file and fall back to defaults.
  }
  return undefined;
}

export function resolveWorkstationUserId(
  opts?: EndpointResolveOptions
): string {
  const env = envOf(opts);
  const envUid = env["WOT_USER_ID"];
  if (envUid && envUid.trim().length > 0) {
    return envUid.trim();
  }
  const toml = loadWorkstationToml(opts);
  const cfgUid = toml?.["user"]?.["user_id"];
  if (cfgUid && cfgUid.trim().length > 0) {
    return cfgUid.trim();
  }
  return "user";
}

export function resolvePlainWorkspaceStateDir(
  wsRoot: string,
  opts?: EndpointResolveOptions
): string | undefined {
  if (!wsRoot || wsRoot.trim().length === 0) {
    return undefined;
  }
  const pMod =
    isWindowsPathStyle(wsRoot, opts) ? path.win32 : path;
  const sentinel = pMod.join(wsRoot, ".wot-ws");
  try {
    if (!fs.existsSync(sentinel)) {
      return undefined;
    }
    const st = fs.lstatSync(sentinel);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      return undefined;
    }
  } catch {
    return undefined;
  }

  const markerPath = pMod.join(sentinel, "workspace.toml");
  try {
    if (fs.existsSync(markerPath) && !fs.lstatSync(markerPath).isSymbolicLink()) {
      const parsed = parseSimpleToml(fs.readFileSync(markerPath, "utf8"));
      const rootTbl = parsed[""] ?? {};
      const mode = rootTbl["mode"];
      const rawStore = rootTbl["local_store_dir"]?.trim();
      if (mode === "plain") {
        if (rawStore && rawStore.length > 0) {
          const resolvedStore = pMod.isAbsolute(rawStore)
            ? rawStore
            : pMod.join(wsRoot, rawStore);
          return pMod.dirname(resolvedStore);
        }
        return sentinel;
      }
      if (rawStore && rawStore.length > 0) {
        const resolvedStore = pMod.isAbsolute(rawStore)
          ? rawStore
          : pMod.join(wsRoot, rawStore);
        return pMod.dirname(resolvedStore);
      }
    }
  } catch {
    // Fall through to live plain daemon files check.
  }

  try {
    if (
      fs.existsSync(pMod.join(sentinel, "daemon.cookie")) ||
      fs.existsSync(pMod.join(sentinel, "scm.sock"))
    ) {
      return sentinel;
    }
  } catch {
    // Ignore fs probe errors.
  }
  return undefined;
}

export function resolveStateDir(
  wsRoot?: string,
  opts?: EndpointResolveOptions
): string {
  if (wsRoot) {
    const plainDir = resolvePlainWorkspaceStateDir(wsRoot, opts);
    if (plainDir) {
      return plainDir;
    }
  }

  const env = envOf(opts);
  const pMod = pathModFor(opts);

  const storeOverride = env["WOT_LOCAL_STORE_DIR"];
  if (storeOverride && storeOverride.trim().length > 0) {
    return pMod.dirname(storeOverride.trim());
  }

  const stateOverride = env["WOT_STATE_DIR"];
  if (stateOverride && stateOverride.trim().length > 0) {
    return stateOverride.trim();
  }

  const toml = loadWorkstationToml(opts);
  const cfgStoreDir = toml?.["workstation"]?.["local_store_dir"];
  if (cfgStoreDir && cfgStoreDir.trim().length > 0) {
    const expanded = expandUserPath(cfgStoreDir.trim(), opts);
    return pMod.dirname(expanded);
  }

  if (platformOf(opts) === "win32") {
    const localAppData =
      (env["LOCALAPPDATA"] && env["LOCALAPPDATA"]!.trim().length > 0
        ? env["LOCALAPPDATA"]!.trim()
        : undefined) ?? pMod.join(homeDirOf(opts), "AppData", "Local");
    return pMod.join(localAppData, "wot");
  }

  return pMod.join(homeDirOf(opts), ".local", "state", "wot");
}

function sanitizePipeComponent(raw: string): string {
  const sanitized = raw.replace(/[^A-Za-z0-9_-]/g, "_");
  return sanitized.length > 0 ? sanitized : "user";
}

function normalizeWindowsStatePath(rawPath: string): string {
  const stripped = rawPath.startsWith("\\\\?\\") ? rawPath.slice(4) : rawPath;
  return stripped.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
}

function windowsStatePipeSuffix(
  stateDir: string,
  opts?: EndpointResolveOptions
): string {
  const env = envOf(opts);
  const localApp = env["LOCALAPPDATA"]?.trim();
  const userProfile = env["USERPROFILE"]?.trim();
  let defaultDir: string | undefined;
  if (localApp && localApp.length > 0) {
    defaultDir = path.win32.join(localApp, "wot");
  } else if (userProfile && userProfile.length > 0) {
    defaultDir = path.win32.join(userProfile, "AppData", "Local", "wot");
  }

  const normState = normalizeWindowsStatePath(stateDir);
  if (defaultDir && normState === normalizeWindowsStatePath(defaultDir)) {
    return "";
  }
  const hex = blake3Hex(normState);
  return `-${hex.slice(0, 12)}`;
}

function canonicalStateDirForHash(stateDir: string): string {
  try {
    return fs.realpathSync(stateDir);
  } catch {
    // Fall through to parent realpath matching `ipc.rs:152-156`.
  }
  const parent = path.posix.dirname(stateDir);
  const base = path.posix.basename(stateDir);
  if (parent && base && parent !== stateDir) {
    try {
      const canonParent = fs.realpathSync(parent);
      return path.posix.join(canonParent, base);
    } catch {
      // Fall through to lexical normalization.
    }
  }
  return path.posix.resolve(stateDir);
}

function unixRuntimeUid(opts?: EndpointResolveOptions): number {
  if (typeof opts?.uid === "number") {
    return opts.uid;
  }
  if (typeof process.getuid === "function") {
    return process.getuid();
  }
  try {
    const uid = os.userInfo().uid;
    if (typeof uid === "number" && uid >= 0) {
      return uid;
    }
  } catch {
    // Ignore userInfo errors.
  }
  return 0;
}

function unixSocketPathFor(
  stateDir: string,
  directName: string,
  shortPrefix: string,
  opts?: EndpointResolveOptions
): string {
  const env = envOf(opts);
  const direct = path.posix.join(stateDir, directName);
  const forceVal = env["WOT_FORCE_RUNTIME_SOCK"] ?? "";
  const forceRuntime =
    forceVal === "1" || forceVal.toLowerCase() === "true";
  if (
    !forceRuntime &&
    Buffer.byteLength(direct, "utf8") <= MAX_SAFE_UNIX_SOCK_BYTES
  ) {
    return direct;
  }

  const canon = canonicalStateDirForHash(stateDir);
  const hex = blake3Hex(canon);
  const sockName = `${shortPrefix}-${hex.slice(0, 16)}.sock`;
  const uid = unixRuntimeUid(opts);

  const candidates: string[] = [];
  const xdgRuntime = env["XDG_RUNTIME_DIR"];
  if (xdgRuntime && xdgRuntime.length > 0) {
    candidates.push(path.posix.join(xdgRuntime, "wot"));
  }
  const tmpBase = opts?.tmpDir ?? os.tmpdir();
  candidates.push(path.posix.join(tmpBase, `wot-${uid}`));
  candidates.push(`/tmp/wot-${uid}`);

  for (const base of candidates) {
    const cand = path.posix.join(base, sockName);
    if (Buffer.byteLength(cand, "utf8") <= MAX_SAFE_UNIX_SOCK_BYTES) {
      return cand;
    }
  }
  return path.posix.join(`/tmp/wot-${uid}`, sockName);
}

export function resolveScmSocketPathForStateDir(
  stateDir: string,
  opts?: EndpointResolveOptions
): string {
  if (platformOf(opts) === "win32") {
    const user = sanitizePipeComponent(resolveWorkstationUserId(opts));
    const suffix = windowsStatePipeSuffix(stateDir, opts);
    return `\\\\.\\pipe\\wot-scm-${user}${suffix}`;
  }
  return unixSocketPathFor(stateDir, "scm.sock", "scm", opts);
}

export function resolveDefaultScmSocketPath(
  wsRoot?: string,
  opts?: EndpointResolveOptions
): string {
  const stateDir = resolveStateDir(wsRoot, opts);
  return resolveScmSocketPathForStateDir(stateDir, opts);
}

export function readScmCookie(
  overrideCookiePath?: string,
  wsRoot?: string,
  opts?: EndpointResolveOptions
): string | undefined {
  const pMod = pathModFor(opts);
  const candidate =
    overrideCookiePath && overrideCookiePath.trim().length > 0
      ? overrideCookiePath.trim()
      : pMod.join(resolveStateDir(wsRoot, opts), "daemon.cookie");
  try {
    if (fs.existsSync(candidate)) {
      const raw = fs.readFileSync(candidate, "utf8").trim();
      if (raw.length > 0) {
        return raw;
      }
    }
  } catch {
    // Ignore unreadable cookie file.
  }
  return undefined;
}

export function resolveDefaultScmEndpoint(
  socketOverride?: string,
  cookieOverride?: string,
  wsRoot?: string,
  opts?: EndpointResolveOptions
): ScmEndpointConfig {
  const stateDir = resolveStateDir(wsRoot, opts);
  const pMod = pathModFor(opts);
  const socketPath =
    socketOverride && socketOverride.trim().length > 0
      ? socketOverride.trim()
      : resolveScmSocketPathForStateDir(stateDir, opts);
  const cookiePath =
    cookieOverride && cookieOverride.trim().length > 0
      ? cookieOverride.trim()
      : pMod.join(stateDir, "daemon.cookie");
  const cookie = readScmCookie(cookiePath, wsRoot, opts);
  return {
    socketPath,
    cookie,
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

function isWindowsPathStyle(p: string, opts?: EndpointResolveOptions): boolean {
  return (
    platformOf(opts) === "win32" ||
    /^[A-Za-z]:[\\/]/.test(p) ||
    p.startsWith("\\\\")
  );
}

export function toWorkspaceRelativePosix(
  wsRoot: string,
  filePath: string
): string | undefined {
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

// ── 8-Byte Binary Length-Prefixed JSON Wire Codec ────────────────────────────

export function encodeScmFrame(headerObj: Record<string, unknown>): Buffer {
  const jsonText = JSON.stringify(headerObj);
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
  if (buf[0] === ERLANG_ETF_MAGIC) {
    throw new Error("rejected Erlang External Term Format (byte 131)");
  }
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

// ── Base Content Reconstruction, Blame Formatting & Hunk Cursor Matching ─────

export function formatBlameAnnotation(entry: ScmBlameLine): string {
  const by = entry.by || "unknown";
  const hasMainSeq =
    typeof entry.main_seq === "number" && entry.main_seq > 0;
  const prefix =
    entry.change_prefix && entry.change_prefix.trim().length > 0
      ? entry.change_prefix.trim()
      : undefined;

  let origin: string;
  if (prefix && hasMainSeq) {
    origin = `${prefix} (main@${entry.main_seq})`;
  } else if (prefix) {
    origin = prefix;
  } else if (hasMainSeq) {
    origin = `main@${entry.main_seq}`;
  } else if (entry.rev && entry.rev.trim().length > 0) {
    origin = entry.rev.trim().replace(/^blake3:/, "").slice(0, 12);
  } else {
    origin = "working";
  }

  const rawSummary =
    entry.summary && entry.summary.trim().length > 0
      ? entry.summary
      : entry.desc;
  const summary = rawSummary
    ? (rawSummary.split(/\r?\n/, 1)[0] ?? "").trim()
    : "";
  return summary.length > 0
    ? `  ${by} · ${origin} — ${summary}`
    : `  ${by} · ${origin}`;
}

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

  request<T = unknown>(
    op: string,
    params: Record<string, unknown>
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
    const encoded = encodeScmFrame(payload);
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

  scmDescribe(wsRoot: string, message: string): Promise<ScmDescribeData> {
    return this.request<ScmDescribeData>("scm_describe", {
      ws_root: wsRoot,
      message,
    });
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

export function encodeBaseUri(
  vscode: VscodeApi,
  wsRoot: string,
  relPath: string,
  oldPath?: string
): Uri {
  const query =
    oldPath && oldPath.length > 0 && oldPath !== relPath
      ? `ws=${encodeURIComponent(wsRoot)}&old=${encodeURIComponent(oldPath)}`
      : `ws=${encodeURIComponent(wsRoot)}`;
  return vscode.Uri.parse(
    `${WOT_BASE_SCHEME}:${encodePathSegments(relPath)}?${query}`
  );
}

export function decodeBaseUri(
  uri: Uri
): { wsRoot: string; relPath: string; oldPath?: string } | undefined {
  const relPath = safeDecodeURIComponent(uri.path).replace(/^\/+/, "");
  const wsMatch = /(?:^|&)ws=([^&]+)/.exec(uri.query);
  if (!wsMatch || !wsMatch[1] || !relPath) {
    return undefined;
  }
  const oldMatch = /(?:^|&)old=([^&]+)/.exec(uri.query);
  const oldPath =
    oldMatch && oldMatch[1] ? safeDecodeURIComponent(oldMatch[1]) : undefined;
  return {
    wsRoot: safeDecodeURIComponent(wsMatch[1]),
    relPath,
    oldPath,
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
  private readonly renamedFromByPath = new Map<string, string>();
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
        const oldPath = this.renamedFromByPath.get(rel);
        return encodeBaseUri(this.vscode, this.wsRoot, rel, oldPath);
      },
    };
    this.scm.inputBox.placeholder = "Describe @ change (wot desc)";
    this.scm.acceptInputCommand = {
      command: "wot.describe",
      title: "Describe Active Change (@)",
    };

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
    this.statusBar.tooltip =
      "Wot workspace status (connecting to scm-server; click to refresh)";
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
    return resolveDefaultScmEndpoint(sock, cookie, this.wsRoot);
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
            const targetPath = parsed.oldPath ?? parsed.relPath;
            const diff = await this.client.scmHunkDiff(
              parsed.wsRoot,
              targetPath
            );
            if (typeof diff.base_content === "string") {
              return diff.base_content;
            }
            if (typeof diff.original_content === "string") {
              return diff.original_content;
            }
            const absPath = path.join(parsed.wsRoot, targetPath);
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
              encodeBaseUri(
                vscode,
                this.wsRoot,
                rel,
                this.renamedFromByPath.get(rel)
              )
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

    // 1. Conflicted resources (origin labels: your change / base / incoming, never legacy Git labels).
    //    Collected first so conflicted files are never double-counted in `changed` or `untracked`.
    const conflictSet = new Set<string>();
    const conflictStates: SourceControlResourceState[] = [];
    const addConflictState = (cPath: string, sidesRaw?: string[]): void => {
      if (!cPath || conflictSet.has(cPath)) {
        return;
      }
      conflictSet.add(cPath);
      const sides =
        !sidesRaw || sidesRaw.length === 0
          ? "your change / base / incoming"
          : sidesRaw.join(" vs ");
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
    };

    for (const raw of status.conflicts ?? []) {
      if (typeof raw === "string") {
        addConflictState(raw);
      } else {
        addConflictState(raw.path, raw.sides);
      }
    }

    // 2. Changed resources (defensively deduplicated against `conflictSet` and `item.is_conflict`).
    this.renamedFromByPath.clear();
    const changedSeen = new Set<string>();
    const changedStates: SourceControlResourceState[] = [];
    for (const raw of status.changed ?? []) {
      const item: ScmChangedItem =
        typeof raw === "string" ? { path: raw, op: "mod" } : raw;
      if (item.is_conflict) {
        addConflictState(item.path);
        continue;
      }
      if (conflictSet.has(item.path) || changedSeen.has(item.path)) {
        continue;
      }
      changedSeen.add(item.path);
      if (item.old_path && item.old_path.length > 0 && item.old_path !== item.path) {
        this.renamedFromByPath.set(item.path, item.old_path);
      }
      const abs = path.join(this.wsRoot, item.path);
      const uri = vscode.Uri.file(abs);
      const baseUri = encodeBaseUri(
        vscode,
        this.wsRoot,
        item.path,
        item.old_path
      );
      const opLabel = describeOp(item);
      const diffTitle =
        item.old_path && item.old_path !== item.path
          ? `${item.old_path} → ${item.path} (base ↔ your change)`
          : `${item.path} (base ↔ your change)`;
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
                arguments: [baseUri, uri, diffTitle],
              },
      });
    }
    this.conflictsGroup.resourceStates = conflictStates;
    this.changedGroup.resourceStates = changedStates;

    // 3. Untracked resources (deduplicated against conflicts and changed).
    const untrackedSeen = new Set<string>();
    const untrackedStates: SourceControlResourceState[] = [];
    for (const raw of status.untracked ?? []) {
      const uPath = typeof raw === "string" ? raw : raw.path;
      if (
        !uPath ||
        conflictSet.has(uPath) ||
        changedSeen.has(uPath) ||
        untrackedSeen.has(uPath)
      ) {
        continue;
      }
      untrackedSeen.add(uPath);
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

    // 4. Input box placeholder & status bar (`main@N` only when `main_seq > 0`; never `main@0`).
    const changeLabel =
      status.change_prefix ??
      (status.change_id ? status.change_id.slice(0, 8) : "working");
    const mainLabel =
      typeof status.main_seq === "number" && status.main_seq > 0
        ? `main@${status.main_seq}`
        : "main";
    const singleLineDesc = status.description
      ? (status.description.split(/\r?\n/, 1)[0] ?? "").trim()
      : "";
    this.scm.inputBox.placeholder =
      singleLineDesc.length > 0
        ? `Describe @ change (current: ${singleLineDesc})`
        : "Describe @ change (wot desc)";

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
      const cid =
        w.prefix ?? w.change_prefix ?? w.change_id ?? "active change";
      const line1Start =
        typeof w.start_line === "number" && w.start_line >= 1
          ? Math.floor(w.start_line)
          : typeof w.line === "number" && w.line >= 1
            ? Math.floor(w.line)
            : 1;
      const line1End =
        typeof w.end_line === "number" && w.end_line >= 1
          ? Math.floor(w.end_line)
          : line1Start;
      const startLine = line1Start - 1;
      const endLine = Math.max(startLine, line1End - 1);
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

  async describeActiveChange(explicitMessage?: string): Promise<void> {
    let raw =
      typeof explicitMessage === "string"
        ? explicitMessage
        : this.scm.inputBox.value ?? "";
    if (
      raw.trim().length === 0 &&
      explicitMessage === undefined &&
      typeof this.vscode.window.showInputBox === "function"
    ) {
      const prompted = await this.vscode.window.showInputBox({
        prompt: "Describe active @ change",
        placeHolder: "Describe @ change (wot desc)",
      });
      if (prompted === undefined) {
        return;
      }
      raw = prompted;
    }
    const message = raw.trim();
    if (message.length === 0) {
      void this.vscode.window.showInformationMessage(
        "Wot: Enter a change description in the Source Control input box."
      );
      return;
    }
    const endpoint = this.readEndpointFromConfig();
    this.client.updateEndpoint(endpoint);
    try {
      await this.client.scmDescribe(this.wsRoot, message);
      this.scm.inputBox.value = "";
      await this.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      void this.vscode.window.showErrorMessage(
        `Wot: Failed to update change description — ${msg}`
      );
    }
  }

  private findDirtyOpenDocument(relPath: string): TextDocument | undefined {
    const activeDoc = this.vscode.window.activeTextEditor?.document;
    if (activeDoc && activeDoc.uri.scheme === "file" && activeDoc.isDirty) {
      const activeRel = toWorkspaceRelativePosix(
        this.wsRoot,
        activeDoc.uri.fsPath
      );
      if (activeRel === relPath) {
        return activeDoc;
      }
    }
    for (const doc of this.vscode.workspace.textDocuments ?? []) {
      if (doc.uri.scheme === "file" && doc.isDirty) {
        const docRel = toWorkspaceRelativePosix(this.wsRoot, doc.uri.fsPath);
        if (docRel === relPath) {
          return doc;
        }
      }
    }
    return undefined;
  }

  private async ensureDocumentCleanBeforeRevert(
    relPath: string,
    explicitDoc?: TextDocument
  ): Promise<boolean> {
    const dirtyDoc =
      explicitDoc && explicitDoc.isDirty
        ? explicitDoc
        : this.findDirtyOpenDocument(relPath);
    if (!dirtyDoc || !dirtyDoc.isDirty) {
      return true;
    }
    const choice = await this.vscode.window.showWarningMessage(
      `Wot: '${relPath}' has unsaved editor changes. Save before reverting hunk(s)?`,
      "Save and Revert",
      "Cancel"
    );
    if (choice !== "Save and Revert") {
      return false;
    }
    if (typeof dirtyDoc.save !== "function") {
      void this.vscode.window.showErrorMessage(
        `Wot: Cannot revert '${relPath}' while buffer has unsaved edits; save the file first.`
      );
      return false;
    }
    const saved = await dirtyDoc.save();
    if (!saved || dirtyDoc.isDirty) {
      void this.vscode.window.showErrorMessage(
        `Wot: Could not save '${relPath}'; aborted hunk revert.`
      );
      return false;
    }
    return true;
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
    if (!(await this.ensureDocumentCleanBeforeRevert(relPath, editor.document))) {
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
      if (editor.document.isDirty) {
        void this.vscode.window.showWarningMessage(
          `Wot: '${relPath}' was modified before revert; save changes and retry.`
        );
        return;
      }
      await this.client.scmRevertHunk(this.wsRoot, relPath, hunkIdx);
      this.baseDocChangeEmitter.fire(
        encodeBaseUri(
          this.vscode,
          this.wsRoot,
          relPath,
          this.renamedFromByPath.get(relPath)
        )
      );
      await this.refresh();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      void this.vscode.window.showErrorMessage(
        `Wot: Failed to revert hunk — ${msg}`
      );
    }
  }

  async revertAllHunksInResource(
    state?: SourceControlResourceState
  ): Promise<void> {
    const uri =
      state?.resourceUri ?? this.vscode.window.activeTextEditor?.document.uri;
    if (!uri || uri.scheme !== "file") {
      return;
    }
    const relPath = toWorkspaceRelativePosix(this.wsRoot, uri.fsPath);
    if (!relPath) {
      return;
    }
    if (!(await this.ensureDocumentCleanBeforeRevert(relPath))) {
      return;
    }
    try {
      const diff = await this.client.scmHunkDiff(this.wsRoot, relPath);
      const count = diff.hunks?.length ?? 0;
      if (this.findDirtyOpenDocument(relPath)) {
        void this.vscode.window.showWarningMessage(
          `Wot: '${relPath}' was modified before revert; save changes and retry.`
        );
        return;
      }
      // Revert from last hunk index down to 0 so line offsets of earlier hunks never shift.
      for (let idx = count - 1; idx >= 0; idx -= 1) {
        await this.client.scmRevertHunk(this.wsRoot, relPath, idx);
      }
      this.baseDocChangeEmitter.fire(
        encodeBaseUri(
          this.vscode,
          this.wsRoot,
          relPath,
          this.renamedFromByPath.get(relPath)
        )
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
    void this.vscode.window.showWarningMessage(
      `Wot Radar collisions: ${summary}`
    );
  }

  openResourceDiff(state?: SourceControlResourceState): void {
    if (!state) {
      return;
    }
    const rel = toWorkspaceRelativePosix(this.wsRoot, state.resourceUri.fsPath);
    if (!rel) {
      return;
    }
    const oldPath = this.renamedFromByPath.get(rel);
    const baseUri = encodeBaseUri(this.vscode, this.wsRoot, rel, oldPath);
    const title =
      oldPath && oldPath !== rel
        ? `${oldPath} → ${rel} (base ↔ your change)`
        : `${rel} (base ↔ your change)`;
    void this.vscode.commands.executeCommand(
      "vscode.diff",
      baseUri,
      state.resourceUri,
      title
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
      const text = formatBlameAnnotation(entry);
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
  if (
    (item.op === "rename" || item.op === "renamed" || item.old_path) &&
    item.old_path
  ) {
    return `Renamed from ${item.old_path}`;
  }
  switch (item.op) {
    case "add":
      return "Added in your change";
    case "del":
      return "Deleted in your change";
    case "mode":
      return "Executable mode changed";
    case "rename":
    case "renamed":
      return "Renamed in your change";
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
    vscode.commands.registerCommand("wot.describe", (arg) =>
      controller.describeActiveChange(typeof arg === "string" ? arg : undefined)
    ),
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
