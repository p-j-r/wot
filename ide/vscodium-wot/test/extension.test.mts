import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";

const requireCjs = createRequire(import.meta.url);
const ext = requireCjs("../out/extension.js") as typeof import("../src/extension");
const pkgJson = JSON.parse(
  fs.readFileSync(new URL("../package.json", import.meta.url), "utf8")
);

function makeTempDir(prefix = "wot-vsc-test-"): string {
  // Keep base inside `/tmp` so default Unix socket paths stay well under 96 bytes unless testing >96B.
  const base = fs.existsSync("/tmp") ? "/tmp" : os.tmpdir();
  return fs.mkdtempSync(path.join(base, prefix));
}

function seqBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = i % 251;
  }
  return out;
}

test("blake3Hex matches official BLAKE3 test vectors across single and multi-chunk inputs", () => {
  assert.equal(
    ext.blake3Hex(""),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  );
  assert.equal(
    ext.blake3Hex("abc"),
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
  );
  assert.equal(
    ext.blake3Hex(seqBytes(64)),
    "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"
  );
  assert.equal(
    ext.blake3Hex(seqBytes(1024)),
    "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"
  );
  assert.equal(
    ext.blake3Hex(seqBytes(1025)),
    "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"
  );
  assert.equal(
    ext.blake3Hex(seqBytes(2048)),
    "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
  );
  assert.equal(
    ext.blake3Hex(seqBytes(2049)),
    "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"
  );
});

test("--plain workspace discovery, daemon.cookie resolution, and phantom env/cookie removal", () => {
  const td = makeTempDir();
  try {
    const plainWs = path.join(td, "plain-ws");
    fs.mkdirSync(path.join(plainWs, ".wot-ws"), { recursive: true });
    fs.writeFileSync(
      path.join(plainWs, ".wot-ws", "workspace.toml"),
      'ws_id = "ws-1"\nrepo_id = "demo"\nmode = "plain"\n'
    );
    const plainCookie = "a".repeat(64);
    fs.writeFileSync(
      path.join(plainWs, ".wot-ws", "daemon.cookie"),
      `${plainCookie}\n`
    );

    const globalState = path.join(td, "global-state");
    fs.mkdirSync(globalState, { recursive: true });
    // Populate phantom cookie filenames to prove they are ignored.
    for (const phantom of ["scm.cookie", "cookie", "token"]) {
      fs.writeFileSync(path.join(globalState, phantom), "phantom-cookie-value");
    }

    const opts: import("../src/extension").EndpointResolveOptions = {
      platform: "linux",
      homeDir: path.join(td, "home"),
      env: {
        HOME: path.join(td, "home"),
        WOT_STATE_DIR: globalState,
        // Phantom env vars must be completely ignored.
        XDG_STATE_HOME: path.join(td, "xdg-ignored"),
        WOT_SCM_SOCK: "/tmp/phantom-wot-scm.sock",
        WOT_SCM_COOKIE: path.join(globalState, "scm.cookie"),
      },
    };

    // 1. `--plain` workspace resolves `<ws>/.wot-ws` even when WOT_STATE_DIR is set.
    assert.equal(
      ext.resolveStateDir(plainWs, opts),
      path.join(plainWs, ".wot-ws")
    );
    assert.equal(
      ext.resolveDefaultScmSocketPath(plainWs, opts),
      path.join(plainWs, ".wot-ws", "scm.sock")
    );
    assert.equal(ext.readScmCookie(undefined, plainWs, opts), plainCookie);

    // 2. Non-plain workspace (`mode = "local_full"`) uses workstation state dir, ignoring XDG_STATE_HOME & phantom cookies.
    const fullWs = path.join(td, "full-ws");
    fs.mkdirSync(path.join(fullWs, ".wot-ws"), { recursive: true });
    fs.writeFileSync(
      path.join(fullWs, ".wot-ws", "workspace.toml"),
      'ws_id = "ws-full"\nrepo_id = "demo"\nmode = "local_full"\n'
    );
    assert.equal(ext.resolveStateDir(fullWs, opts), globalState);
    assert.equal(
      ext.resolveDefaultScmSocketPath(fullWs, opts),
      path.join(globalState, "scm.sock")
    );
    // Phantom `scm.cookie`, `cookie`, `token`, and `WOT_SCM_COOKIE` are ignored when `daemon.cookie` is absent.
    assert.equal(ext.readScmCookie(undefined, fullWs, opts), undefined);

    const globalCookie = "b".repeat(64);
    fs.writeFileSync(path.join(globalState, "daemon.cookie"), globalCookie);
    assert.equal(ext.readScmCookie(undefined, fullWs, opts), globalCookie);

    // 3. Without WOT_STATE_DIR, ignores XDG_STATE_HOME and defaults to ~/.local/state/wot.
    const defaultUnixOpts: import("../src/extension").EndpointResolveOptions = {
      platform: "linux",
      homeDir: path.join(td, "home"),
      env: {
        HOME: path.join(td, "home"),
        XDG_STATE_HOME: path.join(td, "xdg-ignored"),
      },
    };
    assert.equal(
      ext.resolveStateDir(undefined, defaultUnixOpts),
      path.join(td, "home", ".local", "state", "wot")
    );

    // 4. Symlinked `.wot-ws` is refused for `--plain` discovery.
    const symWs = path.join(td, "sym-ws");
    fs.mkdirSync(symWs, { recursive: true });
    fs.symlinkSync(
      path.join(plainWs, ".wot-ws"),
      path.join(symWs, ".wot-ws")
    );
    assert.equal(ext.resolvePlainWorkspaceStateDir(symWs, opts), undefined);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test(">96-byte Unix sun_path runtime socket fallback matches ipc.rs", () => {
  const td = makeTempDir();
  try {
    const deepStateDir = path.join(
      td,
      "very_deep_nested_workspace_directory_alpha_beta_gamma_delta",
      "subdirectory_epsilon_zeta_eta_theta_iota",
      ".wot-ws"
    );
    fs.mkdirSync(deepStateDir, { recursive: true });
    const directCandidate = path.posix.join(deepStateDir, "scm.sock");
    assert.ok(
      Buffer.byteLength(directCandidate, "utf8") > ext.MAX_SAFE_UNIX_SOCK_BYTES
    );

    const canonStateDir = fs.realpathSync(deepStateDir);
    const expectedHash16 = ext.blake3Hex(canonStateDir).slice(0, 16);
    const expectedSockName = `scm-${expectedHash16}.sock`;

    // 1. Uses $XDG_RUNTIME_DIR/wot/scm-<16-hex>.sock when XDG_RUNTIME_DIR fits <= 96 bytes.
    const xdgSock = ext.resolveScmSocketPathForStateDir(deepStateDir, {
      platform: "linux",
      uid: 1001,
      tmpDir: "/tmp",
      env: { XDG_RUNTIME_DIR: "/run/user/1001" },
    });
    assert.equal(xdgSock, `/run/user/1001/wot/${expectedSockName}`);
    assert.ok(Buffer.byteLength(xdgSock, "utf8") <= ext.MAX_SAFE_UNIX_SOCK_BYTES);

    // 2. Falls back to <tmpDir>/wot-<uid>/scm-<16-hex>.sock when XDG_RUNTIME_DIR is unset or >96 bytes.
    const overlongXdg = "/" + "r".repeat(90);
    const tmpSock = ext.resolveScmSocketPathForStateDir(deepStateDir, {
      platform: "darwin",
      uid: 501,
      tmpDir: "/var/tmp",
      env: { XDG_RUNTIME_DIR: overlongXdg },
    });
    assert.equal(tmpSock, `/var/tmp/wot-501/${expectedSockName}`);

    // 3. `WOT_FORCE_RUNTIME_SOCK=1` forces runtime socket even for short state dirs.
    const shortStateDir = path.join(td, "s");
    fs.mkdirSync(shortStateDir, { recursive: true });
    const forced = ext.resolveScmSocketPathForStateDir(shortStateDir, {
      platform: "linux",
      uid: 42,
      tmpDir: "/tmp",
      env: { WOT_FORCE_RUNTIME_SOCK: "1" },
    });
    const shortHash16 = ext
      .blake3Hex(fs.realpathSync(shortStateDir))
      .slice(0, 16);
    assert.equal(forced, `/tmp/wot-42/scm-${shortHash16}.sock`);
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("Windows named pipe resolution matches ipc.rs (workstation.toml / WOT_USER_ID + 12-hex state hash)", () => {
  const td = makeTempDir();
  try {
    const cfgFile = path.join(td, "workstation.toml");
    fs.writeFileSync(
      cfgFile,
      [
        "[user]",
        'user_id = "alice.dev"',
        "",
        "[workstation]",
        "local_store_dir = '%LOCALAPPDATA%\\wot\\local_store'",
      ].join("\n")
    );

    const winEnvBase = {
      WOT_CONFIG: cfgFile,
      LOCALAPPDATA: "C:\\Users\\Alice\\AppData\\Local",
      USERPROFILE: "C:\\Users\\Alice",
      USERNAME: "OS_USERNAME_MUST_NOT_BE_USED",
    };

    // 1. Default `%LOCALAPPDATA%\wot` state dir has NO hash suffix; user_id comes from workstation.toml (sanitized).
    const defPipe = ext.resolveDefaultScmSocketPath(undefined, {
      platform: "win32",
      env: winEnvBase,
    });
    assert.equal(defPipe, "\\\\.\\pipe\\wot-scm-alice_dev");

    // 2. Trailing slashes, forward slashes, `\\?\` prefix, and casing on default dir normalize without suffix.
    const normPipe = ext.resolveScmSocketPathForStateDir(
      "\\\\?\\c:/users/alice/appdata/local/wot\\",
      {
        platform: "win32",
        env: winEnvBase,
      }
    );
    assert.equal(normPipe, "\\\\.\\pipe\\wot-scm-alice_dev");

    // 3. Custom / `--plain` state dir appends `-<12-hex-blake3(norm_state)>` and honors WOT_USER_ID override.
    const customState = "D:\\Work\\demo\\.wot-ws";
    const expectedNorm = "d:\\work\\demo\\.wot-ws";
    const expectedSuffix = ext.blake3Hex(expectedNorm).slice(0, 12);
    const customPipe = ext.resolveScmSocketPathForStateDir(customState, {
      platform: "win32",
      env: {
        ...winEnvBase,
        WOT_USER_ID: "ci-bot",
      },
    });
    assert.equal(
      customPipe,
      `\\\\.\\pipe\\wot-scm-ci-bot-${expectedSuffix}`
    );
  } finally {
    fs.rmSync(td, { recursive: true, force: true });
  }
});

test("8-byte binary framing only: package.json omits wot.protocol, rejects ETF & JSONL, and never retries as JSONL", async () => {
  assert.equal(
    pkgJson.contributes?.configuration?.properties?.["wot.protocol"],
    undefined
  );

  // Round-trip binary frame encode/decode (including chunked boundary).
  const frame = ext.encodeScmFrame({
    v: 1,
    req_id: "r-1",
    ok: true,
    data: { hello: "wot" },
  });
  assert.equal(ext.tryDecodeScmMessage(frame.subarray(0, 5)), undefined);
  const decoded = ext.tryDecodeScmMessage(frame);
  assert.ok(decoded);
  assert.equal(decoded.consumedBytes, frame.length);
  assert.equal(decoded.reply.req_id, "r-1");
  assert.deepEqual(decoded.reply.data, { hello: "wot" });

  // Reject Erlang ETF byte 131 (outer and wrapped).
  assert.throws(
    () => ext.tryDecodeScmMessage(Buffer.from([131, 100, 0, 2, 111, 107])),
    /131/
  );
  const wrappedEtf = Buffer.alloc(10);
  wrappedEtf.writeUInt32BE(6, 0);
  wrappedEtf[4] = 131;
  assert.throws(() => ext.tryDecodeScmMessage(wrappedEtf), /131/);

  // Reject newline-delimited JSON `{...}\n` (interpreted as >4 MiB big-endian length 0x7b227622).
  const jsonlBytes = Buffer.from('{"v":1,"req_id":"r","ok":true}\n', "utf8");
  assert.throws(() => ext.tryDecodeScmMessage(jsonlBytes), /exceeds maximum/);

  // Confirm ScmSocketClient connects exactly once and never falls back to JSONL when server closes.
  const td = makeTempDir();
  const sockPath = path.join(td, "close.sock");
  let connectionCount = 0;
  const receivedPayloads: Buffer[] = [];
  const srv = net.createServer((conn) => {
    connectionCount += 1;
    conn.on("data", (chunk) => {
      receivedPayloads.push(Buffer.from(chunk));
      conn.destroy();
    });
  });
  await new Promise<void>((resolve) => srv.listen(sockPath, resolve));
  try {
    const client = new ext.ScmSocketClient({
      socketPath: sockPath,
      cookie: "c".repeat(64),
    });
    await assert.rejects(() => client.scmStatus("/ws"));
    assert.equal(
      connectionCount,
      1,
      "ScmSocketClient must not retry failed requests as JSONL"
    );
    assert.equal(receivedPayloads.length, 1);
    // First byte of binary frame for short JSON is 0x00, never 0x7b ('{').
    assert.equal(receivedPayloads[0]![0], 0);
  } finally {
    srv.close();
    fs.rmSync(td, { recursive: true, force: true });
  }
});

// ── Mock VSCodium API Harness for End-to-End WotScmController Tests ──────────

interface MockHarness {
  vscode: import("vscode").VscodeModule;
  commands: Map<string, (...args: unknown[]) => unknown>;
  executedCommands: Array<{ command: string; args: unknown[] }>;
  warnings: string[];
  errors: string[];
  infos: string[];
  nextWarningChoice: string | undefined;
  statusBar: { text: string; tooltip?: string; command?: unknown };
  scm: {
    count?: number;
    inputBox: { value: string; placeholder: string };
    acceptInputCommand?: { title: string; command: string };
    quickDiffProvider?: import("vscode").QuickDiffProvider;
  };
  groups: Record<
    string,
    { id: string; label: string; resourceStates: import("vscode").SourceControlResourceState[] }
  >;
  diagnostics: Map<string, readonly import("vscode").Diagnostic[]>;
  contentProviders: Map<string, import("vscode").TextDocumentContentProvider>;
  setActiveEditor(editor: import("vscode").TextEditor | undefined): void;
  textDocuments: import("vscode").TextDocument[];
}

function createMockVscode(wsRoot: string): MockHarness {
  const commands = new Map<string, (...args: unknown[]) => unknown>();
  const executedCommands: Array<{ command: string; args: unknown[] }> = [];
  const warnings: string[] = [];
  const errors: string[] = [];
  const infos: string[] = [];
  const groups: MockHarness["groups"] = {};
  const diagnostics = new Map<string, readonly import("vscode").Diagnostic[]>();
  const contentProviders = new Map<
    string,
    import("vscode").TextDocumentContentProvider
  >();
  const textDocuments: import("vscode").TextDocument[] = [];
  let activeEditor: import("vscode").TextEditor | undefined;

  const statusBar = {
    text: "",
    tooltip: undefined as string | undefined,
    command: undefined as unknown,
    show() {},
    hide() {},
    dispose() {},
  };

  const scmObj: MockHarness["scm"] & {
    id: string;
    label: string;
    rootUri: import("vscode").Uri | undefined;
    createResourceGroup(
      id: string,
      label: string
    ): import("vscode").SourceControlResourceGroup;
    dispose(): void;
  } = {
    id: "wot",
    label: "Wot",
    rootUri: undefined,
    count: 0,
    inputBox: { value: "", placeholder: "" },
    acceptInputCommand: undefined,
    quickDiffProvider: undefined,
    createResourceGroup(id: string, label: string) {
      const grp = {
        id,
        label,
        hideWhenEmpty: false,
        resourceStates: [] as import("vscode").SourceControlResourceState[],
        dispose() {},
      };
      groups[id] = grp;
      return grp;
    },
    dispose() {},
  };

  class MockPosition {
    readonly line: number;
    readonly character: number;
    constructor(line: number, character: number) {
      this.line = line;
      this.character = character;
    }
  }

  class MockRange {
    readonly start: MockPosition;
    readonly end: MockPosition;
    constructor(
      a: MockPosition | number,
      b: MockPosition | number,
      c?: number,
      d?: number
    ) {
      if (typeof a === "number" && typeof b === "number") {
        this.start = new MockPosition(a, b);
        this.end = new MockPosition(c ?? a, d ?? b);
      } else {
        this.start = a as MockPosition;
        this.end = b as MockPosition;
      }
    }
  }

  class MockDiagnostic {
    range: import("vscode").Range;
    message: string;
    severity: import("vscode").DiagnosticSeverity;
    source?: string;
    code?: string | number;
    constructor(
      range: import("vscode").Range,
      message: string,
      severity = 1 as import("vscode").DiagnosticSeverity
    ) {
      this.range = range;
      this.message = message;
      this.severity = severity;
    }
  }

  class MockEventEmitter<T> {
    private listeners: Array<(e: T) => unknown> = [];
    readonly event = (listener: (e: T) => unknown) => {
      this.listeners.push(listener);
      return { dispose() {} };
    };
    fire(data: T): void {
      for (const fn of this.listeners) {
        fn(data);
      }
    }
    dispose(): void {
      this.listeners = [];
    }
  }

  const makeUri = (
    scheme: string,
    uriPath: string,
    query = "",
    fsPath = uriPath
  ): import("vscode").Uri => ({
    scheme,
    authority: "",
    path: uriPath,
    query,
    fragment: "",
    fsPath,
    with(ch) {
      return makeUri(
        ch.scheme ?? scheme,
        ch.path ?? uriPath,
        ch.query ?? query,
        ch.path ?? fsPath
      );
    },
    toString() {
      return query ? `${scheme}:${uriPath}?${query}` : `${scheme}:${uriPath}`;
    },
  });

  const harness: MockHarness = {
    vscode: undefined as unknown as import("vscode").VscodeModule,
    commands,
    executedCommands,
    warnings,
    errors,
    infos,
    nextWarningChoice: undefined,
    statusBar,
    scm: scmObj,
    groups,
    diagnostics,
    contentProviders,
    setActiveEditor(ed) {
      activeEditor = ed;
    },
    textDocuments,
  };

  harness.vscode = {
    Uri: {
      file(p: string) {
        return makeUri("file", p, "", p);
      },
      parse(raw: string) {
        const colonIdx = raw.indexOf(":");
        const scheme = colonIdx >= 0 ? raw.slice(0, colonIdx) : "file";
        const rest = colonIdx >= 0 ? raw.slice(colonIdx + 1) : raw;
        const qIdx = rest.indexOf("?");
        const p = qIdx >= 0 ? rest.slice(0, qIdx) : rest;
        const q = qIdx >= 0 ? rest.slice(qIdx + 1) : "";
        return makeUri(scheme, p, q, p);
      },
    } as unknown as typeof import("vscode").Uri,
    Position: MockPosition as unknown as typeof import("vscode").Position,
    Range: MockRange as unknown as typeof import("vscode").Range,
    Selection: MockRange as unknown as typeof import("vscode").Selection,
    ThemeColor: class {
      readonly id: string;
      constructor(id: string) {
        this.id = id;
      }
    } as unknown as typeof import("vscode").ThemeColor,
    DiagnosticSeverity: {
      Error: 0,
      Warning: 1,
      Information: 2,
      Hint: 3,
    } as unknown as typeof import("vscode").DiagnosticSeverity,
    Diagnostic: MockDiagnostic as unknown as typeof import("vscode").Diagnostic,
    EventEmitter:
      MockEventEmitter as unknown as typeof import("vscode").EventEmitter,
    StatusBarAlignment: {
      Left: 1,
      Right: 2,
    } as unknown as typeof import("vscode").StatusBarAlignment,
    scm: {
      createSourceControl(_id: string, _label: string, rootUri?: import("vscode").Uri) {
        scmObj.rootUri = rootUri;
        return scmObj as unknown as import("vscode").SourceControl;
      },
    },
    workspace: {
      workspaceFolders: [
        { uri: makeUri("file", wsRoot, "", wsRoot), name: "ws", index: 0 },
      ],
      get textDocuments() {
        return textDocuments;
      },
      getConfiguration() {
        return {
          get<T>(key: string, defaultValue?: T): T {
            if (key === "pollIntervalMs") {
              return 60_000 as unknown as T;
            }
            return defaultValue as T;
          },
        };
      },
      registerTextDocumentContentProvider(scheme, provider) {
        contentProviders.set(scheme, provider);
        return { dispose() {} };
      },
      createFileSystemWatcher() {
        return {
          onDidCreate: () => ({ dispose() {} }),
          onDidChange: () => ({ dispose() {} }),
          onDidDelete: () => ({ dispose() {} }),
          dispose() {},
        };
      },
      async openTextDocument(uri: import("vscode").Uri) {
        return textDocuments.find((d) => d.uri.fsPath === uri.fsPath)!;
      },
      onDidSaveTextDocument: () => ({ dispose() {} }),
      onDidChangeConfiguration: () => ({ dispose() {} }),
    } as unknown as typeof import("vscode").workspace,
    window: {
      get activeTextEditor() {
        return activeEditor;
      },
      onDidChangeActiveTextEditor: () => ({ dispose() {} }),
      onDidChangeTextEditorSelection: () => ({ dispose() {} }),
      createStatusBarItem() {
        return statusBar as unknown as import("vscode").StatusBarItem;
      },
      createTextEditorDecorationType() {
        return { key: "wot-blame", dispose() {} };
      },
      async showInformationMessage(msg: string) {
        infos.push(msg);
        return undefined;
      },
      async showWarningMessage(msg: string) {
        warnings.push(msg);
        return harness.nextWarningChoice;
      },
      async showErrorMessage(msg: string) {
        errors.push(msg);
        return undefined;
      },
      async showInputBox() {
        return undefined;
      },
      async showTextDocument() {
        return activeEditor!;
      },
    } as unknown as typeof import("vscode").window,
    commands: {
      registerCommand(cmd: string, cb: (...args: unknown[]) => unknown) {
        commands.set(cmd, cb);
        return { dispose() {} };
      },
      async executeCommand<T = unknown>(cmd: string, ...args: unknown[]) {
        executedCommands.push({ command: cmd, args });
        const fn = commands.get(cmd);
        return (fn ? await fn(...args) : undefined) as T;
      },
    },
    languages: {
      createDiagnosticCollection(name = "wot-radar") {
        return {
          name,
          set(uri: import("vscode").Uri, diags: readonly import("vscode").Diagnostic[] | undefined) {
            if (diags) {
              diagnostics.set(uri.fsPath, diags);
            } else {
              diagnostics.delete(uri.fsPath);
            }
          },
          delete(uri: import("vscode").Uri) {
            diagnostics.delete(uri.fsPath);
          },
          clear() {
            diagnostics.clear();
          },
          dispose() {},
        };
      },
    },
  };

  return harness;
}

test("WotScmController end-to-end: --plain auto-connect, main_seq=0, blame change_prefix, rename/conflict dedup, radar lines, scm_describe, and dirty-buffer hunk revert guard", async () => {
  const td = makeTempDir();
  const wsRoot = path.join(td, "ws");
  fs.mkdirSync(path.join(wsRoot, ".wot-ws"), { recursive: true });
  fs.mkdirSync(path.join(wsRoot, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(wsRoot, ".wot-ws", "workspace.toml"),
    'ws_id = "ws-plain"\nrepo_id = "demo"\nmode = "plain"\n'
  );
  const expectedCookie = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  fs.writeFileSync(
    path.join(wsRoot, ".wot-ws", "daemon.cookie"),
    `${expectedCookie}\n`
  );
  fs.writeFileSync(
    path.join(wsRoot, "src", "app.rs"),
    "EDITED_LINE_1\nline2\n"
  );
  fs.writeFileSync(
    path.join(wsRoot, "src", "new.rs"),
    "fn renamed_fn() {}\n"
  );

  let currentMainSeq = 0;
  let currentDesc = "";
  const seenRequests: Array<Record<string, unknown>> = [];

  const sockPath = path.join(wsRoot, ".wot-ws", "scm.sock");
  const srv = net.createServer((conn) => {
    let acc = Buffer.alloc(0);
    conn.on("data", (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      while (acc.length >= 8) {
        const frameLen = acc.readUInt32BE(0);
        if (acc.length < 4 + frameLen) {
          break;
        }
        const jsonLen = acc.readUInt32BE(4);
        const req = JSON.parse(
          acc.subarray(8, 8 + jsonLen).toString("utf8")
        ) as Record<string, unknown>;
        acc = acc.subarray(4 + frameLen);
        assert.equal(req["token"], expectedCookie);
        seenRequests.push(req);

        let data: unknown = { ok: true };
        switch (req["op"]) {
          case "scm_status":
            data = {
              change_id: "01950000-0000-7000-8000-000000000001",
              change_prefix: "kmpq",
              main_seq: currentMainSeq,
              description: currentDesc,
              // Intentionally include `src/conf.rs` in BOTH `conflicts` and `changed` to test defensive dedup!
              conflicts: ["src/conf.rs"],
              changed: [
                { path: "src/app.rs", op: "mod", is_conflict: false },
                {
                  path: "src/new.rs",
                  old_path: "src/old.rs",
                  op: "rename",
                  is_conflict: false,
                },
                { path: "src/conf.rs", op: "mod", is_conflict: true },
              ],
              untracked: ["src/scratch_note.txt", "src/conf.rs"],
              radar_warnings: [
                {
                  by: "user:bob",
                  prefix: "knrt",
                  paths: ["src/app.rs"],
                  start_line: 10,
                  end_line: 14,
                },
              ],
            };
            break;
          case "scm_describe":
            assert.equal(
              Object.prototype.hasOwnProperty.call(req, "description"),
              false,
              "scm_describe must send `message` without duplicate alias key"
            );
            currentDesc = String(req["message"] ?? "");
            data = { ok: true, description: currentDesc };
            break;
          case "scm_blame":
            data = {
              lines: [
                {
                  line_no: 1,
                  main_seq: 0,
                  rev: "blake3:" + "f".repeat(64),
                  change_prefix: "kmpq",
                  by: "user:alice",
                  summary: "draft edit in @",
                },
                {
                  line_no: 2,
                  main_seq: 5,
                  rev: "blake3:" + "e".repeat(64),
                  change_prefix: "klmn",
                  by: "user:carol",
                  summary: "initial seed",
                },
              ],
            };
            break;
          case "scm_hunk_diff":
            if (req["path"] === "src/old.rs") {
              data = {
                path: "src/old.rs",
                hunks: [
                  {
                    hunk_idx: 0,
                    old_start: 1,
                    old_count: 1,
                    new_start: 1,
                    new_count: 0,
                    lines: [{ tag: "-", text: "fn original_old_fn() {}\n" }],
                  },
                ],
              };
            } else {
              data = {
                path: "src/app.rs",
                hunks: [
                  {
                    hunk_idx: 0,
                    old_start: 1,
                    old_count: 1,
                    new_start: 1,
                    new_count: 1,
                    lines: [
                      { tag: "-", text: "line1\n" },
                      { tag: "+", text: "EDITED_LINE_1\n" },
                    ],
                  },
                ],
              };
            }
            break;
          case "scm_revert_hunk":
            data = {
              ok: true,
              path: req["path"],
              hunk_idx: req["hunk_idx"],
              remaining_hunks: 0,
            };
            break;
        }

        const replyFrame = ext.encodeScmFrame({
          v: 1,
          req_id: req["req_id"],
          ok: true,
          data,
        });
        conn.write(replyFrame);
      }
    });
  });

  await new Promise<void>((resolve) => srv.listen(sockPath, resolve));
  const harness = createMockVscode(wsRoot);
  const subscriptions: import("vscode").Disposable[] = [];
  const controller = ext.activateWithVscode(
    { subscriptions, extensionPath: td },
    harness.vscode
  )!;

  try {
    // Active editor on `src/app.rs` line 0 (1-based line 1), initially clean.
    let docDirty = false;
    let saveCalls = 0;
    let latestDecorations: readonly import("vscode").DecorationOptions[] = [];
    const appFilePath = path.join(wsRoot, "src", "app.rs");
    const appUri = harness.vscode.Uri.file(appFilePath);
    const mockDoc: import("vscode").TextDocument = {
      uri: appUri,
      fileName: appFilePath,
      lineCount: 2,
      get isDirty() {
        return docDirty;
      },
      getText() {
        return "EDITED_LINE_1\nline2\n";
      },
      lineAt(line: number) {
        return {
          text: line === 0 ? "EDITED_LINE_1" : "line2",
          range: new harness.vscode.Range(line, 0, line, 13),
        };
      },
      async save() {
        saveCalls += 1;
        docDirty = false;
        return true;
      },
    };
    harness.textDocuments.push(mockDoc);
    let activeLine0 = 0;
    const mockEditor: import("vscode").TextEditor = {
      document: mockDoc,
      get selection() {
        const pos = new harness.vscode.Position(activeLine0, 0);
        return {
          start: pos,
          end: pos,
          anchor: pos,
          active: pos,
        };
      },
      set selection(_s) {},
      setDecorations(_type, opts) {
        latestDecorations = opts as readonly import("vscode").DecorationOptions[];
      },
    };
    harness.setActiveEditor(mockEditor);

    await controller.refresh();

    // 1. `--plain` workspace connected cleanly; `main_seq: 0` renders `main` (NEVER `main@0`).
    assert.ok(!harness.statusBar.text.includes("daemon offline"));
    assert.ok(!harness.statusBar.text.includes("main@0"));
    assert.equal(
      harness.statusBar.text,
      "$(git-branch) @ kmpq | main $(alert) 1 $(broadcast) 1"
    );

    // 2. Conflict badge deduplication + `old_path` rename + `untracked`:
    //    - `conflicts`: 1 (`src/conf.rs`)
    //    - `changed`: 2 (`src/app.rs`, `src/new.rs` — `src/conf.rs` excluded!)
    //    - `untracked`: 1 (`src/scratch_note.txt` — `src/conf.rs` excluded!)
    //    - `scm.count` == 4 (no double-counting!)
    assert.equal(harness.groups["conflicts"]!.resourceStates.length, 1);
    assert.equal(harness.groups["changed"]!.resourceStates.length, 2);
    assert.equal(harness.groups["untracked"]!.resourceStates.length, 1);
    assert.equal(harness.scm.count, 4);

    const renameState = harness.groups["changed"]!.resourceStates.find((s) =>
      s.resourceUri.fsPath.endsWith(path.join("src", "new.rs"))
    )!;
    assert.equal(renameState.decorations?.tooltip, "Renamed from src/old.rs");
    assert.equal(
      renameState.command?.arguments?.[2],
      "src/old.rs → src/new.rs (base ↔ your change)"
    );

    // Base content provider reconstructs renamed file's base from `src/old.rs`.
    const baseProvider = harness.contentProviders.get(ext.WOT_BASE_SCHEME)!;
    const renameBaseUri = renameState.command
      ?.arguments?.[0] as import("vscode").Uri;
    const baseText = await baseProvider.provideTextDocumentContent(
      renameBaseUri,
      {
        isCancellationRequested: false,
        onCancellationRequested: () => ({ dispose() {} }),
      }
    );
    assert.equal(baseText, "fn original_old_fn() {}\n");

    // 3. Blame renders `change_prefix` + summary (never `main@0` or `blake3:...`).
    assert.equal(latestDecorations.length, 1);
    assert.equal(
      latestDecorations[0]!.renderOptions?.after?.contentText,
      "  user:alice · kmpq — draft edit in @"
    );
    activeLine0 = 1;
    await controller.refresh();
    assert.equal(
      latestDecorations[0]!.renderOptions?.after?.contentText,
      "  user:carol · klmn (main@5) — initial seed"
    );
    // Also verify graceful legacy fallback on `formatBlameAnnotation`.
    assert.equal(
      ext.formatBlameAnnotation({
        by: "alice",
        main_seq: 7,
        rev: "blake3:" + "a".repeat(64),
      }),
      "  alice · main@7"
    );
    assert.equal(
      ext.formatBlameAnnotation({
        by: "alice",
        rev: "blake3:0123456789abcdef0123456789abcdef",
      }),
      "  alice · 0123456789ab"
    );

    // 4. `main_seq > 0` renders `main@12`.
    currentMainSeq = 12;
    await controller.refresh();
    assert.ok(harness.statusBar.text.includes("@ kmpq | main@12"));

    // 5. `radar_warnings` `start_line: 10, end_line: 14` maps to 0-based Range(9, 0, 13, 200).
    const appDiags = harness.diagnostics.get(appFilePath);
    assert.ok(appDiags && appDiags.length === 1);
    assert.equal(appDiags[0]!.range.start.line, 9);
    assert.equal(appDiags[0]!.range.end.line, 13);

    // 6. `scm.inputBox` + `scm_describe` via `acceptInputCommand` (`wot.describe`).
    assert.equal(harness.scm.acceptInputCommand?.command, "wot.describe");
    harness.scm.inputBox.value = "  feat: wire scm_describe inputBox  ";
    await harness.vscode.commands.executeCommand("wot.describe");
    assert.equal(currentDesc, "feat: wire scm_describe inputBox");
    assert.equal(harness.scm.inputBox.value, "");
    assert.ok(
      harness.scm.inputBox.placeholder.includes(
        "feat: wire scm_describe inputBox"
      )
    );

    // 7. Dirty-buffer guard before `scm_revert_hunk`:
    activeLine0 = 0;
    docDirty = true;
    harness.nextWarningChoice = "Cancel";
    const revertsBeforeCancel = seenRequests.filter(
      (r) => r["op"] === "scm_revert_hunk"
    ).length;
    await controller.revertHunkAtCursor();
    await controller.revertAllHunksInResource({ resourceUri: appUri });
    const revertsAfterCancel = seenRequests.filter(
      (r) => r["op"] === "scm_revert_hunk"
    ).length;
    assert.equal(
      revertsAfterCancel,
      revertsBeforeCancel,
      "dirty buffer must never be reverted on disk when user cancels"
    );
    assert.equal(saveCalls, 0);

    // Now confirm `"Save and Revert"` saves the dirty document first and then calls `scm_revert_hunk`.
    harness.nextWarningChoice = "Save and Revert";
    await controller.revertHunkAtCursor();
    assert.equal(saveCalls, 1);
    assert.equal(docDirty, false);
    const revertReqs = seenRequests.filter(
      (r) => r["op"] === "scm_revert_hunk"
    );
    assert.equal(revertReqs.length, 1);
    assert.equal(revertReqs[0]!["path"], "src/app.rs");
    assert.equal(revertReqs[0]!["hunk_idx"], 0);
  } finally {
    for (const sub of subscriptions) {
      sub.dispose();
    }
    srv.close();
    fs.rmSync(td, { recursive: true, force: true });
  }
});
