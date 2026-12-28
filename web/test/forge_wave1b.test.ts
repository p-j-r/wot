import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import type { SseEventName } from "../src/api/client.ts";
import type { WotRpcClient } from "../src/api/rpcClient.ts";
import {
  CANONICAL_SSE_EVENTS,
  WotSseClient,
  buildSseEventsUrl,
  type EventSourceLike,
  type SseUpdate,
} from "../src/api/sseClient.ts";
import { SUBSCRIBED_EVENTS } from "../src/app.ts";
import {
  filterChangesByChipAndRevset,
  inferChipFromRevset,
  renderChangesView,
  revsetForFilterChip,
  type ChangeFilterChip,
  type StackChangeItem,
} from "../src/views/changesView.ts";
import { isCliEntrypoint } from "../scripts/sign-manifest.mjs";

test("package.json and package-lock.json align version to 0.3.0", () => {
  const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
    version: string;
  };
  const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8")) as {
    version: string;
    packages?: Record<string, { version?: string }>;
  };
  assert.equal(pkg.version, "0.3.0");
  assert.equal(lock.version, "0.3.0");
  assert.equal(lock.packages?.[""]?.version, "0.3.0");
});

test("sign-manifest.mjs CLI entrypoint handles cross-platform pathToFileURL and spaces in paths", () => {
  const scriptUrl = new URL("../scripts/sign-manifest.mjs", import.meta.url);
  const scriptPath = fileURLToPath(scriptUrl);
  const relFromCwd = relative(process.cwd(), scriptPath);

  assert.equal(isCliEntrypoint(scriptUrl.href, scriptPath), true);
  assert.equal(isCliEntrypoint(scriptUrl.href, relFromCwd), true);
  assert.equal(isCliEntrypoint(scriptUrl.href, ""), false);
  assert.equal(isCliEntrypoint(scriptUrl.href, join(process.cwd(), "other-script.mjs")), false);

  // Subprocess CLI invocation on a directory containing spaces must write signed manifest & pubkey!
  const baseTmp = mkdtempSync(join(tmpdir(), "wot sign cli "));
  try {
    const distDir = join(baseTmp, "dist out");
    mkdirSync(distDir, { recursive: true });
    writeFileSync(join(distDir, "index.html"), "<!doctype html><title>Wot</title>");

    const stdout = execFileSync(process.execPath, [scriptPath, distDir], { encoding: "utf8" });
    assert.ok(stdout.includes("Signed 1 assets"), `unexpected CLI output: ${stdout}`);
    assert.equal(existsSync(join(distDir, "static_manifest.json")), true);
    assert.equal(existsSync(join(distDir, "static_manifest.pubkey.hex")), true);

    // Verify source explicitly uses pathToFileURL rather than brittle `file://${process.argv[1]}`.
    const scriptSrc = readFileSync(scriptPath, "utf8");
    assert.ok(scriptSrc.includes("pathToFileURL("));
    assert.ok(!scriptSrc.includes("`file://${process.argv[1]}`"));
    // Also check Windows-style URL round-trip via pathToFileURL:
    const fakeHref = pathToFileURL(scriptPath).href;
    assert.equal(isCliEntrypoint(fakeHref, scriptPath), true);
  } finally {
    rmSync(baseTmp, { recursive: true, force: true });
  }
});

test("SSE subscription uses canonical 20 Wave 1A event names without stale names or duplicate listeners", () => {
  const schema = JSON.parse(
    readFileSync(new URL("../src/api/wot-api.schema.json", import.meta.url), "utf8"),
  ) as { ir: { sse_events: Array<{ event: string }> } };
  const schemaEvents = schema.ir.sse_events.map((e) => e.event);

  assert.equal(CANONICAL_SSE_EVENTS.length, 20);
  assert.deepEqual([...CANONICAL_SSE_EVENTS], schemaEvents);
  assert.deepEqual([...SUBSCRIBED_EVENTS], schemaEvents);

  const staleNames = [
    "main_advanced",
    "change_updated",
    "check_finished",
    "workspace_conflict",
    "review_comment",
    "handoff",
  ];
  for (const stale of staleNames) {
    assert.ok(! (CANONICAL_SSE_EVENTS as readonly string[]).includes(stale), `stale event ${stale} present`);
  }

  const url = buildSseEventsUrl("wot-core", ["change_landed", "change_landed", "issue_created"], 42);
  assert.equal(
    url,
    "/api/v1/events?repo=wot-core&events=change_landed%2Cissue_created&last_event_id=42",
  );

  // Mock EventSource verifying `resync_required` is registered once and `change_landed` delivers main_seq.
  const listeners = new Map<string, Array<(ev: MessageEvent<string>) => void>>();
  let openedUrl = "";
  const mockEs: EventSourceLike = {
    onopen: null,
    onerror: null,
    addEventListener(type, cb) {
      const arr = listeners.get(type) ?? [];
      arr.push(cb);
      listeners.set(type, arr);
    },
    close() {},
  };

  const sse = new WotSseClient((u) => {
    openedUrl = u;
    return mockEs;
  });
  const received: SseUpdate[] = [];
  const statuses: string[] = [];
  sse.connect(
    "demo",
    SUBSCRIBED_EVENTS,
    (ev) => received.push(ev),
    (st) => statuses.push(st),
  );

  assert.ok(openedUrl.startsWith("/api/v1/events?repo=demo&events="));
  assert.equal(listeners.get("resync_required")?.length, 1);
  assert.equal(listeners.get("change_landed")?.length, 1);

  mockEs.onopen?.(new Event("open"));
  assert.deepEqual(statuses, ["connected"]);

  for (const cb of listeners.get("change_landed") ?? []) {
    cb({ lastEventId: "19", data: JSON.stringify({ main_seq: 144, change_id: "c1" }) } as MessageEvent<string>);
  }
  for (const cb of listeners.get("resync_required") ?? []) {
    cb({ lastEventId: "20", data: JSON.stringify({ oldest_retained_seq: 10 }) } as MessageEvent<string>);
  }
  assert.equal(received.length, 2);
  assert.equal(received[0]?.event, "change_landed");
  assert.equal(received[0]?.seq, 19);
  assert.equal(received[0]?.payload.main_seq, 144);
  assert.equal(received[1]?.event, "resync_required");
  assert.equal(received[1]?.seq, 20);
  sse.disconnect();
});

test("ChangesView chip and revset filtering filters changes accurately and drives status RPC", async () => {
  const sample: StackChangeItem[] = [
    {
      change_id: "0193a8b2-0001",
      k_to_z: "kmpq",
      description: "Add passkey step-up guard",
      status: "open",
      owner: "alice",
      changed_paths: ["native/wot_web/src/webauthn.rs"],
      owners: [{ path_prefix: "native/wot_web/", needed: 1, owners: ["bob"] }],
    },
    {
      change_id: "0193a8b2-0002",
      k_to_z: "kmrx",
      description: "Refactor landing batch queue",
      status: "queued",
      owner: "user:bob",
      parent_change_id: "0193a8b2-0001",
      owners: [{ path_prefix: "apps/wot_core/", needed: 1, owners: ["alice", "carol"] }],
    },
    {
      change_id: "0193a8b2-0003",
      k_to_z: "knst",
      description: "Fix parser conflict on schema",
      status: "open",
      owner: "alice",
      conflicts: [{ path: "src/parser.rs", base_rev: "blake3:1234" }],
    },
    {
      change_id: "0193a8b2-0004",
      k_to_z: "kpvw",
      description: "Already landed baseline",
      status: "landed",
      owner: "alice",
    },
  ];

  // 1. Chip filtering:
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "all", revsetForFilterChip("all", "alice"), "alice").map((c) => c.k_to_z),
    ["kmpq", "kmrx", "knst", "kpvw"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(
      sample,
      "active_stacks",
      revsetForFilterChip("active_stacks", "alice"),
      "alice",
    ).map((c) => c.k_to_z),
    ["kmpq", "kmrx", "knst"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "mine", revsetForFilterChip("mine", "bob"), "bob").map((c) => c.k_to_z),
    ["kmrx"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(
      sample,
      "needs_my_approval",
      revsetForFilterChip("needs_my_approval", "alice"),
      "alice",
    ).map((c) => c.k_to_z),
    ["kmrx"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(
      sample,
      "on_train",
      revsetForFilterChip("on_train", "alice"),
      "alice",
    ).map((c) => c.k_to_z),
    ["kmrx"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(
      sample,
      "conflicts",
      revsetForFilterChip("conflicts", "alice"),
      "alice",
    ).map((c) => c.k_to_z),
    ["knst"],
  );

  // 2. Compound & custom revset expressions:
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "all", "author(alice) & ~conflicts() & ~ancestors(main)", "alice").map(
      (c) => c.k_to_z,
    ),
    ["kmpq"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "all", "desc(batch) | conflicts()", "alice").map((c) => c.k_to_z),
    ["kmrx", "knst"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "all", "file(webauthn.rs)", "alice").map((c) => c.k_to_z),
    ["kmpq"],
  );
  assert.deepEqual(
    filterChangesByChipAndRevset(sample, "all", "change(kmpq)", "alice").map((c) => c.k_to_z),
    ["kmpq"],
  );
  assert.equal(inferChipFromRevset("conflicts()", "alice", "all"), "conflicts");

  // 3. Interactive renderChangesView DOM test verifying RPC `revset` forwarding & card filtering:
  class FakeElement {
    tagName: string;
    className = "";
    textContent = "";
    value = "";
    title = "";
    style: Record<string, string> = {};
    children: FakeElement[] = [];
    attrs = new Map<string, string>();
    handlers = new Map<string, Array<(ev?: unknown) => void>>();

    constructor(tag: string) {
      this.tagName = tag.toUpperCase();
    }
    get firstChild(): FakeElement | null {
      return this.children[0] ?? null;
    }
    appendChild(child: FakeElement): FakeElement {
      this.children.push(child);
      return child;
    }
    append(...nodes: FakeElement[]): void {
      for (const n of nodes) this.children.push(n);
    }
    removeChild(child: FakeElement): FakeElement {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      return child;
    }
    setAttribute(k: string, v: string): void {
      this.attrs.set(k, v);
    }
    addEventListener(type: string, fn: (ev?: unknown) => void): void {
      const list = this.handlers.get(type) ?? [];
      list.push(fn);
      this.handlers.set(type, list);
    }
    click(): void {
      for (const fn of this.handlers.get("click") ?? []) fn();
    }
    collectAll(): FakeElement[] {
      const out: FakeElement[] = [this];
      for (const c of this.children) out.push(...c.collectAll());
      return out;
    }
  }

  const prevDoc = (globalThis as { document?: unknown }).document;
  (globalThis as { document?: unknown }).document = {
    createElement: (tag: string) => new FakeElement(tag),
  };
  try {
    const rpcCalls: Array<{ op: string; args: Record<string, unknown> }> = [];
    const mockClient = {
      async rpc(op: SseEventName | string, args: Record<string, unknown>) {
        rpcCalls.push({ op, args });
        if (op === "status") return { changes: sample };
        if (op === "radar") return { active: [{ change_id: "0193a8b2-0001", other_change_id: "kmrx" }] };
        return {};
      },
    } as unknown as WotRpcClient;

    const container = new FakeElement("div");
    let currentChip: ChangeFilterChip = "on_train";
    let currentRevset = revsetForFilterChip("on_train", "alice");

    await renderChangesView(
      container as unknown as HTMLElement,
      mockClient,
      "wot",
      "alice",
      currentChip,
      currentRevset,
      (chip, revset) => {
        currentChip = chip;
        currentRevset = revset;
      },
    );

    assert.equal(rpcCalls[0]?.op, "status");
    assert.equal(rpcCalls[0]?.args.revset, "landing_queue()");

    const stackItems1 = container.collectAll().filter((n) => n.className === "stack-item");
    assert.equal(stackItems1.length, 1);
    assert.ok(
      stackItems1[0]!
        .collectAll()
        .some((n) => n.textContent.includes("Refactor landing batch queue")),
    );

    // Click "Conflicts" chip -> updates state; re-render shows only conflicted change `knst`!
    const conflictsChipBtn = container
      .collectAll()
      .find((n) => n.tagName === "BUTTON" && n.textContent === "Conflicts");
    assert.ok(conflictsChipBtn);
    conflictsChipBtn.click();
    assert.equal(currentChip, "conflicts");
    assert.equal(currentRevset, "conflicts()");

    await renderChangesView(
      container as unknown as HTMLElement,
      mockClient,
      "wot",
      "alice",
      currentChip,
      currentRevset,
      (chip, revset) => {
        currentChip = chip;
        currentRevset = revset;
      },
    );
    assert.equal(rpcCalls[2]?.args.revset, "conflicts()");
    const stackItems2 = container.collectAll().filter((n) => n.className === "stack-item");
    assert.equal(stackItems2.length, 1);
    assert.ok(
      stackItems2[0]!
        .collectAll()
        .some((n) => n.textContent.includes("Fix parser conflict on schema")),
    );
  } finally {
    (globalThis as { document?: unknown }).document = prevDoc;
  }
});
