import test from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { isSafeLinkUrl, renderMarkdownSafeHtml, sanitizeAllowedFragment } from "../src/security/markdown.ts";
import { revsetForFilterChip, sortStackSpine } from "../src/views/changesView.ts";
import { classifyAttachmentTier, formatTombstoneCopy, buildAttachmentUrl } from "../src/views/attachmentCard.ts";
import { bufferToBase64Url, base64UrlToBuffer, formatStepupSummary } from "../src/views/webauthnSheet.ts";
import { formatCloseReasonLabel } from "../src/views/issuesView.ts";
import { formatCategoryLabel } from "../src/views/discussionsView.ts";
import { blake3Hex } from "../scripts/blake3.mjs";
import { buildCanonicalPayload, signDistDirectory } from "../scripts/sign-manifest.mjs";

test("markdown AST sanitizer strips scripts, event handlers, and obfuscated javascript URLs", () => {
  const xssInputs = [
    `<script>alert(1)</script>`,
    `<img src="x" onerror="alert(1)">`,
    `<svg onload="fetch('https://evil.test')"></svg>`,
    `[click me](javascript:alert(1))`,
    `[click me](java\tscript:alert(1))`,
    `[click me](vbscript:msgbox(1))`,
    `[click me](data:text/html,<script>alert(1)</script>)`,
  ];

  for (const payload of xssInputs) {
    const html = sanitizeAllowedFragment(renderMarkdownSafeHtml(payload));
    assert.ok(!html.toLowerCase().includes("<script"), `unexpected script tag in: ${html}`);
    assert.ok(!html.toLowerCase().includes("onerror="), `unexpected onerror in: ${html}`);
    assert.ok(!html.toLowerCase().includes("onload="), `unexpected onload in: ${html}`);
    assert.ok(!html.toLowerCase().includes("javascript:"), `unexpected javascript href in: ${html}`);
    assert.ok(!html.toLowerCase().includes("vbscript:"), `unexpected vbscript href in: ${html}`);
    assert.ok(!html.toLowerCase().includes("data:text/html"), `unexpected data URI href in: ${html}`);
  }

  assert.equal(isSafeLinkUrl("https://wot.example.com/docs"), true);
  assert.equal(isSafeLinkUrl("/changes/kmpq"), true);
  assert.equal(isSafeLinkUrl("javascript:alert(1)"), false);
  assert.equal(isSafeLinkUrl("java\nscript:alert(1)"), false);
});

test("mermaid code blocks render strictly inside isolated iframe without allow-same-origin", () => {
  const md = [
    "# Architecture",
    "",
    "```mermaid",
    "graph TD",
    "  A[wot-web] --> B[wotd]",
    "```",
  ].join("\n");

  const html = sanitizeAllowedFragment(renderMarkdownSafeHtml(md));
  assert.ok(html.includes('<iframe class="mermaid-frame" sandbox="allow-scripts"'));
  assert.ok(html.includes('src="/_static/mermaid-sandbox.html"'));
  assert.ok(!html.includes("allow-same-origin"));
});

test("progressive filter chips and stack spine helpers avoid git terminology", () => {
  assert.equal(revsetForFilterChip("active_stacks", "alice"), "ancestors(@) & ~ancestors(main)");
  assert.equal(revsetForFilterChip("needs_my_approval", "alice"), "review_requested(alice)");
  assert.equal(revsetForFilterChip("on_train", "alice"), "landing_queue()");
  assert.equal(revsetForFilterChip("conflicts", "alice"), "conflicts()");

  const sorted = sortStackSpine([
    { change_id: "c1", k_to_z: "kmmm", description: "base" },
    { change_id: "c2", k_to_z: "kmnp", description: "child", parent_change_id: "c1" },
  ]);
  assert.equal(sorted[0]?.change_id, "c2");
  assert.equal(sorted[1]?.change_id, "c1");

  const changesSrc = readFileSync(new URL("../src/views/changesView.ts", import.meta.url), "utf8");
  const codeSrc = readFileSync(new URL("../src/views/codeView.ts", import.meta.url), "utf8");
  assert.ok(!changesSrc.toLowerCase().includes('"ours"'));
  assert.ok(!changesSrc.toLowerCase().includes('"theirs"'));
  assert.ok(!codeSrc.toLowerCase().includes("checkout"));
});

test("blake3 pure ESM matches standard vectors and Ed25519 manifest catches 1-byte tamper", () => {
  // Official BLAKE3 empty and "abc" test vectors:
  assert.equal(
    blake3Hex(Buffer.alloc(0)),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
  );
  assert.equal(
    blake3Hex(Buffer.from("abc", "utf8")),
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
  );

  // Multi-chunk (> 4096 bytes) digest sanity matching official Rust `blake3::hash`:
  const large = Buffer.alloc(4099, 0x5a);
  assert.equal(
    blake3Hex(large),
    "3fdc14bf5e9be2e4028e05c1678942159f40ab56cf046b58723127d8c176a33f",
  );

  const dir = mkdtempSync(join(tmpdir(), "wot-web-manifest-"));
  try {
    mkdirSync(join(dir, "_static"), { recursive: true });
    writeFileSync(join(dir, "index.html"), "<!doctype html><html></html>");
    writeFileSync(join(dir, "_static", "app.js"), "console.log(1);");

    const { manifest, pubKeyHex, payload } = signDistDirectory(dir);
    const sig = Buffer.from(manifest.ed25519_sig_b64, "base64");

    // Reconstruct X.509 Ed25519 SPKI DER from raw 32-byte key and verify signature.
    const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
    const pubKey = createPublicKey({
      key: Buffer.concat([spkiPrefix, Buffer.from(pubKeyHex, "hex")]),
      format: "der",
      type: "spki",
    });
    assert.equal(verify(null, payload, pubKey, sig), true);

    // 1-byte tamper breaks BLAKE3 asset digest against signed manifest!
    writeFileSync(join(dir, "_static", "app.js"), "console.log(2);");
    const tamperedHash = blake3Hex(readFileSync(join(dir, "_static", "app.js")));
    assert.notEqual(tamperedHash, manifest.assets["_static/app.js"].blake3);

    // Tampered manifest payload fails Ed25519 verification!
    manifest.assets["_static/app.js"].blake3 = tamperedHash;
    assert.equal(verify(null, buildCanonicalPayload(manifest.assets), pubKey, sig), false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("attachment tiers force SVG/HTML/PDF safety and 410 Gone tombstone formatting", () => {
  assert.equal(classifyAttachmentTier("image/png"), "raster");
  assert.equal(classifyAttachmentTier("image/webp; charset=utf-8"), "raster");
  assert.equal(classifyAttachmentTier("image/svg+xml"), "svg");
  assert.equal(classifyAttachmentTier("video/mp4"), "video");
  assert.equal(classifyAttachmentTier("text/html"), "sandboxed");
  assert.equal(classifyAttachmentTier("application/pdf"), "sandboxed");
  assert.equal(classifyAttachmentTier("application/zip"), "sandboxed");

  assert.equal(buildAttachmentUrl("a/b", "att 1"), "/api/v1/attachments/a%2Fb/att%201");

  const tomb = formatTombstoneCopy({
    attachment_id: "att_1",
    filename: "secret.png",
    content_type: "image/png",
    byte_len: 2048,
    purged: true,
    purge_meta: { epoch: 7 },
  });
  assert.ok(tomb.what.includes("410 Gone"));
  assert.ok(tomb.what.includes("secret.png"));
  assert.ok(tomb.why.includes("audit epoch 7"));
  assert.ok(tomb.next.includes("Continue reading"));

  assert.equal(formatCategoryLabel("qa"), "Q&A");
  assert.equal(formatCategoryLabel("rfc"), "RFC");
  assert.equal(formatCloseReasonLabel("completed"), "Completed");
});

test("webauthn action-digest formatting and forge views enforce zero XSS sinks or git baggage", () => {
  const stepup = formatStepupSummary(
    { op: "purge_attachment", repo: "demo", attachment_id: "att_99" },
    "sha256:abcd",
    true,
  );
  assert.ok(stepup.title.includes("purge_attachment"));
  assert.ok(stepup.title.includes("att_99"));
  assert.ok(stepup.digestLine.includes("sha256:abcd"));
  assert.ok(stepup.guidance.includes("BE=0"));

  const sample = new Uint8Array([0, 1, 255, 42]);
  const b64u = bufferToBase64Url(sample);
  const back = new Uint8Array(base64UrlToBuffer(b64u));
  assert.deepEqual([...back], [...sample]);

  for (const rel of [
    "../src/views/attachmentCard.ts",
    "../src/views/webauthnSheet.ts",
    "../src/views/issuesView.ts",
    "../src/views/discussionsView.ts",
    "../src/views/helpers.ts",
  ]) {
    const src = readFileSync(new URL(rel, import.meta.url), "utf8");
    assert.ok(!src.includes("innerHTML"), `unexpected raw innerHTML in ${rel}`);
    assert.ok(!src.toLowerCase().includes('"ours"'), `forbidden word in ${rel}`);
    assert.ok(!src.toLowerCase().includes('"theirs"'), `forbidden word in ${rel}`);
  }
});

test("media-sw.js decrypts WebCrypto AES-256-GCM STREAM 206 byte ranges and rejects tampering", async () => {
  const swSrc = readFileSync(new URL("../public/media-sw.js", import.meta.url), "utf8");
  const modFn = new Function(swSrc + "\nreturn globalThis.__wotMediaSw;");
  const sw = modFn();

  const subtle = globalThis.crypto.subtle;
  const kEncBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) kEncBytes[i] = i + 1;
  const noncePrefix = new Uint8Array([0x11, 0x22, 0x33, 0x44]);
  const repoHash = new Uint8Array(32).fill(0xab);
  const attUuid = "0193a8b2-1111-7222-8333-444455556666";
  const attIdBytes = sw.uuidToBytes16(attUuid);

  // Two-chunk stream (`chunk_size = 16`, `plaintext_len = 24`): chunk 0 = 16B, chunk 1 = 8B (final).
  const chunkSize = 16;
  const plaintext = new Uint8Array(24);
  for (let i = 0; i < 24; i++) plaintext[i] = 65 + i;

  const aesKey = await subtle.importKey("raw", kEncBytes, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  const encryptChunk = async (idx, isFinal, slice) => {
    const iv = sw.buildStreamNonce(noncePrefix, idx, isFinal);
    const aad = sw.buildStreamAad(1, attIdBytes, repoHash, idx, isFinal, plaintext.length);
    return new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, slice));
  };

  const c0 = await encryptChunk(0, false, plaintext.subarray(0, 16));
  const c1 = await encryptChunk(1, true, plaintext.subarray(16, 24));
  const fullCiphertext = new Uint8Array(c0.length + c1.length);
  fullCiphertext.set(c0, 0);
  fullCiphertext.set(c1, c0.length);

  const toB64u = (u8) => Buffer.from(u8).toString("base64url");
  const desc = {
    attachment_id: attUuid,
    k_enc_b64: toB64u(kEncBytes),
    nonce_prefix_b64: toB64u(noncePrefix),
    aad_kek_id: 1,
    chunk_size: chunkSize,
    plaintext_len: plaintext.length,
    repo_hash_b64: toB64u(repoHash),
  };

  // Range spanning chunk 0 tail -> chunk 1 head: bytes=10-19 (10 plaintext bytes).
  const rangeSpec = sw.parseByteRange("bytes=10-19", plaintext.length);
  assert.equal(rangeSpec.isPartial, true);
  assert.equal(rangeSpec.start, 10);
  assert.equal(rangeSpec.end, 19);
  const span = sw.computeCiphertextChunkSpan(rangeSpec.start, rangeSpec.end, chunkSize, plaintext.length);
  assert.equal(span.ctStart, 0);
  assert.equal(span.ctEnd, fullCiphertext.length - 1);

  const decrypted = await sw.decryptStreamRange(subtle, desc, fullCiphertext, rangeSpec);
  assert.deepEqual([...decrypted], [...plaintext.subarray(10, 20)]);

  // Tampered tag MUST reject before returning plaintext!
  const tampered = fullCiphertext.slice();
  tampered[tampered.length - 1] ^= 0xff;
  await assert.rejects(() => sw.decryptStreamRange(subtle, desc, tampered, rangeSpec));
});
