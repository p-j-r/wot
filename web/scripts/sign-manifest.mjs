#!/usr/bin/env node
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { blake3Hex } from "./blake3.mjs";

const MIME_BY_EXT = {
  html: "text/html; charset=utf-8",
  js: "application/javascript; charset=utf-8",
  mjs: "application/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  json: "application/json; charset=utf-8",
  svg: "image/svg+xml",
  png: "image/png",
  txt: "text/plain; charset=utf-8",
};

export function contentTypeFor(relPath) {
  const ext = relPath.split(".").pop()?.toLowerCase() ?? "";
  return MIME_BY_EXT[ext] ?? "application/octet-stream";
}

function collectFiles(rootDir, curDir = rootDir, out = []) {
  for (const name of readdirSync(curDir)) {
    const full = join(curDir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      collectFiles(rootDir, full, out);
    } else if (st.isFile()) {
      const rel = relative(rootDir, full).replace(/\\/g, "/");
      if (rel === "static_manifest.json" || rel === "static_manifest.pubkey.hex") continue;
      out.push(rel);
    }
  }
  return out.sort();
}

export function buildCanonicalPayload(assetsMap) {
  const keys = Object.keys(assetsMap).sort();
  let text = "WOT-WEB-MANIFEST-V1\n";
  for (const k of keys) {
    const e = assetsMap[k];
    text += `${k}\t${e.size}\t${e.blake3}\n`;
  }
  return Buffer.from(text, "utf8");
}

export function signDistDirectory(distDir, pemPrivateKey = process.env.WOT_WEB_MANIFEST_PRIVKEY_PEM) {
  let privKeyObj;
  let pubKeyObj;
  if (pemPrivateKey && pemPrivateKey.trim()) {
    privKeyObj = createPrivateKey(pemPrivateKey);
    pubKeyObj = createPublicKey(privKeyObj);
  } else {
    const pair = generateKeyPairSync("ed25519");
    privKeyObj = pair.privateKey;
    pubKeyObj = pair.publicKey;
  }

  const spkiDer = pubKeyObj.export({ type: "spki", format: "der" });
  const rawPubKey = spkiDer.subarray(spkiDer.length - 32);
  const pubKeyHex = Buffer.from(rawPubKey).toString("hex");

  const files = collectFiles(distDir);
  const assets = {};
  for (const rel of files) {
    const buf = readFileSync(join(distDir, rel));
    assets[rel] = {
      blake3: blake3Hex(buf),
      size: buf.length,
      content_type: contentTypeFor(rel),
    };
  }

  const payload = buildCanonicalPayload(assets);
  const sig = sign(null, payload, privKeyObj);
  const manifest = {
    v: 1,
    assets,
    ed25519_sig_b64: sig.toString("base64"),
  };
  writeFileSync(join(distDir, "static_manifest.json"), JSON.stringify(manifest, null, 2));
  writeFileSync(join(distDir, "static_manifest.pubkey.hex"), `${pubKeyHex}\n`);
  return { manifest, pubKeyHex, payload };
}

export function isCliEntrypoint(importMetaUrl, argv1 = process.argv[1]) {
  if (!argv1) return false;
  try {
    if (importMetaUrl === pathToFileURL(resolve(argv1)).href) return true;
    if (importMetaUrl === pathToFileURL(argv1).href) return true;
    return importMetaUrl === pathToFileURL(realpathSync(argv1)).href;
  } catch {
    return false;
  }
}

if (isCliEntrypoint(import.meta.url, process.argv[1])) {
  const distDir = process.argv[2] ?? join(process.cwd(), "dist");
  const res = signDistDirectory(distDir);
  console.log(`Signed ${Object.keys(res.manifest.assets).length} assets (pubkey: ${res.pubKeyHex})`);
}
