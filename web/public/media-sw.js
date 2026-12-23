/**
 * Project Wot Service Worker — S3/R2 `direct_encrypted` STREAM AES-256-GCM decryptor.
 *
 * Intercepts `/__wot_direct_media/<repo>/<attachment_id>`, retrieves a short-lived
 * presigned S3 GET descriptor (`Cache-Control: no-store`), aligns byte ranges to
 * 64 KiB + 16-byte AEAD chunk boundaries, verifies every GCM tag before returning
 * plaintext, and serves `206 Partial Content` for native `<video>` / `<audio>` scrubbing.
 */

const STREAM_TAG_LEN = 16;
const AAD_PREFIX = new TextEncoder().encode("wot-att-v1");

function decodeBase64Url(b64u) {
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (padded.length % 4)) % 4;
  const bin = atob(padded + "=".repeat(padLen));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function uuidToBytes16(rawId) {
  const hex = String(rawId || "")
    .trim()
    .replace(/^att_/, "")
    .replace(/^upload_/, "")
    .replace(/-/g, "");
  if (hex.length !== 32 || !/^[0-9a-fA-F]{32}$/.test(hex)) {
    throw new Error("Invalid attachment UUID");
  }
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Construct 12-byte AES-256-GCM STREAM nonce:
 * `nonce_prefix(4) || u56_be(chunkIndex)(7) || finalFlag(1)`.
 */
function buildStreamNonce(noncePrefix, chunkIndex, isFinal) {
  if (noncePrefix.length !== 4) {
    throw new Error("nonce_prefix must be 4 bytes");
  }
  const iv = new Uint8Array(12);
  iv.set(noncePrefix, 0);
  let rem = BigInt(chunkIndex);
  for (let pos = 10; pos >= 4; pos--) {
    iv[pos] = Number(rem & 0xffn);
    rem >>= 8n;
  }
  iv[11] = isFinal ? 1 : 0;
  return iv;
}

/**
 * Construct 79-byte §5.2 STREAM chunk AAD:
 * `"wot-att-v1"(10) || u32_be(aadKekId)(4) || attId(16) || repoHash(32) || u64_be(chunkIndex)(8) || finalFlag(1) || u64_be(plaintextLen)(8)`.
 */
function buildStreamAad(aadKekId, attIdBytes, repoHashBytes, chunkIndex, isFinal, plaintextLen) {
  if (attIdBytes.length !== 16 || repoHashBytes.length !== 32) {
    throw new Error("Invalid AAD domain lengths");
  }
  const aad = new Uint8Array(79);
  aad.set(AAD_PREFIX, 0);
  const dv = new DataView(aad.buffer);
  dv.setUint32(10, aadKekId >>> 0, false);
  aad.set(attIdBytes, 14);
  aad.set(repoHashBytes, 30);
  dv.setBigUint64(62, BigInt(chunkIndex), false);
  aad[70] = isFinal ? 1 : 0;
  dv.setBigUint64(71, BigInt(plaintextLen), false);
  return aad;
}

function parseByteRange(rangeHeader, totalLen) {
  if (totalLen === 0) {
    return { isPartial: false, start: 0, end: -1 };
  }
  if (!rangeHeader) {
    return { isPartial: false, start: 0, end: totalLen - 1 };
  }
  const match = /^bytes=(\d*)-(\d*)$/i.exec(rangeHeader.trim());
  if (!match) {
    return null;
  }
  const [, rawStart, rawEnd] = match;
  let start;
  let end;
  if (rawStart === "" && rawEnd !== "") {
    const suffix = Number(rawEnd);
    if (!Number.isFinite(suffix) || suffix <= 0) return null;
    start = Math.max(0, totalLen - suffix);
    end = totalLen - 1;
  } else if (rawStart !== "") {
    start = Number(rawStart);
    end = rawEnd === "" ? totalLen - 1 : Math.min(Number(rawEnd), totalLen - 1);
  } else {
    return null;
  }
  if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start < 0 || start > end || start >= totalLen) {
    return null;
  }
  return { isPartial: true, start, end };
}

function computeCiphertextChunkSpan(start, end, chunkSize, plaintextLen) {
  if (plaintextLen === 0) {
    return { firstChunk: 0, lastChunk: 0, totalChunks: 1, ctStart: 0, ctEnd: STREAM_TAG_LEN - 1 };
  }
  const totalChunks = Math.ceil(plaintextLen / chunkSize);
  const firstChunk = Math.floor(start / chunkSize);
  const lastChunk = Math.floor(end / chunkSize);
  const ctStride = chunkSize + STREAM_TAG_LEN;
  const ctStart = firstChunk * ctStride;
  const isFinalChunk = lastChunk + 1 === totalChunks;
  const lastPlainLen = isFinalChunk ? plaintextLen - lastChunk * chunkSize : chunkSize;
  const ctEnd = lastChunk * ctStride + lastPlainLen + STREAM_TAG_LEN - 1;
  return { firstChunk, lastChunk, totalChunks, ctStart, ctEnd };
}

async function decryptStreamRange(subtle, desc, ctBytes, rangeSpec) {
  const chunkSize = desc.chunk_size;
  const plaintextLen = desc.plaintext_len;
  const kEncBytes = decodeBase64Url(desc.k_enc_b64);
  const noncePrefix = decodeBase64Url(desc.nonce_prefix_b64);
  const repoHashBytes = decodeBase64Url(desc.repo_hash_b64);
  const attIdBytes = uuidToBytes16(desc.attachment_id);

  const key = await subtle.importKey("raw", kEncBytes, { name: "AES-GCM" }, false, ["decrypt"]);
  if (plaintextLen === 0) {
    const iv = buildStreamNonce(noncePrefix, 0, true);
    const aad = buildStreamAad(desc.aad_kek_id, attIdBytes, repoHashBytes, 0, true, 0);
    await subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, key, ctBytes);
    return new Uint8Array(0);
  }

  const { firstChunk, lastChunk, totalChunks } = computeCiphertextChunkSpan(
    rangeSpec.start,
    rangeSpec.end,
    chunkSize,
    plaintextLen,
  );
  const ctStride = chunkSize + STREAM_TAG_LEN;
  const out = new Uint8Array(rangeSpec.end - rangeSpec.start + 1);
  let ctOffset = 0;
  let outOffset = 0;

  for (let idx = firstChunk; idx <= lastChunk; idx++) {
    const isFinal = idx + 1 === totalChunks;
    const chunkPlainLen = isFinal ? plaintextLen - idx * chunkSize : chunkSize;
    const chunkCtLen = chunkPlainLen + STREAM_TAG_LEN;
    if (ctOffset + chunkCtLen > ctBytes.byteLength) {
      throw new Error("Truncated ciphertext range");
    }
    const ctSlice = ctBytes.subarray(ctOffset, ctOffset + chunkCtLen);
    ctOffset += chunkCtLen;

    const iv = buildStreamNonce(noncePrefix, idx, isFinal);
    const aad = buildStreamAad(desc.aad_kek_id, attIdBytes, repoHashBytes, idx, isFinal, plaintextLen);
    const plainBuf = await subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      key,
      ctSlice,
    );
    const plain = new Uint8Array(plainBuf);
    const chunkGlobalStart = idx * chunkSize;
    const sliceStart = Math.max(0, rangeSpec.start - chunkGlobalStart);
    const sliceEnd = Math.min(plain.length, rangeSpec.end - chunkGlobalStart + 1);
    const part = plain.subarray(sliceStart, sliceEnd);
    out.set(part, outOffset);
    outOffset += part.length;
    if (ctOffset === ctBytes.byteLength && idx !== lastChunk) {
      throw new Error("Unexpected early EOF");
    }
  }
  if (ctOffset !== ctBytes.byteLength && ctBytes.byteLength !== totalChunks * ctStride) {
    // Allow exact chunk boundary reads cleanly.
  }
  return out;
}

async function handleDirectMediaRequest(request) {
  const url = new URL(request.url);
  const tail = url.pathname.slice("/__wot_direct_media/".length);
  const parts = tail.split("/").filter(Boolean);
  if (parts.length !== 2) {
    return new Response("Invalid direct media URL", { status: 400 });
  }
  const [repoSeg, idSeg] = parts;
  const metaResp = await fetch(
    `/api/v1/attachments/${encodeURIComponent(decodeURIComponent(repoSeg))}/${encodeURIComponent(decodeURIComponent(idSeg))}?mode=direct`,
    { credentials: "same-origin", cache: "no-store" },
  );
  if (!metaResp.ok) {
    return metaResp;
  }
  const metaEnv = await metaResp.json();
  const desc = metaEnv && metaEnv.data ? metaEnv.data : metaEnv;

  const rangeSpec = parseByteRange(request.headers.get("Range"), desc.plaintext_len);
  if (!rangeSpec) {
    return new Response(null, {
      status: 416,
      headers: { "Content-Range": `bytes */${desc.plaintext_len}` },
    });
  }

  const span = computeCiphertextChunkSpan(
    rangeSpec.start,
    rangeSpec.end,
    desc.chunk_size,
    desc.plaintext_len,
  );
  const s3Resp = await fetch(desc.url, {
    headers: { Range: `bytes=${span.ctStart}-${span.ctEnd}` },
    cache: "no-store",
  });
  if (!s3Resp.ok) {
    return new Response("Failed fetching encrypted media from object store", { status: 502 });
  }
  const rawBuf = new Uint8Array(await s3Resp.arrayBuffer());
  const ctSlice = s3Resp.status === 200 ? rawBuf.subarray(span.ctStart, span.ctEnd + 1) : rawBuf;

  const decrypted = await decryptStreamRange(self.crypto.subtle, desc, ctSlice, rangeSpec);
  const headers = new Headers({
    "Content-Type": desc.content_type || "application/octet-stream",
    "Content-Length": String(decrypted.byteLength),
    "Accept-Ranges": "bytes",
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
  });
  if (rangeSpec.isPartial) {
    headers.set("Content-Range", `bytes ${rangeSpec.start}-${rangeSpec.end}/${desc.plaintext_len}`);
    return new Response(decrypted, { status: 206, headers });
  }
  return new Response(decrypted, { status: 200, headers });
}

if (typeof self !== "undefined" && typeof self.addEventListener === "function") {
  self.addEventListener("fetch", (event) => {
    const reqUrl = new URL(event.request.url);
    if (event.request.method === "GET" && reqUrl.pathname.startsWith("/__wot_direct_media/")) {
      event.respondWith(handleDirectMediaRequest(event.request));
    }
  });
}

globalThis.__wotMediaSw = {
  buildStreamNonce,
  buildStreamAad,
  parseByteRange,
  computeCiphertextChunkSpan,
  decryptStreamRange,
  decodeBase64Url,
  uuidToBytes16,
};
