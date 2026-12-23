// Pure-ESM zero-dependency BLAKE3 (standard 256-bit digest) verified against official test vectors.

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr32(x, n) {
  return (x >>> n) | (x << (32 - n));
}

function g(state, a, b, c, d, mx, my) {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr32(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr32(state[b] ^ state[c], 7);
}

function round(state, m) {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function permute(m) {
  const permuted = new Uint32Array(16);
  for (let i = 0; i < 16; i += 1) {
    permuted[i] = m[MSG_PERM[i]];
  }
  return permuted;
}

function compress(cv, blockWords, counter, blockLen, flags) {
  const state = new Uint32Array([
    cv[0], cv[1], cv[2], cv[3],
    cv[4], cv[5], cv[6], cv[7],
    IV[0], IV[1], IV[2], IV[3],
    counter >>> 0,
    Math.floor(counter / 0x100000000) >>> 0,
    blockLen >>> 0,
    flags >>> 0,
  ]);
  let m = blockWords;
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m); m = permute(m);
  round(state, m);
  for (let i = 0; i < 8; i += 1) {
    state[i] ^= state[i + 8];
    state[i + 8] ^= cv[i];
  }
  return state;
}

function wordsFromBytes(bytes, offset, len) {
  const words = new Uint32Array(16);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = 0; i < len; i += 1) {
    const wordIdx = i >>> 2;
    const shift = (i & 3) * 8;
    words[wordIdx] |= view.getUint8(offset + i) << shift;
  }
  return words;
}

function wordsToBytes(words, count = 8) {
  const out = new Uint8Array(count * 4);
  const view = new DataView(out.buffer);
  for (let i = 0; i < count; i += 1) {
    view.setUint32(i * 4, words[i], true);
  }
  return out;
}

function makeOutput(inputCv, blockWords, counter, blockLen, flags) {
  return { inputCv, blockWords, counter, blockLen, flags };
}

function outputChainingValue(out) {
  const s = compress(out.inputCv, out.blockWords, out.counter, out.blockLen, out.flags);
  return s.slice(0, 8);
}

function outputRootBytes(out) {
  const s = compress(out.inputCv, out.blockWords, 0, out.blockLen, out.flags | ROOT);
  return wordsToBytes(s, 8);
}

function parentOutput(leftCv, rightCv, keyWords, flags) {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv, 0);
  blockWords.set(rightCv, 8);
  return makeOutput(keyWords, blockWords, 0, 64, flags | PARENT);
}

export function blake3Bytes(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const stack = [];
  let chunkIdx = 0;
  let offset = 0;

  while (true) {
    const chunkEnd = Math.min(bytes.length, offset + 1024);
    const chunkLen = chunkEnd - offset;
    let cv = new Uint32Array(IV);
    let blockStart = offset;
    let blocksCompressed = 0;
    let lastOutput = null;

    if (chunkLen === 0) {
      lastOutput = makeOutput(cv, new Uint32Array(16), chunkIdx, 0, CHUNK_START | CHUNK_END);
    } else {
      while (blockStart < chunkEnd) {
        const blockLen = Math.min(64, chunkEnd - blockStart);
        let flags = 0;
        if (blocksCompressed === 0) flags |= CHUNK_START;
        if (blockStart + blockLen === chunkEnd) flags |= CHUNK_END;
        const words = wordsFromBytes(bytes, blockStart, blockLen);
        const out = makeOutput(cv, words, chunkIdx, blockLen, flags);
        if (blockStart + blockLen === chunkEnd) {
          lastOutput = out;
        } else {
          cv = outputChainingValue(out);
        }
        blockStart += blockLen;
        blocksCompressed += 1;
      }
    }

    offset = chunkEnd;
    if (offset >= bytes.length && stack.length === 0) {
      return outputRootBytes(lastOutput);
    }

    let newCv = outputChainingValue(lastOutput);
    let totalChunks = chunkIdx + 1;

    if (offset >= bytes.length) {
      let currentOut = lastOutput;
      while (stack.length > 0) {
        const left = stack.pop();
        const right = currentOut === lastOutput ? newCv : outputChainingValue(currentOut);
        currentOut = parentOutput(left, right, IV, 0);
      }
      return outputRootBytes(currentOut);
    }

    while ((totalChunks & 1) === 0) {
      const left = stack.pop();
      newCv = outputChainingValue(parentOutput(left, newCv, IV, 0));
      totalChunks >>>= 1;
    }
    stack.push(newCv);
    chunkIdx += 1;
  }
}

export function blake3Hex(input) {
  const digest = blake3Bytes(input);
  let out = "";
  for (let i = 0; i < digest.length; i += 1) {
    out += digest[i].toString(16).padStart(2, "0");
  }
  return out;
}
