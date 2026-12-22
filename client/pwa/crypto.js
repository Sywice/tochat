// ChaCha20-Poly1305 (RFC 8439) implemented in plain JS so the web client is
// wire-compatible with the Tauri client. Wire format: base64(nonce[12] ||
// ciphertext || tag[16]). AES-GCM from WebCrypto is deliberately not used
// because existing clients speak ChaCha20-Poly1305.

const te = new TextEncoder();
const td = new TextDecoder();

export function b64encode(bytes) {
  let text = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    text += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(text);
}

export function b64decode(text) {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function rotl(value, bits) {
  return ((value << bits) | (value >>> (32 - bits))) >>> 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0;
  s[d] = rotl(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotl(s[b] ^ s[c], 7);
}

function chachaBlock(key, counter, nonce) {
  const state = new Uint32Array(16);
  state[0] = 0x61707865;
  state[1] = 0x3320646e;
  state[2] = 0x79622d32;
  state[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) {
    state[4 + i] =
      (key[4 * i] | (key[4 * i + 1] << 8) | (key[4 * i + 2] << 16) | (key[4 * i + 3] << 24)) >>> 0;
  }
  state[12] = counter >>> 0;
  for (let i = 0; i < 3; i++) {
    state[13 + i] =
      (nonce[4 * i] |
        (nonce[4 * i + 1] << 8) |
        (nonce[4 * i + 2] << 16) |
        (nonce[4 * i + 3] << 24)) >>>
      0;
  }
  const w = state.slice();
  for (let round = 0; round < 10; round++) {
    quarterRound(w, 0, 4, 8, 12);
    quarterRound(w, 1, 5, 9, 13);
    quarterRound(w, 2, 6, 10, 14);
    quarterRound(w, 3, 7, 11, 15);
    quarterRound(w, 0, 5, 10, 15);
    quarterRound(w, 1, 6, 11, 12);
    quarterRound(w, 2, 7, 8, 13);
    quarterRound(w, 3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const value = (w[i] + state[i]) >>> 0;
    out[4 * i] = value & 0xff;
    out[4 * i + 1] = (value >>> 8) & 0xff;
    out[4 * i + 2] = (value >>> 16) & 0xff;
    out[4 * i + 3] = (value >>> 24) & 0xff;
  }
  return out;
}

function poly1305(key, message) {
  const rBytes = key.slice(0, 16);
  rBytes[3] &= 15;
  rBytes[7] &= 15;
  rBytes[11] &= 15;
  rBytes[15] &= 15;
  rBytes[4] &= 252;
  rBytes[8] &= 252;
  rBytes[12] &= 252;
  let r = 0n;
  for (let i = 15; i >= 0; i--) r = (r << 8n) | BigInt(rBytes[i]);
  let s = 0n;
  for (let i = 15; i >= 0; i--) s = (s << 8n) | BigInt(key[16 + i]);
  const p = (1n << 130n) - 5n;
  let acc = 0n;
  for (let offset = 0; offset < message.length; offset += 16) {
    const block = message.subarray(offset, Math.min(offset + 16, message.length));
    let n = 0n;
    for (let i = block.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(block[i]);
    n += 1n << BigInt(8 * block.length);
    acc = ((acc + n) * r) % p;
  }
  acc = (acc + s) & ((1n << 128n) - 1n);
  const tag = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    tag[i] = Number(acc & 0xffn);
    acc >>= 8n;
  }
  return tag;
}

function polyData(ciphertext) {
  const pad = (16 - (ciphertext.length % 16)) % 16;
  // Empty AAD: pad16(aad) is empty, len(aad) is 8 zero bytes.
  const data = new Uint8Array(ciphertext.length + pad + 16);
  data.set(ciphertext, 0);
  let length = BigInt(ciphertext.length);
  for (let i = 0; i < 8; i++) {
    data[ciphertext.length + pad + 8 + i] = Number(length & 0xffn);
    length >>= 8n;
  }
  return data;
}

function chachaXor(key, counter, nonce, input) {
  const out = new Uint8Array(input.length);
  for (let offset = 0, blockIndex = 0; offset < input.length; offset += 64, blockIndex++) {
    const keystream = chachaBlock(key, counter + blockIndex, nonce);
    const limit = Math.min(64, input.length - offset);
    for (let i = 0; i < limit; i++) out[offset + i] = input[offset + i] ^ keystream[i];
  }
  return out;
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function chachaEncrypt(key, plaintext, nonce) {
  const nonceBytes = nonce ? nonce.slice() : crypto.getRandomValues(new Uint8Array(12));
  const oneTimeKey = chachaBlock(key, 0, nonceBytes).slice(0, 32);
  const ciphertext = chachaXor(key, 1, nonceBytes, te.encode(plaintext));
  const tag = poly1305(oneTimeKey, polyData(ciphertext));
  const wire = new Uint8Array(12 + ciphertext.length + 16);
  wire.set(nonceBytes, 0);
  wire.set(ciphertext, 12);
  wire.set(tag, 12 + ciphertext.length);
  return wire;
}

export function chachaDecrypt(key, wire) {
  if (wire.length < 12 + 16) return null;
  const nonce = wire.subarray(0, 12);
  const ciphertext = wire.subarray(12, wire.length - 16);
  const tag = wire.subarray(wire.length - 16);
  const oneTimeKey = chachaBlock(key, 0, nonce).slice(0, 32);
  const expected = poly1305(oneTimeKey, polyData(ciphertext));
  if (!equalBytes(tag, expected)) return null;
  return td.decode(chachaXor(key, 1, nonce, ciphertext));
}

export function parsePsk(hex) {
  const cleaned = (hex || "").trim();
  if (!/^[0-9a-fA-F]{64}$/.test(cleaned)) return null;
  const key = new Uint8Array(32);
  for (let i = 0; i < 32; i++) key[i] = parseInt(cleaned.slice(2 * i, 2 * i + 2), 16);
  return key;
}

export class TextCipher {
  constructor(hexKey) {
    this.key = parsePsk(hexKey);
  }

  get enabled() {
    return !!this.key;
  }

  encrypt(text) {
    if (!this.key) return null;
    return b64encode(chachaEncrypt(this.key, text));
  }

  decrypt(wire) {
    if (!this.key) return null;
    try {
      return chachaDecrypt(this.key, b64decode(wire.trim()));
    } catch (_) {
      return null;
    }
  }
}
