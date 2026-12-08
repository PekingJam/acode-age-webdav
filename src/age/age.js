/**
 * age-encryption.org/v1 兼容实现（ML-KEM-768 + X25519 混合 / 经典 X25519）。
 * 与 metacubex/age（Go）及 mihomo / ClashMetaForAndroid 内核逐字节互通。
 */
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { x25519 } from '@noble/curves/ed25519.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hmac } from '@noble/hashes/hmac.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';

import { encode as b32encode, decode as b32decode } from './bech32.js';
import { encodeRaw, encodePadded, decode as b64decode } from './base64.js';

const INTRO = 'age-encryption.org/v1\n';
const ARMOR_HEADER = '-----BEGIN AGE ENCRYPTED FILE-----';
const ARMOR_FOOTER = '-----END AGE ENCRYPTED FILE-----';

const FILE_KEY_SIZE = 16;
const STREAM_NONCE_SIZE = 16;
const CHUNK_SIZE = 64 * 1024;
const TAG_SIZE = 16;

const X25519_LABEL = 'age-encryption.org/v1/X25519';
const HPKE_INFO = 'age-encryption.org/mlkem768x25519';
const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]); // \.//^\

const te = new TextEncoder();
const td = new TextDecoder();

export class AgeError extends Error {}

const randomBytes = (n) => {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
};

function concat(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u16(n) {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

// ---------------- HKDF-SHA256 (RFC 5869) ----------------

function hkdfExtract(salt, ikm) {
  if (!salt || salt.length === 0) salt = new Uint8Array(32);
  return hmac(sha256, salt, ikm);
}

function hkdfExpand(prk, info, length) {
  const n = Math.ceil(length / 32);
  const out = new Uint8Array(n * 32);
  let t = new Uint8Array(0);
  let off = 0;
  for (let i = 1; i <= n; i++) {
    t = hmac(sha256, prk, concat(t, info, new Uint8Array([i])));
    out.set(t, off);
    off += t.length;
  }
  return out.slice(0, length);
}

function hkdf(ikm, salt, info, length) {
  return hkdfExpand(hkdfExtract(salt, ikm), info, length);
}

// ---------------- 密钥 ----------------

function hybridDerive(seed) {
  if (seed.length !== 32) throw new AgeError('混合私钥种子必须 32 字节');
  // 与 Go 的 SHAKE256 连续读取一致：先 64 字节 d‖z，再 32 字节 X25519 种子。
  const stream = shake256(seed, { dkLen: 96 });
  const kp = ml_kem768.keygen(stream.slice(0, 64));
  const xPriv = stream.slice(64, 96);
  const xPub = x25519.getPublicKey(xPriv);
  const pubRaw = concat(kp.publicKey, xPub);
  return { kp, xPriv, xPub, pubRaw };
}

const keyCache = new Map(); // hex(seed) -> 派生结果

function hybridKeys(seed) {
  const key = toHex(seed);
  if (!keyCache.has(key)) keyCache.set(key, hybridDerive(seed));
  return keyCache.get(key);
}

export function generateKeyPair(hybrid = true) {
  const seed = randomBytes(32);
  if (hybrid) {
    const { pubRaw } = hybridKeys(seed);
    return {
      secretKey: b32encode('AGE-SECRET-KEY-PQ-', seed),
      publicKey: b32encode('age1pq', pubRaw),
      hybrid: true,
    };
  }
  const pub = x25519.getPublicKey(seed);
  return {
    secretKey: b32encode('AGE-SECRET-KEY-', seed),
    publicKey: b32encode('age', pub),
    hybrid: false,
  };
}

function parseRecipient(publicKey) {
  let out;
  try {
    out = b32decode(publicKey);
  } catch (e) {
    throw new AgeError('公钥格式非法：' + e.message);
  }
  const hrp = out.hrp.toUpperCase();
  if (hrp === 'AGE1PQ') {
    if (out.data.length !== 1184 + 32) throw new AgeError('混合公钥长度错误');
    return { hybrid: true, raw: out.data };
  }
  if (hrp === 'AGE') {
    if (out.data.length !== 32) throw new AgeError('X25519 公钥长度错误');
    return { hybrid: false, raw: out.data };
  }
  throw new AgeError('未知公钥类型：' + out.hrp);
}

function parseSecret(secretKey) {
  let out;
  try {
    out = b32decode(secretKey);
  } catch (e) {
    throw new AgeError('私钥格式非法：' + e.message);
  }
  const hrp = out.hrp.toUpperCase();
  if (hrp === 'AGE-SECRET-KEY-PQ-') {
    if (out.data.length !== 32) throw new AgeError('混合私钥长度错误');
    return { hybrid: true, seed: out.data };
  }
  if (hrp === 'AGE-SECRET-KEY-') {
    if (out.data.length !== 32) throw new AgeError('X25519 私钥长度错误');
    return { hybrid: false, seed: out.data };
  }
  throw new AgeError('未知私钥类型：' + out.hrp);
}

export function publicKeyFromSecret(secretKey) {
  const parsed = parseSecret(secretKey);
  if (parsed.hybrid) {
    const { pubRaw } = hybridKeys(parsed.seed);
    return b32encode('age1pq', pubRaw);
  }
  return b32encode('age', x25519.getPublicKey(parsed.seed));
}

export function validateSecretKey(secretKey) {
  parseSecret(secretKey);
  return true;
}

export function validatePublicKey(publicKey) {
  parseRecipient(publicKey);
  return true;
}

// ---------------- HPKE X-Wing (KEM 0x647a / HKDF-SHA256 / ChaCha20Poly1305) ----------------

const HPKE_SUITE = concat(te.encode('HPKE'), u16(0x647a), u16(0x0001), u16(0x0003));

function labeledExtract(salt, label, ikm) {
  return hkdfExtract(salt, concat(te.encode('HPKE-v1'), HPKE_SUITE, te.encode(label), ikm));
}

function labeledExpand(prk, label, info, length) {
  return hkdfExpand(prk, concat(u16(length), te.encode('HPKE-v1'), HPKE_SUITE, te.encode(label), info), length);
}

function keySchedule(sharedSecret) {
  const pskIdHash = labeledExtract(new Uint8Array(0), 'psk_id_hash', new Uint8Array(0));
  const infoHash = labeledExtract(new Uint8Array(0), 'info_hash', te.encode(HPKE_INFO));
  const ksContext = concat(new Uint8Array([0]), pskIdHash, infoHash);
  const secret = labeledExtract(sharedSecret, 'secret', new Uint8Array(0));
  const key = labeledExpand(secret, 'key', ksContext, 32);
  const nonce = labeledExpand(secret, 'base_nonce', ksContext, 12);
  return { key, nonce };
}

function xwingSeal(mlkemPub, xPub, fileKey) {
  const ephPriv = randomBytes(32);
  const ctT = x25519.getPublicKey(ephPriv);
  const ssT = x25519.getSharedSecret(ephPriv, xPub);
  const { cipherText: ctPQ, sharedSecret: ssPQ } = ml_kem768.encapsulate(mlkemPub, randomBytes(32));
  const ss = sha3_256(concat(ssPQ, ssT, ctT, xPub, XWING_LABEL));
  const { key, nonce } = keySchedule(ss);
  const body = chacha20poly1305(key, nonce).encrypt(fileKey);
  return { enc: concat(ctPQ, ctT), body };
}

function xwingOpen(keys, enc, body) {
  if (enc.length !== 1088 + 32) throw new AgeError('mlkem768x25519 封装长度错误：' + enc.length);
  const ctPQ = enc.slice(0, 1088);
  const ctT = enc.slice(1088);
  const ssPQ = ml_kem768.decapsulate(ctPQ, keys.kp.secretKey);
  const ssT = x25519.getSharedSecret(keys.xPriv, ctT);
  const ekT = keys.pubRaw.slice(1184, 1216);
  const ss = sha3_256(concat(ssPQ, ssT, ctT, ekT, XWING_LABEL));
  const { key, nonce } = keySchedule(ss);
  return chacha20poly1305(key, nonce).decrypt(body);
}

// ---------------- age 文件格式 ----------------

function buildHeader(stanzas) {
  let s = INTRO;
  for (const st of stanzas) {
    s += '-> ' + st.type;
    for (const a of st.args) s += ' ' + a;
    s += '\n';
    const b64 = encodeRaw(st.body);
    for (let i = 0; i < b64.length; i += 64) s += b64.slice(i, i + 64) + '\n';
  }
  s += '---';
  return te.encode(s);
}

function streamNonce(index, last) {
  const n = new Uint8Array(12);
  let v = index;
  for (let i = 10; i >= 3; i--) {
    n[i] = v & 0xff;
    v = Math.floor(v / 256);
  }
  if (last) n[11] = 1;
  return n;
}

function streamSeal(key, plaintext) {
  const chunks = [];
  const total = Math.max(1, Math.ceil(plaintext.length / CHUNK_SIZE));
  for (let idx = 0; idx < total; idx++) {
    const start = idx * CHUNK_SIZE;
    const end = Math.min(start + CHUNK_SIZE, plaintext.length);
    const last = idx === total - 1;
    chunks.push(chacha20poly1305(key, streamNonce(idx, last)).encrypt(plaintext.slice(start, end)));
  }
  return concat(...chunks);
}

function streamOpen(key, payload) {
  const out = [];
  let pos = 0;
  let counter = 0;
  while (true) {
    const take = Math.min(CHUNK_SIZE + TAG_SIZE, payload.length - pos);
    if (take <= 0) throw new AgeError('age 载荷截断（缺少末块）');
    const chunk = payload.slice(pos, pos + take);
    pos += take;
    const atEnd = pos >= payload.length;
    out.push(chacha20poly1305(key, streamNonce(counter, atEnd)).decrypt(chunk));
    if (atEnd) break;
    counter++;
  }
  return concat(...out);
}

export function isArmored(data) {
  const bytes = typeof data === 'string' ? te.encode(data) : data;
  const head = te.encode(ARMOR_HEADER);
  if (bytes.length < head.length) return false;
  for (let i = 0; i < head.length; i++) if (bytes[i] !== head[i]) return false;
  return true;
}

export function armorEncode(data) {
  const b64 = encodePadded(data);
  let out = ARMOR_HEADER + '\n';
  for (let i = 0; i < b64.length; i += 64) out += b64.slice(i, i + 64) + '\n';
  out += ARMOR_FOOTER + '\n';
  return te.encode(out);
}

export function armorDecode(data) {
  const text = typeof data === 'string' ? data : td.decode(data);
  let body = '';
  let inBody = false;
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (line === ARMOR_HEADER) {
      inBody = true;
      continue;
    }
    if (line === ARMOR_FOOTER) return b64decode(body);
    if (inBody && line) body += line;
  }
  throw new AgeError('age 装甲缺少结尾（' + ARMOR_FOOTER + '）');
}

export function encrypt(plaintext, recipientPublicKey) {
  const data = typeof plaintext === 'string' ? te.encode(plaintext) : plaintext;
  const recipient = parseRecipient(recipientPublicKey);
  const fileKey = randomBytes(FILE_KEY_SIZE);

  let stanza;
  if (recipient.hybrid) {
    const mlkemPub = recipient.raw.slice(0, 1184);
    const xPub = recipient.raw.slice(1184);
    const { enc, body } = xwingSeal(mlkemPub, xPub, fileKey);
    stanza = { type: 'mlkem768x25519', args: [encodeRaw(enc)], body };
  } else {
    const theirPub = recipient.raw;
    const ephPriv = randomBytes(32);
    const ephPub = x25519.getPublicKey(ephPriv);
    const shared = x25519.getSharedSecret(ephPriv, theirPub);
    const wrappingKey = hkdf(shared, concat(ephPub, theirPub), te.encode(X25519_LABEL), 32);
    const body = chacha20poly1305(wrappingKey, new Uint8Array(12)).encrypt(fileKey);
    stanza = { type: 'X25519', args: [encodeRaw(ephPub)], body };
  }

  const headerNoMac = buildHeader([stanza]);
  const macKey = hkdf(fileKey, new Uint8Array(0), te.encode('header'), 32);
  const mac = hmac(sha256, macKey, headerNoMac);
  const streamNonceBytes = randomBytes(STREAM_NONCE_SIZE);
  const payloadKey = hkdf(fileKey, streamNonceBytes, te.encode('payload'), 32);
  const payload = streamSeal(payloadKey, data);

  return armorEncode(concat(headerNoMac, te.encode(' ' + encodeRaw(mac) + '\n'), streamNonceBytes, payload));
}

function readLine(bytes, pos) {
  let end = pos;
  while (end < bytes.length && bytes[end] !== 0x0a) end++;
  if (end >= bytes.length) throw new AgeError('age 头部截断');
  return { line: td.decode(bytes.subarray(pos, end)), next: end + 1 };
}

function asciiBytes(bytes, start, end) {
  return td.decode(bytes.subarray(start, end));
}

export function decrypt(input, secretKey) {
  const armored = typeof input === 'string' ? te.encode(input) : input;
  const binary = isArmored(armored) ? armorDecode(armored) : armored;
  const intro = te.encode(INTRO);
  if (binary.length < intro.length) throw new AgeError('不是 age 文件');
  for (let i = 0; i < intro.length; i++) if (binary[i] !== intro[i]) throw new AgeError('不是 age 文件（缺少 age-encryption.org/v1 头）');

  let pos = intro.length;
  const stanzas = [];
  while (true) {
    const { line, next } = readLine(binary, pos);
    if (line.startsWith('---')) {
      pos = pos; // MAC 行起点
      break;
    }
    if (!line.startsWith('->')) throw new AgeError('非法 stanza 起始行：' + line);
    const parts = line.slice(2).split(' ').filter(Boolean);
    if (!parts.length) throw new AgeError('非法 stanza');
    pos = next;
    const bodyParts = [];
    while (true) {
      const r = readLine(binary, pos);
      pos = r.next;
      const decoded = b64decode(r.line);
      if (decoded.length > 48) throw new AgeError('stanza body 行过长');
      bodyParts.push(decoded);
      if (decoded.length < 48) break;
    }
    stanzas.push({ type: parts[0], args: parts.slice(1), body: concat(...bodyParts) });
  }

  const { line: macLine, next: afterMac } = readLine(binary, pos);
  if (!macLine.startsWith('--- ')) throw new AgeError('缺少头部 MAC');
  const macExpected = b64decode(macLine.slice(4).trim());
  const headerNoMac = binary.subarray(0, pos + 3);
  pos = afterMac;

  const secret = parseSecret(secretKey);
  const fileKey = unwrapFileKey(stanzas, secret);

  const macKey = hkdf(fileKey, new Uint8Array(0), te.encode('header'), 32);
  const actual = hmac(sha256, macKey, headerNoMac);
  if (actual.length !== macExpected.length) throw new AgeError('头部 MAC 校验失败');
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual[i] ^ macExpected[i];
  if (diff !== 0) throw new AgeError('头部 MAC 校验失败（密钥不匹配或文件被篡改）');

  if (binary.length < pos + STREAM_NONCE_SIZE) throw new AgeError('age 文件截断');
  const nonce = binary.slice(pos, pos + STREAM_NONCE_SIZE);
  const payload = binary.slice(pos + STREAM_NONCE_SIZE);
  const payloadKey = hkdf(fileKey, nonce, te.encode('payload'), 32);
  return streamOpen(payloadKey, payload);
}

function unwrapFileKey(stanzas, secret) {
  for (const st of stanzas) {
    if (st.type === 'mlkem768x25519') {
      if (st.args.length !== 1 || !secret.hybrid) continue;
      let enc;
      try {
        enc = b64decode(st.args[0]);
      } catch {
        continue;
      }
      try {
        return xwingOpen(hybridKeys(secret.seed), enc, st.body);
      } catch {
        continue;
      }
    }
    if (st.type === 'X25519') {
      if (st.args.length !== 1 || secret.hybrid) continue;
      let ephPub;
      try {
        ephPub = b64decode(st.args[0]);
      } catch {
        continue;
      }
      if (ephPub.length !== 32) continue;
      try {
        const myPub = x25519.getPublicKey(secret.seed);
        const shared = x25519.getSharedSecret(secret.seed, ephPub);
        const wrappingKey = hkdf(shared, concat(ephPub, myPub), te.encode(X25519_LABEL), 32);
        return chacha20poly1305(wrappingKey, new Uint8Array(12)).decrypt(st.body);
      } catch {
        continue;
      }
    }
  }
  throw new AgeError('私钥与文件不匹配（没有能解开的 stanza）');
}

export function decryptToText(input, secretKey) {
  return td.decode(decrypt(input, secretKey));
}
