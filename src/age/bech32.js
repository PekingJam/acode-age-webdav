// BIP-173 bech32，与 metacubex/age 的 internal/bech32 一致（不限制 90 字符长度）。
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GENERATOR = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GENERATOR[i];
  }
  return chk >>> 0;
}

function hrpExpand(hrp) {
  const lower = new TextEncoder().encode(hrp.toLowerCase());
  const out = [];
  for (const c of lower) out.push(c >>> 5);
  out.push(0);
  for (const c of lower) out.push(c & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const b of data) {
    acc = (acc << fromBits) | b;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('bech32: non-zero padding');
  }
  return out;
}

export function encode(hrp, data) {
  if (!hrp) throw new Error('bech32: empty hrp');
  for (const ch of hrp) {
    const c = ch.charCodeAt(0);
    if (c < 33 || c > 126) throw new Error('bech32: invalid hrp char');
  }
  const lower = hrp === hrp.toLowerCase();
  if (!lower && hrp !== hrp.toUpperCase()) throw new Error('bech32: mixed case hrp');
  const values = convertBits(Array.from(data), 8, 5, true);
  const mod = polymod([...hrpExpand(hrp), ...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  let s = hrp.toLowerCase() + '1';
  for (const v of [...values, ...checksum]) s += CHARSET[v & 31];
  return lower ? s : s.toUpperCase();
}

export function decode(s) {
  const text = String(s).trim();
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) throw new Error('bech32: mixed case');
  const pos = text.lastIndexOf('1');
  if (pos < 1 || pos + 7 > text.length) throw new Error("bech32: separator '1' at invalid position");
  const hrp = text.slice(0, pos);
  for (const ch of hrp) {
    const c = ch.charCodeAt(0);
    if (c < 33 || c > 126) throw new Error('bech32: invalid hrp char');
  }
  const lower = text.toLowerCase();
  const values = [];
  for (const ch of lower.slice(pos + 1)) {
    const d = CHARSET.indexOf(ch);
    if (d === -1) throw new Error('bech32: invalid character in data');
    values.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...values]) !== 1) throw new Error('bech32: invalid checksum');
  return { hrp, data: Uint8Array.from(convertBits(values.slice(0, -6), 5, 8, false)) };
}
