import fs from 'node:fs';
import assert from 'node:assert/strict';
import * as age from '../src/age/age.js';

const VEC = '/home/orange/projects/mihomo-crypto/core/src/test/resources/agevectors';
const lines = fs.readFileSync(`${VEC}/keys.txt`, 'utf8').split('\n').filter(Boolean);
const secs = lines.filter((l) => l.startsWith('sec=')).map((l) => l.slice(4).trim());
const pubs = lines.filter((l) => l.startsWith('pub=')).map((l) => l.slice(4).trim());
const plain = fs.readFileSync(`${VEC}/plain.txt`);

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log('ok  ', name);
  } catch (e) {
    console.error('FAIL', name, '\n', e);
    process.exitCode = 1;
  }
}

test('混合私钥派生公钥与 Go 逐字符一致', () => {
  assert.equal(age.publicKeyFromSecret(secs[0]), pubs[0]);
});

test('X25519 私钥派生公钥与 Go 一致', () => {
  assert.equal(age.publicKeyFromSecret(secs[1]), pubs[1]);
});

test('解密 Go 加密的 mlkem768x25519 文件', () => {
  const enc = fs.readFileSync(`${VEC}/go_enc_pq.age`);
  assert.deepEqual(Buffer.from(age.decrypt(enc, secs[0])), plain);
});

test('解密 Go 加密的 X25519 文件', () => {
  const enc = fs.readFileSync(`${VEC}/go_enc_x.age`);
  assert.deepEqual(Buffer.from(age.decrypt(enc, secs[1])), plain);
});

test('混合模式往返', () => {
  const kp = age.generateKeyPair(true);
  assert.ok(kp.publicKey.startsWith('age1pq1'));
  assert.ok(kp.secretKey.startsWith('AGE-SECRET-KEY-PQ-'));
  const msg = Buffer.from('mixed-port: 7890\nproxies: []\n');
  const enc = age.encrypt(msg, kp.publicKey);
  assert.ok(age.isArmored(enc));
  assert.deepEqual(Buffer.from(age.decrypt(enc, kp.secretKey)), msg);
});

test('X25519 模式往返', () => {
  const kp = age.generateKeyPair(false);
  const msg = Buffer.from('hello x25519');
  const enc = age.encrypt(msg, kp.publicKey);
  assert.deepEqual(Buffer.from(age.decrypt(enc, kp.secretKey)), msg);
});

test('空内容往返', () => {
  const kp = age.generateKeyPair(true);
  assert.equal(age.decrypt(age.encrypt(new Uint8Array(0), kp.publicKey), kp.secretKey).length, 0);
});

test('多块（200KB）往返', () => {
  const kp = age.generateKeyPair(true);
  const msg = new Uint8Array(200 * 1024);
  for (let i = 0; i < msg.length; i++) msg[i] = (Math.random() * 256) | 0;
  assert.deepEqual(age.decrypt(age.encrypt(msg, kp.publicKey), kp.secretKey), msg);
});

test('正好 64KB 边界往返', () => {
  const kp = age.generateKeyPair(false);
  const msg = new Uint8Array(64 * 1024);
  for (let i = 0; i < msg.length; i++) msg[i] = (Math.random() * 256) | 0;
  assert.deepEqual(age.decrypt(age.encrypt(msg, kp.publicKey), kp.secretKey), msg);
});

test('错误私钥失败', () => {
  const a = age.generateKeyPair(true);
  const b = age.generateKeyPair(true);
  const enc = age.encrypt('secret', a.publicKey);
  assert.throws(() => age.decrypt(enc, b.secretKey));
});

test('篡改载荷失败', () => {
  const kp = age.generateKeyPair(true);
  const enc = age.encrypt('secret config data', kp.publicKey);
  enc[enc.length - 5] ^= 1;
  assert.throws(() => age.decrypt(enc, kp.secretKey));
});

test('密文可被 mihomo Go 实现解开（写入文件供 go 测试）', () => {
  const kp = age.generateKeyPair(true);
  const msg = Buffer.from('port: 7890\n');
  fs.writeFileSync('/tmp/js_enc_pq.age', age.encrypt(msg, kp.publicKey));
  fs.writeFileSync('/tmp/js_enc_pq.sec', kp.secretKey);
  fs.writeFileSync('/tmp/js_enc_pq.plain', msg);
  assert.ok(true);
});

console.log(`\n${passed} passed`);
