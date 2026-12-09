import assert from 'node:assert/strict';
import { encodePadded, encodeRaw, decode } from '../src/age/base64.js';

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

const utf8 = (s) => new TextEncoder().encode(s);
const text = (b) => new TextDecoder().decode(b);

test('ASCII 往返', () => {
  const b = utf8('port: 7890\nproxies: []\n');
  assert.equal(text(decode(encodePadded(b))), 'port: 7890\nproxies: []\n');
});

test('中文往返（UTF-8 字节）', () => {
  const s = '规则：节点一\nname: 香港 01\n';
  assert.equal(text(decode(encodePadded(utf8(s)))), s);
});

test('无填充编码也能解码', () => {
  const b = utf8('abcde');
  assert.equal(text(decode(encodeRaw(b))), 'abcde');
});

test('非法字符报错', () => {
  assert.throws(() => decode('abc$'));
});

test('填充非法报错', () => {
  assert.throws(() => decode('a==='));
});

test('已知向量', () => {
  assert.equal(encodePadded(utf8('Man')), 'TWFu');
  assert.equal(encodePadded(utf8('Ma')), 'TWE=');
  assert.equal(encodePadded(utf8('M')), 'TQ==');
});

console.log(`\n${passed} passed`);
