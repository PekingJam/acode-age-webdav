/**
 * Age WebDAV — Acode 插件
 * 用 age（ML-KEM-768 + X25519 混合，兼容 mihomo / ClashMetaForAndroid）
 * 加密当前编辑的 YAML，并上传到 WebDAV；也可从 WebDAV 下载解密后编辑。
 */
import {
  generateKeyPair,
  publicKeyFromSecret,
  encrypt as ageEncrypt,
  decrypt as ageDecrypt,
  isArmored,
  validatePublicKey,
  AgeError,
} from './age/age.js';
import { encodePadded as b64Encode, decode as b64Decode } from './age/base64.js';

const PLUGIN_ID = 'com.dandaner.agewebdav';
const LS_CONFIG = 'agewebdav:config';
const SECRET_PASSWORD = 'password';
const SECRET_PRIVATE_KEY = 'privateKey';

const enc = new TextEncoder();
const dec = new TextDecoder();

let acodeRef = null;
let ctx = null;
let page = null;
let cfg = {
  url: '',
  dir: '/mihomo',
  auth: 'basic', // basic | bearer | none
  username: '',
  publicKey: '',
};
let secrets = { password: '', privateKey: '' };
let secretsReady = Promise.resolve();

// ---------------- 工具 ----------------

const esc = (s) =>
  String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

function toast(msg, ms = 3000) {
  try {
    if (window.toast) window.toast(msg, ms);
    else acodeRef.require('toast')(msg, ms);
  } catch {
    /* ignore */
  }
}

let busyLoader = null;

function showBusy(message) {
  hideBusy();
  try {
    const loader = acodeRef.require('loader');
    loader.create('Age WebDAV', message);
    busyLoader = loader;
  } catch {
    // 老版本没有 loader 模块时退回短 toast
    toast(message, 1500);
  }
}

function hideBusy() {
  if (!busyLoader) return;
  try {
    busyLoader.destroy();
  } catch {
    /* ignore */
  }
  busyLoader = null;
}

function alertBox(title, message) {
  const alert = acodeRef.require('alert');
  alert(esc(title), esc(message).replace(/\n/g, '<br>'));
}

function errText(e) {
  if (!e) return '未知错误';
  if (e instanceof AgeError) return e.message;
  return e.message || String(e);
}

function fail(title, e) {
  alertBox(title, errText(e));
}

async function ask(title, value, opts = {}) {
  const prompt = acodeRef.require('prompt');
  const v = await prompt(title, value || '', opts.type || 'text', {
    capitalize: false,
    ...opts,
  });
  return v === null || v === undefined ? null : String(v);
}

async function confirmBox(title, message) {
  const confirm = acodeRef.require('confirm');
  return Boolean(await confirm(esc(title), esc(message).replace(/\n/g, '<br>'), true));
}

function utf8ToBase64(s) {
  const bytes = enc.encode(s);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

// ---------------- 配置 / 密钥存储 ----------------

function loadConfig() {
  try {
    const raw = localStorage.getItem(LS_CONFIG);
    if (raw) cfg = { ...cfg, ...JSON.parse(raw) };
  } catch {
    /* ignore */
  }
}

function saveConfig() {
  localStorage.setItem(LS_CONFIG, JSON.stringify(cfg));
}

async function loadSecrets() {
  if (!ctx) return;
  try {
    secrets.password = (await ctx.getSecret(SECRET_PASSWORD, '')) || '';
    secrets.privateKey = (await ctx.getSecret(SECRET_PRIVATE_KEY, '')) || '';
  } catch (e) {
    console.warn('读取加密存储失败', e);
  }
}

async function setSecret(key, value) {
  if (ctx) await ctx.setSecret(key, value);
  if (key === SECRET_PASSWORD) secrets.password = value;
  if (key === SECRET_PRIVATE_KEY) secrets.privateKey = value;
}

// ---------------- 编辑器 ----------------

function activeFile() {
  return window.editorManager && window.editorManager.activeFile;
}

function currentText() {
  const em = window.editorManager;
  if (!em || !em.editor || !em.editor.state) throw new Error('没有打开的编辑器');
  return em.editor.state.doc.toString();
}

function currentName() {
  const f = activeFile();
  return (f && (f.filename || f.name)) || 'config.yaml';
}

function openTextTab(name, text) {
  const EditorFile = acodeRef.require('editorFile') || acodeRef.require('EditorFile');
  const f = new EditorFile(name, { text, render: true, editable: true, isUnsaved: true });
  return f;
}

// ---------------- WebDAV ----------------

function baseUrl() {
  return String(cfg.url || '').trim().replace(/\/+$/, '');
}

function remoteDir() {
  let d = String(cfg.dir || '').trim();
  if (!d) return '';
  if (!d.startsWith('/')) d = '/' + d;
  return d.replace(/\/+$/, '');
}

function authHeaders() {
  const h = {};
  if (!cfg.auth || cfg.auth === 'none') return h;
  if (cfg.auth === 'bearer') {
    if (secrets.password) h.Authorization = 'Bearer ' + secrets.password;
    return h;
  }
  if (cfg.username || secrets.password) {
    h.Authorization = 'Basic ' + utf8ToBase64(cfg.username + ':' + secrets.password);
  }
  return h;
}

function encodePath(p) {
  return p
    .split('/')
    .map((s) => encodeURIComponent(s))
    .join('/');
}

function fileUrl(name) {
  return baseUrl() + encodePath(remoteDir()) + '/' + encodeURIComponent(name);
}

function dirUrl() {
  return baseUrl() + encodePath(remoteDir()) + '/';
}

function logicalName(remoteName) {
  let n = String(remoteName).replace(/\.(age|b64|base64)$/i, '');
  if (!/\.[A-Za-z0-9]{1,6}$/.test(n)) n += '.yaml';
  return n || 'config.yaml';
}

function isBase64Name(name) {
  return /\.(b64|base64)$/i.test(String(name));
}

function base64EncodeText(text) {
  return b64Encode(enc.encode(text));
}

function base64DecodeText(text) {
  return b64Decode(String(text).replace(/\s+/g, ''));
}

function decodeBase64ToText(text) {
  const bytes = base64DecodeText(text);
  if (bytes.includes(0)) throw new Error('Base64 解码后是二进制内容');
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

// 内容嗅探：只把“解码后像配置文本”的 base64 认出来，避免把普通 YAML 误判
function looksBase64Text(text) {
  const clean = String(text).replace(/\s+/g, '');
  if (clean.length < 12 || clean.length % 4 !== 0) return false;
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return false;
  let bytes;
  try {
    bytes = b64Decode(clean);
  } catch {
    return false;
  }
  if (bytes.length < 6 || bytes.includes(0)) return false;
  let s;
  try {
    s = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return false;
  }
  if (!/[:\n]/.test(s)) return false;
  let printable = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (c === 9 || c === 10 || c === 13 || c >= 32) printable++;
  }
  return printable / s.length > 0.95;
}

async function dav(url, options = {}) {
  const headers = { ...authHeaders(), ...(options.headers || {}) };
  let res;
  try {
    res = await fetch(url, {
      method: options.method || 'GET',
      headers,
      body: options.body,
      redirect: 'follow',
      cache: 'no-store',
    });
  } catch (e) {
    throw new Error(
      '网络请求失败：' +
        (e && e.message ? e.message : e) +
        '\n可能原因：地址错误、HTTPS 自签名证书被 WebView 拒绝、或服务器未允许跨域（CORS）。'
    );
  }
  return res;
}

async function statusError(res, what) {
  let detail = '';
  try {
    detail = (await res.text()).slice(0, 300);
  } catch {
    /* ignore */
  }
  return new Error(`${what}失败：HTTP ${res.status}${detail ? '\n' + detail : ''}`);
}

async function ensureRemoteDir() {
  const dir = remoteDir();
  if (!dir) return;
  let acc = '';
  for (const seg of dir.split('/').filter(Boolean)) {
    acc += '/' + seg;
    const res = await dav(baseUrl() + encodePath(acc), { method: 'MKCOL' });
    // 201 创建成功；405 已存在；301/302 部分服务器重定向；409 父目录缺失（不应发生，逐个创建）
    if (![200, 201, 204, 301, 302, 405].includes(res.status)) {
      throw await statusError(res, '创建远程目录');
    }
  }
}

async function listRemote() {
  const url = dirUrl();
  const body = `<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:"><d:prop>
<d:displayname/><d:resourcetype/><d:getcontentlength/><d:getlastmodified/>
</d:prop></d:propfind>`;
  const res = await dav(url, {
    method: 'PROPFIND',
    headers: { Depth: '1', 'Content-Type': 'application/xml; charset=utf-8' },
    body,
  });
  if (res.status !== 207 && res.status !== 200) throw await statusError(res, '列目录');
  const xml = await res.text();
  let doc;
  try {
    doc = new DOMParser().parseFromString(xml, 'application/xml');
  } catch {
    throw new Error('服务器返回的不是有效的 WebDAV XML');
  }
  const responses = Array.from(doc.getElementsByTagName('*')).filter(
    (el) => el.localName === 'response'
  );
  const items = [];
  for (const r of responses) {
    const all = Array.from(r.getElementsByTagName('*'));
    const pick = (name) => all.find((el) => el.localName === name);
    const hrefEl = pick('href');
    if (!hrefEl) continue;
    const href = (hrefEl.textContent || '').trim();
    const isDir = Boolean(pick('collection'));
    let base = href.split('?')[0];
    try {
      base = decodeURIComponent(base);
    } catch {
      /* keep */
    }
    const name = base.replace(/\/+$/, '').split('/').pop();
    if (!name || isDir) continue;
    const sizeEl = pick('getcontentlength');
    const dateEl = pick('getlastmodified');
    items.push({
      name,
      size: sizeEl ? Number(sizeEl.textContent || 0) : 0,
      date: dateEl ? dateEl.textContent || '' : '',
    });
  }
  items.sort((a, b) => a.name.localeCompare(b.name));
  return items;
}

function fmtSize(n) {
  if (!n) return '';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(1) + ' MB';
}

// ---------------- 命令 ----------------

async function ensureServer() {
  if (!baseUrl()) {
    alertBox('未配置', '请先打开「Age WebDAV 设置」填写 WebDAV 地址。');
    showSettings();
    return false;
  }
  await secretsReady;
  if ((cfg.auth === 'basic' || cfg.auth === 'bearer') && !secrets.password) {
    const pw = await ask(cfg.auth === 'bearer' ? '输入 WebDAV Bearer 令牌' : '输入 WebDAV 密码', '');
    if (pw === null) return false;
    secrets.password = pw;
    const save = await confirmBox('保存密码？', '把密码/令牌加密保存在 Acode 的插件安全存储中？');
    if (save) await setSecret(SECRET_PASSWORD, secrets.password);
  }
  return true;
}

async function ensurePublicKey() {
  await secretsReady;
  if (!cfg.publicKey) {
    alertBox('未配置公钥', '请先在「Age WebDAV 设置」里填写或生成 age 公钥。');
    showSettings();
    return false;
  }
  try {
    validatePublicKey(cfg.publicKey);
  } catch (e) {
    alertBox('公钥无效', errText(e));
    showSettings();
    return false;
  }
  return true;
}

async function ensurePrivateKey() {
  await secretsReady;
  if (secrets.privateKey) return true;
  const key = await ask('输入 age 私钥（AGE-SECRET-KEY-…）', '', { placeholder: 'AGE-SECRET-KEY-PQ-1…' });
  if (!key) return false;
  try {
    publicKeyFromSecret(key);
  } catch (e) {
    alertBox('私钥无效', errText(e));
    return false;
  }
  secrets.privateKey = key.trim();
  const save = await confirmBox('保存私钥？', '把私钥加密保存在 Acode 的插件安全存储中？');
  if (save) await setSecret(SECRET_PRIVATE_KEY, secrets.privateKey);
  return true;
}

async function cmdUpload(mode) {
  const encrypt = mode === 'age';
  const b64 = mode === 'b64';
  try {
    if (!(await ensureServer())) return;
    if (encrypt && !(await ensurePublicKey())) return;

    const text = currentText();
    const srcName = currentName();
    const af = activeFile();
    const logical = logicalName(srcName);
    let defaultName;
    if (encrypt) {
      if (!/\.ya?ml$/i.test(logical)) {
        const go = await confirmBox('不是 YAML 文件', `当前文件是 ${srcName}，仍要继续加密上传吗？`);
        if (!go) return;
      }
      defaultName = (af && af._ageRemoteKind === 'age' && af._ageRemoteName) || logical + '.age';
    } else if (b64) {
      if (isArmored(text)) {
        const go = await confirmBox('当前是密文', '编辑器里是 age 密文，仍要把它 Base64 编码后上传吗？');
        if (!go) return;
      }
      defaultName = (af && af._ageRemoteKind === 'b64' && af._ageRemoteName) || logical + '.b64';
    } else {
      if (isArmored(text)) {
        const go = await confirmBox('当前是密文', '编辑器里是 age 密文，仍要以明文上传吗？');
        if (!go) return;
      }
      defaultName = logical;
    }

    let name = await ask('远程文件名', defaultName, { required: true });
    if (name === null) return;
    name = name.trim().replace(/^\/+/, '');
    if (!name) return;

    const target = fileUrl(name);
    const ok = await confirmBox(
      encrypt ? '加密并上传' : b64 ? 'Base64 编码并上传' : '仅上传（不加密）',
      `文件：${srcName}\n目标：${target}\n\n${
        encrypt ? '使用公钥加密后上传？' : b64 ? '编码为 Base64 后上传？' : '明文上传，不加密？'
      }`
    );
    if (!ok) return;

    showBusy(encrypt ? '正在加密并上传…' : b64 ? '正在编码并上传…' : '正在上传…');
    const body = encrypt
      ? ageEncrypt(text, cfg.publicKey.trim())
      : b64
        ? enc.encode(base64EncodeText(text))
        : enc.encode(text);
    if (encrypt && !isArmored(body)) throw new Error('内部错误：输出不是 age armor 格式');

    await ensureRemoteDir();
    const res = await dav(target, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/octet-stream' },
      body,
    });
    if (![200, 201, 204].includes(res.status)) throw await statusError(res, '上传');
    hideBusy();

    toast((encrypt ? '已加密上传：' : b64 ? '已编码上传：' : '已上传：') + name, 3500);
    acodeRef.pushNotification?.('Age WebDAV', '已上传 ' + name, {
      autoClose: true,
      type: 'success',
    });
  } catch (e) {
    hideBusy();
    fail(encrypt ? '加密上传失败' : b64 ? 'Base64 上传失败' : '上传失败', e);
  }
}

function cmdEncryptUpload() {
  return cmdUpload('age');
}

function cmdPlainUpload() {
  return cmdUpload('plain');
}

function cmdB64Upload() {
  return cmdUpload('b64');
}

async function pickRemoteFile() {
  let items;
  try {
    items = await listRemote();
  } catch (e) {
    const name = await ask('列目录失败，手动输入远程文件名', '', { required: true });
    if (!name) throw e;
    return name.trim().replace(/^\/+/, '');
  }
  if (!items.length) throw new Error('远程目录里没有文件');
  const select = acodeRef.require('select');
  const options = items.map((it) => ({
    value: it.name,
    text: it.name,
    subText: [fmtSize(it.size), it.date].filter(Boolean).join(' · '),
  }));
  let picked;
  try {
    picked = await select('选择要打开的文件', options, true);
  } catch {
    return null;
  }
  return picked || null;
}

async function cmdOpenRemote() {
  try {
    if (!(await ensureServer())) return;
    const name = await pickRemoteFile();
    if (!name) return;

    showBusy('正在下载…');
    const res = await dav(fileUrl(name));
    if (![200, 206].includes(res.status)) throw await statusError(res, '下载');
    const buf = new Uint8Array(await res.arrayBuffer());

    let plain;
    let plainName;
    let kind = 'plain';
    if (isArmored(buf)) {
      kind = 'age';
      hideBusy();
      if (!(await ensurePrivateKey())) return;
      showBusy('正在解密…');
      plain = dec.decode(ageDecrypt(buf, secrets.privateKey.trim()));
      plainName = logicalName(name);
    } else {
      const text = dec.decode(buf);
      if (isBase64Name(name)) {
        try {
          plain = decodeBase64ToText(text);
        } catch (e) {
          throw new Error('文件名是 Base64，但内容不是合法的 Base64 文本：' + errText(e));
        }
        plainName = logicalName(name);
        kind = 'b64';
      } else if (looksBase64Text(text)) {
        plain = decodeBase64ToText(text);
        plainName = logicalName(name);
        kind = 'b64';
      } else {
        for (let i = 0; i < Math.min(buf.length, 4096); i++) {
          if (buf[i] === 0) throw new Error('该文件看起来是二进制文件，不是文本');
        }
        plain = text;
        plainName = name;
      }
    }

    const f = openTextTab(plainName, plain);
    if (kind !== 'plain') {
      try {
        f._ageRemoteName = name;
        f._ageRemoteKind = kind;
      } catch {
        /* ignore */
      }
    }
    hideBusy();
    toast((kind === 'age' ? '已解密：' : kind === 'b64' ? '已解码：' : '已打开：') + plainName, 3500);
  } catch (e) {
    hideBusy();
    fail('打开远程文件失败', e);
  }
}

async function cmdDecryptCurrent() {
  try {
    const text = currentText();
    const srcName = currentName();
    if (!isArmored(text)) {
      throw new Error('当前文件不是 age 加密文件（应以 -----BEGIN AGE ENCRYPTED FILE----- 开头）');
    }
    if (!(await ensurePrivateKey())) return;
    showBusy('正在解密…');
    const plain = dec.decode(ageDecrypt(text, secrets.privateKey.trim()));
    let plainName = logicalName(srcName);
    if (plainName === srcName) plainName = srcName + '.decrypted.yaml';

    // 尝试写回同目录；失败则退化为未保存标签页
    let opened = false;
    const f = activeFile();
    if (f && f.uri && f.uri.includes('/')) {
      try {
        const fs = acodeRef.require('fs');
        const parent = f.uri.slice(0, f.uri.lastIndexOf('/'));
        const dir = await fs(parent);
        const newUrl = await dir.createFile(plainName, plain);
        const EditorFile = acodeRef.require('editorFile') || acodeRef.require('EditorFile');
        new EditorFile(plainName, { uri: newUrl, text: plain, render: true });
        opened = true;
        hideBusy();
        toast('已解密并保存：' + plainName, 3500);
      } catch (e) {
        console.warn('写回本地失败，改为未保存标签页', e);
      }
    }
    if (!opened) {
      openTextTab(plainName, plain);
      hideBusy();
      toast('已解密到新标签页：' + plainName, 3500);
    }
  } catch (e) {
    hideBusy();
    fail('解密失败', e);
  }
}

// ---------------- 设置页面 ----------------

function keySummary() {
  if (!cfg.publicKey) return '未设置公钥';
  try {
    validatePublicKey(cfg.publicKey);
    const hybrid = cfg.publicKey.trim().toLowerCase().startsWith('age1pq');
    return hybrid ? '混合公钥（ML-KEM-768 + X25519）' : 'X25519 公钥';
  } catch {
    return '公钥格式无效';
  }
}

function renderSettings() {
  if (!page) return;
  const authOpts = [
    ['basic', 'Basic 用户名/密码'],
    ['bearer', 'Bearer 令牌'],
    ['none', '无认证'],
  ]
    .map(([v, t]) => `<option value="${v}" ${cfg.auth === v ? 'selected' : ''}>${t}</option>`)
    .join('');

  page.innerHTML = `
  <style>
    .agewd { padding: 12px 14px 90px; font-size: 14px; color: var(--text-color, #222); }
    .agewd h3 { margin: 6px 0 10px; font-size: 17px; }
    .agewd .hint { opacity: .7; font-size: 12px; line-height: 1.5; margin: 4px 0 12px; }
    .agewd label { display:block; margin: 12px 0 4px; font-weight: 600; font-size: 13px; }
    .agewd input, .agewd select, .agewd textarea {
      width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 8px;
      border: 1px solid var(--border-color, #bbb); background: var(--secondary-color, #fff);
      color: inherit; font-size: 13px; font-family: inherit;
    }
    .agewd textarea { min-height: 70px; resize: vertical; font-family: monospace; font-size: 11px; }
    .agewd .row { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 14px; }
    .agewd button {
      flex: 1; min-width: 110px; padding: 10px 12px; border-radius: 8px; border: 0;
      background: var(--button-background-color, #2f6fed); color: var(--button-text-color, #fff);
      font-size: 13px; font-weight: 600;
    }
    .agewd button.sec { background: var(--secondary-color, #eee); color: inherit; border: 1px solid var(--border-color,#bbb); }
    .agewd .status { margin-top: 12px; font-size: 12px; opacity: .8; white-space: pre-wrap; }
    .agewd .badge { display:inline-block; padding:2px 8px; border-radius:999px; background: var(--secondary-color,#eee); font-size:11px; }
  </style>
  <div class="agewd">
    <h3>Age WebDAV</h3>
    <div class="hint">把当前编辑的 YAML 用 age（ML-KEM-768 + X25519）加密后上传到 WebDAV；也可从远程打开 .age 解密、.b64 自动解码，或直接打开未加密的文本文件。私钥/密码存入 Acode 加密存储，公钥与服务器信息存在插件本地配置。</div>

    <div class="row">
      <button id="agewd-do-upload">加密并上传当前文件</button>
      <button class="sec" id="agewd-do-open">从远程打开</button>
    </div>
    <div class="row">
      <button class="sec" id="agewd-do-upload-plain">仅上传（不加密）</button>
      <button class="sec" id="agewd-do-upload-b64">Base64 编码上传</button>
    </div>
    <div class="row">
      <button class="sec" id="agewd-do-decrypt">解密当前文件</button>
    </div>

    <label>WebDAV 地址</label>
    <input id="agewd-url" type="url" placeholder="https://dav.example.com/dav" value="${esc(cfg.url)}" />

    <label>远程目录</label>
    <input id="agewd-dir" type="text" placeholder="/mihomo" value="${esc(cfg.dir)}" />

    <label>认证方式</label>
    <select id="agewd-auth">${authOpts}</select>

    <label>用户名（Basic）</label>
    <input id="agewd-user" type="text" value="${esc(cfg.username)}" autocomplete="username" />

    <label>密码 / 令牌 ${secrets.password ? '<span class="badge">已保存</span>' : ''}</label>
    <input id="agewd-pass" type="password" placeholder="${secrets.password ? '留空保持不变' : '输入密码或令牌'}" autocomplete="current-password" />
    <div class="row"><button class="sec" id="agewd-clear-pass">清除已保存密码</button></div>

    <label>age 公钥 ${esc(keySummary())}</label>
    <textarea id="agewd-pub" placeholder="age1pq1…（混合）或 age1…（X25519）">${esc(cfg.publicKey)}</textarea>

    <label>age 私钥 ${secrets.privateKey ? '<span class="badge">已保存</span>' : ''}</label>
    <textarea id="agewd-priv" placeholder="${secrets.privateKey ? '已保存，留空保持不变' : 'AGE-SECRET-KEY-PQ-1…（仅解密需要）'}"></textarea>
    <div class="row"><button class="sec" id="agewd-clear-priv">清除已保存私钥</button></div>

    <div class="row">
      <button id="agewd-save">保存设置</button>
      <button class="sec" id="agewd-test">测试连接</button>
    </div>
    <div class="row">
      <button class="sec" id="agewd-keygen">生成混合密钥对</button>
      <button class="sec" id="agewd-derive">由私钥推导公钥</button>
    </div>

    ${ctx ? '' : '<div class="hint" style="color:#c33">⚠ 当前 Acode 未提供加密存储（ctx），密码和私钥不会被持久保存。</div>'}
    <div class="status" id="agewd-status">${esc(keySummary())}</div>
  </div>`;

  const root = page.body || page;
  const $ = (id) => root.querySelector('#' + id);
  const status = (s) => {
    if ($('agewd-status')) $('agewd-status').textContent = s;
  };

  $('agewd-do-upload').onclick = async () => {
    page.hide();
    await cmdEncryptUpload();
  };
  $('agewd-do-open').onclick = async () => {
    page.hide();
    await cmdOpenRemote();
  };
  $('agewd-do-upload-plain').onclick = async () => {
    page.hide();
    await cmdPlainUpload();
  };
  $('agewd-do-upload-b64').onclick = async () => {
    page.hide();
    await cmdB64Upload();
  };
  $('agewd-do-decrypt').onclick = async () => {
    page.hide();
    await cmdDecryptCurrent();
  };

  $('agewd-save').onclick = async () => {
    cfg.url = $('agewd-url').value.trim();
    cfg.dir = $('agewd-dir').value.trim() || '/';
    cfg.auth = $('agewd-auth').value;
    cfg.username = $('agewd-user').value.trim();
    const pub = $('agewd-pub').value.trim();
    if (pub) {
      try {
        validatePublicKey(pub);
      } catch (e) {
        alertBox('公钥无效', errText(e));
        return;
      }
    }
    cfg.publicKey = pub;
    const priv = $('agewd-priv').value.trim();
    if (priv) {
      try {
        publicKeyFromSecret(priv);
      } catch (e) {
        alertBox('私钥无效', errText(e));
        return;
      }
    }
    saveConfig();
    const pw = $('agewd-pass').value;
    if (pw) await setSecret(SECRET_PASSWORD, pw);
    if (priv) await setSecret(SECRET_PRIVATE_KEY, priv);
    toast('设置已保存');
    renderSettings();
  };

  $('agewd-clear-pass').onclick = async () => {
    await setSecret(SECRET_PASSWORD, '');
    if (ctx) await ctx.deleteSecret(SECRET_PASSWORD);
    toast('密码已清除');
    renderSettings();
  };

  $('agewd-clear-priv').onclick = async () => {
    await setSecret(SECRET_PRIVATE_KEY, '');
    if (ctx) await ctx.deleteSecret(SECRET_PRIVATE_KEY);
    toast('私钥已清除');
    renderSettings();
  };

  $('agewd-test').onclick = async () => {
    try {
      status('正在连接…');
      await ensureRemoteDir();
      const items = await listRemote();
      status(`连接成功，远程目录有 ${items.length} 个文件`);
      toast('WebDAV 连接成功');
    } catch (e) {
      status('连接失败：' + errText(e));
      fail('连接失败', e);
    }
  };

  $('agewd-keygen').onclick = async () => {
    const kp = generateKeyPair(true);
    $('agewd-pub').value = kp.publicKey;
    $('agewd-priv').value = kp.secretKey;
    status('已生成混合密钥对。点「保存设置」后生效；请立即备份私钥。');
  };

  $('agewd-derive').onclick = async () => {
    const priv = $('agewd-priv').value.trim() || secrets.privateKey;
    if (!priv) {
      alertBox('没有私钥', '先在下方填入私钥，或从已保存的私钥推导。');
      return;
    }
    try {
      const pub = publicKeyFromSecret(priv);
      $('agewd-pub').value = pub;
      status('已从私钥推导公钥：' + (pub.toLowerCase().startsWith('age1pq') ? '混合' : 'X25519'));
    } catch (e) {
      alertBox('私钥无效', errText(e));
    }
  };
}

function showSettings() {
  try {
    renderSettings();
    page.show();
  } catch (e) {
    fail('打开设置失败', e);
  }
}

// ---------------- 生命周期 ----------------

export function init(acode, baseUrl, $page, options) {
  acodeRef = acode;
  page = $page;
  ctx = options && options.ctx ? options.ctx : null;
  loadConfig();
  secretsReady = loadSecrets(); // 异步，不阻塞命令注册

  const commands = acode.require('commands');
  const list = [
    {
      name: 'agewebdav.upload',
      description: 'Age: 加密当前文件并上传到 WebDAV',
      requiresView: true,
      exec: cmdEncryptUpload,
    },
    {
      name: 'agewebdav.upload-plain',
      description: 'Age: 仅上传当前文件（不加密）',
      requiresView: true,
      exec: cmdPlainUpload,
    },
    {
      name: 'agewebdav.upload-b64',
      description: 'Age: Base64 编码当前文件并上传',
      requiresView: true,
      exec: cmdB64Upload,
    },
    {
      name: 'agewebdav.open',
      description: 'Age: 从 WebDAV 打开（自动识别加密/Base64/明文）',
      requiresView: false,
      exec: cmdOpenRemote,
    },
    {
      name: 'agewebdav.decrypt',
      description: 'Age: 解密当前加密文件',
      requiresView: true,
      exec: cmdDecryptCurrent,
    },
    {
      name: 'agewebdav.settings',
      description: 'Age WebDAV: 设置',
      requiresView: false,
      exec: showSettings,
    },
  ];
  for (const cmd of list) commands.addCommand(cmd);

  let sideBtn = null;
  try {
    const SideButton = acode.require('sideButton');
    if (SideButton) {
      sideBtn = SideButton({ text: 'Age', icon: 'lock', onclick: showSettings });
      sideBtn.show();
    }
  } catch (e) {
    console.warn('sideButton 不可用', e);
  }

  return () => {
    try {
      if (sideBtn) sideBtn.hide();
    } catch {
      /* ignore */
    }
    for (const cmd of list) {
      try {
        commands.removeCommand(cmd.name);
      } catch {
        /* ignore */
      }
    }
    if (page) {
      page.innerHTML = '';
      page.hide();
    }
  };
}

export const pluginMeta = { id: PLUGIN_ID };
