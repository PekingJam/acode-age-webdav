// 测试用最小 WebDAV 服务器（Basic / Bearer + CORS），仅覆盖插件用到的 4 个方法。
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.argv[2] || '/tmp/agewd-dav';
const PORT = Number(process.argv[3] || 8099);
const USER = process.env.DAV_USER || 'demo';
const PASS = process.env.DAV_PASS || 'secret';
const BEARER = process.env.DAV_BEARER || 'token123';

fs.rmSync(ROOT, { recursive: true, force: true });
fs.mkdirSync(ROOT, { recursive: true });

const cors = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Authorization, Content-Type, Depth, If-None-Match',
  'Access-Control-Allow-Methods': 'OPTIONS, GET, PUT, PROPFIND, MKCOL, DELETE',
  'Access-Control-Expose-Headers': 'DAV, Content-Length',
};

function authOk(req) {
  const h = req.headers.authorization || '';
  if (h.startsWith('Basic ')) {
    const [u, p] = Buffer.from(h.slice(6), 'base64').toString('utf8').split(':');
    return u === USER && p === PASS;
  }
  if (h.startsWith('Bearer ')) return h.slice(7) === BEARER && req.headers['x-use-bearer'] !== '0';
  return false;
}

function xmlEscape(s) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function fsPath(urlPath) {
  const rel = decodeURIComponent(urlPath.replace(/^\/dav/, '')).replace(/^\/+/, '');
  const p = path.join(ROOT, rel);
  if (!p.startsWith(ROOT)) throw new Error('bad path');
  return p;
}

function hrefFor(p, isDir) {
  const rel = path.relative(ROOT, p).split(path.sep).join('/');
  return '/dav/' + rel.split('/').map(encodeURIComponent).join('/') + (isDir && rel ? '/' : '');
}

const server = http.createServer(async (req, res) => {
  const urlPath = req.url.split('?')[0];
  console.log(req.method, urlPath, req.headers.authorization ? 'auth' : 'noauth');

  if (req.method === 'OPTIONS') {
    res.writeHead(200, { ...cors, DAV: '1', Allow: 'OPTIONS, GET, PUT, PROPFIND, MKCOL, DELETE' });
    return res.end();
  }
  if (!authOk(req)) {
    res.writeHead(401, { ...cors, 'WWW-Authenticate': 'Basic realm="dav"' });
    return res.end('unauthorized');
  }

  try {
    const p = fsPath(urlPath);
    if (req.method === 'MKCOL') {
      if (fs.existsSync(p)) {
        res.writeHead(405, cors);
        return res.end();
      }
      if (!fs.existsSync(path.dirname(p))) {
        res.writeHead(409, cors);
        return res.end();
      }
      fs.mkdirSync(p);
      res.writeHead(201, cors);
      return res.end();
    }

    if (req.method === 'PUT') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, Buffer.concat(chunks));
      res.writeHead(201, { ...cors, 'Content-Length': '0' });
      return res.end();
    }

    if (req.method === 'GET') {
      if (!fs.existsSync(p) || !fs.statSync(p).isFile()) {
        res.writeHead(404, cors);
        return res.end();
      }
      const data = fs.readFileSync(p);
      res.writeHead(200, { ...cors, 'Content-Type': 'application/octet-stream', 'Content-Length': data.length });
      return res.end(data);
    }

    if (req.method === 'PROPFIND') {
      if (!fs.existsSync(p)) {
        res.writeHead(404, cors);
        return res.end();
      }
      const st = fs.statSync(p);
      const entries = [{ p, st }];
      if (st.isDirectory() && (req.headers.depth || '1') !== '0') {
        for (const name of fs.readdirSync(p)) {
          const cp = path.join(p, name);
          entries.push({ p: cp, st: fs.statSync(cp) });
        }
      }
      const body = entries
        .map(({ p: ep, st: est }) => {
          const dir = est.isDirectory();
          return `<d:response><d:href>${xmlEscape(hrefFor(ep, dir))}</d:href><d:propstat><d:prop>
<d:displayname>${xmlEscape(path.basename(ep))}</d:displayname>
<d:resourcetype>${dir ? '<d:collection/>' : ''}</d:resourcetype>
<d:getcontentlength>${dir ? 0 : est.size}</d:getcontentlength>
<d:getlastmodified>${est.mtime.toUTCString()}</d:getlastmodified>
</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>`;
        })
        .join('\n');
      const xml = `<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:">${body}</d:multistatus>`;
      res.writeHead(207, { ...cors, 'Content-Type': 'application/xml; charset=utf-8' });
      return res.end(xml);
    }

    res.writeHead(405, cors);
    res.end('method not allowed');
  } catch (e) {
    console.error(e);
    res.writeHead(500, cors);
    res.end(String(e));
  }
});

server.listen(PORT, '0.0.0.0', () => console.log(`dav on http://127.0.0.1:${PORT}/dav root=${ROOT}`));
