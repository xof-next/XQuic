'use strict';
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');

const ROOT = path.resolve(__dirname, '..');
const lib = require(path.join(ROOT, 'lib'));
const cert = fs.readFileSync(path.join(ROOT, 'certs', 'cert.pem'));
const key = fs.readFileSync(path.join(ROOT, 'certs', 'key.pem'));

function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function pattern(n) {
  const b = Buffer.alloc(n);
  for (let i = 0; i < n; i++) b[i] = (i * 31 + 7) & 0xff;
  return b;
}

function handler(req) {
  const chunks = [];
  req.on('data', chunk => chunks.push(chunk));
  req.on('end', () => {
    const url = new URL(req.path || '/', 'https://localhost');
    if (url.pathname === '/big') {
      const n = Number(url.searchParams.get('n') || 0);
      return req.respond(200, { 'content-length': String(n) }, pattern(n));
    }
    if (url.pathname === '/echo') {
      const body = Buffer.concat(chunks);
      return req.respond(200, { 'content-length': String(body.length) }, body);
    }
    return req.respond(200, { 'content-type': 'text/plain' }, Buffer.from('ok:' + url.pathname));
  });
}

async function startServer(options = {}) {
  const server = new lib.QUICServer({ host: '127.0.0.1', port: 0, alpn: 'h3', noPsk: true, cert, key, ...options });
  server.on('error', () => {});
  server.on('clientError', () => {});
  server.on('connection', conn => {
    const h3 = lib.attachHTTP3(conn);
    h3.on('request', handler);
  });
  await server.listen(0, '127.0.0.1');
  return { server, port: server.addressInfo.port };
}

async function connectClient(port, options = {}) {
  const client = new lib.QUICClient({
    host: '127.0.0.1', port, alpn: 'h3', noPsk: true, ca: cert, servername: 'localhost',
    handshakeTimeout: 5000, ...options
  });
  client.on('error', () => {});
  try {
    const conn = await client.connect('127.0.0.1', port);
    const h3 = lib.attachHTTP3(conn);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('HTTP/3 ready timeout')), 8000);
      h3.once('ready', () => { clearTimeout(timer); resolve(); });
      conn.once('error', err => { clearTimeout(timer); reject(err); });
    });
    return { client, conn, h3 };
  } catch (err) {
    // NOTICE: A failed handshake must not leave its UDP socket behind (it would keep the process alive).
    try { client.close(); } catch {}
    throw err;
  }
}

function get(h3, path) {
  return h3.request({ method: 'GET', path, authority: 'localhost' }).response;
}

async function stop(server, ...clients) {
  for (const c of clients) {
    try { c.client.close(); } catch {}
  }
  await server.close({ graceful: false }).catch(() => {});
}

module.exports = { lib, ROOT, cert, key, sha256, pattern, startServer, connectClient, get, stop };
