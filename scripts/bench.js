'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const { performance } = require('node:perf_hooks');
const ROOT = path.resolve(__dirname, '..');
const lib = require(path.join(ROOT, 'lib'));
const cert = fs.readFileSync(path.join(ROOT, 'certs', 'cert.pem'));
const key = fs.readFileSync(path.join(ROOT, 'certs', 'key.pem'));

let datagrams = 0;
let datagramBytes = 0;
const origSend = dgram.Socket.prototype.send;
dgram.Socket.prototype.send = function (...args) {
  datagrams++;
  const first = args[0];
  datagramBytes += Buffer.isBuffer(first) ? first.length : Buffer.byteLength(String(first));
  return origSend.apply(this, args);
};

const pattern = n => { const b = Buffer.alloc(n); for (let i = 0; i < n; i++) b[i] = (i * 31 + 7) & 0xff; return b; };
function handler(req) {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    const url = new URL(req.path || '/', 'https://localhost');
    if (url.pathname === '/big') { const n = Number(url.searchParams.get('n')); return req.respond(200, { 'content-length': String(n) }, pattern(n)); }
    if (url.pathname === '/echo') { const body = Buffer.concat(chunks); return req.respond(200, { 'content-length': String(body.length) }, body); }
    req.respond(200, { 'content-type': 'text/plain' }, Buffer.from('ok'));
  });
}

async function main() {
  const server = new lib.QUICServer({ host: '127.0.0.1', port: 0, alpn: 'h3', noPsk: true, cert, key });
  server.on('error', () => {}); server.on('clientError', () => {});
  server.on('connection', conn => { const h3 = lib.attachHTTP3(conn); h3.on('request', handler); });
  await server.listen(0, '127.0.0.1');
  const port = server.addressInfo.port;
  const client = new lib.QUICClient({ host: '127.0.0.1', port, alpn: 'h3', noPsk: true, ca: cert, servername: 'localhost', handshakeTimeout: 8000 });
  client.on('error', () => {});
  const conn = await client.connect('127.0.0.1', port);
  const h3 = lib.attachHTTP3(conn);
  await new Promise((resolve, reject) => { h3.once('ready', resolve); conn.once('error', reject); });
  const get = p => h3.request({ method: 'GET', path: p, authority: 'localhost' }).response;
  const results = {};

  for (let i = 0; i < 100; i++) await get('/ping');                      // warm-up
  const lat = [];
  for (let i = 0; i < 1000; i++) { const t = performance.now(); await get('/ping'); lat.push(performance.now() - t); }
  lat.sort((a, b) => a - b);
  results.sequential_ping = { requests: 1000, mean_ms: +(lat.reduce((a, b) => a + b, 0) / lat.length).toFixed(3), p99_ms: +lat[Math.floor(lat.length * 0.99)].toFixed(3) };

  datagrams = 0; datagramBytes = 0;
  const t1 = performance.now();
  let done = 0; let next = 0; const N = 5000; const C = 64;
  await Promise.all(Array.from({ length: C }, async () => { while (next < N) { next++; await get('/ping'); done++; } }));
  const d1 = (performance.now() - t1) / 1000;
  results.concurrent_ping = { requests: N, concurrency: C, seconds: +d1.toFixed(2), req_per_s: Math.round(N / d1), datagrams: datagrams };

  datagrams = 0; datagramBytes = 0;
  const bigN = 16 * 1024 * 1024;
  const t2 = performance.now();
  const big = await get('/big?n=' + bigN);
  const d2 = (performance.now() - t2) / 1000;
  results.download_16MiB = { seconds: +d2.toFixed(2), MiB_per_s: +((bigN / 1048576) / d2).toFixed(2), ok: big.body.length === bigN, datagrams: datagrams };

  datagrams = 0;
  const payload = crypto.randomBytes(4 * 1024 * 1024);
  const t3 = performance.now();
  const echo = await h3.request({ method: 'POST', path: '/echo', authority: 'localhost', body: payload }).response;
  const d3 = (performance.now() - t3) / 1000;
  results.echo_4MiB = { seconds: +d3.toFixed(2), ok: echo.body.equals(payload), datagrams: datagrams };

  client.close(); await server.close({ graceful: false }).catch(() => {});
  console.log(JSON.stringify(results, null, 2));
  process.exit(0);
}
main().catch(e => { console.error('BENCH FAILED', e && e.stack); process.exit(1); });
