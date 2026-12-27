'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const h = require('./helpers');

const within = (p, ms, label) => {
  let timer;
  const deadline = new Promise((_, rej) => { timer = setTimeout(() => rej(new Error('timed out: ' + label)), ms); });
  return Promise.race([p, deadline]).finally(() => clearTimeout(timer));
};

async function connectWithSettings(port, settings, options = {}) {
  const client = new h.lib.QUICClient({ host: '127.0.0.1', port, alpn: 'h3', noPsk: true, ca: h.cert, servername: 'localhost', handshakeTimeout: 5000, ...options });
  client.on('error', () => {});
  const conn = await client.connect('127.0.0.1', port);
  const h3 = h.lib.attachHTTP3(conn, { settings });
  await new Promise((resolve, reject) => { h3.once('ready', resolve); conn.once('error', reject); });
  return { client, conn, h3 };
}

function plainServer(setup, options = {}) {
  const server = new h.lib.QUICServer({ host: '127.0.0.1', port: 0, alpn: 'h3', noPsk: true, cert: h.cert, key: h.key, ...options });
  server.on('error', () => {});
  server.on('clientError', () => {});
  server.on('connection', conn => setup(conn));
  return server;
}

test('key update: traffic continues across client key updates', { timeout: 60000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    for (let i = 0; i < 5; i++) assert.equal((await h.get(c.h3, '/a' + i)).status, 200);
    c.conn.updateKeys();
    for (let i = 0; i < 20; i++) assert.equal((await h.get(c.h3, '/b' + i)).body.toString(), 'ok:/b' + i);
    c.conn.updateKeys();
    for (let i = 0; i < 10; i++) assert.equal((await h.get(c.h3, '/c' + i)).body.toString(), 'ok:/c' + i);
  } finally {
    await h.stop(server, c);
  }
});

test('DATAGRAM frames carry payloads in both directions', { timeout: 60000 }, async () => {
  const server = plainServer(conn => conn.on('datagram', payload => conn.sendDatagram(payload)), { maxDatagramFrameSize: 1200 });
  await server.listen(0, '127.0.0.1');
  const c = await h.connectClient(server.addressInfo.port, { maxDatagramFrameSize: 1200 });
  try {
    const received = [];
    c.conn.on('datagram', payload => received.push(Buffer.from(payload)));
    const sent = [Buffer.alloc(0), Buffer.from('hello'), crypto.randomBytes(1000)];
    for (const p of sent) c.conn.sendDatagram(p);
    await within(new Promise(resolve => { const t = setInterval(() => { if (received.length === sent.length) { clearInterval(t); resolve(); } }, 5); }), 5000, 'datagram echo');
    assert.deepEqual(received.map(b => b.toString('hex')), sent.map(b => b.toString('hex')));
  } finally {
    await h.stop(server, c);
  }
});

test('HTTP Datagrams carry payloads on an extended CONNECT stream', { timeout: 60000 }, async () => {
  const settings = { 0x08: 1, 0x33: 1 };
  const server = plainServer(conn => {
    const h3 = h.lib.attachHTTP3(conn, { settings });
    h3.on('request', req => {
      req.on('data', () => {});
      req.enableDatagrams();
      req.respond(200, {});
    });
    h3.on('datagram', ({ streamId, payload }) => h3.sendDatagram(streamId, payload));
  }, { maxDatagramFrameSize: 65535 });
  await server.listen(0, '127.0.0.1');
  const c = await connectWithSettings(server.addressInfo.port, settings, { maxDatagramFrameSize: 65535 });
  try {
    if (!c.h3.peerSettings.size) await within(new Promise(resolve => c.h3.once('settings', resolve)), 5000, 'peer settings');
    const r = c.h3.request({ method: 'CONNECT', path: '/tunnel', authority: 'localhost', headers: { ':protocol': 'connect-udp' } });
    assert.equal((await within(r.response, 5000, 'connect response')).status, 200);
    r.enableDatagrams();
    const echoed = new Promise(resolve => c.h3.once('datagram', ({ payload }) => resolve(Buffer.from(payload))));
    r.sendDatagram(Buffer.from('http-datagram'));
    assert.equal((await within(echoed, 5000, 'http datagram')).toString(), 'http-datagram');
  } finally {
    await h.stop(server, c);
  }
});

test('GOAWAY reaches the client', { timeout: 60000 }, async () => {
  const server = plainServer(conn => {
    const h3 = h.lib.attachHTTP3(conn);
    h3.on('request', req => {
      req.on('data', () => {});
      req.on('end', () => { req.respond(200, {}, Buffer.from('bye')); h3.goaway(); });
    });
  });
  await server.listen(0, '127.0.0.1');
  const c = await h.connectClient(server.addressInfo.port);
  try {
    const goaway = new Promise(resolve => c.h3.once('goaway', resolve));
    await h.get(c.h3, '/last');
    await within(goaway, 5000, 'goaway');
  } finally {
    await h.stop(server, c);
  }
});

test('idle connections close after the idle timeout on both ends', { timeout: 60000 }, async () => {
  let resolveServerClosed;
  const serverClosed = new Promise(resolve => { resolveServerClosed = resolve; });
  const server = plainServer(conn => {
    conn.once('close', () => resolveServerClosed());
    h.lib.attachHTTP3(conn).on('request', req => req.respond(200, {}, Buffer.from('x')));
  }, { idleTimeout: 500 });
  await server.listen(0, '127.0.0.1');
  const c = await h.connectClient(server.addressInfo.port, { idleTimeout: 500 });
  try {
    assert.equal((await h.get(c.h3, '/once')).status, 200);
    const clientClosed = new Promise(resolve => c.conn.once('close', resolve));
    await within(clientClosed, 5000, 'client idle close');
    await within(serverClosed, 5000, 'server idle close');
  } finally {
    await h.stop(server, c);
  }
});

test('the client can move to a new source address mid-transfer', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const front = dgram.createSocket('udp4');
  const sockets = [front];
  let client = null;
  let current = dgram.createSocket('udp4');
  sockets.push(current);
  const relay = sock => sock.on('message', msg => { if (client) front.send(msg, client.port, client.address); });
  relay(current);
  front.on('message', (msg, rinfo) => { client = rinfo; current.send(msg, port, '127.0.0.1'); });
  await new Promise(r => front.bind(0, '127.0.0.1', r));
  const c = await h.connectClient(front.address().port, { handshakeTimeout: 20000 });
  try {
    const n = 4 * 1024 * 1024;
    const body = h.get(c.h3, '/big?n=' + n);
    await new Promise(r => setTimeout(r, 60));
    const moved = dgram.createSocket('udp4');
    sockets.push(moved);
    relay(moved);
    current = moved;
    const r = await within(body, 90000, 'transfer across migration');
    assert.equal(r.body.length, n);
    assert.equal(h.sha256(r.body), h.sha256(h.pattern(n)));
  } finally {
    await h.stop(server, c);
    for (const sock of sockets) { try { sock.close(); } catch {} }
  }
});

test('no probe storm after a response: the PTO does not race the delayed ACK', { timeout: 60000 }, async () => {
  let sends = 0;
  const originalSend = dgram.Socket.prototype.send;
  dgram.Socket.prototype.send = function (...args) { sends++; return originalSend.apply(this, args); };
  try {
    const { server, port } = await h.startServer();
    const c = await h.connectClient(port);
    try {
      assert.equal((await h.get(c.h3, '/quiet')).status, 200);
      sends = 0;
      await new Promise(resolve => setTimeout(resolve, 800));
      assert.ok(sends < 40, 'datagrams sent in the 800 ms after the response: ' + sends);
    } finally {
      await h.stop(server, c);
    }
  } finally {
    dgram.Socket.prototype.send = originalSend;
  }
});
