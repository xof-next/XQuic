'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const h = require('./helpers');

test('transfers complete intact through a path dropping 3% of datagrams', { timeout: 180000 }, async () => {
  const { server, port } = await h.startServer();
  const front = dgram.createSocket('udp4');
  const up = dgram.createSocket('udp4');
  let client = null;
  let dropped = 0;
  const lose = () => {
    if (Math.random() < 0.03) { dropped++; return true; }
    return false;
  };
  front.on('message', (msg, rinfo) => {
    client = rinfo;
    if (!lose()) up.send(msg, port, '127.0.0.1');
  });
  up.on('message', msg => {
    if (client && !lose()) front.send(msg, client.port, client.address);
  });
  await new Promise(r => front.bind(0, '127.0.0.1', r));
  await new Promise(r => up.bind(0, '127.0.0.1', r));
  const c = await h.connectClient(front.address().port, { handshakeTimeout: 30000 });
  try {
    const n = 256 * 1024;
    const got = await h.get(c.h3, '/big?n=' + n);
    assert.equal(h.sha256(got.body), h.sha256(h.pattern(n)));
    const payload = crypto.randomBytes(n);
    const echo = await c.h3.request({ method: 'POST', path: '/echo', authority: 'localhost', body: payload }).response;
    assert.equal(h.sha256(echo.body), h.sha256(payload));
    assert.ok(dropped > 0, 'the proxy should have dropped packets');
  } finally {
    await h.stop(server, c);
    front.close();
    up.close();
  }
});

test('no UDP datagram exceeds the 1200-byte minimum payload during a bulk transfer', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const front = dgram.createSocket('udp4');
  const up = dgram.createSocket('udp4');
  let client = null;
  const sizes = [];
  front.on('message', (msg, rinfo) => {
    client = rinfo;
    sizes.push(msg.length);
    up.send(msg, port, '127.0.0.1');
  });
  up.on('message', msg => {
    if (!client) return;
    sizes.push(msg.length);
    front.send(msg, client.port, client.address);
  });
  await new Promise(r => front.bind(0, '127.0.0.1', r));
  await new Promise(r => up.bind(0, '127.0.0.1', r));
  const c = await h.connectClient(front.address().port);
  try {
    const payload = crypto.randomBytes(256 * 1024);
    const echo = await c.h3.request({ method: 'POST', path: '/echo', authority: 'localhost', body: payload }).response;
    assert.equal(h.sha256(echo.body), h.sha256(payload));
    const largest = Math.max(...sizes);
    assert.ok(largest <= 1200, 'largest datagram was ' + largest + ' bytes');
  } finally {
    await h.stop(server, c);
    front.close();
    up.close();
  }
});
