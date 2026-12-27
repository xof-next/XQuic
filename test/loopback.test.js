'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const h = require('./helpers');

test('GET and small POST round trip over HTTP/3', async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    const r = await h.get(c.h3, '/ping');
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'ok:/ping');
    const payload = crypto.randomBytes(1024);
    const echo = await c.h3.request({ method: 'POST', path: '/echo', authority: 'localhost', body: payload }).response;
    assert.equal(h.sha256(echo.body), h.sha256(payload));
  } finally {
    await h.stop(server, c);
  }
});

test('4 MiB request and response bodies are delivered intact', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    const payload = crypto.randomBytes(4 * 1024 * 1024);
    const echo = await c.h3.request({ method: 'POST', path: '/echo', authority: 'localhost', body: payload }).response;
    assert.equal(echo.status, 200);
    assert.equal(echo.body.length, payload.length);
    assert.equal(h.sha256(echo.body), h.sha256(payload));
  } finally {
    await h.stop(server, c);
  }
});

test('200 sequential requests reuse one connection and release closed streams', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    for (let i = 0; i < 200; i++) {
      const r = await h.get(c.h3, '/n/' + i);
      assert.equal(r.status, 200, 'request ' + i);
      assert.equal(r.body.toString(), 'ok:/n/' + i);
    }
    const serverConn = [...server.connections.values()][0];
    assert.ok(serverConn.streams.size < 40, 'streams still held: ' + serverConn.streams.size);
  } finally {
    await h.stop(server, c);
  }
});

test('60 concurrent requests exceed the stream limit yet all complete', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    const results = await Promise.all(Array.from({ length: 60 }, (_, i) => h.get(c.h3, '/c/' + i).then(r => ({ i, r }))));
    for (const { i, r } of results) {
      assert.equal(r.status, 200, 'request ' + i);
      assert.equal(r.body.toString(), 'ok:/c/' + i);
    }
  } finally {
    await h.stop(server, c);
  }
});

test('four concurrent 1 MiB responses arrive intact', { timeout: 120000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  try {
    const n = 1024 * 1024;
    const results = await Promise.all([0, 1, 2, 3].map(() => h.get(c.h3, '/big?n=' + n)));
    for (const r of results) {
      assert.equal(r.body.length, n);
      assert.equal(h.sha256(r.body), h.sha256(h.pattern(n)));
    }
  } finally {
    await h.stop(server, c);
  }
});
