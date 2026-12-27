'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const h = require('./helpers');

const rnd = n => crypto.randomBytes(n);

function randomPacket() {
  const r = Math.random();
  if (r < 0.35) {
    const versions = [0x00000001, 0x6b3343cf, 0x00000000, 0xff00001d, 0x1a2a3a4a];
    const v = versions[Math.floor(Math.random() * versions.length)];
    const first = 0x80 | (Math.random() < 0.7 ? 0x40 : 0) | (Math.floor(Math.random() * 16) << 0);
    const dl = Math.floor(Math.random() * 21);
    const sl = Math.floor(Math.random() * 21);
    const vb = Buffer.alloc(4);
    vb.writeUInt32BE(v >>> 0);
    return Buffer.concat([Buffer.from([first]), vb, Buffer.from([dl]), rnd(dl), Buffer.from([sl]), rnd(sl), rnd(Math.floor(Math.random() * 1500))]);
  }
  if (r < 0.6) return Buffer.concat([Buffer.from([0x40 | (Math.floor(Math.random() * 64) & 0x3f)]), rnd(Math.floor(Math.random() * 1500))]);
  if (r < 0.8) {
    const body = rnd(1200 + Math.floor(Math.random() * 300));
    return Buffer.concat([Buffer.from([0xc0]), Buffer.from([0, 0, 0, 1]), Buffer.from([8]), rnd(8), Buffer.from([8]), rnd(8), Buffer.from([0x00, 0x40, 0xff]), body]);
  }
  return rnd(Math.floor(Math.random() * 64));
}

test('random datagrams never crash the server and a fresh client still works', { timeout: 120000 }, async () => {
  const uncaught = [];
  const onUncaught = err => uncaught.push(err);
  process.on('uncaughtException', onUncaught);
  const { server, port } = await h.startServer();
  const sock = dgram.createSocket('udp4');
  sock.on('error', () => {});
  try {
    for (let i = 0; i < 1500; i++) {
      await new Promise(resolve => sock.send(randomPacket(), port, '127.0.0.1', () => resolve()));
      if (i % 200 === 0) await new Promise(r => setTimeout(r, 5));
    }
    await new Promise(r => setTimeout(r, 300));
    const c = await h.connectClient(port);
    const r = await h.get(c.h3, '/live');
    assert.equal(r.status, 200);
    await h.stop(server, c);
  } finally {
    sock.close();
    process.off('uncaughtException', onUncaught);
  }
  assert.deepEqual(uncaught.map(e => String(e && e.message)), []);
});
