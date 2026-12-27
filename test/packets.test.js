'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dgram = require('node:dgram');
const h = require('./helpers');

function longPacket({ first = 0xc0, version = 0x00000001, length = 600 }) {
  const dcid = crypto.randomBytes(8);
  const scid = crypto.randomBytes(8);
  const v = Buffer.alloc(4);
  v.writeUInt32BE(version >>> 0);
  const body = crypto.randomBytes(length);
  const lenField = Buffer.from([0x40 | ((body.length >> 8) & 0x3f), body.length & 0xff]);
  return Buffer.concat([Buffer.from([first]), v, Buffer.from([dcid.length]), dcid, Buffer.from([scid.length]), scid, Buffer.from([0x00]), lenField, body]);
}

function exchange(port, buf, waitMs) {
  return new Promise(resolve => {
    const sock = dgram.createSocket('udp4');
    const timer = setTimeout(() => { sock.close(); resolve(null); }, waitMs);
    sock.on('message', msg => { clearTimeout(timer); sock.close(); resolve(msg); });
    sock.send(buf, port, '127.0.0.1');
  });
}

test('Initial datagrams shorter than 1200 bytes never create connection state', async () => {
  const { server, port } = await h.startServer();
  try {
    const reply = await exchange(port, longPacket({ length: 600 }), 300);
    assert.equal(reply, null);
    assert.equal(server.connections.size, 0);
  } finally {
    await h.stop(server);
  }
});

test('packets with the fixed bit clear are discarded', async () => {
  const { server, port } = await h.startServer();
  try {
    assert.equal(await exchange(port, longPacket({ first: 0x80, length: 1150 }), 300), null);
    const shortNoFixed = Buffer.concat([Buffer.from([0x00]), crypto.randomBytes(40)]);
    assert.equal(await exchange(port, shortNoFixed, 300), null);
    assert.equal(server.connections.size, 0);
  } finally {
    await h.stop(server);
  }
});

test('unroutable short packets get a Stateless Reset smaller than the trigger', async () => {
  const { server, port } = await h.startServer();
  try {
    const trigger = Buffer.concat([Buffer.from([0x40]), crypto.randomBytes(39)]);
    const reply = await exchange(port, trigger, 500);
    assert.ok(reply, 'expected a Stateless Reset');
    assert.equal(reply.length, 39);
    assert.equal(reply[0] & 0x40, 0x40);
  } finally {
    await h.stop(server);
  }
});

test('Version Negotiation is answered only for full-size datagrams', async () => {
  const { server, port } = await h.startServer();
  try {
    assert.equal(await exchange(port, longPacket({ version: 0x1a2a3a4a, length: 500 }), 300), null);
    const vn = await exchange(port, longPacket({ version: 0x1a2a3a4a, length: 1174 }), 500);
    assert.ok(vn, 'expected Version Negotiation');
    assert.equal(vn.readUInt32BE(1), 0);
    assert.equal(vn[0] & 0x80, 0x80);
  } finally {
    await h.stop(server);
  }
});

test('QUIC version 2 handshake completes (RFC 9369)', { timeout: 60000 }, async () => {
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port, { version: 0x6b3343cf });
  try {
    const r = await h.get(c.h3, '/v2');
    assert.equal(r.status, 200);
    assert.equal(r.body.toString(), 'ok:/v2');
  } finally {
    await h.stop(server, c);
  }
});

test('a server that requires Retry completes the handshake (RFC 9000 8.1.2)', { timeout: 60000 }, async () => {
  const { server, port } = await h.startServer({ requireRetry: true });
  const c = await h.connectClient(port);
  try {
    const r = await h.get(c.h3, '/retry');
    assert.equal(r.status, 200);
  } finally {
    await h.stop(server, c);
  }
});

test('an ALPN mismatch fails without disturbing the server', { timeout: 60000 }, async () => {
  const { server, port } = await h.startServer();
  try {
    await assert.rejects(h.connectClient(port, { alpn: 'no-such-protocol', handshakeTimeout: 3000 }));
    const c = await h.connectClient(port);
    const r = await h.get(c.h3, '/after');
    assert.equal(r.status, 200);
    await h.stop(server, c);
  } catch (err) {
    await h.stop(server);
    throw err;
  }
});

test('a client that disappears mid-transfer does not disturb the server', { timeout: 60000 }, async () => {
  const { server, port } = await h.startServer();
  const first = await h.connectClient(port);
  first.h3.request({ method: 'GET', path: '/big?n=1048576', authority: 'localhost' }).response.catch(() => {});
  await new Promise(r => setTimeout(r, 50));
  first.client.close();
  const second = await h.connectClient(port);
  try {
    const r = await h.get(second.h3, '/still-alive');
    assert.equal(r.status, 200);
  } finally {
    await h.stop(server, second);
  }
});

test('reserved bits set in an authenticated short packet close the connection with PROTOCOL_VIOLATION (RFC 9000 17.3)', { timeout: 60000 }, async () => {
  const path = require('node:path');
  const { seal } = require(path.join(h.ROOT, 'lib/crypto/packet-protection'));
  const { protectShort } = require(path.join(h.ROOT, 'lib/crypto/header-protection'));
  const { server, port } = await h.startServer();
  const c = await h.connectClient(port);
  const srvConn = [...server.connections.values()][0];
  const closed = new Promise(resolve => srvConn.once('close', resolve));
  const sock = dgram.createSocket('udp4');
  try {
    const tx = c.conn.keys.appTx;
    const dcid = Buffer.from(c.conn.peerCID);
    const pn = 0xffff;
    const pnBytes = Buffer.alloc(4);
    pnBytes.writeUInt32BE(pn);
    const header = Buffer.concat([Buffer.from([0x40 | 0x10 | 0x03]), dcid, pnBytes]); // 0x10 is a reserved bit
    const ciphertext = seal({ key: tx.key, iv: tx.iv, packetNumber: BigInt(pn), aad: header, plaintext: Buffer.from([0x01, 0, 0, 0]) });
    const packet = Buffer.concat([header, ciphertext]);
    const pnOffset = 1 + dcid.length;
    const protectedPacket = protectShort(packet, pnOffset, packet.subarray(pnOffset + 4, pnOffset + 20), tx.headerProtectionKey);
    await new Promise(resolve => sock.send(protectedPacket, port, '127.0.0.1', resolve));
    const ev = await Promise.race([closed, new Promise((_, reject) => setTimeout(() => reject(new Error('server connection was not closed')), 5000))]);
    assert.equal(ev.code, 0x0a);
    // Match the reason too: without the check, an unrelated PROTOCOL_VIOLATION could satisfy the test.
    assert.match(ev.reason, /reserved short header bits/i);
  } finally {
    sock.close();
    await h.stop(server, c);
  }
});
