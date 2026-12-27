'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ROOT } = require('./helpers');
const path = require('node:path');
const req = m => require(path.join(ROOT, m));
const { deriveInitialSecrets, derivePacketKeys } = req('lib/crypto/initial');
const { verifyRetryIntegrity, retryIntegrityTag } = req('lib/crypto/retry');
const { decodeVarInt, encodeVarInt } = req('lib/codec/varint');
const { decodePnFull } = req('lib/packet/protection');
const hex = b => Buffer.from(b).toString('hex');

test('Initial secrets and keys', () => {
  const dcid = Buffer.from('8394c8f03e515708', 'hex');
  const s = deriveInitialSecrets({ destinationConnectionId: dcid });
  assert.equal(hex(s.initialSecret), '7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44');
  assert.equal(hex(s.clientInitialSecret), 'c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea');
  assert.equal(hex(s.serverInitialSecret), '3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b');
  const ck = derivePacketKeys(s.clientInitialSecret, 1);
  assert.equal(hex(ck.key), '1f369613dd76d5467730efcbe3b1a22d');
  assert.equal(hex(ck.iv), 'fa044b2f42a3fd3b46fb255c');
  const sk = derivePacketKeys(s.serverInitialSecret, 1);
  assert.equal(hex(sk.key), 'cf3a5331653c364c88f0f379b6067e37');
  assert.equal(hex(sk.iv), '0ac1493ca1905853b0bba03e');
  assert.equal(hex(sk.headerProtectionKey), 'c206b8d9b9f0f37644430b490eeaa314');
});

test('Retry integrity tag', () => {
  const dcid = Buffer.from('8394c8f03e515708', 'hex');
  const retry = Buffer.from('ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba', 'hex');
  assert.equal(verifyRetryIntegrity({ version: 1, originalDestinationConnectionId: dcid, retryPacket: retry }), true);
  const bad = Buffer.from(retry);
  bad[bad.length - 1] ^= 1;
  assert.equal(verifyRetryIntegrity({ version: 1, originalDestinationConnectionId: dcid, retryPacket: bad }), false);
  assert.equal(hex(retryIntegrityTag({ version: 1, originalDestinationConnectionId: dcid, retryPacketWithoutTag: retry.subarray(0, retry.length - 16) })), '04a265ba2eff4d829058fb3f0f2496ba');
});

test('variable-length integers', () => {
  assert.equal(decodeVarInt(Buffer.from('c2197c5eff14e88c', 'hex')).value, 151288809941952652n);
  assert.equal(decodeVarInt(Buffer.from('9d7f3e7d', 'hex')).value, 494878333n);
  assert.equal(decodeVarInt(Buffer.from('7bbd', 'hex')).value, 15293n);
  assert.equal(decodeVarInt(Buffer.from('25', 'hex')).value, 37n);
  assert.equal(decodeVarInt(Buffer.from('4025', 'hex')).value, 37n);
  assert.equal(hex(encodeVarInt(37)), '25');
  assert.equal(hex(encodeVarInt(15293)), '7bbd');
  assert.equal(hex(encodeVarInt(494878333)), '9d7f3e7d');
  assert.equal(hex(encodeVarInt(151288809941952652n)), 'c2197c5eff14e88c');
});

test('packet number recovery', () => {
  assert.equal(decodePnFull(Buffer.from('9b32', 'hex'), BigInt('0xa82f30ea')).toString(16), 'a82f9b32');
  assert.equal(decodePnFull(Buffer.from('01', 'hex'), -1n).toString(), '1');
});

test('Initial packets sent with a 1200-byte minimum are exactly 1200 bytes whatever the payload', () => {
  const crypto = require('node:crypto');
  const { buildLongPacket } = require(path.join(ROOT, 'lib/packet/protection'));
  const s = deriveInitialSecrets({ destinationConnectionId: Buffer.from('8394c8f03e515708', 'hex') });
  const keys = derivePacketKeys(s.clientInitialSecret, 1);
  for (const size of [0, 1, 10, 30, 40, 42, 44, 60, 100, 300, 700, 1000, 1150]) {
    const packet = buildLongPacket({
      version: 1, type: 'initial', dcid: Buffer.from('8394c8f03e515708', 'hex'), scid: crypto.randomBytes(8),
      packetNumber: 1n, packetNumberLength: 4, frames: Buffer.alloc(size, 0x01), keys, minSize: 1200
    });
    assert.equal(packet.length, 1200, 'payload ' + size + ' produced ' + packet.length + ' bytes');
  }
});

test('Huffman vectors used by QPACK string literals', () => {
  const hm = require(path.join(ROOT, 'lib/http3/qpack-huffman'));
  const vectors = [
    ['www.example.com', 'f1e3c2e5f23a6ba0ab90f4ff'],
    ['no-cache', 'a8eb10649cbf'],
    ['custom-key', '25a849e95ba97d7f'],
    ['custom-value', '25a849e95bb8e8b4bf']
  ];
  for (const [text, want] of vectors) {
    assert.equal(hex(hm.encode(Buffer.from(text))), want, text);
    assert.equal(hm.decode(Buffer.from(want, 'hex')).toString(), text);
  }
  for (let b = 0; b < 256; b++) {
    const one = Buffer.from([b]);
    assert.ok(hm.decode(hm.encode(one)).equals(one), 'byte ' + b);
  }
});
