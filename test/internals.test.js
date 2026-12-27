'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');
const h = require('./helpers');
const { PacketNumberRanges } = require(path.join(h.ROOT, 'lib/transport/connection'));
const { protectShort } = require(path.join(h.ROOT, 'lib/crypto/header-protection'));

test('header protection with a reused AES-ECB context matches a fresh cipher for every sample', () => {
  const reference = (key, sample) => {
    const c = crypto.createCipheriv('aes-128-ecb', key, null);
    c.setAutoPadding(false);
    const out = c.update(sample.subarray(0, 16));
    c.final();
    return out;
  };
  const keys = [crypto.randomBytes(16), crypto.randomBytes(16)];
  for (let i = 0; i < 2000; i++) {
    const key = keys[i % 2];
    const sample = crypto.randomBytes(16);
    const dcidLen = 8;
    const pnOffset = 1 + dcidLen;
    const header = Buffer.concat([Buffer.from([0x43]), crypto.randomBytes(dcidLen), crypto.randomBytes(4), crypto.randomBytes(40)]);
    const mask = reference(key, sample);
    const expected = Buffer.from(header);
    expected[0] ^= mask[0] & 0x1f;
    for (let j = 0; j < 4; j++) expected[pnOffset + j] ^= mask[1 + j];
    const got = protectShort(header, pnOffset, sample, key);
    assert.ok(got.equals(expected), 'packet ' + i);
  }
});

test('received packet-number ranges agree with a plain set model', () => {
  const r = new PacketNumberRanges(1000000);
  const model = new Set();
  for (let i = 0; i < 4000; i++) {
    const pn = BigInt(crypto.randomInt(700));
    const expected = !model.has(pn);
    assert.equal(r.add(pn), expected, 'pn ' + pn);
    if (expected) model.add(pn);
  }
  const sorted = [...model].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const ranges = [];
  for (const n of sorted) {
    const last = ranges[ranges.length - 1];
    if (last && last.end + 1n === n) last.end = n;
    else ranges.push({ start: n, end: n });
  }
  const want = ranges.reverse().map(x => [x.start.toString(), x.end.toString()]);
  const got = r.descending(10000).map(x => [x.start.toString(), x.end.toString()]);
  assert.deepEqual(got, want);
});

test('packet numbers older than the retained ranges count as already received', () => {
  const r = new PacketNumberRanges(3);
  for (const pn of [10n, 20n, 30n, 40n]) assert.equal(r.add(pn), true);
  assert.equal(r.add(10n), false);
  assert.equal(r.add(5n), false);
  assert.equal(r.add(15n), true);
  assert.equal(r.add(15n), false);
});
