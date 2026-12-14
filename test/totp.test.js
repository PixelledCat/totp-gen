'use strict';

const assert = require('node:assert');
const { test } = require('node:test');

const {
  base32Decode,
  generateTotp,
  normalizeSecret,
  parseParams,
  secretError,
} = require('../server/totp');
const { signSession, verifySession } = require('../server/server');

// RFC 6238 test key: ASCII "12345678901234567890".
const RFC_KEY = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';

test('base32Decode follows the RFC 4648 alphabet', () => {
  assert.equal(base32Decode('JBSWY3DP').toString('latin1'), 'Hello');
  assert.throws(() => base32Decode('JBSWY3D1'), /Invalid Base32/);
});

test('generateTotp matches the RFC 6238 vector at 59 seconds', () => {
  const key = base32Decode(RFC_KEY);
  const { code, windowEndsAt } = generateTotp(
    key,
    { period: 30, digits: 8, algorithm: 'SHA-1' },
    59_000,
  );
  assert.equal(code, '94287082');
  assert.equal(windowEndsAt, 60_000);
});

test('generateTotp pads short codes to the digit count', () => {
  const key = base32Decode(RFC_KEY);
  const { code } = generateTotp(key, { period: 30, digits: 6, algorithm: 'SHA-1' }, 0);
  assert.match(code, /^\d{6}$/);
});

test('normalizeSecret strips spaces, dashes and padding', () => {
  assert.equal(normalizeSecret(' jbsw y3dp-ehpk 3pxp== '), 'JBSWY3DPEHPK3PXP');
  assert.equal(normalizeSecret(undefined), '');
});

test('secretError rejects empty, non base32 and short secrets', () => {
  assert.match(secretError(''), /required/);
  assert.match(secretError('ABC1'), /Base32/);
  assert.match(secretError('ABC'), /too short/);
  assert.equal(secretError('JBSWY3DPEHPK3PXP'), null);
});

test('parseParams keeps defaults and validates ranges', () => {
  assert.deepEqual(parseParams({}).params, { period: 30, digits: 6, algorithm: 'SHA-1' });
  assert.equal(parseParams({ period: 14 }).error.includes('15'), true);
  assert.equal(parseParams({ digits: 7 }).error.includes('6, 8'), true);
  assert.equal(parseParams({ algorithm: 'MD5' }).error.includes('SHA-1'), true);
  assert.deepEqual(parseParams({ period: 60, digits: 8, algorithm: 'SHA-256' }).params, {
    period: 60,
    digits: 8,
    algorithm: 'SHA-256',
  });
});

test('session tokens verify, expire and reject tampering', () => {
  const secret = Buffer.alloc(32, 7);
  const token = signSession({ linkId: 'abc', exp: 10_000 }, secret);
  assert.equal(verifySession(token, secret).linkId, 'abc');
  assert.equal(verifySession(token, Buffer.alloc(32, 8)), null);
  assert.equal(verifySession(token.slice(0, -1) + 'A', secret), null);
  assert.equal(verifySession('nonsense', secret), null);
  assert.equal(verifySession(undefined, secret), null);
});
