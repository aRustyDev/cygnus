import test from 'node:test';
import assert from 'node:assert/strict';
import { checkExpiry } from '../scripts/check-account-token-expiry.mjs';

const id = 'a'.repeat(32);
const now = Date.parse('2026-01-01T00:00:00Z');
const day = 86400000;
const response = expires_on => ({ success: true, result: { id, status: 'active', expires_on } });

test('distinguishes healthy, warning and expired tokens at the boundary', () => {
  assert.equal(checkExpiry(response('2026-01-09T00:00:00Z'), id, now, 7 * day).state, 'healthy');
  assert.equal(checkExpiry(response('2026-01-08T00:00:00Z'), id, now, 7 * day).state, 'expiring');
  assert.equal(checkExpiry(response('2026-01-01T00:00:00Z'), id, now, 7 * day).state, 'expired');
});

test('fails closed for absent, ambiguous or unauthenticated provider data', () => {
  for (const data of [
    response(null), response('2026-02-30T00:00:00Z'), response('2026-01-09T00:00:00+00:00'),
    { success: false, result: response('2026-01-09T00:00:00Z').result },
    { success: true, result: { ...response('2026-01-09T00:00:00Z').result, id: 'b'.repeat(32) } },
    { success: true, result: { ...response('2026-01-09T00:00:00Z').result, status: 'disabled' } }
  ]) assert.throws(() => checkExpiry(data, id, now, 7 * day), /unavailable/);
});
