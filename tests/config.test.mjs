import { test } from 'node:test';
import assert from 'node:assert/strict';
import identityConfig from '../services/identity/cloudflare.config.ts';
import issuerConfig from '../services/issuer/cloudflare.config.ts';
import kvConfig from '../services/kv/cloudflare.config.ts';

test('identity and issuer fetch same-zone targets through public routing', () => {
  for (const config of [identityConfig, issuerConfig]) {
    assert.ok(config.worker.compatibilityFlags.includes('global_fetch_strictly_public'));
  }
});

test('vault recovery rearm cron is configured', () => {
  assert.ok(kvConfig.worker.triggers.some(trigger => trigger.type === 'scheduled' && trigger.schedule === '*/5 * * * *'));
});
