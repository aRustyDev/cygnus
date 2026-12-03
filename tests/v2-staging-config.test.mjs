import { test } from 'node:test';
import assert from 'node:assert/strict';
import control from '../services/v2-control/cloudflare.config.ts';
import migration from '../services/v2-migration-lease/cloudflare.config.ts';

test('v2 control exposes the private admissions used by issuer and vault services', () => {
  for (const entrypoint of ['V2IssuerAdmissions', 'V2IssuerProof', 'V2VaultAdmissions', 'V2VaultProof']) {
    assert.equal(control.worker.exports[entrypoint]?.type, 'worker', `${entrypoint} must be a named Worker entrypoint`);
  }
  assert.equal(control.worker.workersDev, false);
  assert.equal(control.worker.previewUrls, false);
  assert.equal(control.worker.env.CONTROL_ARCHIVE.name, 'cygnus-v2-control-journal-placeholder');
});

test('migration target authority keys are present and deliberately unconfigured', () => {
  for (const name of ['SIGNER_PUBLIC_KEY', 'TARGET_LEDGER_PUBLIC_KEY', 'TARGET_VAULT_PUBLIC_KEY']) {
    assert.deepEqual(migration.worker.env[name], { type: 'text', value: '' });
  }
  assert.equal(migration.worker.workersDev, false);
  assert.equal(migration.worker.previewUrls, false);
  assert.equal(migration.worker.env.CONTEXT_KEY.type, 'secret');
  assert.match(migration.worker.env.TARGET_LEDGER_IDENTITY.worker, /unconfigured$/);
  assert.match(migration.worker.env.TARGET_VAULT_IDENTITY.worker, /unconfigured$/);
});
