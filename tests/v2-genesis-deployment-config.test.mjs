import { test } from 'node:test';
import assert from 'node:assert/strict';
import vault from '../services/kv-v2/cloudflare.config.ts';
import ledger from '../services/ledger-v2/cloudflare.config.ts';
import ledgerHistory from '../services/ledger-history-v2/cloudflare.config.ts';
import vaultHistory from '../services/vault-history-v2/cloudflare.config.ts';
import migration from '../services/v2-migration-lease/cloudflare.config.ts';

test('genesis workers are private, unconfigured, and independently named', () => {
  const workers = [vault.worker, ledger.worker, ledgerHistory.worker, vaultHistory.worker];
  assert.equal(new Set(workers.map(worker => worker.name)).size, workers.length);
  for (const worker of workers) {
    assert.match(worker.name, /-unconfigured$/);
    assert.equal(worker.workersDev, false);
    assert.equal(worker.previewUrls, false);
    assert.equal(worker.triggers, undefined);
    for (const [name, binding] of Object.entries(worker.env)) {
      if (binding.type === 'text') assert.equal(binding.value, ['RETIRED_STAGE_ENABLED', 'RETIRED_INSPECTION_ENABLED'].includes(name) ? 'false' : '');
      if (binding.type === 'worker' || binding.type === 'durableObject') assert.match(binding.worker, /-unconfigured$/);
      if (binding.type === 'r2') assert.match(binding.name, /-unconfigured$/);
    }
  }
});

test('target and history named exports match their narrow bindings', () => {
  assert.equal(vault.worker.exports.VaultMigrationTargetV2.type, 'worker');
  assert.equal(vault.worker.exports.VaultIdentityV2.type, 'worker');
  assert.equal(ledger.worker.exports.LedgerMigrationTargetV2.type, 'worker');
  assert.equal(ledger.worker.exports.LedgerIdentityV2.type, 'worker');
  assert.equal(ledger.worker.exports.LedgerRetiredInspectionV2.type, 'worker');
  assert.equal(ledger.worker.env.RETIRED_INSPECTION_ENABLED.value, 'false');
  assert.equal(ledger.worker.env.RETIRED_INSPECT_RPC_KEY.type, 'secret');
  assert.equal(vault.worker.env.V2_VAULT_HISTORY.exportName, 'VaultHistoryWriter');
  assert.equal(vaultHistory.worker.exports.VaultHistoryWriter.type, 'worker');
  assert.equal(ledgerHistory.worker.exports.LedgerHistoryWriterV2.type, 'worker');
  assert.equal(ledger.worker.env.LEDGER_HISTORY.type, 'worker');
  assert.equal(ledger.worker.env.LEDGER_HISTORY.exportName, 'LedgerHistoryWriterV2');
  assert.equal(migration.worker.env.SOURCE_OPS.exportName, 'OperationsMigration');
  assert.equal(migration.worker.env.SOURCE_VAULT.exportName, 'VaultMigrationSource');
  assert.equal(migration.worker.env.TARGET_LEDGER_IDENTITY.exportName, 'LedgerIdentityV2');
  assert.equal(migration.worker.env.TARGET_VAULT_IDENTITY.exportName, 'VaultIdentityV2');
  assert.equal(ledger.worker.env.MIGRATION_PROOF.exportName, 'V2MigrationImportProof');
  assert.equal(vault.worker.env.V2_MIGRATION_PROOF.exportName, 'V2MigrationImportProof');
});

test('cryptographic keys use secrets and authorities do not share archives', () => {
  for (const [worker, keys] of [[vault.worker, ['INTEGRITY_KEY', 'V2_VAULT_STATE_KEY', 'V2_VAULT_RECEIPT_SIGNING_KEY']], [ledger.worker, ['STATE_KEY', 'PROOF_PRIVATE_KEY']], [ledgerHistory.worker, ['HISTORY_KEY']], [vaultHistory.worker, ['HISTORY_KEY']]]) {
    for (const key of keys) assert.equal(worker.env[key].type, 'secret');
  }
  const archives = [vault.worker.env.V2_VAULT_MIGRATION_ARCHIVE.name, ledger.worker.env.ARCHIVE.name, ledgerHistory.worker.env.HISTORY_ARCHIVE.name, vaultHistory.worker.env.ARCHIVE.name];
  assert.equal(new Set(archives).size, archives.length);
});
