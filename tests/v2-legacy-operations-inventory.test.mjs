import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import ts from 'typescript';

const source = await readFile(new URL('../services/shared/v2-operations-control.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { LegacyOperationsInventory } = await import('data:text/javascript;base64,' + Buffer.from(js).toString('base64'));
const sourceNamespace = 'sha256:' + 'a'.repeat(64), targetNamespace = 'sha256:' + 'b'.repeat(64);
const commitment = 'hmac-sha256:v2:' + 'c'.repeat(64), retirementId = '33333333-3333-4333-8333-333333333333';
const lease = { id: 'migration', epoch: 1, capability: 'cap:v1:' + 'd'.repeat(64), contextDigest: commitment, evidenceDigest: commitment };

function fixture() {
  const db = new DatabaseSync(':memory:');
  const storage = {
    sql: { exec(query, ...args) { const stmt = db.prepare(query); const rows = stmt.columns().length ? stmt.all(...args) : (stmt.run(...args), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } },
  };
  const objects = new Map();
  const journal = {
    async get(key) { const value = objects.get(key); return value === undefined ? null : { text: async () => value }; },
    async put(key, value, options) { assert.equal(options.onlyIf.get('If-None-Match'), '*'); if (!objects.has(key)) objects.set(key, value); },
  };
  const observation = { bookmark: 'bookmark', epoch: 2, maintenance: true, outstanding: 1, snapshot: '["sensitive inventory"]', retirementArchive: '{"id":"retired"}' };
  const capture = { retained: true, provisional: true, sourceNamespace, retirementId, commitment, unresolvedAdmissions: [{ id: 'admission', epoch: 1, kind: 'gateway' }], quiescenceVerified: false, externalWriterFenceVerified: false, credentialFenceVerified: false, currentSourceVerified: false, restoreAuthorized: false, importAuthorized: false, activationAuthorized: false };
  let current = structuredClone(observation), allowed = true, allowOtherLease = false;
  const inventory = { async read() { return { capture: structuredClone(capture), observation: structuredClone(observation) }; } };
  const source = { async sourceIdentity() { return sourceNamespace; }, async observe() { return structuredClone(current); } };
  const gate = { async assertQuarantineImported(input) { if (!allowed || (!allowOtherLease && JSON.stringify(input.lease) !== JSON.stringify(lease)) || JSON.stringify(input.unresolvedAdmissions) !== JSON.stringify(capture.unresolvedAdmissions)) throw Error('gate denied'); return { matched: true, quiescenceVerified: false, activationAuthorized: false }; } };
  const config = { controlId: 'control', sourceNamespace, targetNamespace, key: Buffer.alloc(32, 7).toString('base64') };
  const importer = new LegacyOperationsInventory(storage, journal, inventory, source, gate, config);
  return { db, storage, objects, journal, importer, observation, setSource(value) { current = value; }, deny() { allowed = false; }, allowOtherLease() { allowOtherLease = true; } };
}

test('retired Operations inventory survives a lost journal acknowledgement and verifies the exact source', async () => {
  const f = fixture(), put = f.journal.put;
  f.journal.put = async (...args) => { await put(...args); throw Error('lost acknowledgement'); };
  const input = { lease, retirementId };
  assert.equal((await f.importer.import(input)).imported, true);
  assert.equal((await f.importer.import(input)).activationAuthorized, false);
  assert.equal((await f.importer.verify(input)).matched, true);
  f.setSource({ ...f.observation, bookmark: 'new-bookmark' });
  const afterBookmarkChange = await f.importer.verify(input);
  assert.equal(afterBookmarkChange.matched, true);
  assert.equal(afterBookmarkChange.currentSourceVerified, false);
  const journalText = [...f.objects.values()][0];
  assert.equal(journalText.includes('sensitive inventory'), false);
  assert.equal(journalText.includes(lease.capability), false);
  assert.equal(f.db.prepare('SELECT state FROM v2_legacy_operations_inventory').get().state.includes(lease.capability), false);
  f.allowOtherLease();
  await assert.rejects(f.importer.verify({ ...input, lease: { ...lease, capability: 'cap:v1:' + 'e'.repeat(64) } }));
  f.setSource({ ...f.observation, snapshot: '["changed"]' });
  await assert.rejects(f.importer.verify(input));
  f.setSource(f.observation);
  f.deny();
  await assert.rejects(f.importer.verify(input));
  f.db.close();
});

test('pending imports resume exactly and a restored empty target cannot reuse an existing journal', async () => {
  const f = fixture(), put = f.journal.put, input = { lease, retirementId };
  f.journal.put = async () => { throw Error('not written'); };
  await assert.rejects(f.importer.import(input));
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_legacy_operations_inventory').get().state).phase, 'pending');
  f.journal.put = put;
  assert.equal((await f.importer.import(input)).imported, true);
  const record = [...f.objects.values()][0];
  f.objects.set([...f.objects.keys()][0], record + ' ');
  await assert.rejects(f.importer.verify(input));
  f.objects.set([...f.objects.keys()][0], record);
  f.db.exec('DELETE FROM v2_legacy_operations_inventory');
  await assert.rejects(f.importer.import(input));
  f.db.close();
});

test('a lost readback after journal creation remains pending and resumes with the same lease', async () => {
  const f = fixture(), input = { lease, retirementId }, get = f.journal.get, put = f.journal.put;
  let failReadback = false;
  f.journal.put = async (...args) => { await put(...args); failReadback = true; throw Error('lost acknowledgement'); };
  f.journal.get = async (...args) => {
    if (failReadback) { failReadback = false; throw Error('read unavailable'); }
    return get(...args);
  };
  await assert.rejects(f.importer.import(input));
  assert.equal(JSON.parse(f.db.prepare('SELECT state FROM v2_legacy_operations_inventory').get().state).phase, 'pending');
  assert.equal(f.objects.size, 1);
  await assert.rejects(f.importer.verify(input));
  f.journal.put = put;
  assert.equal((await f.importer.import(input)).imported, true);
  assert.equal((await f.importer.verify(input)).matched, true);
  f.db.close();
});
