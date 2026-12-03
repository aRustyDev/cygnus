import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const receipt = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-receipt.ts', import.meta.url), 'utf8'), options).outputText;
const receiptUrl = `data:text/javascript;base64,${Buffer.from(receipt).toString('base64')}`;
const codecCode = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-v2.ts', import.meta.url), 'utf8'), options).outputText;
const codecUrl = `data:text/javascript;base64,${Buffer.from(codecCode).toString('base64')}`;
const authorityCode = ts.transpileModule(await readFile(new URL('../services/shared/v2-history-authority.ts', import.meta.url), 'utf8'), options).outputText.replace("'./scheduler-history-receipt'", `'${receiptUrl}'`).replaceAll("'./scheduler-history-v2'", `'${codecUrl}'`);
const { V2HistoryAuthority, validateSchedulerDelta } = await import(`data:text/javascript;base64,${Buffer.from(authorityCode).toString('base64')}`);
const witnessCode = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-highwater-witness.ts', import.meta.url), 'utf8'), options).outputText;
const { SchedulerHighWaterWitness } = await import(`data:text/javascript;base64,${Buffer.from(witnessCode).toString('base64')}`);
const { createSchedulerHistorySegment } = await import(codecUrl);
const signerCode = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-completion-signer.ts', import.meta.url), 'utf8'), options).outputText
  .replace("'./scheduler-history-receipt'", `'${receiptUrl}'`).replace("'./scheduler-history-v2'", `'${codecUrl}'`);
const { SchedulerCompletionSigner } = await import(`data:text/javascript;base64,${Buffer.from(signerCode).toString('base64')}`);
const controlCode = ts.transpileModule(await readFile(new URL('../services/shared/v2-operations-control.ts', import.meta.url), 'utf8'), options).outputText;
const { V2OperationsControl: NativeControl } = await import(`data:text/javascript;base64,${Buffer.from(controlCode).toString('base64')}`);
// Synthetic fixture defaults; production requires an explicit persisted epoch.
class V2OperationsControl extends NativeControl { beginScheduler(x){return super.beginScheduler({...x,expectedEpoch:x.expectedEpoch??2});} beginVault(x){return super.beginVault({...x,expectedEpoch:x.expectedEpoch??2});} beginIssuer(x){return super.beginIssuer({...x,expectedEpoch:x.expectedEpoch??2});} }

const enc = new TextEncoder(), hex = b => Buffer.from(b).toString('hex'), historyKey = Buffer.alloc(32, 11).toString('base64');
const testAdmission = { id: 'admission', epoch: 4, kind: 'scheduler-v2-history-drain', capability: 'cap:v1:' + 'a'.repeat(64) };
const base = { sourceNamespace: 'sha256:' + 'a'.repeat(64), targetNamespace: 'sha256:' + 'b'.repeat(64), migrationId: 'migration-one', epoch: 3, keyId: 'history-key', anchorId: 'anchor-one', anchorKeyId: 'anchor-key', receiptKeyId: 'receipt-key', historyKey };
const delta = revision => {
  const id=`request-${revision}:updated`,event=JSON.stringify({requestId:`request-${revision}`,path:'alpha',phase:'updated'}),row={id,event};
  return JSON.stringify({ format: 'cygnus-scheduler-delta-v3', revision, changes: [{ table: 'schedules', op: 'upsert', key: 'alpha', row: { path: 'alpha', config: '{}', next_due: 100 } },{table:'audit_identities',op:'upsert',key:id,row},{table:'audit_outbox',op:'upsert',key:id,row}] });
};
function fixtureStorage() {
  const db = new DatabaseSync(':memory:');
  return { db, sql: { exec(query, ...args) { const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...args) : (statement.run(...args), []); return { toArray: () => rows }; } },
    transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
}
function fixtureArchive(initial = []) {
  const objects = new Map(initial);
  return { objects, async head(key) { return objects.has(key) ? {} : null; }, async get(key) { const body = objects.get(key); return body === undefined ? null : { size: Buffer.byteLength(body), text: async () => body }; },
    async put(key, body) { if (objects.has(key)) return null; objects.set(key, body); return {}; },
    async list({ prefix, limit, cursor }) { const all = [...objects.keys()].filter(k => k.startsWith(prefix)).sort(), offset = cursor ? Number(cursor) : 0, keys = all.slice(offset, offset + limit);
      return { objects: keys.map(key => ({ key })), truncated: offset + keys.length < all.length, ...(offset + keys.length < all.length ? { cursor: String(offset + keys.length) } : {}) }; } };
}
async function signing() {
  const anchor = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const receipt = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { anchor, receipt, anchorPublicKey: Buffer.from(await crypto.subtle.exportKey('spki', anchor.publicKey)).toString('base64'), receiptPublicKey: Buffer.from(await crypto.subtle.exportKey('spki', receipt.publicKey)).toString('base64'),
    anchorPrivateKey: Buffer.from(await crypto.subtle.exportKey('pkcs8', anchor.privateKey)).toString('base64') };
}
async function evidence(end, pair) {
  const key = await crypto.subtle.importKey('raw', Buffer.from(historyKey, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const commitment = 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', key, enc.encode(JSON.stringify(['cygnus.scheduler-migration.history-key-commitment.v1', base.sourceNamespace, base.targetNamespace, base.migrationId, base.keyId]))));
  const anchorFields = ['cygnus.scheduler-migration.high-water-anchor.v2', base.anchorId, base.anchorKeyId, base.sourceNamespace, base.targetNamespace, base.migrationId, base.epoch, base.keyId, commitment, end, 'ops-bookmark', 'scheduler-bookmark', 'migration-admission', 'sha256:'+'f'.repeat(64)];
  const anchorSig = 'ecdsa-p256-sha256:' + hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.anchor.privateKey, enc.encode(JSON.stringify(anchorFields))));
  const receiptFields = ['cygnus.scheduler-migration.completion-receipt.v1', base.anchorId, base.sourceNamespace, base.targetNamespace, base.migrationId, base.epoch, base.keyId, end, 'hmac-sha256:v2:' + 'c'.repeat(64), anchorSig, base.receiptKeyId];
  const receiptSig = 'ecdsa-p256-sha256:' + hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.receipt.privateKey, enc.encode(JSON.stringify(receiptFields))));
  return { anchor: JSON.stringify([...anchorFields, anchorSig]), receipt: JSON.stringify([...receiptFields, receiptSig]) };
}
async function authorityFixture() {
  const pair = await signing(), config = { ...base, anchorPublicKey: pair.anchorPublicKey, receiptPublicKey: pair.receiptPublicKey }, proofs = await evidence(12, pair);
  const storage = fixtureStorage(), archive = fixtureArchive(); let valid = true;
  const control = { async assertHistory(admission) { if (!valid || JSON.stringify(admission) !== JSON.stringify(testAdmission)) throw new Error('maintenance'); }, async assertAuditRead(admission) {if(!valid || admission.kind!=='scheduler-v2-read' || admission.epoch!==4 || admission.capability!=='cap:v1:'+'b'.repeat(64))throw Error('maintenance');}, async assertAuditDelivery(admission) {if(!valid || admission.kind!=='scheduler-v2-audit-drain' || admission.epoch!==4 || admission.capability!=='cap:v1:'+'c'.repeat(64))throw Error('maintenance');} };
  return { config, proofs, storage, archive, control, pause() { valid = false; }, instance: new V2HistoryAuthority(storage, archive, config, control) };
}

test('authority accepts pinned signed bootstrap and records consecutive canonical deltas idempotently', async () => {
  const f = await authorityFixture(), first = await f.instance.bootstrap(f.proofs);
  assert.equal(first.revision, 12); assert.equal((await f.instance.current()).restoreAuthorized, false);
  const input = { revision: 13, delta: delta(13), admission: testAdmission };
  const result = await f.instance.recordSchedulerDelta(input);
  assert.equal(result.revision, 13); assert.match(result.digest, /^hmac-sha256:v2:/);
  assert.deepEqual(await f.instance.recordSchedulerDelta(input), result);
  await assert.rejects(f.instance.recordSchedulerDelta({ ...input, delta: delta(13).replace('alpha', 'other') }), /divergent replay|invalid delta/);
  await assert.rejects(f.instance.recordSchedulerDelta({ ...input, revision: 15, delta: delta(15) }), /consecutive/);
  f.storage.db.close();
});

test('audit read and delivery proofs require the exact complete independently retained history',async()=>{
  const f=await authorityFixture();await f.instance.bootstrap(f.proofs);
  const read={id:'read',kind:'scheduler-v2-read',epoch:4,capability:'cap:v1:'+'b'.repeat(64)},delivery={id:'delivery',kind:'scheduler-v2-audit-drain',epoch:4,capability:'cap:v1:'+'c'.repeat(64)};
  await f.instance.verifyAuditSnapshot({admission:read,outbox:[],identities:[]});
  for(const revision of [13,14]) await f.instance.recordSchedulerDelta({revision,delta:delta(revision),admission:testAdmission});
  const rows=[13,14].map(revision=>JSON.parse(delta(revision)).changes.find(x=>x.table==='audit_outbox').row);
  await f.instance.verifyAuditSnapshot({admission:read,outbox:rows,identities:rows});
  const head=await f.instance.current(),proof={admission:delivery,id:rows[0].id,event:rows[0].event,expectedRevision:head.revision,expectedDigest:head.digest};
  await f.instance.assertPendingAudit(proof);
  for(const bad of [{...proof,event:'{}'},{...proof,id:'other'},{...proof,expectedRevision:13},{...proof,expectedDigest:'hmac-sha256:v2:'+'f'.repeat(64)},{...proof,admission:read}]) await assert.rejects(f.instance.assertPendingAudit(bad),/invalid|differs/);
  for(const bad of [{outbox:rows.slice(1),identities:rows},{outbox:rows,identities:rows.slice(1)},{outbox:[{...rows[0],event:'{}'},rows[1]],identities:rows},{outbox:[...rows].reverse(),identities:rows}]) await assert.rejects(f.instance.verifyAuditSnapshot({admission:read,...bad}),/invalid|differs/);
  const object=`v2-history-authority/${base.targetNamespace}/${base.migrationId}/0000000000000001.json`,original=f.archive.objects.get(object);
  f.archive.objects.delete(object);await assert.rejects(f.instance.verifyAuditSnapshot({admission:read,outbox:rows,identities:rows}),/unavailable/);f.archive.objects.set(object,original);
  const get=f.archive.get;let calls=0;f.archive.get=async name=>{const value=await get(name);if(++calls===2)f.pause();return value;};
  await assert.rejects(f.instance.assertPendingAudit(proof),/maintenance/);
  f.storage.db.close();
});

test('v3 cannot append to a legacy or mixed authenticated history',async()=>{
  const f=await authorityFixture();await f.instance.bootstrap(f.proofs);
  const legacy=JSON.stringify({format:'cygnus-scheduler-delta-v2',revision:13,changes:[]});
  await assert.rejects(f.instance.recordSchedulerDelta({revision:13,delta:legacy,admission:testAdmission}),/legacy audit delta/);
  // Simulate a valid legacy event written by the prior authority version.
  const state=JSON.parse(f.storage.db.prepare('SELECT state FROM v2_history_authority WHERE id=1').get().state);
  const fields=['cygnus.scheduler-history.authority-event.v1',state.source,state.target,state.migration,state.anchor,state.base,state.baseTag,13,state.head,legacy];
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));
  const body=JSON.stringify([...fields,digest]);f.archive.objects.set(`v2-history-authority/${base.targetNamespace}/${base.migrationId}/0000000000000001.json`,body);
  f.storage.db.prepare('UPDATE v2_history_authority SET state=? WHERE id=1').run(JSON.stringify({...state,revision:13,head:digest,lastBody:body}));
  await assert.rejects(f.instance.recordSchedulerDelta({revision:14,delta:delta(14),admission:testAdmission}),/legacy or unauthenticated audit history/);
  f.storage.db.close();
});

test('a legacy event after a v3 prefix also fences future appends',async()=>{
  const f=await authorityFixture();await f.instance.bootstrap(f.proofs);
  await f.instance.recordSchedulerDelta({revision:13,delta:delta(13),admission:testAdmission});
  const state=JSON.parse(f.storage.db.prepare('SELECT state FROM v2_history_authority WHERE id=1').get().state),legacy=JSON.stringify({format:'cygnus-scheduler-delta-v2',revision:14,changes:[]});
  const fields=['cygnus.scheduler-history.authority-event.v1',state.source,state.target,state.migration,state.anchor,state.base,state.baseTag,14,state.head,legacy];
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);
  f.archive.objects.set(`v2-history-authority/${base.targetNamespace}/${base.migrationId}/0000000000000002.json`,body);
  f.storage.db.prepare('UPDATE v2_history_authority SET state=? WHERE id=1').run(JSON.stringify({...state,revision:14,head:digest,lastBody:body}));
  await assert.rejects(f.instance.recordSchedulerDelta({revision:15,delta:delta(15),admission:testAdmission}),/legacy or unauthenticated audit history/);
  f.storage.db.close();
});

test('v3 delta requires one matching immutable identity and pending outbox event',()=>{
  const value=JSON.parse(delta(13));validateSchedulerDelta(JSON.stringify(value),13);
  for(const changes of [value.changes.slice(0,-1),[...value.changes,{table:'audit_identities',op:'delete',key:'request-13:updated',row:null}],value.changes.map(c=>c.table==='audit_outbox'?{...c,row:{...c.row,event:'{}'}}:c)]) {
    assert.throws(()=>validateSchedulerDelta(JSON.stringify({...value,changes}),13),/invalid audit|invalid delta/);
  }
});

test('independent authority rejects an audit identity reused in a later revision',async()=>{
  const f=await authorityFixture();await f.instance.bootstrap(f.proofs);
  await f.instance.recordSchedulerDelta({revision:13,delta:delta(13),admission:testAdmission});
  const reused=JSON.parse(delta(13));reused.revision=14;
  await assert.rejects(f.instance.recordSchedulerDelta({revision:14,delta:JSON.stringify(reused),admission:testAdmission}),/audit identity reused/);
  assert.equal((await f.instance.current()).revision,13);f.storage.db.close();
});

test('authority rejects an append that would exceed restore archive inventory budget',async()=>{
  const f=await authorityFixture();await f.instance.bootstrap(f.proofs);
  for(let revision=13;revision<=35;revision++) await f.instance.recordSchedulerDelta({revision,delta:delta(revision),admission:testAdmission});
  await assert.rejects(f.instance.recordSchedulerDelta({revision:36,delta:delta(36),admission:testAdmission}),/audit history exceeds restorable bound/);
  assert.equal((await f.instance.current()).revision,35);f.storage.db.close();
});

test('pending writes reconcile lost acknowledgements and reject divergent retries', async () => {
  const f = await authorityFixture(); await f.instance.bootstrap(f.proofs);
  const put = f.archive.put; f.archive.put = async (...args) => { await put(...args); throw new Error('lost response'); };
  const input = { revision: 13, delta: delta(13), admission: testAdmission };
  assert.equal((await f.instance.recordSchedulerDelta(input)).revision, 13);
  f.archive.put = async () => { throw new Error('provider unavailable'); };
  const next = { ...input, revision: 14, delta: delta(14) };
  await assert.rejects(f.instance.recordSchedulerDelta(next), /archive write/);
  await assert.rejects(f.instance.current(), /pending/);
  await assert.rejects(f.instance.recordSchedulerDelta({ ...next, delta: delta(14).replace('alpha', 'other') }), /invalid delta|pending delta/);
  f.archive.put = put; assert.equal((await f.instance.recordSchedulerDelta(next)).revision, 14);
  f.storage.db.close();
});

test('restored SQL without its next immutable event fails closed', async () => {
  const f = await authorityFixture(); await f.instance.bootstrap(f.proofs);
  const old = f.storage.sql.exec('SELECT state FROM v2_history_authority WHERE id=1').toArray()[0].state;
  await f.instance.recordSchedulerDelta({ revision: 13, delta: delta(13), admission: testAdmission });
  f.storage.sql.exec('UPDATE v2_history_authority SET state=? WHERE id=1', old);
  await assert.rejects(f.instance.current(), /rollback/);
  await assert.rejects(f.instance.recordSchedulerDelta({ revision: 13, delta: delta(13), admission: testAdmission }), /rollback/);
  f.storage.db.close();
});

test('source control pause during archive dispatch leaves the operation pending', async () => {
  const f = await authorityFixture(); await f.instance.bootstrap(f.proofs);
  const put = f.archive.put; f.archive.put = async (...args) => { const value = await put(...args); f.pause(); return value; };
  await assert.rejects(f.instance.recordSchedulerDelta({ revision: 13, delta: delta(13), admission: testAdmission }), /maintenance/);
  await assert.rejects(f.instance.current(), /pending/);
  f.storage.db.close();
});

test('delta validator rejects forged schemas, structural bombs and mismatched revisions', () => {
  validateSchedulerDelta(JSON.stringify({ format: 'cygnus-scheduler-delta-v2', revision: 4, changes: [] }), 4);
  assert.throws(() => validateSchedulerDelta(delta(4), 5), /invalid/);
  assert.throws(() => validateSchedulerDelta('{"format":"cygnus-scheduler-delta-v2","revision":4,"changes":[' + '0,'.repeat(1001) + '0]}', 4), /oversized/);
  assert.throws(() => validateSchedulerDelta(JSON.stringify({ format: 'cygnus-scheduler-delta-v2', revision: 4, changes: [{ table: 'jobs', op: 'delete', key: 'x', row: {} }] }), 4), /invalid/);
  const actualShapes = { format: 'cygnus-scheduler-delta-v2', revision: 5, changes: [
    { table: 'schedules', op: 'upsert', key: 'alpha', row: { path: 'alpha', config: '{}', next_due: 123 } },
    { table: 'pending_schedules', op: 'upsert', key: 'alpha', row: { path: 'alpha', config: '{}' } },
    { table: 'pending_schedules', op: 'delete', key: 'alpha', row: null },
    { table: 'jobs', op: 'upsert', key: 'job-one', row: { id: 'job-one', path: 'alpha', state: 'reserved', job: '{}' } },
    { table: 'adoption', op: 'upsert', key: 'alpha', row: { path: 'alpha', version: 1, job_id: 'job-one', deadline: 456, consumers: '[]', acknowledgements: '[]' } },
  ] };
  validateSchedulerDelta(JSON.stringify(actualShapes), 5);
});

async function witnessFixture(count = 12) {
  const pair = await signing(), config = { ...base, anchorPublicKey: pair.anchorPublicKey, receiptPublicKey: pair.receiptPublicKey, anchorPrivateKey: pair.anchorPrivateKey };
  const fence = { sourceOperationsIdentity:'sha256:'+'f'.repeat(64), sourceNamespace: base.sourceNamespace, targetNamespace: base.targetNamespace, admissionId: 'migration-admission', epoch: base.epoch, operationsBookmark: 'ops-bookmark', schedulerBookmark: 'scheduler-bookmark', end: count, maintenance: true, outstanding: 1, schedulerPending: 0, schedulerAuditPending: 0, schedulerRebased: false, schedulerMatchesLedger: true };
  const sourceArchive = fixtureArchive(Array.from({ length: count }, (_, i) => { const revision = i + 1; return [`scheduler-history/${revision}.json`, JSON.stringify({ revision, snapshot: JSON.stringify({ n: revision }) })]; }));
  const source = { async observe() { return { ...fence }; }, async historyPage({ after }) { const revision = after + 1; return { sourceOperationsIdentity:fence.sourceOperationsIdentity, records: [{ revision, snapshot: JSON.stringify({ n: revision }) }], nextAfter: revision < count ? revision : null, end: count, epoch: fence.epoch, bookmark: fence.operationsBookmark }; } };
  const witnessArchive = fixtureArchive(), storage = fixtureStorage(), instance = new SchedulerHighWaterWitness(storage, source, sourceArchive, witnessArchive, config);
  return { pair, config, fence, source, sourceArchive, witnessArchive, storage, instance };
}

test('witness paginates lexicographic 9-to-10 history, verifies all records and signs an anchor', async () => {
  const f = await witnessFixture(); const list = f.sourceArchive.list;
  f.sourceArchive.list = args => list({ ...args, limit: 3 });
  await f.instance.begin(); for (let i = 0; i < 4; i++) await f.instance.scanNext();
  for (let i = 0; i < 12; i++) await f.instance.verifyNext();
  const result = await f.instance.issue(), anchor = JSON.parse(result.anchor);
  assert.equal(result.end, 12); assert.equal(anchor[9], 12); assert.equal(result.restoreAuthorized, false);
  assert.deepEqual(await f.instance.issue(), result);
  f.storage.db.close();
});

test('witness rejects gaps, extra newer history and malformed keys before signing', async () => {
  for (const alteration of [objects => objects.delete('scheduler-history/5.json'), objects => objects.set('scheduler-history/13.json', '{}'), objects => objects.set('scheduler-history/01.json', '{}')]) {
    const f = await witnessFixture(); alteration(f.sourceArchive.objects); await f.instance.begin();
    await assert.rejects(f.instance.scanNext(), /archive/); f.storage.db.close();
  }
});

test('witness detects duplicate listing and concurrent scan cursors cannot skip revisions', async () => {
  const invalid = await witnessFixture(2); invalid.sourceArchive.list = async () => ({ objects: [{ key: 'scheduler-history/1.json' }, { key: 'scheduler-history/1.json' }], truncated: false });
  await invalid.instance.begin(); await assert.rejects(invalid.instance.scanNext(), /listing differs/); invalid.storage.db.close();
  const f = await witnessFixture(2); await f.instance.begin();
  const outcomes = await Promise.allSettled([f.instance.scanNext(), f.instance.scanNext()]);
  assert.equal(outcomes.filter(result => result.status === 'fulfilled').length, 1);
  await f.instance.verifyNext(); await f.instance.verifyNext(); assert.equal((await f.instance.issue()).end, 2); f.storage.db.close();
});

test('witness reconciles exact lost write acknowledgement but never overwrites conflicting anchor', async () => {
  const f = await witnessFixture(1); await f.instance.begin(); await f.instance.scanNext(); await f.instance.verifyNext();
  const put = f.witnessArchive.put; f.witnessArchive.put = async (...args) => { await put(...args); throw new Error('lost response'); };
  assert.equal((await f.instance.issue()).end, 1); f.storage.db.close();
  const bad = await witnessFixture(1); await bad.instance.begin(); await bad.instance.scanNext(); await bad.instance.verifyNext();
  bad.witnessArchive.put = async key => { bad.witnessArchive.objects.set(key, '{}'); return null; };
  await assert.rejects(bad.instance.issue(), /archive unavailable or differs/); bad.storage.db.close();
});

test('witness fails on source drift, archive tampering and restored pre-issue state', async () => {
  const f = await witnessFixture(2); await f.instance.begin(); await f.instance.scanNext();
  f.sourceArchive.objects.set('scheduler-history/1.json', '{}'); await assert.rejects(f.instance.verifyNext(), /archive differs/);
  f.sourceArchive.objects.set('scheduler-history/1.json', JSON.stringify({ revision: 1, snapshot: '{"n":1}' }));
  f.fence.schedulerBookmark = 'restored'; await assert.rejects(f.instance.verifyNext(), /source changed/);
  f.fence.schedulerBookmark = 'scheduler-bookmark'; await f.instance.verifyNext(); await f.instance.verifyNext();
  const old = f.storage.sql.exec('SELECT state FROM scheduler_highwater_witness WHERE id=1').toArray()[0].state;
  await f.instance.issue(); f.storage.sql.exec('UPDATE scheduler_highwater_witness SET state=? WHERE id=1', old);
  await assert.rejects(f.instance.issue(), /immutable anchor already exists/); f.storage.db.close();
});

async function completionFixture() {
  const f = await witnessFixture(3); await f.instance.begin(); await f.instance.scanNext();
  for (let i = 0; i < 3; i++) await f.instance.verifyNext();
  await f.instance.issue();
  const destination = fixtureArchive(); let previous = null;
  for (let revision = 1; revision <= 3; revision++) {
    const body = await createSchedulerHistorySegment({ sourceNamespace: base.sourceNamespace, targetNamespace: base.targetNamespace, migrationId: base.migrationId,
      epoch: base.epoch, keyId: base.keyId, firstRevision: revision, previousCommitment: previous }, [{ revision, snapshot: JSON.stringify({ n: revision }) }], historyKey);
    previous = JSON.parse(body).at(-1); destination.objects.set(`scheduler-history-v2/${base.targetNamespace}/${base.migrationId}/${revision}.json`, body);
  }
  const storage = fixtureStorage(), receipts = fixtureArchive();
  const receiptPrivateKey = Buffer.from(await crypto.subtle.exportKey('pkcs8', f.pair.receipt.privateKey)).toString('base64');
  const config = { ...base, anchorPublicKey: f.pair.anchorPublicKey, receiptPublicKey: f.pair.receiptPublicKey, receiptPrivateKey };
  return { ...f, destination, signerStorage: storage, receipts, signer: new SchedulerCompletionSigner(storage, f.source, f.instance, destination, receipts, config), expectedFinal: previous };
}

test('separate receipt signer verifies full segment chain and emits valid distinct-key receipt', async () => {
  const f = await completionFixture(); await f.signer.begin();
  await assert.rejects(f.signer.issue(), /unavailable/);
  for (let i = 0; i < 3; i++) await f.signer.verifyNext();
  const put = f.receipts.put; f.receipts.put = async (...args) => { await put(...args); throw new Error('lost acknowledgement'); };
  const signed = await f.signer.issue();
  assert.equal(signed.end, 3); assert.equal(signed.finalCommitment, f.expectedFinal); assert.equal(signed.restoreAuthorized, false);
  assert.deepEqual(await f.signer.issue(), signed);
  f.storage.db.close(); f.signerStorage.db.close();
});

test('receipt signer fails closed on missing segments, restored source and restored signer state', async () => {
  const f = await completionFixture(); await f.signer.begin();
  const segmentKey = `scheduler-history-v2/${base.targetNamespace}/${base.migrationId}/1.json`, original = f.destination.objects.get(segmentKey);
  f.destination.objects.delete(segmentKey); await assert.rejects(f.signer.verifyNext(), /segment unavailable/);
  f.destination.objects.set(segmentKey, original); f.fence.schedulerBookmark = 'restored'; await assert.rejects(f.signer.verifyNext(), /source changed/);
  f.fence.schedulerBookmark = 'scheduler-bookmark'; for (let i = 0; i < 3; i++) await f.signer.verifyNext();
  const old = f.signerStorage.sql.exec('SELECT state FROM scheduler_completion_signer WHERE id=1').toArray()[0].state;
  await f.signer.issue(); f.signerStorage.sql.exec('UPDATE scheduler_completion_signer SET state=? WHERE id=1', old);
  await assert.rejects(f.signer.issue(), /receipt already exists/);
  f.storage.db.close(); f.signerStorage.db.close();
});

function controlFixture() {
  const storage = fixtureStorage(), archive = fixtureArchive();
  const current = { revision: 12, digest: 'hmac-sha256:v2:' + 'e'.repeat(64), anchorId: 'anchor-one', restoreAuthorized: false };
  const history = { async current() { return { ...current }; } };
  const config = { controlId: 'control-one', targetNamespace: base.targetNamespace, historyKey, admissionKey: Buffer.alloc(32, 12).toString('base64') };
  return { storage, archive, history, current, config, instance: new V2OperationsControl(storage, archive, history, config) };
}

async function simulateVerifiedActivation(f) {
  // Only test scaffolding simulates an eventual separately verified activation.
  // The production control intentionally has no activation method.
  const before = JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
  const fields = ['cygnus.v2-operations.control-event.v2', f.config.controlId, f.config.targetNamespace, 1, before.head, 'test-activation', {}, [2, false, 0, 0, null, before.admissionSet]];
  const key = await crypto.subtle.importKey('raw', Buffer.from(historyKey, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const digest = 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', key, enc.encode(JSON.stringify(fields))));
  const body = JSON.stringify([...fields, digest]);
  f.archive.objects.set('v2-control/control-one/0000000000000001.json', body);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', JSON.stringify({ ...before, seq: 1, epoch: 2, maintenance: false, head: digest, lastBody: body }));
}

test('v2 control snapshots admission, cancellation and lease inputs before awaits', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  // Exercise the production method rather than the fixture's default-epoch wrapper.
  f.instance=new NativeControl(f.storage,f.archive,f.history,f.config);
  const request={id:'original',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2};
  const beginning=f.instance.beginScheduler(request);
  request.id='changed';request.kind='scheduler-disable';request.capability='cap:v1:'+'b'.repeat(64);request.expectedEpoch=99;
  const admission=await beginning;
  assert.equal(admission.id,'original');assert.equal(admission.kind,'scheduler-start');
  await f.instance.assertScheduler(admission);
  await f.instance.finishScheduler(admission);await f.instance.pause();
  const cancel={id:'cancel-original',kind:'scheduler-start',capability:'cap:v1:'+'c'.repeat(64)};
  const cancelling=f.instance.cancelScheduler(cancel);
  cancel.id='cancel-changed';cancel.kind='scheduler-disable';cancel.capability='cap:v1:'+'d'.repeat(64);
  assert.deepEqual(await cancelling,{state:'cancelled',epoch:3});
  assert.deepEqual(await f.instance.lookupScheduler({id:'cancel-original',kind:'scheduler-start',capability:'cap:v1:'+'c'.repeat(64)}),{state:'cancelled',epoch:3});
  const absent={id:'never-started',kind:'scheduler-start',capability:'cap:v1:'+'e'.repeat(64),expectedEpoch:2};
  const absence=f.instance.fencedAbsentScheduler(absent);absent.id='changed';absent.expectedEpoch=99;
  assert.deepEqual(await absence,{state:'fenced_absent',epoch:3});
  const lease={id:'restore-original',expectedRevision:f.current.revision,expectedDigest:f.current.digest};
  const acquiring=f.instance.acquireRestore(lease);lease.id='restore-changed';lease.expectedRevision=99;lease.expectedDigest='hmac-sha256:v2:'+'f'.repeat(64);
  assert.equal((await acquiring).id,'restore-original');
  f.storage.db.close();
});

test('v2 control snapshots migration lease and specialized proof inputs', async () => {
  const f=controlFixture(); await f.instance.bootstrap();
  const request={id:'migration-original',capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64)};
  const acquiring=f.instance.acquireMigration(request);
  request.id='migration-changed';request.capability='cap:v1:'+'c'.repeat(64);request.contextDigest='hmac-sha256:v2:'+'d'.repeat(64);
  assert.deepEqual(await acquiring,{id:'migration-original',epoch:1});
  f.storage.db.close();

  const g=controlFixture();await g.instance.bootstrap();await simulateVerifiedActivation(g);
  const admission=await g.instance.beginScheduler({id:'history-one',kind:'scheduler-v2-history-drain',capability:'cap:v1:'+'e'.repeat(64)});
  let reads=0;
  const changing={...admission,get kind(){return reads++===0?'scheduler-v2-history-drain':'scheduler-v2-read';}};
  await g.instance.assertHistory(changing);
  await g.instance.finishScheduler(admission);await g.instance.pause();
  const restore=await g.instance.acquireRestore({id:'restore',expectedRevision:g.current.revision,expectedDigest:g.current.digest});
  const cancelled={id:'restore-cancel',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64),restoreId:restore.id,restoreEpoch:restore.epoch};
  const pending=g.instance.cancelSchedulerUnderRestore(cancelled);cancelled.restoreId='changed';cancelled.restoreEpoch=99;cancelled.id='changed';
  assert.deepEqual(await pending,{state:'cancelled',epoch:restore.epoch});g.storage.db.close();
});

test('v2 control starts paused, binds immutable restore lease and blocks stale history', async () => {
  const f = controlFixture(); await f.instance.bootstrap();
  assert.deepEqual(await f.instance.status(), { epoch: 1, maintenance: true, outstanding: 0, restoreLease: null });
  await assert.rejects(f.instance.beginScheduler({ id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) }), /unavailable/);
  const request = { id: 'restore-one', expectedRevision: 12, expectedDigest: f.current.digest };
  const lease = await f.instance.acquireRestore(request); assert.equal(lease.epoch, 1);
  assert.deepEqual(await f.instance.acquireRestore(request), lease);
  assert.deepEqual(await f.instance.assertRestore({ id: 'restore-one', epoch: 1 }), lease);
  f.current.revision = 13; await assert.rejects(f.instance.assertRestore({ id: 'restore-one', epoch: 1 }), /history changed/);
  assert.equal(f.instance.releaseRestore, undefined); f.storage.db.close();
});

test('v2 control refuses restore until admitted operations drain and fences old epochs', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const admission = await f.instance.beginScheduler({ id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) });
  await f.instance.assertScheduler(admission);
  const paused = await f.instance.pause(); assert.equal(paused.outstanding, 1); assert.equal(paused.epoch, 3);
  await assert.rejects(f.instance.assertScheduler(admission), /fenced/);
  await assert.rejects(f.instance.acquireRestore({ id: 'restore-one', expectedRevision: 12, expectedDigest: f.current.digest }), /unavailable/);
  await f.instance.finishScheduler(admission); assert.equal((await f.instance.status()).outstanding, 0);
  assert.equal((await f.instance.acquireRestore({ id: 'restore-one', expectedRevision: 12, expectedDigest: f.current.digest })).epoch, 3);
  f.storage.db.close();
});

test('lost committed begin acknowledgement can be reconciled after pause without reopening the gate', async () => {
  for (const [owner,kind] of [['Scheduler','scheduler-start'],['Issuer','issuer-v2-dispatch'],['Vault','vault-v2-mutation']]) {
    const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    const req={id:'one',kind,capability:'cap:v1:'+'a'.repeat(64)};
    await f.instance['begin'+owner](req); // response lost after commit
    await f.instance.pause();
    await assert.rejects(f.instance['begin'+owner]({...req,capability:'cap:v1:'+'b'.repeat(64)}),/unavailable/);
    await assert.rejects(f.instance['begin'+owner]({...req,id:'new'}),/unavailable/);
    const recovered=await f.instance['begin'+owner](req); assert.equal(recovered.epoch,2);
    await assert.rejects(f.instance['assert'+owner](recovered),/fenced/);
    await assert.rejects(f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:f.current.digest}),/unavailable/);
    await f.instance['finish'+owner](recovered); await f.instance['finish'+owner](recovered);
    await assert.rejects(f.instance['begin'+owner](req),/unavailable/);
    await f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:f.current.digest});
    f.storage.db.close();
  }
});

test('capability lookup recovers original completed epoch without reviving a restored beginning intent', async () => {
  for (const [owner,kind] of [['Scheduler','scheduler-start'],['Issuer','issuer-v2-dispatch'],['Vault','vault-v2-mutation']]) {
    const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    const req={id:'one',kind,capability:'cap:v1:'+'a'.repeat(64)};
    assert.deepEqual(await f.instance['lookup'+owner](req),{state:'absent'});
    const admission=await f.instance['begin'+owner](req);
    assert.deepEqual(await f.instance['lookup'+owner](req),{state:'active',epoch:2});
    await f.instance['finish'+owner](admission); await f.instance.pause();
    assert.deepEqual(await f.instance['lookup'+owner](req),{state:'completed',epoch:2});
    await assert.rejects(f.instance['lookup'+owner]({...req,capability:'cap:v1:'+'b'.repeat(64)}),/unavailable/);
    await assert.rejects(f.instance['cancel'+owner](req),/unavailable/);
    await assert.rejects(f.instance['begin'+owner](req),/unavailable/);
    f.storage.db.close();
  }
});

test('paused cancellation tombstone prevents late begin and reconciles exact lost acknowledgement', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f); await f.instance.pause();
  const req={id:'one',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)};
  const get=f.archive.get; let block=true;
  f.archive.get=async name => block && name.endsWith('0000000000000003.json') ? null : get(name);
  await assert.rejects(f.instance.cancelScheduler(req),/journal write unavailable/);
  await assert.rejects(f.instance.cancelScheduler({...req,capability:'cap:v1:'+'b'.repeat(64)}),/pending control event differs/);
  await assert.rejects(f.instance.beginScheduler(req),/unavailable/);
  block=false;
  assert.deepEqual(await f.instance.cancelScheduler(req),{state:'cancelled',epoch:3});
  assert.deepEqual(await f.instance.cancelScheduler(req),{state:'cancelled',epoch:3});
  assert.deepEqual(await f.instance.lookupScheduler(req),{state:'cancelled',epoch:3});
  await assert.rejects(f.instance.beginScheduler(req),/unavailable/);
  await assert.rejects(f.instance.cancelScheduler({...req,capability:'cap:v1:'+'b'.repeat(64)}),/unavailable/);
  assert.equal(JSON.stringify([...f.archive.objects.values()]).includes(req.capability),false);
  assert.equal((await f.instance.status()).outstanding,0); f.storage.db.close();
});

test('an in-flight begin cannot be canceled until its durable outcome is resolved', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const req={id:'one',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)};
  const put=f.archive.put; let unblock, entered; const wait=new Promise(r=>unblock=r), reached=new Promise(r=>entered=r);
  f.archive.put=async (...args)=>{ if(args[0].endsWith('0000000000000002.json')) {entered(); await wait;} return put(...args); };
  const begin=f.instance.beginScheduler(req); await reached;
  await assert.rejects(f.instance.pause(),/pending control event differs/);
  await assert.rejects(f.instance.cancelScheduler(req),/unavailable/);
  unblock(); const admission=await begin; await f.instance.pause();
  await assert.rejects(f.instance.cancelScheduler(req),/unavailable/);
  assert.deepEqual(await f.instance.lookupScheduler(req),{state:'active',epoch:2});
  await f.instance.finishScheduler(admission);
  assert.deepEqual(await f.instance.lookupScheduler(req),{state:'completed',epoch:2}); f.storage.db.close();
});

test('restore lease permits only exact leased cancellation and survives lost acknowledgement', async () => {
  for (const [owner,kind] of [['Scheduler','scheduler-start'],['Issuer','issuer-v2-dispatch'],['Vault','vault-v2-mutation']]) {
    const f=controlFixture(); await f.instance.bootstrap();
    const lease=await f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:f.current.digest});
    const req={id:'never-started',kind,capability:'cap:v1:'+'a'.repeat(64),restoreId:lease.id,restoreEpoch:lease.epoch};
    await assert.rejects(f.instance['cancel'+owner](req),/unavailable/);
    await assert.rejects(f.instance['cancel'+owner+'UnderRestore']({...req,restoreId:'wrong'}),/unavailable/);
    await assert.rejects(f.instance['cancel'+owner+'UnderRestore']({...req,restoreEpoch:lease.epoch+1}),/unavailable/);
    const get=f.archive.get; let block=true;
    f.archive.get=async name => block && name.endsWith('0000000000000002.json') ? null : get(name);
    await assert.rejects(f.instance['cancel'+owner+'UnderRestore'](req),/journal write unavailable/);
    await assert.rejects(f.instance['begin'+owner](req),/unavailable/);
    await assert.rejects(f.instance['cancel'+owner+'UnderRestore']({...req,capability:'cap:v1:'+'b'.repeat(64)}),/pending control event differs/);
    block=false;
    assert.deepEqual(await f.instance['cancel'+owner+'UnderRestore'](req),{state:'cancelled',epoch:lease.epoch});
    assert.deepEqual(await f.instance['cancel'+owner+'UnderRestore'](req),{state:'cancelled',epoch:lease.epoch});
    assert.deepEqual(await f.instance['lookup'+owner](req),{state:'cancelled',epoch:lease.epoch});
    await assert.rejects(f.instance['begin'+owner](req),/unavailable/);
    assert.deepEqual(await f.instance.assertRestore({id:lease.id,epoch:lease.epoch}),lease);
    assert.deepEqual((await f.instance.status()).restoreLease,lease);
    f.storage.db.close();
  }
});

test('capability reconciliation completes pending begin, finish and lease cancellation only for exact action', async () => {
  for (const [owner,kind] of [['Scheduler','scheduler-start'],['Issuer','issuer-v2-dispatch'],['Vault','vault-v2-mutation']]) {
    const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    const req={id:'one',kind,capability:'cap:v1:'+'a'.repeat(64)};
    const get=f.archive.get; let blocked='0000000000000002.json';
    f.archive.get=async name => blocked && name.endsWith(blocked) ? null : get(name);
    await assert.rejects(f.instance['begin'+owner](req),/journal write unavailable/);
    await assert.rejects(f.instance['lookup'+owner](req),/pending/);
    await assert.rejects(f.instance['reconcile'+owner]({...req,capability:'cap:v1:'+'b'.repeat(64)}),/pending admission differs/);
    await assert.rejects(f.instance['reconcile'+owner]({...req,id:'different'}),/pending admission differs/);
    blocked=''; assert.deepEqual(await f.instance['reconcile'+owner](req),{state:'active',epoch:2});
    const admission={...req,epoch:2}; blocked='0000000000000003.json';
    await assert.rejects(f.instance['finish'+owner](admission),/journal write unavailable/);
    await assert.rejects(f.instance['reconcile'+owner]({...req,capability:'cap:v1:'+'b'.repeat(64)}),/pending admission differs/);
    blocked=''; assert.deepEqual(await f.instance['reconcile'+owner](req),{state:'completed',epoch:2});
    assert.deepEqual(await f.instance['reconcile'+owner](req),{state:'completed',epoch:2});
    await f.instance.pause(); const lease=await f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:f.current.digest});
    const cancelled={id:'two',kind,capability:'cap:v1:'+'c'.repeat(64),restoreId:lease.id,restoreEpoch:lease.epoch};
    blocked='0000000000000006.json';
    await assert.rejects(f.instance['cancel'+owner+'UnderRestore'](cancelled),/journal write unavailable/);
    await assert.rejects(f.instance['reconcile'+owner]({...cancelled,restoreId:'wrong'}),/reconciliation lease differs/);
    await assert.rejects(f.instance['reconcile'+owner]({...cancelled,capability:'cap:v1:'+'d'.repeat(64)}),/pending admission differs/);
    await assert.rejects(f.instance['begin'+owner](cancelled),/unavailable/);
    blocked=''; assert.deepEqual(await f.instance['reconcile'+owner](cancelled),{state:'cancelled',epoch:lease.epoch});
    assert.deepEqual(await f.instance.assertRestore({id:lease.id,epoch:lease.epoch}),lease);
    f.storage.db.close();
  }
});

test('reconciliation completes a journal write when the SQL commit is interrupted', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const req={id:'one',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)};
  const transaction=f.storage.transactionSync; let interrupted=true;
  f.storage.transactionSync=fn => {
    if(interrupted && f.archive.objects.has('v2-control/control-one/0000000000000002.json')) { interrupted=false; throw new Error('commit interrupted'); }
    return transaction(fn);
  };
  await assert.rejects(f.instance.beginVault(req),/commit interrupted/);
  assert.deepEqual(await f.instance.reconcileVault(req),{state:'active',epoch:2});
  await f.instance.finishVault({...req,epoch:2}); f.storage.db.close();
});

test('scheduler capabilities bind id, kind, epoch and exclusive owner without persisting bearer values', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const request = { id: 'mutation-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) };
  const other = { id: 'history-one', kind: 'scheduler-v2-history-drain', capability: 'cap:v1:' + 'b'.repeat(64) };
  const mutation = await f.instance.beginScheduler(request);
  assert.deepEqual(await f.instance.beginScheduler(request), mutation);
  await assert.rejects(f.instance.beginScheduler({ ...request, capability: other.capability }), /unavailable/);
  await assert.rejects(f.instance.beginScheduler({ ...request, kind: 'scheduler-configure' }), /unavailable/);
  await assert.rejects(f.instance.beginScheduler(other), /unavailable/);
  await assert.rejects(f.instance.finishScheduler({ ...mutation, capability: other.capability }), /unavailable/);
  await assert.rejects(f.instance.finishScheduler({ id: mutation.id }), /invalid admission/);
  await assert.rejects(f.instance.finishScheduler({ ...mutation, epoch: mutation.epoch + 1 }), /unavailable/);
  await assert.rejects(f.instance.assertHistory(mutation), /history admission/);
  assert.equal(JSON.stringify([...f.archive.objects.values()]).includes(mutation.capability), false);
  assert.equal(JSON.stringify(f.storage.sql.exec('SELECT * FROM v2_control_admissions').toArray()).includes(mutation.capability), false);
  await f.instance.finishScheduler(mutation);
  await f.instance.finishScheduler(mutation); // exact lost-ack retry is harmless
  await assert.rejects(f.instance.beginScheduler(request), /unavailable/);
  const history = await f.instance.beginScheduler(other);
  await f.instance.assertHistory(history);
  await assert.rejects(f.instance.finishScheduler({ ...history, capability: mutation.capability }), /unavailable/);
  assert.equal(JSON.stringify([...f.archive.objects.values()]).includes(history.capability), false);
  await f.instance.pause();
  assert.equal((await f.instance.status()).outstanding, 1);
  await assert.rejects(f.instance.acquireRestore({ id: 'restore-one', expectedRevision: 12, expectedDigest: f.current.digest }), /unavailable/);
  await f.instance.finishScheduler(history);
  assert.equal((await f.instance.status()).outstanding, 0); f.storage.db.close();
});

test('concurrent different scheduler admissions cannot overlap', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const requests = Array.from({ length: 8 }, (_, i) => ({ id: 'scheduler-' + i, kind: 'scheduler-start', capability: 'cap:v1:' + i.toString(16).repeat(64) }));
  const results = await Promise.allSettled(requests.map(request => f.instance.beginScheduler(request)));
  const winners = results.filter(item => item.status === 'fulfilled');
  assert.equal(winners.length, 1);
  assert.equal((await f.instance.status()).outstanding, 1);
  await f.instance.finishScheduler(winners[0].value); f.storage.db.close();
});

test('issuer and Scheduler have separate owners and mutually exclusive admissions', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const a = { id: 'issuer-one', kind: 'issuer-v2-dispatch', capability: 'cap:v1:' + 'c'.repeat(64) };
  const b = { id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'd'.repeat(64) };
  const issuer = await f.instance.beginIssuer(a);
  assert.deepEqual(await f.instance.beginIssuer(a), issuer);
  await assert.rejects(f.instance.beginIssuer({ ...a, capability: b.capability }), /unavailable/);
  await assert.rejects(f.instance.beginScheduler(b), /unavailable/);
  await assert.rejects(f.instance.assertScheduler(issuer), /invalid admission/);
  await assert.rejects(f.instance.finishScheduler(issuer), /invalid admission/);
  await assert.rejects(f.instance.assertHistory(issuer), /history admission/);
  await f.instance.assertIssuer(issuer);
  assert.equal(JSON.stringify([...f.archive.objects.values()]).includes(a.capability), false);
  await f.instance.finishIssuer(issuer); await f.instance.finishIssuer(issuer);
  await assert.rejects(f.instance.beginIssuer(a), /unavailable/);
  const scheduler = await f.instance.beginScheduler(b);
  await assert.rejects(f.instance.assertIssuer(scheduler), /invalid admission/);
  await assert.rejects(f.instance.finishIssuer(scheduler), /invalid admission/);
  await assert.rejects(f.instance.beginIssuer({...a, id:'issuer-two'}), /unavailable/);
  await f.instance.finishScheduler(scheduler); f.storage.db.close();
});

test('vault and issuer admissions are mutually exclusive with separate owners and proofs', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const vault={id:'vault-one',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)};
  const issuer={id:'issuer-one',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)};
  const outcomes=await Promise.allSettled([f.instance.beginVault(vault),f.instance.beginIssuer(issuer)]);
  assert.equal(outcomes.filter(v=>v.status==='fulfilled').length,1);
  const first=outcomes.find(v=>v.status==='fulfilled').value;
  if(first.kind==='vault-v2-mutation') {
    await f.instance.assertVault(first);
    await assert.rejects(f.instance.assertIssuer(first),/invalid admission/);
    await assert.rejects(f.instance.finishIssuer(first),/invalid admission/);
    await assert.rejects(f.instance.beginIssuer(issuer),/unavailable/);
    await f.instance.finishVault(first);
    const second=await f.instance.beginIssuer(issuer);
    await assert.rejects(f.instance.finishVault(second),/invalid admission/);
    await f.instance.finishIssuer(second);
  } else {
    await f.instance.assertIssuer(first);
    await assert.rejects(f.instance.assertVault(first),/invalid admission/);
    await assert.rejects(f.instance.finishVault(first),/invalid admission/);
    await assert.rejects(f.instance.beginVault(vault),/unavailable/);
    await f.instance.finishIssuer(first);
    const second=await f.instance.beginVault(vault);
    await assert.rejects(f.instance.finishIssuer(second),/invalid admission/);
    await f.instance.finishVault(second);
  }
  f.storage.db.close();
});

test('exact completion retry reconciles ambiguous acknowledgement and never revives a finished id', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const request = { id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) }, admission = await f.instance.beginScheduler(request);
  const get = f.archive.get; let blockReadback = true;
  f.archive.get = async name => { if (blockReadback && name.endsWith('0000000000000003.json')) return null; return get(name); };
  await assert.rejects(f.instance.finishScheduler(admission), /journal write unavailable/);
  await assert.rejects(f.instance.finishScheduler({ ...admission, capability: 'cap:v1:' + 'f'.repeat(64) }), /unavailable/);
  blockReadback = false; await f.instance.finishScheduler(admission);
  const count = f.archive.objects.size; await f.instance.finishScheduler(admission);
  assert.equal(f.archive.objects.size, count);
  await assert.rejects(f.instance.beginScheduler(request), /unavailable/);
  assert.equal((await f.instance.status()).outstanding, 0);
  f.storage.db.close();
});

test('concurrent exact begins create at most one durable admission', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const request = { id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) };
  const results = await Promise.allSettled(Array.from({ length: 5 }, () => f.instance.beginScheduler(request)));
  const successes = results.filter(item => item.status === 'fulfilled');
  assert.ok(successes.length >= 1);
  const recovered = await f.instance.beginScheduler(request);
  assert.ok(successes.every(item => JSON.stringify(item.value) === JSON.stringify(recovered)));
  assert.equal((await f.instance.status()).outstanding, 1);
  assert.equal(f.storage.sql.exec('SELECT COUNT(*) AS n FROM v2_control_admissions').toArray()[0].n, 1);
  await f.instance.finishScheduler(recovered); f.storage.db.close();
});

test('an ambiguous begin reconciles only its exact id and never persists its capability', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const get = f.archive.get; let blockReadback = true;
  f.archive.get = async name => { if (blockReadback && name.endsWith('0000000000000002.json')) return null; return get(name); };
  const request = { id: 'history-one', kind: 'scheduler-v2-history-drain', capability: 'cap:v1:' + 'a'.repeat(64) };
  await assert.rejects(f.instance.beginScheduler(request), /journal write unavailable/);
  await assert.rejects(f.instance.beginScheduler({ ...request, kind: 'scheduler-start' }), /pending control event differs/);
  blockReadback = false;
  const admission = await f.instance.beginScheduler(request);
  assert.equal((await f.instance.status()).outstanding, 1);
  assert.equal(JSON.stringify([...f.archive.objects.values()]).includes(admission.capability), false);
  await f.instance.finishScheduler(admission); f.storage.db.close();
});

test('delta authority rejects non-history admissions and stores only keyed pending verifier', async () => {
  const f = await authorityFixture(); await f.instance.bootstrap(f.proofs);
  const request = { revision: 13, delta: delta(13), admission: testAdmission };
  await assert.rejects(f.instance.recordSchedulerDelta({ ...request, admission: { ...testAdmission, kind: 'scheduler-start' } }), /invalid admission/);
  f.archive.put = async () => { throw new Error('unavailable'); };
  await assert.rejects(f.instance.recordSchedulerDelta(request), /archive write/);
  const serialized = f.storage.sql.exec('SELECT state FROM v2_history_authority WHERE id=1').toArray()[0].state;
  assert.equal(serialized.includes(testAdmission.capability), false);
  assert.match(JSON.parse(serialized).pendingAdmission.verifier, /^hmac-sha256:v2:/);
  f.storage.db.close();
});

test('v2 control detects SQL PITR and reconciles exact lost archive acknowledgements', async () => {
  const f = controlFixture(); const put = f.archive.put;
  f.archive.put = async (...args) => { await put(...args); throw new Error('lost acknowledgement'); };
  await f.instance.bootstrap(); const old = f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  await f.instance.acquireRestore({ id: 'restore-one', expectedRevision: 12, expectedDigest: f.current.digest });
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', old);
  await assert.rejects(f.instance.status(), /rollback/);
  f.storage.db.close();
});

test('v2 control detects altered local projections or removed admissions', async () => {
  const f = controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  await f.instance.beginScheduler({ id: 'scheduler-one', kind: 'scheduler-start', capability: 'cap:v1:' + 'a'.repeat(64) });
  f.storage.sql.exec('DELETE FROM v2_control_admissions WHERE id=?', 'scheduler-one');
  await assert.rejects(f.instance.status(), /differs/);
  f.storage.db.close();
});

test('v2 control refuses partial schemas and reconciles interrupted genesis only against exact bytes', async () => {
  const f = controlFixture(); f.storage.sql.exec('DROP TABLE v2_control_admissions');
  assert.throws(() => new V2OperationsControl(f.storage, f.archive, f.history, f.config), /partial schema/); f.storage.db.close();
  const other = controlFixture(), put = other.archive.put;
  other.archive.put = async () => { throw new Error('unavailable'); };
  await assert.rejects(other.instance.bootstrap(), /journal write unavailable/);
  await assert.rejects(other.instance.status(), /pending/);
  other.archive.put = put; await other.instance.bootstrap();
  assert.equal((await other.instance.status()).maintenance, true); other.storage.db.close();
});

test('running tombstones fence late vault and Scheduler begins without affecting an active issuer', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const issuer=await f.instance.beginIssuer({id:'issuer-race',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  for (const [owner,request] of [['vault',{id:'vault-late',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)}],['scheduler',{id:'scheduler-late',kind:'scheduler-v2-read',capability:'cap:v1:'+'c'.repeat(64)}]]) {
    const cancel=owner==='vault' ? f.instance.cancelVault.bind(f.instance) : f.instance.cancelScheduler.bind(f.instance);
    const begin=owner==='vault' ? f.instance.beginVault.bind(f.instance) : f.instance.beginScheduler.bind(f.instance);
    assert.equal((await cancel(request)).state,'cancelled');
    await assert.rejects(begin(request),/unavailable/);
    await assert.rejects(cancel({...request,capability:'cap:v1:'+'f'.repeat(64)}),/unavailable/);
    await f.instance.assertIssuer(issuer);
  }
  await assert.rejects(f.instance.cancelIssuer({id:'issuer-race',kind:'issuer-v2-dispatch',capability:issuer.capability}),/unavailable/);
  await f.instance.finishIssuer(issuer);
  f.storage.db.close();
});

test('reconcile proof is scoped to the exact pre-pause active admission', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const admission=await f.instance.beginVault({id:'vault-reconcile',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)});
  await assert.rejects(f.instance.assertVaultReconcile(admission),/fenced/);
  await f.instance.pause();
  await f.instance.assertVaultReconcile(admission);
  await assert.rejects(f.instance.assertVault(admission),/fenced/);
  await assert.rejects(f.instance.assertVaultReconcile({...admission,capability:'cap:v1:'+'b'.repeat(64)}),/fenced/);
  await f.instance.finishVault(admission);
  await assert.rejects(f.instance.assertVaultReconcile(admission),/fenced/);
  f.storage.db.close();
});

test('issuer proof helps finish an unrelated delayed tombstone and still detects pause', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const issuer=await f.instance.beginIssuer({id:'issuer-race',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  let release,entered;const held=new Promise(r=>release=r), started=new Promise(r=>entered=r);
  const original=f.archive.put.bind(f.archive); let delay=true;
  f.archive.put=async (...args)=>{if(delay){delay=false;entered();await held;}return original(...args);};
  const identity={id:'loser',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)};
  const cancelled=f.instance.cancelVault(identity);await started;
  await f.instance.assertIssuer(issuer);
  assert.equal((await f.instance.lookupVault(identity)).state,'cancelled');
  release(); await cancelled.catch(()=>{});
  await f.instance.pause();
  await assert.rejects(f.instance.assertIssuer(issuer),/fenced/);
  await f.instance.assertIssuerReconcile(issuer);
  f.storage.db.close();
});

test('v2 control rejects same-count admission substitution and legacy uncommitted state', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const a=await f.instance.beginScheduler({id:'first',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)});
  await f.instance.finishScheduler(a);
  const b=await f.instance.beginScheduler({id:'second',kind:'scheduler-start',capability:'cap:v1:'+'b'.repeat(64)});
  const rows=f.storage.sql.exec('SELECT id,completed FROM v2_control_admissions ORDER BY id').toArray();
  assert.deepEqual(rows.map(x=>[x.id,x.completed]),[['first',1],['second',0]]);
  f.storage.sql.exec('UPDATE v2_control_admissions SET completed=CASE completed WHEN 0 THEN 1 ELSE 0 END');
  for(const operation of [()=>f.instance.status(),()=>f.instance.assertScheduler(b),()=>f.instance.lookupScheduler({id:b.id,kind:b.kind,capability:b.capability}),()=>f.instance.finishScheduler(b)]) await assert.rejects(operation(),/admission set differs/);
  f.storage.sql.exec('UPDATE v2_control_admissions SET completed=CASE completed WHEN 0 THEN 1 ELSE 0 END');
  await f.instance.assertScheduler(b);
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
  delete state.admissionSet; f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(state));
  await assert.rejects(f.instance.status(),/invalid state/); f.storage.db.close();
});

test('v2 control rechecks admission contents after asynchronous archive and history observations', async () => {
  const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
  const a=await f.instance.beginScheduler({id:'first',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)}); await f.instance.finishScheduler(a);
  const original=f.storage.sql.exec('SELECT verifier FROM v2_control_admissions WHERE id=?','first').toArray()[0].verifier;
  const head=f.archive.head; let mutate=true;
  f.archive.head=async (...args)=>{const result=await head(...args); if(mutate){mutate=false;f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?','hmac-sha256:v2:'+'f'.repeat(64),'first');} return result;};
  await assert.rejects(f.instance.status(),/admission set changed/); f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',original,'first');
  await f.instance.pause(); const lease=await f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:f.current.digest});
  const current=f.history.current; let race=true;
  f.history.current=async ()=>{const result=await current();if(race){race=false;f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?','hmac-sha256:v2:'+'f'.repeat(64),'first');}return result;};
  await assert.rejects(f.instance.assertRestore({id:lease.id,epoch:lease.epoch}),/admission set changed/); f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',original,'first');
  assert.deepEqual(await f.instance.assertRestore({id:lease.id,epoch:lease.epoch}),lease); f.storage.db.close();
});

test('admission capacity rejection occurs before pending and preserves pause', async () => {
  // Use smaller test bounds to exercise the exact production transaction at its limits.
  for (const [rowLimit,byteLimit,accepted] of [[2,1048576,2],[4096,300,1]]) {
    const limited=controlCode.replace('MAX_ADMISSION_ROWS = 4096, MAX_ADMISSION_BYTES = 1024 * 1024',`MAX_ADMISSION_ROWS = ${rowLimit}, MAX_ADMISSION_BYTES = ${byteLimit}`);
    assert.notEqual(limited,controlCode);
    const {V2OperationsControl: Limited}=await import(`data:text/javascript;base64,${Buffer.from(limited).toString('base64')}`);
    const f=controlFixture(); f.instance=new Limited(f.storage,f.archive,f.history,f.config); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    for(let i=0;i<accepted;i++) await f.instance.cancelScheduler({id:`item-${i}`,kind:'scheduler-start',capability:'cap:v1:'+String(i).repeat(64)});
    const prior=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
    await assert.rejects(f.instance.cancelScheduler({id:'overflow',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64)}),/admission set exceeds bound/);
    const after=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
    assert.deepEqual(after,prior); assert.equal(after.pending,null); assert.equal((await f.instance.pause()).maintenance,true); f.storage.db.close();
  }
});

test('begin and cancel retries reject rows substituted before their authenticated snapshot', async () => {
  for(const operation of ['begin','cancel']) {
    const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    const request={id:'same',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)};
    if(operation==='begin') await f.instance.beginScheduler(request); else await f.instance.cancelScheduler(request);
    const fake={...request,capability:'cap:v1:'+'b'.repeat(64)};
    const key=await crypto.subtle.importKey('raw',Buffer.from(f.config.admissionKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const fields=['cygnus.v2-operations.admission-verifier.v1',f.config.controlId,'scheduler-v2',fake.kind,fake.id,2,fake.capability];
    const verifier='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));
    const exec=f.storage.sql.exec.bind(f.storage.sql); let injected=false;
    f.storage.sql.exec=(query,...args)=>{const result=exec(query,...args); if(!injected&&query==='SELECT epoch, kind, owner, verifier, completed FROM v2_control_admissions WHERE id=?'){injected=true;const rows=result.toArray();return {toArray:()=>rows.map(row=>({...row,verifier}))};}return result;};
    await assert.rejects(operation==='begin'?f.instance.beginScheduler(fake):f.instance.cancelScheduler(fake),/admission set changed/);
    assert.equal(injected,true);f.storage.sql.exec=exec;
    if(operation==='begin') assert.equal((await f.instance.beginScheduler(request)).epoch,2); else assert.equal((await f.instance.cancelScheduler(request)).state,'cancelled');
    f.storage.db.close();
  }
});

test('admission proof and completion use the authenticated row snapshot', async () => {
  for(const operation of ['assert','lookup','finish']) {
    const f=controlFixture(); await f.instance.bootstrap(); await simulateVerifiedActivation(f);
    const request={id:'same',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)}, admission=await f.instance.beginScheduler(request);
    const fake={...admission,capability:'cap:v1:'+'b'.repeat(64)};
    const key=await crypto.subtle.importKey('raw',Buffer.from(f.config.admissionKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const fields=['cygnus.v2-operations.admission-verifier.v1',f.config.controlId,'scheduler-v2',fake.kind,fake.id,2,fake.capability];
    const verifier='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));
    const exec=f.storage.sql.exec.bind(f.storage.sql); let injected=false;
    f.storage.sql.exec=(query,...args)=>{const result=exec(query,...args); if(query.includes('FROM v2_control_admissions WHERE id=?') && query.startsWith('SELECT epoch')){injected=true;const rows=result.toArray();return {toArray:()=>rows.map(row=>({...row,verifier}))};}return result;};
    const call=operation==='assert'?()=>f.instance.assertScheduler(fake):operation==='lookup'?()=>f.instance.lookupScheduler(fake):()=>f.instance.finishScheduler(fake);
    await assert.rejects(call(),/admission (?:fenced|unavailable)/); assert.equal(injected,false);
    f.storage.sql.exec=exec; await f.instance.assertScheduler(admission); f.storage.db.close();
  }
});

test('terminal admission compaction retains authenticated membership and retry semantics',async()=>{
  const f=controlFixture(); f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
  await f.instance.bootstrap();await simulateVerifiedActivation(f);
  const first={id:'compact-first',kind:'scheduler-start',capability:'cap:v1:'+'1'.repeat(64)};
  const admitted=await f.instance.beginScheduler(first);await f.instance.finishScheduler(admitted);
  const cancelled={id:'compact-cancelled',kind:'scheduler-start',capability:'cap:v1:'+'2'.repeat(64)};
  assert.deepEqual(await f.instance.cancelScheduler(cancelled),{state:'cancelled',epoch:2});
  await f.instance.pause();const beforeUpgrade=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  await f.instance.enableAdmissionIndex();
  assert.deepEqual(await f.instance.compactAdmission({id:first.id}),{compacted:true,quiescenceVerified:false});
  assert.deepEqual(await f.instance.compactAdmission({id:cancelled.id}),{compacted:true,quiescenceVerified:false});
  assert.deepEqual(await f.instance.compactAdmission({id:first.id}),{compacted:true,quiescenceVerified:false});
  assert.equal(f.storage.sql.exec('SELECT COUNT(*) n FROM v2_control_admissions').toArray()[0].n,0);
  assert.deepEqual(await f.instance.lookupScheduler(first),{state:'completed',epoch:2});
  assert.deepEqual(await f.instance.lookupScheduler(cancelled),{state:'cancelled',epoch:2});
  assert.deepEqual(await f.instance.lookupScheduler({id:'unused',kind:first.kind,capability:first.capability}),{state:'absent'});
  await f.instance.finishScheduler(admitted);assert.deepEqual(await f.instance.cancelScheduler(cancelled),{state:'cancelled',epoch:2});
  await assert.rejects(f.instance.fencedAbsentScheduler({...first,expectedEpoch:2}),/absence unavailable/);
  await assert.rejects(f.instance.compactAdmission({id:'missing'}),/row unavailable/);
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',beforeUpgrade);
  await assert.rejects(f.instance.status(),/rollback|differs|missing/);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);
  assert.deepEqual(await f.instance.lookupScheduler(first),{state:'completed',epoch:2});
  const roots=[...f.archive.objects.keys()].filter(key=>key.startsWith('v2-admission-index/'));
  const root=JSON.parse(after).indexRoot;const key=`v2-admission-index/control-one/${root.slice('hmac-sha256:v2:'.length)}.json`;
  assert.ok(roots.includes(key));const original=f.archive.objects.get(key);f.archive.objects.set(key,original+' ');
  await assert.rejects(f.instance.lookupScheduler(first),/node authentication|node size/);f.archive.objects.set(key,original);
  f.storage.db.close();
});

test('admission operations reject an authenticated trie with children under the wrong branch',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 try {
  await f.instance.bootstrap();await simulateVerifiedActivation(f);
  const requests=['first','second','third'].map(id=>({id:`malformed-${id}`,kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)}));
  for(const request of requests)await f.instance.cancelScheduler(request);
  await f.instance.pause();await f.instance.enableAdmissionIndex();
  await f.instance.compactAdmission({id:requests[0].id});await f.instance.compactAdmission({id:requests[1].id});
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
  const path=digest=>`v2-admission-index/${f.config.controlId}/${digest.slice('hmac-sha256:v2:'.length)}.json`;
  const fields=JSON.parse(f.archive.objects.get(path(state.indexRoot)));assert.equal(fields[3].kind,'branch');
  const refs=[fields[3].left,fields[3].right],firstRef=refs.find(ref=>JSON.parse(f.archive.objects.get(path(ref)))[3].row.id===requests[0].id);
  assert.ok(firstRef);const firstPath=path(firstRef),firstBody=f.archive.objects.get(firstPath);
  f.archive.objects.delete(firstPath);await assert.rejects(f.instance.lookupScheduler(requests[0]),/node missing/);
  f.archive.objects.set(firstPath,firstBody+' ');await assert.rejects(f.instance.lookupScheduler(requests[0]),/node authentication|node size/);f.archive.objects.set(firstPath,firstBody);
  [fields[3].left,fields[3].right]=[fields[3].right,fields[3].left];
  const sign=async(secret,body)=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',await crypto.subtle.importKey('raw',Buffer.from(secret,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),enc.encode(JSON.stringify(body))));
  const malformedRoot=await sign(f.config.indexKey,fields);f.archive.objects.set(path(malformedRoot),JSON.stringify(fields));
  const event=JSON.parse(state.lastBody);event[6].indexRoot=malformedRoot;event[7][6]=malformedRoot;event[8]=await sign(f.config.historyKey,event.slice(0,8));
  const malformedState={...state,indexRoot:malformedRoot,head:event[8],lastBody:JSON.stringify(event)};
  const eventPath=`v2-control/${f.config.controlId}/${String(state.seq).padStart(16,'0')}.json`;f.archive.objects.set(eventPath,malformedState.lastBody);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(malformedState));
  await assert.rejects(f.instance.lookupScheduler(requests[0]),/branch path/);
  await assert.rejects(f.instance.compactAdmission({id:requests[2].id}),/branch path/);
  f.archive.objects.set(eventPath,state.lastBody);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(state));
  assert.deepEqual(await f.instance.lookupScheduler(requests[0]),{state:'cancelled',epoch:2});
  assert.deepEqual(await f.instance.compactAdmission({id:requests[2].id}),{compacted:true,quiescenceVerified:false});
 } finally {f.storage.db.close();}
});

test('compaction refuses active admissions, unresolved legacy owners and missing or reused index keys',async()=>{
  const f=controlFixture();await f.instance.bootstrap();
  await assert.rejects(f.instance.enableAdmissionIndex(),/key unavailable/);
  f.config.indexKey=f.config.historyKey;await assert.rejects(f.instance.enableAdmissionIndex(),/distinct/);
  f.config.indexKey=Buffer.alloc(32,13).toString('base64');await simulateVerifiedActivation(f);
  const req={id:'active',kind:'scheduler-start',capability:'cap:v1:'+'3'.repeat(64)};await f.instance.beginScheduler(req);await f.instance.pause();
  await assert.rejects(f.instance.enableAdmissionIndex(),/unavailable/);await assert.rejects(f.instance.compactAdmission({id:req.id}),/unavailable/);
  f.storage.db.close();
});

test('compacted identifiers cannot be reused after an independently journaled resume',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();await simulateVerifiedActivation(f);
 const admissions=[];for(let i=0;i<18;i++){const request={id:`id-${String(i).padStart(2,'0')}`,kind:'scheduler-start',capability:'cap:v1:'+i.toString(16).padStart(64,'0')};const a=await f.instance.beginScheduler(request);await f.instance.finishScheduler(a);admissions.push(a);}
 await f.instance.pause();await f.instance.enableAdmissionIndex();for(const a of admissions)await f.instance.compactAdmission({id:a.id});
 for(const a of admissions){assert.deepEqual(await f.instance.lookupScheduler(a),{state:'completed',epoch:2});assert.deepEqual(await f.instance.reconcileScheduler(a),{state:'completed',epoch:2});}
 const before=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
 const fields=['cygnus.v2-operations.control-event.v3',f.config.controlId,f.config.targetNamespace,before.seq+1,before.head,'test-activation',{},[before.epoch+1,false,0,before.totalAdmissions,null,before.admissionSet,before.indexRoot,before.indexKeyId]];
 const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));
 f.archive.objects.set(`v2-control/control-one/${String(before.seq+1).padStart(16,'0')}.json`,JSON.stringify([...fields,digest]));
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:before.seq+1,epoch:before.epoch+1,maintenance:false,head:digest,lastBody:JSON.stringify([...fields,digest])}));
 for(const a of admissions)await assert.rejects(f.instance.beginScheduler({...a,expectedEpoch:before.epoch+1}),/admission unavailable/);
 const fresh={id:'new-one',kind:'scheduler-start',capability:'cap:v1:'+'f'.repeat(64),expectedEpoch:before.epoch+1};const opened=await f.instance.beginScheduler(fresh);await f.instance.finishScheduler(opened);
 f.storage.db.close();
});

test('admission index key is pinned even before the first compaction',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();await f.instance.enableAdmissionIndex();f.config.indexKey=Buffer.alloc(32,14).toString('base64');await assert.rejects(f.instance.status(),/key changed/);f.storage.db.close();
});

test('compaction reconciles exact retained writes but refuses a missing trie node',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();await simulateVerifiedActivation(f);const req={id:'lost-ack',kind:'scheduler-start',capability:'cap:v1:'+'9'.repeat(64)};
 const admission=await f.instance.beginScheduler(req);await f.instance.finishScheduler(admission);await f.instance.pause();await f.instance.enableAdmissionIndex();
 const originalPut=f.archive.put,originalGet=f.archive.get;let lost=false,hide=false;
 f.archive.put=async (key,body,options)=>{const result=await originalPut(key,body,options);if(!lost&&key.startsWith('v2-admission-index/')){lost=true;throw Error('lost node acknowledgement');}if(key.startsWith('v2-control/')&&key.endsWith('0000000000000006.json')){hide=true;throw Error('lost event acknowledgement');}return result;};
 f.archive.get=async key=>{if(hide&&key.endsWith('0000000000000006.json')){hide=false;return null;}return originalGet(key);};
 await assert.rejects(f.instance.compactAdmission({id:req.id}),/journal write unavailable/);
 f.archive.put=originalPut;f.archive.get=originalGet;await f.instance.compactAdmission({id:req.id});
 assert.deepEqual(await f.instance.lookupScheduler(req),{state:'completed',epoch:2});
 const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),rootKey=`v2-admission-index/control-one/${state.indexRoot.slice('hmac-sha256:v2:'.length)}.json`,saved=f.archive.objects.get(rootKey);
 f.archive.objects.delete(rootKey);await assert.rejects(f.instance.lookupScheduler(req),/node missing/);await assert.rejects(f.instance.fencedAbsentScheduler({...req,expectedEpoch:2}),/node missing/);f.archive.objects.set(rootKey,saved);
 assert.deepEqual(await f.instance.lookupScheduler(req),{state:'completed',epoch:2});f.storage.db.close();
});

test('compacted terminal retries recheck the independent journal after archive reads',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();await simulateVerifiedActivation(f);const req={id:'terminal-finish',kind:'scheduler-start',capability:'cap:v1:'+'6'.repeat(64)},a=await f.instance.beginScheduler(req);await f.instance.finishScheduler(a);
 const cancelled={id:'terminal-cancel',kind:'scheduler-start',capability:'cap:v1:'+'7'.repeat(64)};await f.instance.cancelScheduler(cancelled);await f.instance.pause();await f.instance.enableAdmissionIndex();await f.instance.compactAdmission({id:req.id});await f.instance.compactAdmission({id:cancelled.id});
 const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),nextKey=`v2-control/control-one/${String(state.seq+1).padStart(16,'0')}.json`,read=f.archive.get;
 for(const operation of [()=>f.instance.finishScheduler(a),()=>f.instance.cancelScheduler(cancelled)]){
  let inserted=false;f.archive.get=async key=>{const result=await read(key);if(!inserted&&key.startsWith('v2-admission-index/')){inserted=true;f.archive.objects.set(nextKey,'late event');}return result;};
  await assert.rejects(operation(),/rollback|missing event/);f.archive.objects.delete(nextKey);
 }
 f.archive.get=read;await f.instance.finishScheduler(a);assert.deepEqual(await f.instance.cancelScheduler(cancelled),{state:'cancelled',epoch:2});f.storage.db.close();
});

test('compaction rejects an intervening admission without persisting a pending event',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();await simulateVerifiedActivation(f);const req={id:'race-terminal',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)},a=await f.instance.beginScheduler(req);await f.instance.finishScheduler(a);await f.instance.pause();await f.instance.enableAdmissionIndex();
 const put=f.archive.put;let triggered=false;
 f.archive.put=async (key,body,opts)=>{const result=await put(key,body,opts);if(!triggered&&key.startsWith('v2-admission-index/')){triggered=true;await f.instance.cancelScheduler({id:'intervening',kind:'scheduler-start',capability:'cap:v1:'+'b'.repeat(64)});}return result;};
 await assert.rejects(f.instance.compactAdmission({id:req.id}),/state changed|admission set changed/);assert.equal(triggered,true);
 const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(state.pending,null);
 f.archive.put=put;await f.instance.compactAdmission({id:req.id});assert.deepEqual(await f.instance.lookupScheduler(req),{state:'completed',epoch:2});f.storage.db.close();
});

test('index upgrade uses a distinct journal format and reconciles lost acknowledgement',async()=>{
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);await f.instance.bootstrap();
 const put=f.archive.put,get=f.archive.get;let hide=false;
 f.archive.put=async (key,body,opts)=>{const result=await put(key,body,opts);if(key.endsWith('0000000000000001.json')){hide=true;throw Error('ack lost');}return result;};
 f.archive.get=async key=>{if(hide&&key.endsWith('0000000000000001.json')){hide=false;return null;}return get(key);};
 await assert.rejects(f.instance.enableAdmissionIndex(),/journal write unavailable/);f.archive.put=put;f.archive.get=get;await f.instance.enableAdmissionIndex();
 const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(JSON.parse(state.lastBody)[0],'cygnus.v2-operations.control-event.v3');assert.equal(state.indexRoot,null);await f.instance.status();f.storage.db.close();
});

test('local admission proofs recheck for a late independent successor',async()=>{
 for(const mode of ['begin','cancel','assert','reconcile']){
  const f=controlFixture();await f.instance.bootstrap();await simulateVerifiedActivation(f);
  const req={id:'local-'+mode,kind:mode==='reconcile'?'scheduler-v2-history-drain':'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)};
  let a;if(mode==='cancel')await f.instance.cancelScheduler(req);else a=await f.instance.beginScheduler(req);
  if(mode==='reconcile')await f.instance.pause();
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),nextKey='v2-control/control-one/'+String(state.seq+1).padStart(16,'0')+'.json',head=f.archive.head;let injected=false;
  f.archive.head=async key=>{const result=await head(key);if(!injected&&key===nextKey){injected=true;f.archive.objects.set(key,'late event');}return result;};
  const call=mode==='begin'?()=>f.instance.beginScheduler({...req,expectedEpoch:a.epoch}):mode==='cancel'?()=>f.instance.cancelScheduler(req):mode==='assert'?()=>f.instance.assertScheduler(a):()=>f.instance.assertSchedulerReconcile(a);
  await assert.rejects(call(),/rollback|missing event/);assert.equal(injected,true);f.archive.objects.delete(nextKey);f.archive.head=head;await call();f.storage.db.close();
 }
});


test('the previous control implementation rejects the upgraded journal and restored old state',async()=>{
 const source=await readFile(new URL('./fixtures/v2-operations-control-before-admission-index.ts',import.meta.url),'utf8');
 const js=ts.transpileModule(source,options).outputText;
 const {V2OperationsControl:Previous}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
 const f=controlFixture();f.config.indexKey=Buffer.alloc(32,13).toString('base64');f.instance=new V2OperationsControl(f.storage,f.archive,f.history,f.config);
 await f.instance.bootstrap();const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 await f.instance.enableAdmissionIndex();const upgraded=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 const old=new Previous(f.storage,f.archive,f.history,f.config);
 await assert.rejects(old.status(),/current event differs/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);
 await assert.rejects(old.status(),/rollback|missing event/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',upgraded);
 await f.instance.status();f.storage.db.close();
});

test('scheduler index claim is single-use and fenced across control rollback and old binaries',async()=>{
 const f=controlFixture();await f.instance.bootstrap();
 const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
 await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
 const pre=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 const input={...lease,indexClaimId:'operation-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
 assert.deepEqual(await f.instance.claimSchedulerIndex(input),{claimed:true,activationAuthorized:false});
 const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 assert.equal(JSON.parse(after).lease.indexClaim.id,input.indexClaimId);
 await assert.rejects(f.instance.claimSchedulerIndex(input),/already consumed/);
 await assert.rejects(f.instance.claimSchedulerIndex({...input,indexClaimId:'operation-two'}),/claim differs/);
 await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:f.current.revision,expectedDigest:f.current.digest}),/lease unavailable/);
 const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-index-claim.ts',import.meta.url),'utf8');
 const {V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(ts.transpileModule(oldSource,options).outputText).toString('base64'));
 const previous=new Old(f.storage,f.archive,f.history,f.config);
 await assert.rejects(previous.status(),/current event differs/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',pre);
 await assert.rejects(previous.status(),/rollback|missing event/);
 await assert.rejects(f.instance.claimSchedulerIndex(input),/rollback|missing event/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);await f.instance.assertMigrationEvidence(lease);f.storage.db.close();
});

test('scheduler index claim lost acknowledgement remains consumed and cannot be retried',async()=>{
 const f=controlFixture();await f.instance.bootstrap();
 const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
 await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
 const put=f.archive.put;f.archive.put=async (key,body,options)=>{const result=await put(key,body,options);if(key.startsWith('v2-control-index-claims/'))throw Error('lost acknowledgement');return result;};
 const input={...lease,indexClaimId:'operation-lost',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
 await assert.rejects(f.instance.claimSchedulerIndex(input),/response unavailable/);f.archive.put=put;
 await assert.rejects(f.instance.claimSchedulerIndex(input),/already consumed/);
 const status=await f.instance.status();assert.equal(status.migrationActive,true);assert.equal(status.indexClaimPending,true);assert.equal(status.quiescenceVerified,false);
 await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:f.current.revision,expectedDigest:f.current.digest}),/lease unavailable/);f.storage.db.close();
});

test('concurrent Scheduler index claims grant at most once',async()=>{
 for(const different of [false,true]){
  const f=controlFixture();await f.instance.bootstrap();const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
  await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
  const input={...lease,indexClaimId:'operation-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
  const calls=await Promise.allSettled([f.instance.claimSchedulerIndex(input),f.instance.claimSchedulerIndex(different?{...input,indexClaimId:'operation-two'}:input)]);
  assert.equal(calls.filter(x=>x.status==='fulfilled').length,1);assert.equal(calls.filter(x=>x.status==='rejected').length,1);f.storage.db.close();
 }
});

test('lost Scheduler index journal acknowledgement cannot create a second claim',async()=>{
 const f=controlFixture();await f.instance.bootstrap();const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};
 await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
 const before=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),target=`v2-control/${f.config.controlId}/${String(before.seq+1).padStart(16,'0')}.json`,get=f.archive.get;let lost=true;
 f.archive.get=async k=>{if(k===target&&lost){lost=false;return null;}return get(k);};
 const input={...lease,indexClaimId:'operation-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
 await assert.rejects(f.instance.claimSchedulerIndex(input),/journal write unavailable/);f.archive.get=get;
 const pending=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(pending.pending.kind,'scheduler-index-claim');
 await assert.rejects(f.instance.claimSchedulerIndex(input),/pending control event/);
 await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:f.current.revision,expectedDigest:f.current.digest}),/pending control event|lease unavailable/);f.storage.db.close();
});

test('Scheduler index claims require an actually bound evidence digest',async()=>{
 const f=controlFixture();await f.instance.bootstrap();const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64)};
 await f.instance.acquireMigration(lease);
 const input={...lease,indexClaimId:'operation-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};
 await assert.rejects(f.instance.claimSchedulerIndex(input),/migration evidence unavailable/);
 await assert.rejects(f.instance.claimSchedulerIndex({...input,evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)}),/migration evidence unavailable/);
 assert.equal([...f.archive.objects.keys()].some(k=>k.startsWith('v2-control-index-claims/')),false);f.storage.db.close();
});

test('authenticated index completion retains its predecessor and gates the next claim',async()=>{
 const f=controlFixture();await f.instance.bootstrap();const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
 const first={...lease,indexClaimId:'index-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};await f.instance.claimSchedulerIndex(first);
 const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,done={...first,indexPostDigest:'hmac-sha256:v2:'+'e'.repeat(64)};
 assert.deepEqual(await f.instance.completeSchedulerIndex(done),{completed:true,activationAuthorized:false});assert.deepEqual(await f.instance.completeSchedulerIndex(done),{completed:true,activationAuthorized:false});
 const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 await assert.rejects(f.instance.completeSchedulerIndex({...done,indexPostDigest:'hmac-sha256:v2:'+'f'.repeat(64)}),/poststate differs/);
 await assert.rejects(f.instance.claimSchedulerIndex({...first,indexClaimId:'index-two'}),/predecessor differs/);
 await assert.rejects(f.instance.claimSchedulerIndex({...first,priorIndexClaimId:first.indexClaimId,priorIndexPostDigest:done.indexPostDigest}),/predecessor differs/);
 const next={...lease,indexClaimId:'index-two',indexGuardTag:'hmac-sha256:v2:'+'f'.repeat(64),priorIndexClaimId:first.indexClaimId,priorIndexPostDigest:done.indexPostDigest};
 const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-index-completion.ts',import.meta.url),'utf8'),{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(ts.transpileModule(oldSource,options).outputText).toString('base64'));
 const old=new Old(f.storage,f.archive,f.history,f.config);await assert.rejects(old.status(),/current event differs/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.completeSchedulerIndex(done),/rollback|missing event/);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);assert.deepEqual(await f.instance.claimSchedulerIndex(next),{claimed:true,activationAuthorized:false});
 await assert.rejects(f.instance.claimSchedulerIndex(next),/already consumed|predecessor unavailable/);await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:f.current.revision,expectedDigest:f.current.digest}),/lease unavailable/);f.storage.db.close();
});

test('lost index completion journal acknowledgement reconciles only the exact proof',async()=>{
 const f=controlFixture();await f.instance.bootstrap();const lease={id:'migration',epoch:1,capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'b'.repeat(64),evidenceDigest:'hmac-sha256:v2:'+'c'.repeat(64)};await f.instance.acquireMigration(lease);await f.instance.bindMigrationEvidence(lease);
 const input={...lease,indexClaimId:'index-one',indexGuardTag:'hmac-sha256:v2:'+'d'.repeat(64)};await f.instance.claimSchedulerIndex(input);
 const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),path=`v2-control/${f.config.controlId}/${String(state.seq+1).padStart(16,'0')}.json`,get=f.archive.get;let lose=true;
 f.archive.get=async k=>{if(k===path&&lose){lose=false;return null;}return get(k);};const done={...input,indexPostDigest:'hmac-sha256:v2:'+'e'.repeat(64)};
 await assert.rejects(f.instance.completeSchedulerIndex(done),/journal write unavailable/);f.archive.get=get;
 await assert.rejects(f.instance.completeSchedulerIndex({...done,indexPostDigest:'hmac-sha256:v2:'+'f'.repeat(64)}),/pending differs/);
 assert.deepEqual(await f.instance.completeSchedulerIndex(done),{completed:true,activationAuthorized:false});f.storage.db.close();
});


test('a restored control observation cannot release a held migration lease while an older journal write is in flight', async () => {
  const f = controlFixture();
  let release, binding;
  try {
    await f.instance.bootstrap();
    const request = { id: 'migration-race', capability: 'cap:v1:' + 'a'.repeat(64), contextDigest: 'hmac-sha256:v2:' + 'b'.repeat(64) };
    const lease = await f.instance.acquireMigration(request);
    const before = f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
    const put = f.archive.put;
    let entered;
    const started = new Promise(resolve => { entered = resolve; });
    const delayed = new Promise(resolve => { release = resolve; });
    f.archive.put = async (key, ...args) => {
      if (key.endsWith('0000000000000002.json')) { entered(); await delayed; }
      return put(key, ...args);
    };
    binding = f.instance.bindMigrationEvidence({ ...request, epoch: lease.epoch, evidenceDigest: 'hmac-sha256:v2:' + 'c'.repeat(64) });
    await started;
    // Simulate a control-DO snapshot restore. This is not a real Cloudflare PITR test.
    f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', before);
    const observed = await f.instance.status();
    assert.equal(observed.outstanding, 0);
    assert.equal(observed.migrationActive, true);
    assert.equal(observed.quiescenceVerified, false);
    await assert.rejects(f.instance.acquireRestore({ id: 'restore-race', expectedRevision: f.current.revision, expectedDigest: f.current.digest }), /restore lease unavailable/);
    release();
    await assert.rejects(binding);
    await assert.rejects(f.instance.status(), /rollback/);
  } finally { release?.(); if (binding) await binding.catch(() => {}); f.storage.db.close(); }
});

const retiredLease={id:'retire-one',epoch:7,capability:'cap:v1:'+'e'.repeat(64),contextDigest:'hmac-sha256:v2:'+'d'.repeat(64)};
async function oldAuthorityClass(){
 const source=await readFile(new URL('./fixtures/v2-history-authority-before-retirement.ts',import.meta.url),'utf8');
 assert.equal(hex(await crypto.subtle.digest('SHA-256',enc.encode(source))),'f07bddee26e5bc5d3e933682a4f80c0db81de2e6801e77168d49e13298f71a40');
 const code=ts.transpileModule(source,options).outputText.replace("'./scheduler-history-receipt'",`'${receiptUrl}'`).replaceAll("'./scheduler-history-v2'",`'${codecUrl}'`);
 return (await import(`data:text/javascript;base64,${Buffer.from(code).toString('base64')}`)).V2HistoryAuthority;
}
function signal(){let resolve;const promise=new Promise(r=>resolve=r);return {promise,resolve};}

test('terminal marker wins against a previously dispatched append after local restore',async()=>{
 const f=await authorityFixture();await f.instance.bootstrap(f.proofs);const head=await f.instance.current();
 const before=f.storage.db.prepare('SELECT state FROM v2_history_authority WHERE id=1').get().state;
 const dispatched=signal(),resume=signal(),put=f.archive.put;
 f.archive.put=async(key,body,opts)=>{assert.equal(opts.onlyIf.get('If-None-Match'),'*');if(body.includes('authority-event.v1')&&!body.includes('retired-seal')){dispatched.resolve();await resume.promise;}return put(key,body,opts);};
 const write=f.instance.recordSchedulerDelta({revision:13,delta:delta(13),admission:testAdmission});await dispatched.promise;
 f.storage.db.prepare('UPDATE v2_history_authority SET state=? WHERE id=1').run(before);
 const result=await f.instance.sealRetiredHead(retiredLease,head);
 assert.deepEqual(await f.instance.observeRetiredHead(retiredLease),result);
 assert.equal(result.revision,12);assert.equal(result.scope,'scheduler-history-next-slot');assert.equal(result.slotKey,`v2-history-authority/${base.targetNamespace}/${base.migrationId}/0000000000000001.json`);assert.equal(result.leaseCurrent,false);assert.equal(result.quiescenceVerified,false);assert.equal(result.restoreAuthorized,false);assert.equal(result.activationAuthorized,false);
 await assert.rejects(f.instance.observeRetiredHead({...retiredLease,id:'other'}),/differs/);
 resume.resolve();await assert.rejects(write,/archive write/);
 const Old=await oldAuthorityClass(),old=new Old(f.storage,f.archive,f.config,f.control);
 await assert.rejects(old.current(),/rollback/);await assert.rejects(old.recordSchedulerDelta({revision:13,delta:delta(13),admission:testAdmission}),/rollback/);
 f.storage.db.close();
});

test('append winning the slot prevents the prior-head seal',async()=>{
 const f=await authorityFixture();await f.instance.bootstrap(f.proofs);const head=await f.instance.current();
 const dispatched=signal(),resume=signal(),put=f.archive.put;
 f.archive.put=async(key,body,opts)=>{assert.equal(opts.onlyIf.get('If-None-Match'),'*');if(body.includes('retired-seal')){dispatched.resolve();await resume.promise;}return put(key,body,opts);};
 const seal=f.instance.sealRetiredHead(retiredLease,head);await dispatched.promise;
 await f.instance.recordSchedulerDelta({revision:13,delta:delta(13),admission:testAdmission});resume.resolve();await assert.rejects(seal,/archive write/);
 assert.equal((await f.instance.current()).revision,13);
 await assert.rejects(f.instance.sealRetiredHead(retiredLease,head),/head changed/);f.storage.db.close();
});

test('unknown successor and lost acknowledgement allow only exact marker observation',async()=>{
 const f=await authorityFixture();await f.instance.bootstrap(f.proofs);const head=await f.instance.current();
 const next=`v2-history-authority/${base.targetNamespace}/${base.migrationId}/0000000000000001.json`;
 f.archive.objects.set(next,'unknown');await assert.rejects(f.instance.observeRetiredHead(retiredLease),/differs/);
 const Old=await oldAuthorityClass(),old=new Old(f.storage,f.archive,f.config,f.control);await assert.rejects(old.current(),/rollback/);f.archive.objects.delete(next);
 const put=f.archive.put;f.archive.put=async(...args)=>{await put(...args);throw Error('lost acknowledgement');};
 const result=await f.instance.sealRetiredHead(retiredLease,head);assert.deepEqual(await f.instance.observeRetiredHead(retiredLease),result);
 await assert.rejects(f.instance.observeRetiredHead({...retiredLease,capability:'cap:v1:'+'f'.repeat(64)}),/differs/);f.storage.db.close();
});

test('an exact cancellation tombstone and a delayed Scheduler begin compete at the same retained slot', async () => {
  for(const winner of ['cancel','begin']) {
    const f=controlFixture();let release,begin;
    try {
      await f.instance.bootstrap();await simulateVerifiedActivation(f);
      const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
      const request={id:'late-begin',kind:'scheduler-configure',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2};
      const put=f.archive.put;let entered;const started=new Promise(resolve=>entered=resolve),held=new Promise(resolve=>release=resolve);
      f.archive.put=async(key,body,options)=>{if(key.endsWith('0000000000000002.json')&&JSON.parse(body)[5]==='begin'){assert.equal(options.onlyIf.get('If-None-Match'),'*');entered();await held;}return put(key,body,options);};
      begin=f.instance.beginScheduler(request);await started;
      // Simulate Operations restoring to its prior committed local snapshot;
      // no real PITR behavior is asserted by this fixture.
      f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);
      const identity={id:request.id,kind:request.kind,capability:request.capability};
      if(winner==='cancel') {
        const cancelled=await f.instance.cancelScheduler(identity);assert.equal(cancelled.state,'cancelled');
        release();await assert.rejects(begin);assert.equal((await f.instance.lookupScheduler(identity)).state,'cancelled');
      } else {
        release();await assert.rejects(begin);await assert.rejects(f.instance.cancelScheduler(identity),/rollback|missing event|unavailable/);
        assert.equal(JSON.parse(f.archive.objects.get('v2-control/control-one/0000000000000002.json'))[5],'begin');
      }
    } finally {release?.();if(begin)await begin.catch(()=>{});f.storage.db.close();}
  }
});

async function simulateV9Activation(f) {
  const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
  const fields=['cygnus.v2-operations.control-event.v9-running-finish',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1]];
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);
  f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head:digest,lastBody:body}));
}

test('v9 running finish upgrade fences legacy control and restored predecessor', async()=>{
  const f=controlFixture();try{
    await f.instance.bootstrap();const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
    await assert.rejects(f.instance.runningSchedulerEpoch(),/protocol unavailable/);
    await assert.rejects(f.instance.beginSchedulerRunning({id:'pre-upgrade',kind:'scheduler-configure',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:1}));
    assert.deepEqual(await f.instance.enableSchedulerRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
    const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
    const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-running-finish.ts',import.meta.url),'utf8'),js=ts.transpileModule(oldSource,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
    const old=new Old(f.storage,f.archive,f.history,f.config);await assert.rejects(old.status(),/current event differs/);
    f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);await assert.rejects(f.instance.runningSchedulerEpoch());
    f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);assert.deepEqual(await f.instance.enableSchedulerRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  }finally{f.storage.db.close();}
});

test('v9 running finish and pause race for one immutable event slot',async()=>{
 for(const winner of ['pause','finish']){
  const f=controlFixture();let release,pending;
  try{
   await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();await simulateV9Activation(f);
   const request={id:'held',kind:'scheduler-configure',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2},held=await f.instance.beginSchedulerRunning(request);
   assert.throws(()=>f.instance.finishScheduler(held),/legacy scheduler finish unavailable/);
   const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,seq=JSON.parse(before).seq+1,slot=String(seq).padStart(16,'0')+'.json';
   const put=f.archive.put;let entered;const started=new Promise(r=>entered=r),wait=new Promise(r=>release=r);
   f.archive.put=async(key,body,opts)=>{const action=JSON.parse(body)[5];if(key.endsWith(slot)&&action===(winner==='pause'?'finish':'pause')){assert.equal(opts.onlyIf.get('If-None-Match'),'*');entered();await wait;}return put(key,body,opts);};
   pending=winner==='pause'?f.instance.finishSchedulerRunning(held):f.instance.pause();await started;
   // Simulate local control rollback while the competing write is in flight.
   f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);
   if(winner==='pause'){
    const paused=await f.instance.pause();assert.equal(paused.outstanding,1);release();await assert.rejects(pending);
    const state=await f.instance.status();assert.equal(state.maintenance,true);assert.equal(state.outstanding,1);await assert.rejects(f.instance.finishSchedulerRunning(held),/fenced/);
   } else {
    await f.instance.finishSchedulerRunning(held);release();await assert.rejects(pending);const state=await f.instance.status();assert.equal(state.maintenance,false);assert.equal(state.outstanding,0);
   }
  }finally{release?.();if(pending)await pending.catch(()=>{});f.storage.db.close();}
 }
});

test('v9 setup does not certify a previously released legacy effect as drained',async()=>{
 const f=controlFixture();let release;try{
  await f.instance.bootstrap();await simulateVerifiedActivation(f);
  const held=await f.instance.beginScheduler({id:'legacy-in-flight',kind:'scheduler-configure',capability:'cap:v1:'+'b'.repeat(64),expectedEpoch:2});
  const delayed=new Promise(resolve=>{release=()=>resolve('late effect');});await f.instance.finishScheduler(held);await f.instance.pause();
  const upgraded=await f.instance.enableSchedulerRunningFinish();assert.equal(upgraded.quiescenceVerified,false);assert.equal(upgraded.activationAuthorized,false);assert.equal((await f.instance.status()).quiescenceVerified,false);
  await assert.rejects(f.instance.acquireRestore({id:'restore-one',expectedRevision:1,expectedDigest:'hmac-sha256:v2:'+'a'.repeat(64)}),/restore lease unavailable/);
  await assert.rejects(f.instance.acquireMigration({id:'migration-one',capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'a'.repeat(64)}),/migration lease unavailable/);
  release();assert.equal(await delayed,'late effect');
 }finally{release?.();f.storage.db.close();}
});

test('v10 stop marker rejects exact previous control binary and rollback',async()=>{
 const f=controlFixture();try{
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  f.config.schedulerStopPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');f.config.schedulerStopObjectId='a'.repeat(64);
  await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();
  const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const upgrade=await f.instance.enableSchedulerStop();assert.equal(upgrade.quiescenceVerified,false);assert.equal(upgrade.activationAuthorized,false);
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-local-stop.ts',import.meta.url),'utf8'),js=ts.transpileModule(oldSource,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
  const old=new Old(f.storage,f.archive,f.history,f.config);await assert.rejects(old.status(),/current event differs/);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);assert.equal((await f.instance.enableSchedulerStop()).enabled,true);
  await assert.rejects(f.instance.acquireRestore({id:'restore-one',expectedRevision:1,expectedDigest:'hmac-sha256:v2:'+'a'.repeat(64)}),/restore lease unavailable/);
 }finally{f.storage.db.close();}
});

test('v10 stop upgrade recovers an exact retained event after lost acknowledgement',async()=>{
 const f=controlFixture();try{
  const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.config.schedulerStopPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');f.config.schedulerStopObjectId='a'.repeat(64);
  await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();const put=f.archive.put,get=f.archive.get;let unreadable=false;
  f.archive.put=async(key,body,opts)=>{const value=await put(key,body,opts);if(JSON.parse(body)[5]==='scheduler-stop-enable'){unreadable=true;throw Error('lost acknowledgement');}return value;};
  f.archive.get=async key=>{if(unreadable)throw Error('journal read unavailable');return get(key);};
  await assert.rejects(f.instance.enableSchedulerStop(),/journal read unavailable/);unreadable=false;f.archive.put=put;
  const result=await f.instance.enableSchedulerStop();assert.deepEqual(result,{enabled:true,quiescenceVerified:false,activationAuthorized:false});assert.equal((await f.instance.status()).maintenance,true);
 }finally{f.storage.db.close();}
});

async function v11Fixture(generation=7) {
 const f=controlFixture(),stopPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),sealPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 Object.assign(f.config,{schedulerStopPublicKey:Buffer.from(await crypto.subtle.exportKey('spki',stopPair.publicKey)).toString('base64'),schedulerStopObjectId:'a'.repeat(64),generationSealPublicKey:Buffer.from(await crypto.subtle.exportKey('spki',sealPair.publicKey)).toString('base64'),generationAuthorityId:'authority-one',generationSourceRoot:'sha256:'+'b'.repeat(64),generation});
 await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();await f.instance.enableSchedulerStop();
 const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 await f.instance.enableGenerationSeal();const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 const s=JSON.parse(after),fields=['cygnus.v2-operations.control-event.v11-generation-seal',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol]],k=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head:digest,lastBody:body}));
 const signed=async(pair,fields)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(fields))));
 const stop={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,schedulerObjectId:f.config.schedulerStopObjectId,epoch:2};stop.signature=await signed(stopPair,['cygnus.v2-scheduler.local-stop.v1',stop.controlId,stop.targetNamespace,stop.schedulerObjectId,stop.epoch]);
 const seal={authorityId:f.config.generationAuthorityId,sourceRoot:f.config.generationSourceRoot,controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2,generation,sealSequence:5,sealHead:'hmac-sha256:v2:'+'c'.repeat(64)};seal.signature=await signed(sealPair,['cygnus.generation.seal-proof.v1',seal.authorityId,seal.sourceRoot,seal.controlId,seal.targetNamespace,seal.controlEpoch,seal.generation,seal.sealSequence,seal.sealHead]);
 return {f,before,after,stop,seal,stopPair,sealPair};
}

test('v11 pause requires both independently pinned proofs and denies v10 raw transition',async()=>{
 const {f,stop,seal}=await v11Fixture();try{
  await assert.rejects(f.instance.pause(),/stop proof required/);await assert.rejects(f.instance.pauseAfterSchedulerStop(stop),/proof unavailable/);
  for(const [field,value] of [['authorityId','other'],['sourceRoot','sha256:'+'0'.repeat(64)],['controlId','other'],['targetNamespace','sha256:'+'0'.repeat(64)],['controlEpoch',1],['generation',8],['sealSequence',6],['sealHead','hmac-sha256:v2:'+'0'.repeat(64)],['signature','ecdsa-p256-sha256:'+'0'.repeat(128)]])await assert.rejects(f.instance.pauseAfterGenerationSeal(stop,{...seal,[field]:value}),/proof unavailable/);
  await assert.rejects(f.instance.pauseAfterGenerationSeal({...stop,epoch:1},seal),/proof unavailable/);
  const result=await f.instance.pauseAfterGenerationSeal(stop,seal);assert.equal(result.maintenance,true);assert.equal(result.epoch,3);assert.equal((await f.instance.status()).quiescenceVerified,false);
  await assert.rejects(f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/restore lease unavailable/);
 }finally{f.storage.db.close();}
});

test('v11 marker rejects exact previous control binary and restored predecessor',async()=>{
 const {f,before,after}=await v11Fixture();try{
  const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-generation-seal.ts',import.meta.url),'utf8'),js=ts.transpileModule(oldSource,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);await assert.rejects(old.status(),/current event differs/);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);
 }finally{f.storage.db.close();}
});

test('v11 refuses reuse of Scheduler signing key for generation authority',async()=>{
 const f=controlFixture();try{const p=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),key=Buffer.from(await crypto.subtle.exportKey('spki',p.publicKey)).toString('base64');Object.assign(f.config,{schedulerStopPublicKey:key,schedulerStopObjectId:'a'.repeat(64),generationSealPublicKey:key,generationAuthorityId:'authority-one',generationSourceRoot:'sha256:'+'b'.repeat(64),generation:7});await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();await f.instance.enableSchedulerStop();await assert.rejects(f.instance.enableGenerationSeal(),/generation signing key invalid/);}finally{f.storage.db.close();}
});

test('v11 pause composes with real generation claim and seal journal race',async()=>{
 const source=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{GenerationAuthority}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
 for(const winner of ['seal','claim']){
  const {f,stop,sealPair}=await v11Fixture(1),archive=fixtureArchive(),stagePair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),key=Buffer.alloc(32,72).toString('base64'),secret=Buffer.from(await crypto.subtle.exportKey('pkcs8',sealPair.privateKey)).toString('base64'),pub=Buffer.from(await crypto.subtle.exportKey('spki',stagePair.publicKey)).toString('base64');let release,pending;
  try{
   // Synthetic verifier: this does not establish source currentness or real isolation.
   const verify={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true};}},authority=new GenerationAuthority(archive,verify,f.config.generationAuthorityId,f.config.generationSourceRoot,key,secret),target={generation:1,bridgeObjectId:'d'.repeat(64),vaultObjectId:'e'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:pub,controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2};
   await authority.activate({target,evidence:'hmac-sha256:v2:'+'f'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});
   const proof={authorityId:f.config.generationAuthorityId,generation:1,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,operationId:'operation-one',path:'access/key',version:1,commitment:'hmac-sha256:v2:'+'d'.repeat(64),admission:{id:'admission-one',kind:'vault-v2-mutation',epoch:2}},fields=['cygnus.generation.stage-proof.v1',proof.authorityId,proof.generation,proof.bridgeObjectId,proof.vaultObjectId,proof.vaultId,proof.operationId,proof.path,proof.version,proof.commitment,proof.admission.id,proof.admission.kind,proof.admission.epoch];proof.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},stagePair.privateKey,enc.encode(JSON.stringify(fields))));
   const put=archive.put;let entered;const started=new Promise(r=>entered=r),blocked=new Promise(r=>release=r);archive.put=async(k,b,o)=>{const action=JSON.parse(b)[5];if(action.kind===(winner==='seal'?'claim':'seal')){entered();await blocked;}return put(k,b,o);};
   const request={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2};pending=winner==='seal'?authority.claim(proof):authority.seal(request);await started;
   let seal;if(winner==='seal'){seal=await authority.seal(request);await f.instance.pauseAfterGenerationSeal(stop,seal);release();await assert.rejects(pending,/unavailable/);}
   else {const grant=await authority.claim(proof);assert.equal(grant.dispatchAuthorized,true);let deliver;const providerGate=new Promise(r=>deliver=r),effects=[];const dispatched=(async()=>{await providerGate;effects.push('old-vault-write');})();release();await assert.rejects(pending,/unavailable/);archive.put=put;seal=await authority.seal(request);await f.instance.pauseAfterGenerationSeal(stop,seal);assert.deepEqual(effects,[]);deliver();await dispatched;assert.deepEqual(effects,['old-vault-write']);}
   archive.put=put;await assert.rejects(authority.claim(proof),/unavailable/);assert.equal((await f.instance.status()).maintenance,true);assert.equal((await authority.status()).quiescenceVerified,false);
  }finally{release?.();if(pending)await pending.catch(()=>{});f.storage.db.close();}
 }
});

async function loadGenerationClosure(){
 const gen=ts.transpileModule(await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),options).outputText,url='data:text/javascript;base64,'+Buffer.from(gen).toString('base64'),source=await readFile(new URL('../services/v2-generation-verified-target/src/closure.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText.replace("'../../v2-generation-authority/src/journal'",JSON.stringify(url));return import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
}
async function actualV11Closure(){
 const {f,stop,sealPair}=await v11Fixture(1),ga=fixtureArchive(),genSource=ts.transpileModule(await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),options).outputText,{GenerationAuthority}=await import('data:text/javascript;base64,'+Buffer.from(genSource).toString('base64')),stage=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),genKey=Buffer.alloc(32,72).toString('base64'),sealKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',sealPair.privateKey)).toString('base64'),fake={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}},authority=new GenerationAuthority(ga,fake,f.config.generationAuthorityId,f.config.generationSourceRoot,genKey,sealKey),priorTarget={generation:1,bridgeObjectId:'d'.repeat(64),vaultObjectId:'e'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:Buffer.from(await crypto.subtle.exportKey('spki',stage.publicKey)).toString('base64'),controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2},evidence='hmac-sha256:v2:'+'c'.repeat(64);
 // Synthetic genesis is necessary because no real source-currentness verifier exists.
 await authority.activate({target:priorTarget,evidence,pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});const seal=await authority.seal({controlId:priorTarget.controlId,targetNamespace:priorTarget.targetNamespace,controlEpoch:2});await f.instance.pauseAfterGenerationSeal(stop,seal);
 const {RetainedPauseClosure}=await loadGenerationClosure(),s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),config={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,pauseSequence:s.seq,pauseHead:s.head,controlKey:historyKey,fenceKey:Buffer.alloc(32,81).toString('base64'),generationKey:genKey,authorityId:seal.authorityId,sourceRoot:seal.sourceRoot};
 const nextKey=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),nextPublic=Buffer.from(await crypto.subtle.exportKey('spki',nextKey.publicKey)).toString('base64'),candidate={authorityId:seal.authorityId,sourceRoot:seal.sourceRoot,priorHead:seal.sealHead,priorSequence:seal.sealSequence,priorTarget,target:{...priorTarget,generation:2,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'3'.repeat(64),stagePublicKey:nextPublic},evidence,pauseEvidence:s.head,quarantinedOperationIds:['unresolved'],quarantinedPaths:['sensitive/path']};
 return {f,s,ga,candidate,closure:new RetainedPauseClosure(f.archive,ga,config)};
}
test('v11 closure binds actual retained pause and remains non-authorizing',async()=>{
 const {f,s,ga,candidate,closure}=await actualV11Closure();try{
  for(const changed of [{pauseEvidence:'hmac-sha256:v2:'+'0'.repeat(64)},{priorHead:'hmac-sha256:v2:'+'0'.repeat(64)},{priorSequence:candidate.priorSequence+1},{priorTarget:{...candidate.priorTarget,controlEpoch:1}},{priorTarget:{...candidate.priorTarget,vaultId:'z'.repeat(26)}}])await assert.rejects(closure.close({...candidate,...changed}),/unavailable/);
  assert.deepEqual(await closure.close(candidate),{closed:true,sourceCurrentVerified:false,quiescenceVerified:false,activationAuthorized:false});assert.equal((await closure.observe(candidate)).retained,true);
  await assert.rejects(closure.assertTarget(candidate),/unavailable/);await assert.rejects(closure.observe({...candidate,quarantinedPaths:['other']}),/unavailable/);
  const generationSeal=`v2-generation/${candidate.sourceRoot}/${candidate.authorityId}/${String(candidate.priorSequence).padStart(8,'0')}.json`,saved=ga.objects.get(generationSeal);ga.objects.delete(generationSeal);await assert.rejects(closure.observe(candidate),/unavailable/);ga.objects.set(generationSeal,saved);
  const marker=f.archive.objects.get(`v2-control/${f.config.controlId}/${String(s.seq+1).padStart(16,'0')}.json`);assert.ok(!marker.includes('sensitive/path'));assert.ok(!marker.includes('unresolved'));
  await assert.rejects(f.instance.status(),/rollback|missing event/);
 }finally{f.storage.db.close();}
});
test('v11 closure and a delayed real control update compete for the same slot',async()=>{
 const {f,candidate,closure}=await actualV11Closure();let release,pending;try{
  f.config.indexKey=Buffer.alloc(32,73).toString('base64');const put=f.archive.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.archive.put=async(k,b,o)=>{let x;try{x=JSON.parse(b)}catch{}if(x?.[5]==='index-enable'){entered();await hold;}return put(k,b,o);};
  pending=f.instance.enableAdmissionIndex();await ready;assert.equal((await closure.close(candidate)).closed,true);release();await assert.rejects(pending,/rollback|unavailable|archive|conflict/);await assert.rejects(f.instance.status(),/rollback|missing event|pending control event/);
 }finally{release?.();await pending?.catch(()=>{});f.storage.db.close();}
});
test('real generation authority cannot activate through retained pause alone',async()=>{
 const {f,stop,sealPair}=await v11Fixture(1),a=fixtureArchive();try{
  const src=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),{GenerationAuthority}=await import('data:text/javascript;base64,'+Buffer.from(ts.transpileModule(src,options).outputText).toString('base64'));
  const stage=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),next=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),key=Buffer.alloc(32,72).toString('base64'),secret=Buffer.from(await crypto.subtle.exportKey('pkcs8',sealPair.privateKey)).toString('base64'),stagePublic=Buffer.from(await crypto.subtle.exportKey('spki',stage.publicKey)).toString('base64'),nextPublic=Buffer.from(await crypto.subtle.exportKey('spki',next.publicKey)).toString('base64');
  const synthetic={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}},authority=new GenerationAuthority(a,synthetic,f.config.generationAuthorityId,f.config.generationSourceRoot,key,secret),priorTarget={generation:1,bridgeObjectId:'d'.repeat(64),vaultObjectId:'e'.repeat(64),vaultId:'a'.repeat(26),stagePublicKey:stagePublic,controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2},evidence='hmac-sha256:v2:'+'f'.repeat(64);
  // Genesis activation is synthetic because no real currentness verifier exists.
  await authority.activate({target:priorTarget,evidence,pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});const seal=await authority.seal({controlId:priorTarget.controlId,targetNamespace:priorTarget.targetNamespace,controlEpoch:2});await f.instance.pauseAfterGenerationSeal(stop,seal);
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),target={...priorTarget,generation:2,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'3'.repeat(64),stagePublicKey:nextPublic,controlEpoch:3},input={target,evidence,pauseEvidence:state.head,quarantinedOperationIds:['unresolved'],quarantinedPaths:['sensitive/path']},candidate={authorityId:seal.authorityId,sourceRoot:seal.sourceRoot,priorHead:seal.sealHead,priorSequence:seal.sealSequence,priorTarget,...input};
  const {RetainedPauseClosure}=await loadGenerationClosure(),closure=new RetainedPauseClosure(f.archive,a,{controlId:priorTarget.controlId,targetNamespace:priorTarget.targetNamespace,pauseSequence:state.seq,pauseHead:state.head,controlKey:historyKey,fenceKey:Buffer.alloc(32,81).toString('base64'),generationKey:key,authorityId:seal.authorityId,sourceRoot:seal.sourceRoot});
  await closure.close(candidate);const constrained=new GenerationAuthority(a,closure,seal.authorityId,seal.sourceRoot,key,secret);await assert.rejects(constrained.activate(input),/unavailable/);assert.equal((await constrained.status()).sealed,true);assert.equal(a.objects.size,2);
 }finally{f.storage.db.close();}
});

test('v11 closure cannot displace an already committed control successor',async()=>{const {f,candidate,closure}=await actualV11Closure();try{f.config.indexKey=Buffer.alloc(32,73).toString('base64');await f.instance.enableAdmissionIndex();await assert.rejects(closure.close(candidate),/unavailable/);assert.equal((await f.instance.status()).maintenance,true);}finally{f.storage.db.close();}});
test('v11 closure reconciles only an exact lost marker acknowledgement',async()=>{const {f,candidate,closure}=await actualV11Closure();try{const put=f.archive.put;f.archive.put=async(k,b,o)=>{const result=await put(k,b,o);if(b.includes('cygnus.generation-source.pause-closure.v1'))throw Error('lost acknowledgement');return result;};assert.equal((await closure.close(candidate)).closed,true);f.archive.put=put;assert.equal((await closure.close(candidate)).closed,true);await assert.rejects(closure.close({...candidate,evidence:'hmac-sha256:v2:'+'0'.repeat(64)}),/unavailable/);}finally{f.storage.db.close();}});

async function v12Fixture() {
 const {f,stop,seal,stopPair,sealPair}=await v11Fixture(1),vaultPair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 await f.instance.pauseAfterGenerationSeal(stop,seal);Object.assign(f.config,{vaultStopPublicKey:Buffer.from(await crypto.subtle.exportKey('spki',vaultPair.publicKey)).toString('base64'),vaultStopObjectId:'d'.repeat(64)});
 const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;const enabled=await f.instance.enableVaultStop(),after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
 const state=JSON.parse(after),epoch=state.epoch+1,fields=['cygnus.v2-operations.control-event.v12-vault-stop',f.config.controlId,f.config.targetNamespace,state.seq+1,state.head,'test-activation',{},[epoch,false,0,state.totalAdmissions,null,state.admissionSet,1,state.schedulerStopProtocol,state.generationSealProtocol,state.vaultStopProtocol]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,head]);
 f.archive.objects.set(`v2-control/control-one/${String(state.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...state,seq:state.seq+1,epoch,maintenance:false,head,lastBody:body}));
 const sign=async(pair,x)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(x))));
 const v={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,vaultObjectId:f.config.vaultStopObjectId,epoch};v.signature=await sign(vaultPair,['cygnus.v2-vault.local-stop.v1',v.controlId,v.targetNamespace,v.vaultObjectId,epoch]);
 const sc={...stop,epoch};sc.signature=await sign(stopPair,['cygnus.v2-scheduler.local-stop.v1',sc.controlId,sc.targetNamespace,sc.schedulerObjectId,epoch]);
 const se={...seal,controlEpoch:epoch};se.signature=await sign(sealPair,['cygnus.generation.seal-proof.v1',se.authorityId,se.sourceRoot,se.controlId,se.targetNamespace,epoch,se.generation,se.sealSequence,se.sealHead]);
 return {f,before,after,enabled,v,sc,se,vaultPair,sealPair};
}
test('v12 raw pause requires exact Vault stop, Scheduler stop and generation seal',async()=>{
 const {f,enabled,v,sc,se}=await v12Fixture();try{assert.equal(enabled.activationAuthorized,false);await assert.rejects(f.instance.pause(),/stop proof required/);await assert.rejects(f.instance.pauseAfterGenerationSeal(sc,se),/proof unavailable/);
 for(const [field,value] of [['controlId','other'],['targetNamespace','sha256:'+'0'.repeat(64)],['vaultObjectId','0'.repeat(64)],['epoch',v.epoch-1],['signature','ecdsa-p256-sha256:'+'0'.repeat(128)]])await assert.rejects(f.instance.pauseAfterVaultAndGeneration({...v,[field]:value},sc,se),/proof unavailable/);
 const paused=await f.instance.pauseAfterVaultAndGeneration(v,sc,se);assert.equal(paused.maintenance,true);const saved=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.deepEqual(JSON.parse(saved.lastBody)[6].vaultStopProof,v);await assert.rejects(f.instance.acquireRestore({id:'restore-one',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/restore lease unavailable/);
 }finally{f.storage.db.close();}
});
test('v12 event and its predecessor rollback are rejected by the previous binary',async()=>{
 const {f,before,after}=await v12Fixture();try{const source=await readFile(new URL('./fixtures/v2-operations-control-before-vault-stop.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
 f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);
 }finally{f.storage.db.close();}
});

test('v12 resumes exact pending pause after a lost acknowledgement and a fresh Vault signature',async()=>{
 const {f,v,sc,se,vaultPair}=await v12Fixture();try{
  const put=f.archive.put,get=f.archive.get;let unreadable=false;f.archive.put=async(key,body,opts)=>{const result=await put(key,body,opts);if(JSON.parse(body)[5]==='pause'){unreadable=true;throw Error('lost acknowledgement');}return result;};f.archive.get=async key=>{if(unreadable)throw Error('journal read unavailable');return get(key);};
  await assert.rejects(f.instance.pauseAfterVaultAndGeneration(v,sc,se),/journal read unavailable/);unreadable=false;f.archive.put=put;
  const fresh={...v,signature:'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},vaultPair.privateKey,enc.encode(JSON.stringify(['cygnus.v2-vault.local-stop.v1',v.controlId,v.targetNamespace,v.vaultObjectId,v.epoch]))))};assert.notEqual(fresh.signature,v.signature);
  const raw=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,tampered=JSON.parse(raw);tampered.pending.vaultStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(tampered));await assert.rejects(f.instance.pauseAfterVaultAndGeneration(fresh,sc,se),/pending vault stop differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',raw);
  assert.equal((await f.instance.pauseAfterVaultAndGeneration(fresh,sc,se)).maintenance,true);const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.deepEqual(JSON.parse(state.lastBody)[6].vaultStopProof,v);
 }finally{f.storage.db.close();}
});

async function v13VaultFixture(generation=7){
 const f=controlFixture(),scheduler=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),seal=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),vault=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const pub=async x=>Buffer.from(await crypto.subtle.exportKey('spki',x.publicKey)).toString('base64');
 Object.assign(f.config,{schedulerStopPublicKey:await pub(scheduler),schedulerStopObjectId:'a'.repeat(64),generationSealPublicKey:await pub(seal),generationAuthorityId:'authority-one',generationSourceRoot:'sha256:'+'b'.repeat(64),generation,vaultStopPublicKey:await pub(vault),vaultStopObjectId:'c'.repeat(64)});
 await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();await f.instance.enableSchedulerStop();await f.instance.enableGenerationSeal();await f.instance.enableVaultStop();
 return {f,scheduler,seal,vault};
}
async function simulateV13Activation(f){
 const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=['cygnus.v2-operations.control-event.v13-vault-running',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol,s.vaultStopProtocol,1]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head:digest,lastBody:body}));
}
async function v13PauseProofs(x){
 const {f,scheduler,seal,vault}=x,sign=async(pair,fields)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(fields))));
 const schedulerProof={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,schedulerObjectId:f.config.schedulerStopObjectId,epoch:2};schedulerProof.signature=await sign(scheduler,['cygnus.v2-scheduler.local-stop.v1',schedulerProof.controlId,schedulerProof.targetNamespace,schedulerProof.schedulerObjectId,schedulerProof.epoch]);
 const vaultProof={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,vaultObjectId:f.config.vaultStopObjectId,epoch:2};vaultProof.signature=await sign(vault,['cygnus.v2-vault.local-stop.v1',vaultProof.controlId,vaultProof.targetNamespace,vaultProof.vaultObjectId,vaultProof.epoch]);
 const sealProof={authorityId:f.config.generationAuthorityId,sourceRoot:f.config.generationSourceRoot,controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:2,generation:f.config.generation,sealSequence:5,sealHead:'hmac-sha256:v2:'+'c'.repeat(64)};sealProof.signature=await sign(seal,['cygnus.generation.seal-proof.v1',sealProof.authorityId,sealProof.sourceRoot,sealProof.controlId,sealProof.targetNamespace,sealProof.controlEpoch,sealProof.generation,sealProof.sealSequence,sealProof.sealHead]);
 return {vaultProof,schedulerProof,sealProof};
}

test('v13 upgrade rejects exact v12 control and restored predecessor',async()=>{
 const {f}=await v13VaultFixture();try{
  const prior=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  await assert.rejects(f.instance.runningVaultEpoch(),/vault running finish unavailable/);
  await assert.rejects(f.instance.beginVaultRunning({id:'early',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:1}),/unavailable/);
  assert.deepEqual(await f.instance.enableVaultRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const source=await readFile(new URL('./fixtures/v2-operations-control-before-vault-running.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',prior);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);assert.deepEqual(await f.instance.enableVaultRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
 }finally{f.storage.db.close();}
});

test('v13 Vault running completion and pause contend for the retained event',async()=>{
 for(const winner of ['pause','finish']){
  const x=await v13VaultFixture(),{f}=x;let release,pending;
  try{
   await f.instance.enableVaultRunningFinish();await simulateV13Activation(f);const proofs=await v13PauseProofs(x),input={id:'vault-held',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2};
   await assert.rejects(f.instance.beginVault(input),/unavailable/);const held=await f.instance.beginVaultRunning(input);assert.throws(()=>f.instance.finishVault(held),/legacy vault finish unavailable/);
   const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,slot=String(JSON.parse(before).seq+1).padStart(16,'0')+'.json',put=f.archive.put;let entered;const started=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
   f.archive.put=async(k,b,o)=>{if(k.endsWith(slot)&&JSON.parse(b)[5]===(winner==='pause'?'finish':'pause')){assert.equal(o.onlyIf.get('If-None-Match'),'*');entered();await hold;}return put(k,b,o);};
   const pause=()=>f.instance.pauseAfterVaultAndGeneration(proofs.vaultProof,proofs.schedulerProof,proofs.sealProof);
   pending=winner==='pause'?f.instance.finishVaultRunning(held):pause();await started;f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);
   if(winner==='pause'){const p=await pause();assert.equal(p.outstanding,1);release();await assert.rejects(pending);await assert.rejects(f.instance.finishVaultRunning(held),/fenced/);const status=await f.instance.status();assert.equal(status.maintenance,true);assert.equal(status.outstanding,1);await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/unavailable/);}
   else {await f.instance.finishVaultRunning(held);release();await assert.rejects(pending);const status=await f.instance.status();assert.equal(status.maintenance,false);assert.equal(status.outstanding,0);}
  }finally{release?.();if(pending)await pending.catch(()=>{});f.storage.db.close();}
 }
});

test('v13 rejects raw legacy Vault cancellation and reports no drain proof',async()=>{
 const x=await v13VaultFixture(),{f}=x;try{await f.instance.enableVaultRunningFinish();await simulateV13Activation(f);const input={id:'tombstone',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64)};await assert.rejects(f.instance.cancelVault(input),/recovery unavailable/);assert.equal((await f.instance.status()).quiescenceVerified,false);await assert.rejects(f.instance.acquireMigration({id:'migration',capability:'cap:v1:'+'a'.repeat(64),contextDigest:'hmac-sha256:v2:'+'a'.repeat(64)}),/unavailable/);}finally{f.storage.db.close();}
});

test('v13 upgrade recovers an exact lost journal acknowledgement',async()=>{
 const {f}=await v13VaultFixture();try{
  const put=f.archive.put,get=f.archive.get;let unreadable=false;
  f.archive.put=async(k,b,o)=>{const value=await put(k,b,o);if(JSON.parse(b)[5]==='vault-running-enable'){unreadable=true;throw Error('lost acknowledgement');}return value;};
  f.archive.get=async k=>{if(unreadable)throw Error('journal read unavailable');return get(k);};
  await assert.rejects(f.instance.enableVaultRunningFinish(),/journal read unavailable/);unreadable=false;f.archive.put=put;
  assert.deepEqual(await f.instance.enableVaultRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});assert.equal((await f.instance.status()).maintenance,true);
 }finally{f.storage.db.close();}
});

test('v13 upgrade does not certify an earlier completed Vault effect as drained',async()=>{
 const x=await v13VaultFixture(),{f}=x;let release;try{
  const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=['cygnus.v2-operations.control-event.v12-vault-stop',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol,s.vaultStopProtocol]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,head]);
  f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head,lastBody:body}));
  const held=await f.instance.beginVault({id:'legacy-effect',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64),expectedEpoch:2}),delayed=new Promise(r=>{release=()=>r('late provider effect');});
  await f.instance.finishVault(held);const p=await v13PauseProofs(x);assert.equal((await f.instance.pauseAfterVaultAndGeneration(p.vaultProof,p.schedulerProof,p.sealProof)).outstanding,0);
  assert.deepEqual(await f.instance.enableVaultRunningFinish(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/unavailable/);release();assert.equal(await delayed,'late provider effect');
 }finally{release?.();f.storage.db.close();}
});

test('v13 denies every raw Vault recovery observation even for an existing tombstone',async()=>{
 const {f}=await v13VaultFixture();try {
  const input={id:'legacy-tombstone',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64)};
  assert.equal((await f.instance.cancelVault(input)).state,'cancelled');
  assert.equal((await f.instance.lookupVault(input)).state,'cancelled');
  await f.instance.enableVaultRunningFinish();
  for (const call of [()=>f.instance.lookupVault(input),()=>f.instance.reconcileVault(input),()=>f.instance.cancelVault(input),()=>f.instance.cancelVaultUnderRestore({...input,restoreId:'restore',restoreEpoch:1}),()=>f.instance.fencedAbsentVault({...input,id:'absent',expectedEpoch:1}),()=>f.instance.assertVaultReconcile({...input,epoch:1})]) await assert.rejects(call(),/recovery unavailable|cancellation unavailable/);
 }finally{f.storage.db.close();}
});

test('v13 denies raw active and completed Vault admission lookup before and after pause',async()=>{
 const x=await v13VaultFixture(),{f}=x;try {
  await f.instance.enableVaultRunningFinish();await simulateV13Activation(f);
  const input={id:'v13-held',kind:'vault-v2-mutation',capability:'cap:v1:'+'b'.repeat(64),expectedEpoch:2},held=await f.instance.beginVaultRunning(input);
  await assert.rejects(f.instance.lookupVault(input),/recovery unavailable/);await assert.rejects(f.instance.reconcileVault(input),/recovery unavailable/);
  await f.instance.finishVaultRunning(held);await assert.rejects(f.instance.lookupVault(input),/recovery unavailable/);await assert.rejects(f.instance.reconcileVault(input),/recovery unavailable/);
  const next={...input,id:'held-before-pause',capability:'cap:v1:'+'c'.repeat(64)},active=await f.instance.beginVaultRunning(next),proofs=await v13PauseProofs(x);assert.equal((await f.instance.pauseAfterVaultAndGeneration(proofs.vaultProof,proofs.schedulerProof,proofs.sealProof)).outstanding,1);
  await assert.rejects(f.instance.assertVaultReconcile(active),/recovery unavailable/);await assert.rejects(f.instance.lookupVault(next),/recovery unavailable/);await assert.rejects(f.instance.reconcileVault(next),/recovery unavailable/);await assert.rejects(f.instance.fencedAbsentVault({...next,id:'absent',expectedEpoch:2}),/recovery unavailable/);
 }finally{f.storage.db.close();}
});

async function actualV12V13Closure(version,opts={}){
 const x=version===12?await v12Fixture():version===14?await v14Fixture(1):await v13VaultFixture(1),{f}=x;
 if(version===13){await f.instance.enableVaultRunningFinish();await simulateV13Activation(f);}
 let trigger;
 if(opts.v16){
  if(version!==14)throw Error('v16 requires v14 fixture');
  const old=await v14PauseProofs(x);await f.instance.pauseAfterVaultAndGuardedGeneration(old.vaultProof,old.schedulerProof,old.sealProof);
  trigger=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.config.schedulerStopTriggerPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',trigger.publicKey)).toString('base64');await f.instance.enableSchedulerTriggerStop();if(opts.v17)await f.instance.enableCompletedClaimsSeal();
  // Test-only activation; this is not a real migration or release protocol.
  const before=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=[opts.v17?'cygnus.v2-operations.control-event.v17-completed-claims-seal':'cygnus.v2-operations.control-event.v16-scheduler-trigger-stop',f.config.controlId,f.config.targetNamespace,before.seq+1,before.head,'test-activation',{},[2,false,0,before.totalAdmissions,null,before.admissionSet,1,before.schedulerStopProtocol,before.generationSealProtocol,before.vaultStopProtocol,1,1,before.schedulerTriggerStopKey,...(opts.v17?[1]:[])]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,head]);
  f.archive.objects.set(`v2-control/control-one/${String(before.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:before.seq+1,epoch:2,maintenance:false,head,lastBody:body}));
 }
 if(opts.heldIssuer)await f.instance.beginIssuer({id:'issuer:held',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'d'.repeat(64),expectedEpoch:2});
 const proofs=version===12?{vaultProof:x.v,schedulerProof:x.sc,sealPair:x.sealPair,epoch:x.v.epoch}:{...(await (version===14?v14PauseProofs(x):v13PauseProofs(x))),sealPair:x.seal,epoch:2};
 if(trigger){const p=proofs.schedulerProof;p.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},trigger.privateKey,enc.encode(JSON.stringify(['cygnus.v2-scheduler.local-stop.v2-triggers',p.controlId,p.targetNamespace,p.schedulerObjectId,p.epoch]))));}
 const ga=fixtureArchive(),source=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{GenerationAuthority}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
 const stage=opts.stageEqualsTrigger?trigger:opts.stageEqualsScheduler?x.scheduler:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),bridge=opts.bridgeEqualsTrigger?trigger:opts.bridgeEqualsScheduler?x.scheduler:await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),otherStop=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),nextBridge=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),nextStop=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),next=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),key=Buffer.alloc(32,72).toString('base64'),privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',proofs.sealPair.privateKey)).toString('base64'),pub=async p=>Buffer.from(await crypto.subtle.exportKey('spki',p.publicKey)).toString('base64');
 const compressed=async p=>{const j=await crypto.subtle.exportKey('jwk',p.publicKey),x=Buffer.from(j.x,'base64url'),y=Buffer.from(j.y,'base64url');return Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200','hex'),Buffer.from([2+(y[31]&1)]),x]).toString('base64');};
 const verifier={async assertTarget(q){return {...q,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}};
 const authority=new GenerationAuthority(ga,verifier,f.config.generationAuthorityId,f.config.generationSourceRoot,key,privateKey),priorTarget={generation:1,bridgeObjectId:'e'.repeat(64),vaultObjectId:f.config.vaultStopObjectId,vaultId:'a'.repeat(26),stagePublicKey:opts.compressedStage?await compressed(stage):await pub(stage),...((opts.v2||opts.v3)?{bridgeReceiptPublicKey:opts.compressedBridge?await compressed(bridge):await pub(bridge)}:{}),...(opts.v3?{vaultStopPublicKey:opts.wrongStop?await pub(otherStop):f.config.vaultStopPublicKey}:{}),controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,controlEpoch:proofs.epoch},evidence='hmac-sha256:v2:'+'c'.repeat(64);
 // Source activation and external verifier are synthetic. For v3, a test-only
 // legacy-domain seal signature permits exercising the v12/v13 closure; real
 // v3 seals require the separate v14 control and cannot pause v12/v13.
 await authority.activate({target:priorTarget,evidence,pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});const c={controlId:priorTarget.controlId,targetNamespace:priorTarget.targetNamespace,controlEpoch:proofs.epoch};let vp=proofs.vaultProof;if(opts.v3&&opts.wrongStop){const fields=['cygnus.v2-vault.local-stop.v1',c.controlId,c.targetNamespace,priorTarget.vaultObjectId,c.controlEpoch],signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},otherStop.privateKey,enc.encode(JSON.stringify(fields))));vp={controlId:c.controlId,targetNamespace:c.targetNamespace,vaultObjectId:priorTarget.vaultObjectId,epoch:c.controlEpoch,signature};}const seal=opts.v17?await authority.sealGuardedCompletedClaims({...c,vaultStop:vp}):opts.v3?await authority.sealGuarded({...c,vaultStop:vp}):await authority.seal(c);let controlSeal=seal;if(opts.v3&&version!==14){const fields=['cygnus.generation.seal-proof.v1',seal.authorityId,seal.sourceRoot,seal.controlId,seal.targetNamespace,seal.controlEpoch,seal.generation,seal.sealSequence,seal.sealHead],signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},proofs.sealPair.privateKey,enc.encode(JSON.stringify(fields))));controlSeal={authorityId:seal.authorityId,sourceRoot:seal.sourceRoot,controlId:seal.controlId,targetNamespace:seal.targetNamespace,controlEpoch:seal.controlEpoch,generation:seal.generation,sealSequence:seal.sealSequence,sealHead:seal.sealHead,signature};}if(version===14)await f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proofs.schedulerProof,controlSeal);else await f.instance.pauseAfterVaultAndGeneration(proofs.vaultProof,proofs.schedulerProof,controlSeal);
 const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),candidate={authorityId:seal.authorityId,sourceRoot:seal.sourceRoot,priorHead:seal.sealHead,priorSequence:seal.sealSequence,priorTarget,target:{...priorTarget,generation:2,bridgeObjectId:'1'.repeat(64),vaultObjectId:'2'.repeat(64),vaultId:'b'.repeat(26),targetNamespace:'sha256:'+'3'.repeat(64),stagePublicKey:await pub(next),...((opts.v2||opts.v3)?{bridgeReceiptPublicKey:await pub(nextBridge)}:{}),...(opts.v3?{vaultStopPublicKey:await pub(nextStop)}:{})},evidence,pauseEvidence:s.head,quarantinedOperationIds:['unresolved'],quarantinedPaths:['sensitive/path']};
 const {RetainedPauseClosure}=await loadGenerationClosure(),config={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,pauseSequence:s.seq,pauseHead:s.head,controlKey:historyKey,fenceKey:Buffer.alloc(32,81).toString('base64'),generationKey:key,authorityId:seal.authorityId,sourceRoot:seal.sourceRoot,...(trigger?{schedulerTriggerPublicKey:f.config.schedulerStopTriggerPublicKey,schedulerObjectId:f.config.schedulerStopObjectId}:{}),...(opts.v17?{requireCompletedClaimsSeal:true}:{})};
 return {f,s,ga,candidate,config,closure:new RetainedPauseClosure(f.archive,ga,config),RetainedPauseClosure,trigger,legacyScheduler:x.scheduler};
}
for(const version of [12,13]){
 test(`v${version} source closure authenticates the real pause and Vault proof`,async()=>{
  const {f,s,candidate,closure}=await actualV12V13Closure(version);try{
   for(const changed of [{priorTarget:{...candidate.priorTarget,vaultObjectId:'f'.repeat(64)}},{priorHead:'hmac-sha256:v2:'+'0'.repeat(64)},{pauseEvidence:'hmac-sha256:v2:'+'0'.repeat(64)}])await assert.rejects(closure.close({...candidate,...changed}),/unavailable/);
   assert.equal((await closure.close(candidate)).activationAuthorized,false);assert.equal((await closure.observe(candidate)).quiescenceVerified,false);await assert.rejects(closure.assertTarget(candidate),/unavailable/);await assert.rejects(f.instance.status(),/rollback|missing event/);
  }finally{f.storage.db.close();}
 });
 test(`v${version} closure rejects an invalid Vault signature even on an authenticated pause`,async()=>{
  const {f,s,ga,candidate,config,RetainedPauseClosure}=await actualV12V13Closure(version);try{
   const slot=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`,fields=JSON.parse(f.archive.objects.get(slot));fields[6].vaultStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);
   const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields.slice(0,8)))));fields[8]=head;f.archive.objects.set(slot,JSON.stringify(fields));
   const tampered={...candidate,pauseEvidence:head},closure=new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:head});await assert.rejects(closure.close(tampered),/unavailable/);
  }finally{f.storage.db.close();}
 });
}
for(const version of [12,13]) for(const winner of ['closure','control']){
 test(`v${version} source closure and delayed control update contend at one retained slot: ${winner}`,async()=>{
  const {f,s,candidate,closure}=await actualV12V13Closure(version);let release,pending;
  try{
   f.config.indexKey=Buffer.alloc(32,73).toString('base64');const put=f.archive.put;let entered;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
   f.archive.put=async(k,b,o)=>{const event=JSON.parse(b),blocked=winner==='closure'?event[5]==='index-enable':event[0]==='cygnus.generation-source.pause-closure.v1';if(blocked){entered();await hold;}return put(k,b,o);};
   if(winner==='closure'){
    pending=f.instance.enableAdmissionIndex();await ready;assert.equal((await closure.close(candidate)).closed,true);release();await assert.rejects(pending);
    f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(s));await assert.rejects(f.instance.status(),/rollback|missing event|pending control event/);
   }else{
    pending=closure.close(candidate);await ready;await f.instance.enableAdmissionIndex();release();await assert.rejects(pending,/unavailable/);assert.equal((await f.instance.status()).maintenance,true);
   }
  }finally{release?.();if(pending)await pending.catch(()=>{});f.storage.db.close();}
 });
}
for(const version of [12,13]) test(`v${version} source closure rejects a downgraded pause domain`,async()=>{
 const {f,s,ga,candidate,config,RetainedPauseClosure}=await actualV12V13Closure(version);try{
  const slot=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`,fields=JSON.parse(f.archive.objects.get(slot));fields[0]='cygnus.v2-operations.control-event.v11-generation-seal';delete fields[6].vaultStopProof;
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields.slice(0,8)))));fields[8]=head;f.archive.objects.set(slot,JSON.stringify(fields));
  await assert.rejects(new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:head}).close({...candidate,pauseEvidence:head}),/unavailable/);
 }finally{f.storage.db.close();}
});

for(const version of [11,12,13]) for(const bad of ['missing-running-marker','missing-scheduler-pin','extra-scheduler-field','bad-scheduler-id','bad-scheduler-key','shared-scheduler-seal-key']) {
 test(`v${version} retained source rejects authenticated malformed ${bad}`,async()=>{
  const q=version===11?await actualV11Closure():await actualV12V13Closure(version),{f,s,ga,candidate}=q;
  try {
   const config=q.config??{controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,pauseSequence:s.seq,pauseHead:s.head,controlKey:historyKey,fenceKey:Buffer.alloc(32,81).toString('base64'),generationKey:Buffer.alloc(32,72).toString('base64'),authorityId:candidate.authorityId,sourceRoot:candidate.sourceRoot};
   const {RetainedPauseClosure}=q.RetainedPauseClosure? q : await loadGenerationClosure(),slot=n=>`v2-control/${f.config.controlId}/${String(n).padStart(16,'0')}.json`,prior=JSON.parse(f.archive.objects.get(slot(s.seq-1))),pause=JSON.parse(f.archive.objects.get(slot(s.seq))),offset=version===13?3:version===12?2:1;
   for(const event of [prior,pause]){
    const summary=event[7],p=summary.at(-offset),scheduler=summary.at(-offset-1);
    if(bad==='missing-running-marker')summary[summary.length-offset-2]=0;
    if(bad==='missing-scheduler-pin')summary[summary.length-offset-1]=null;
    if(bad==='extra-scheduler-field')scheduler.extra=true;
    if(bad==='bad-scheduler-id')scheduler.objectId='not-a-durable-object-id';
    if(bad==='bad-scheduler-key')scheduler.key='AAAA';
    if(bad==='shared-scheduler-seal-key')scheduler.key=p.key;
   }
   const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),sign=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields.slice(0,8)))));
   prior[8]=await sign(prior);pause[4]=prior[8];pause[8]=await sign(pause);
   f.archive.objects.set(slot(s.seq-1),JSON.stringify(prior));f.archive.objects.set(slot(s.seq),JSON.stringify(pause));
   const changed={...candidate,pauseEvidence:pause[8]},closure=new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:pause[8]});
   await assert.rejects(closure.close(changed),/unavailable/);
  } finally { f.storage.db.close(); }
 });
}

for(const version of [12,13]) test(`v${version} source closure binds guarded seal to the actual Vault stop key`,async()=>{
 const good=await actualV12V13Closure(version,{v3:true});try{assert.equal((await good.closure.close(good.candidate)).closed,true);}finally{good.f.storage.db.close();}
 const bad=await actualV12V13Closure(version,{v3:true,wrongStop:true});try{await assert.rejects(bad.closure.close(bad.candidate),/unavailable/);}finally{bad.f.storage.db.close();}
});

test('guarded source closure refuses reused next-generation receipt and stop keys before occupying the slot',async()=>{
 const q=await actualV12V13Closure(13,{v3:true}),{f,candidate,closure}=q;try{
  for(const target of [
   {...candidate.target,bridgeReceiptPublicKey:candidate.priorTarget.bridgeReceiptPublicKey},
   {...candidate.target,vaultStopPublicKey:candidate.priorTarget.vaultStopPublicKey},
   {...candidate.target,vaultStopPublicKey:candidate.target.stagePublicKey},
  ])await assert.rejects(closure.close({...candidate,target}),/unavailable/);
  assert.equal((await f.instance.status()).maintenance,true);
 }finally{f.storage.db.close();}
});

for(const version of [11,12,13]) test(`v${version} source closure refuses target signing keys reused from control pins`,async()=>{
 const q=version===11?await actualV11Closure():await actualV12V13Closure(version),{f,candidate,closure}=q;try{
  await assert.rejects(closure.close({...candidate,target:{...candidate.target,stagePublicKey:f.config.schedulerStopPublicKey}}),/unavailable/);
  if(version!==11)await assert.rejects(closure.close({...candidate,target:{...candidate.target,stagePublicKey:f.config.vaultStopPublicKey}}),/unavailable/);
  assert.equal((await f.instance.status()).maintenance,true);
 }finally{f.storage.db.close();}
});
for(const protocol of ['v2','v3']) test(`source closure refuses ${protocol} generation downgrade before occupying the source slot`,async()=>{
 const q=await actualV12V13Closure(13,{[protocol]:true}),{f,candidate,closure}=q;try{const target={...candidate.target};if(protocol==='v2')delete target.bridgeReceiptPublicKey;else delete target.vaultStopPublicKey;await assert.rejects(closure.close({...candidate,target}),/unavailable/);assert.equal((await f.instance.status()).maintenance,true);}finally{f.storage.db.close();}
});

async function simulateV14Activation(f){
 const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=['cygnus.v2-operations.control-event.v14-guarded-seal',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol,s.vaultStopProtocol,1,1]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head:digest,lastBody:body}));
}
async function v14PauseProofs(x){
 const p=await v13PauseProofs(x),q=p.sealProof;delete q.signature;
 q.vaultObjectId=x.f.config.vaultStopObjectId;q.vaultStopKeyId='sha256:'+hex(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',x.vault.publicKey)));
 q.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(['cygnus.generation.seal-proof.v3-vault-stop',q.authorityId,q.sourceRoot,q.controlId,q.targetNamespace,q.controlEpoch,q.generation,q.sealSequence,q.sealHead,q.vaultObjectId,q.vaultStopKeyId]))));return p;
}
async function v14Fixture(generation=7){const x=await v13VaultFixture(generation);await x.f.instance.enableVaultRunningFinish();await x.f.instance.enableGuardedGenerationSeal();await simulateV14Activation(x.f);return x;}

test('v16 retained closure and source inventory authenticate the trigger stop',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,v16:true,heldIssuer:true}),{f,s,ga,candidate,config,closure}=q;
 try{
  assert.equal((await f.instance.historicalAdmissionInventory({pauseSequence:s.seq,pauseHead:s.head})).rows[0].id,'issuer:held');
  await assert.rejects(closure.observe(candidate),/unavailable/);assert.equal((await closure.close(candidate)).activationAuthorized,false);assert.equal((await closure.observe(candidate)).quiescenceVerified,false);
  const value=await f.instance.historicalAdmissionInventory({pauseSequence:s.seq,pauseHead:s.head});assert.equal(value.rows.length,1);assert.equal(value.rows[0].completed,0);assert.equal(value.currentSourceVerified,false);
  const path=`v2-control/${f.config.controlId}/${String(s.seq+1).padStart(16,'0')}.json`,marker=f.archive.objects.get(path);f.archive.objects.delete(path);await assert.rejects(closure.observe(candidate),/unavailable/);f.archive.objects.set(path,marker);
  const gen=ts.transpileModule(await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),options).outputText,url='data:text/javascript;base64,'+Buffer.from(gen).toString('base64'),source=await readFile(new URL('./fixtures/v2-generation-closure-before-v16.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText.replace("'../../v2-generation-authority/src/journal'",JSON.stringify(url)),{RetainedPauseClosure:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64'));
  await assert.rejects(new Old(f.archive,ga,config).observe(candidate),/unavailable/);
 }finally{f.storage.db.close();}
});

test('v16 retained closure rejects reauthenticated trigger-proof tampering and mismatched pins',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,v16:true}),{f,s,ga,candidate,config,RetainedPauseClosure,trigger}=q;
 try{
  const slot=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`,body=f.archive.objects.get(slot),key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const p=JSON.parse(body)[6].schedulerStopProof,legacy='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},trigger.privateKey,enc.encode(JSON.stringify(['cygnus.v2-scheduler.local-stop.v1',p.controlId,p.targetNamespace,p.schedulerObjectId,p.epoch]))));
  for(const change of [a=>{a.schedulerStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);},a=>{a.schedulerStopProof.signature=legacy;},a=>{a.schedulerStopProof.epoch++;},a=>{a.schedulerStopProof.schedulerObjectId='0'.repeat(64);},a=>{a.schedulerStopProof.extra='unexpected';},a=>{delete a.schedulerStopProof;}] ){
   const event=JSON.parse(body);change(event[6]);event[8]='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(event.slice(0,8)))));f.archive.objects.set(slot,JSON.stringify(event));
   await assert.rejects(new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:event[8]}).close({...candidate,pauseEvidence:event[8]}),/unavailable/);
  }
  f.archive.objects.set(slot,body);
  for(const bad of [{schedulerObjectId:'0'.repeat(64)},{schedulerTriggerPublicKey:f.config.schedulerStopPublicKey},{schedulerTriggerPublicKey:undefined},{schedulerObjectId:undefined}])await assert.rejects(new RetainedPauseClosure(f.archive,ga,{...config,...bad}).close(candidate),/unavailable/);
  await assert.rejects(new RetainedPauseClosure(f.archive,ga,config).close({...candidate,target:{...candidate.target,stagePublicKey:config.schedulerTriggerPublicKey}}),/unavailable/);
  const event=JSON.parse(body);event[0]='cygnus.v2-operations.control-event.v14-guarded-seal';delete event[6].schedulerStopProof;event[8]='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(event.slice(0,8)))));f.archive.objects.set(slot,JSON.stringify(event));await assert.rejects(new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:event[8]}).close({...candidate,pauseEvidence:event[8]}),/unavailable/);
 }finally{f.storage.db.close();}
});

test('v16 closure rejects trigger and legacy Scheduler key reuse by the prior generation',async()=>{
 for(const option of ['stageEqualsTrigger','bridgeEqualsTrigger','stageEqualsScheduler','bridgeEqualsScheduler']){
  const q=await actualV12V13Closure(14,{v3:true,v16:true,[option]:true});try{
   await assert.rejects(q.closure.close(q.candidate),/unavailable/,option);
  }finally{q.f.storage.db.close();}
 }
});

test('v16 closure rejects compressed SPKI aliases of prior trigger keys',async()=>{
 for(const options of [{stageEqualsTrigger:true,compressedStage:true},{bridgeEqualsTrigger:true,compressedBridge:true}]){
  const q=await actualV12V13Closure(14,{v3:true,v16:true,...options});try{
   const alias=options.compressedStage?q.candidate.priorTarget.stagePublicKey:q.candidate.priorTarget.bridgeReceiptPublicKey;
   assert.notEqual(alias,q.config.schedulerTriggerPublicKey);
   const load=async text=>crypto.subtle.exportKey('jwk',await crypto.subtle.importKey('spki',Buffer.from(text,'base64'),{name:'ECDSA',namedCurve:'P-256'},true,['verify']));
   const a=await load(alias),b=await load(q.config.schedulerTriggerPublicKey);assert.equal(a.x,b.x);assert.equal(a.y,b.y);
   await assert.rejects(q.closure.close(q.candidate),/unavailable/);
  }finally{q.f.storage.db.close();}
 }
});

test('v16 pins do not silently downgrade to a valid v14 pause',async()=>{
 const q=await actualV12V13Closure(14,{v3:true}),{f,ga,candidate,config,RetainedPauseClosure}=q,trigger=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);try{
  const schedulerTriggerPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',trigger.publicKey)).toString('base64');await assert.rejects(new RetainedPauseClosure(f.archive,ga,{...config,schedulerTriggerPublicKey,schedulerObjectId:f.config.schedulerStopObjectId}).close(candidate),/unavailable/);
 }finally{f.storage.db.close();}
});

test('v17 completed-claims pin rejects an otherwise valid v16 pause',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,v16:true});try{
  await assert.rejects(new q.RetainedPauseClosure(q.f.archive,q.ga,{...q.config,requireCompletedClaimsSeal:true}).close(q.candidate),/unavailable/);
  assert.equal(q.f.archive.objects.has(`v2-control/${q.f.config.controlId}/${String(q.s.seq+1).padStart(16,'0')}.json`),false);
  assert.equal((await q.closure.close(q.candidate)).activationAuthorized,false);
 }finally{q.f.storage.db.close();}
});

test('v16 rejects legacy signers and older control after upgrade',async()=>{
 const x=await v14Fixture(),{f}=x,trigger=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),pub=async p=>Buffer.from(await crypto.subtle.exportKey('spki',p.publicKey)).toString('base64');
 try{
  f.config.schedulerStopTriggerPublicKey=await pub(trigger);await assert.rejects(f.instance.enableSchedulerTriggerStop(),/unavailable/);
  const p=await v14PauseProofs(x);await f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,p.sealProof);
  for(const prior of [x.scheduler,x.seal,x.vault]){const j=await crypto.subtle.exportKey('jwk',prior.publicKey),xx=Buffer.from(j.x,'base64url'),yy=Buffer.from(j.y,'base64url');f.config.schedulerStopTriggerPublicKey=Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200','hex'),Buffer.from([2+(yy[31]&1)]),xx]).toString('base64');await assert.rejects(f.instance.enableSchedulerTriggerStop(),/key invalid/);}
  f.config.schedulerStopTriggerPublicKey=await pub(trigger);const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  assert.deepEqual(await f.instance.enableSchedulerTriggerStop(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const source=await readFile(new URL('./fixtures/v2-operations-control-before-trigger-stop.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);
  assert.deepEqual(await f.instance.enableSchedulerTriggerStop(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  const s=JSON.parse(after),fields=['cygnus.v2-operations.control-event.v16-scheduler-trigger-stop',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[2,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol,s.vaultStopProtocol,1,1,s.schedulerTriggerStopKey]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,head]);
  f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,epoch:2,maintenance:false,head,lastBody:body}));
  const proofs=await v14PauseProofs(x),proof=proofs.schedulerProof,sign=async domain=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},trigger.privateKey,enc.encode(JSON.stringify([domain,proof.controlId,proof.targetNamespace,proof.schedulerObjectId,proof.epoch]))));
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proof,proofs.sealProof),/unavailable/);proof.signature=await sign('cygnus.v2-scheduler.local-stop.v1');await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proof,proofs.sealProof),/unavailable/);
  proof.signature=await sign('cygnus.v2-scheduler.local-stop.v2-triggers');const put=f.archive.put,get=f.archive.get;let unreadable=false;
  f.archive.put=async(k,b,o)=>{const value=await put(k,b,o);if(JSON.parse(b)[5]==='pause'){unreadable=true;throw Error('lost acknowledgement');}return value;};f.archive.get=async k=>{if(unreadable)throw Error('journal read unavailable');return get(k);};
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proof,proofs.sealProof),/journal read unavailable/);unreadable=false;f.archive.put=put;
  const pending=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,corrupt=JSON.parse(pending);corrupt.pending.schedulerStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(corrupt));await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proof,proofs.sealProof),/pending Scheduler stop differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',pending);
  assert.equal((await f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proof,proofs.sealProof)).maintenance,true);
  const paused=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.deepEqual(JSON.parse(paused.lastBody)[6].schedulerStopProof,proof);
  const request={pauseSequence:paused.seq,pauseHead:paused.head},inventory=await f.instance.historicalAdmissionInventory(request);
  assert.equal(inventory.historical,true);assert.equal(inventory.currentSourceVerified,false);assert.equal(inventory.quiescenceVerified,false);assert.equal(inventory.activationAuthorized,false);
  // Re-authenticate a corrupted event to verify the inventory checks the
  // Scheduler signature and identity, rather than only the event HMAC.
  const path=`v2-control/control-one/${String(paused.seq).padStart(16,'0')}.json`,original=f.archive.objects.get(path);
  for(const change of [p=>{p.signature='ecdsa-p256-sha256:'+'0'.repeat(128);},p=>{p.epoch++;},p=>{p.schedulerObjectId='0'.repeat(64);},p=>{p.extra='unexpected';}]){
   const event=JSON.parse(original);change(event[6].schedulerStopProof);event[8]='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(event.slice(0,8)))));const mutated=JSON.stringify(event);
   f.archive.objects.set(path,mutated);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...paused,head:event[8],lastBody:mutated}));
   await assert.rejects(f.instance.historicalAdmissionInventory({pauseSequence:paused.seq,pauseHead:event[8]}),/Scheduler stop proof unavailable/);
  }
  f.archive.objects.set(path,original);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(paused));assert.deepEqual(await f.instance.historicalAdmissionInventory(request),inventory);
 }finally{f.storage.db.close();}
});

test('v14 upgrade fences previous control and restored predecessor',async()=>{
 const {f}=await v13VaultFixture();try{
  await assert.rejects(f.instance.enableGuardedGenerationSeal(),/unavailable/);await f.instance.enableVaultRunningFinish();
  const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  assert.deepEqual(await f.instance.enableGuardedGenerationSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const source=await readFile(new URL('./fixtures/v2-operations-control-before-guarded-seal.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);
  assert.deepEqual(await f.instance.enableGuardedGenerationSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
 }finally{f.storage.db.close();}
});

test('v14 raw pause requires exact Vault identity and stop-key bound v3 signature',async()=>{
 const x=await v14Fixture(),{f}=x;try{
  const p=await v14PauseProofs(x),legacy=await v13PauseProofs(x);
  await assert.rejects(f.instance.pause(),/stop proof required/);await assert.rejects(f.instance.pauseAfterVaultAndGeneration(p.vaultProof,p.schedulerProof,legacy.sealProof),/unavailable/);
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,legacy.sealProof),/unavailable/);
  for(const field of ['vaultObjectId','vaultStopKeyId','controlEpoch','sealHead','signature']) {const bad=structuredClone(p.sealProof);bad[field]=field==='controlEpoch'?3:field==='sealHead'?'hmac-sha256:v2:'+'f'.repeat(64):field==='signature'?'ecdsa-p256-sha256:'+'0'.repeat(128):field==='vaultObjectId'?'f'.repeat(64):'sha256:'+'f'.repeat(64);await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,bad),/unavailable/,field);}
  const wrong=structuredClone(p.sealProof);wrong.vaultStopKeyId='sha256:'+'f'.repeat(64);wrong.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(['cygnus.generation.seal-proof.v3-vault-stop',wrong.authorityId,wrong.sourceRoot,wrong.controlId,wrong.targetNamespace,wrong.controlEpoch,wrong.generation,wrong.sealSequence,wrong.sealHead,wrong.vaultObjectId,wrong.vaultStopKeyId]))));
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,wrong),/unavailable/);
  assert.equal((await f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,p.sealProof)).maintenance,true);const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.deepEqual(JSON.parse(state.lastBody)[6].guardedSealProof,p.sealProof);await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/unavailable/);
 }finally{f.storage.db.close();}
});

test('v14 guarded pause and running finish contend on one retained slot',async()=>{
 for(const winner of ['pause','finish']){
  const x=await v14Fixture(),{f}=x;let release,pending;try{
   const p=await v14PauseProofs(x),input={id:'held',kind:'vault-v2-mutation',capability:'cap:v1:'+'a'.repeat(64),expectedEpoch:2},held=await f.instance.beginVaultRunning(input),before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,slot=String(JSON.parse(before).seq+1).padStart(16,'0')+'.json',put=f.archive.put;let entered;const started=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
   f.archive.put=async(k,b,o)=>{if(k.endsWith(slot)&&JSON.parse(b)[5]===(winner==='pause'?'finish':'pause')){entered();await hold;}return put(k,b,o);};
   const pause=()=>f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,p.sealProof);pending=winner==='pause'?f.instance.finishVaultRunning(held):pause();await started;f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);
   if(winner==='pause'){assert.equal((await pause()).outstanding,1);release();await assert.rejects(pending);await assert.rejects(f.instance.finishVaultRunning(held),/fenced/);}else{await f.instance.finishVaultRunning(held);release();await assert.rejects(pending);assert.equal((await f.instance.status()).maintenance,false);}
  }finally{release?.();if(pending)await pending.catch(()=>{});f.storage.db.close();}
 }
});

test('v14 lost pause acknowledgement reuses the exact signed pending proofs',async()=>{
 const x=await v14Fixture(),{f}=x;try{
  const p=await v14PauseProofs(x),put=f.archive.put,get=f.archive.get;let unreadable=false;
  f.archive.put=async(k,b,o)=>{const v=await put(k,b,o);if(JSON.parse(b)[5]==='pause'){unreadable=true;throw Error('lost acknowledgement');}return v;};f.archive.get=async k=>{if(unreadable)throw Error('journal read unavailable');return get(k);};
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(p.vaultProof,p.schedulerProof,p.sealProof),/journal read unavailable/);unreadable=false;f.archive.put=put;
  const fresh=await v14PauseProofs(x),raw=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  for(const [name,change] of [
    ['Vault signature',v=>{v.pending.vaultStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);} ],
    ['seal signature',v=>{v.pending.guardedSealProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);} ],
    ['seal head',v=>{v.pending.guardedSealProof.sealHead='hmac-sha256:v2:'+'f'.repeat(64);} ],
    ['stop key identity',v=>{v.pending.guardedSealProof.vaultStopKeyId='sha256:'+'f'.repeat(64);} ],
  ]){const corrupt=JSON.parse(raw);change(corrupt);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify(corrupt));await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(fresh.vaultProof,fresh.schedulerProof,fresh.sealProof),/pending guarded seal differs/,name);const after=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(after.seq,corrupt.seq,name);assert.equal(after.maintenance,false,name);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',raw);}
  assert.equal((await f.instance.pauseAfterVaultAndGuardedGeneration(fresh.vaultProof,fresh.schedulerProof,fresh.sealProof)).maintenance,true);
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),action=JSON.parse(state.lastBody)[6];assert.deepEqual(action.vaultStopProof,p.vaultProof);assert.deepEqual(action.guardedSealProof,p.sealProof);
 }finally{f.storage.db.close();}
});


test('v14 fingerprints the canonical SPKI for an accepted compressed EC-key alias',async()=>{
 const f=controlFixture(),scheduler=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),seal=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),vault=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const pub=async x=>Buffer.from(await crypto.subtle.exportKey('spki',x.publicKey)).toString('base64'),j=await crypto.subtle.exportKey('jwk',vault.publicKey),xx=Buffer.from(j.x,'base64url'),yy=Buffer.from(j.y,'base64url'),alias=Buffer.concat([Buffer.from('3039301306072a8648ce3d020106082a8648ce3d030107032200','hex'),Buffer.from([2+(yy[31]&1)]),xx]).toString('base64');
 try{
  Object.assign(f.config,{schedulerStopPublicKey:await pub(scheduler),schedulerStopObjectId:'a'.repeat(64),generationSealPublicKey:await pub(seal),generationAuthorityId:'authority-one',generationSourceRoot:'sha256:'+'b'.repeat(64),generation:7,vaultStopPublicKey:alias,vaultStopObjectId:'c'.repeat(64)});
  await f.instance.bootstrap();await f.instance.enableSchedulerRunningFinish();await f.instance.enableSchedulerStop();await f.instance.enableGenerationSeal();await f.instance.enableVaultStop();await f.instance.enableVaultRunningFinish();await f.instance.enableGuardedGenerationSeal();await simulateV14Activation(f);
  const proofs=await v14PauseProofs({f,scheduler,seal,vault});assert.notEqual(alias,await pub(vault));assert.equal((await f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proofs.schedulerProof,proofs.sealProof)).maintenance,true);
 }finally{f.storage.db.close();}
});

test('v14 closure authenticates guarded seal and refuses activation',async()=>{
 const q=await actualV12V13Closure(14,{v3:true});try{assert.equal((await q.closure.close(q.candidate)).activationAuthorized,false);assert.equal((await q.closure.observe(q.candidate)).quiescenceVerified,false);await assert.rejects(q.closure.assertTarget(q.candidate),/unavailable/);}finally{q.f.storage.db.close();}
});
test('historical v14 admission inventory verifies the retained pause after source closure',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,heldIssuer:true}),{f,s,candidate,closure}=q;
 try{
  const input={pauseSequence:s.seq,pauseHead:s.head};
  const before=await f.instance.historicalAdmissionInventory(input);assert.equal(before.rows.length,1);assert.equal(before.rows[0].id,'issuer:held');assert.equal(before.rows[0].completed,0);assert.equal(before.indexPresent,false);assert.equal(before.indexRoot,null);assert.equal(before.indexKeyId,null);assert.equal(before.currentSourceVerified,false);assert.equal(before.quiescenceVerified,false);assert.equal(before.activationAuthorized,false);
  assert.equal(JSON.stringify(before).includes('cap:v1:'),false);
  await closure.close(candidate);await assert.rejects(f.instance.status(),/rollback|missing event/);assert.deepEqual(await f.instance.historicalAdmissionInventory(input),before);
  await assert.rejects(f.instance.historicalAdmissionInventory({...input,pauseHead:'hmac-sha256:v2:'+'0'.repeat(64)}),/unavailable/);
  const row=f.storage.sql.exec('SELECT verifier FROM v2_control_admissions WHERE id=?','issuer:held').toArray()[0];f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?','hmac-sha256:v2:'+'0'.repeat(64),'issuer:held');await assert.rejects(f.instance.historicalAdmissionInventory(input),/admission set differs/);f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',row.verifier,'issuer:held');
  const path=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`,body=f.archive.objects.get(path);f.archive.objects.delete(path);await assert.rejects(f.instance.historicalAdmissionInventory(input),/rollback|missing event/);f.archive.objects.set(path,body);
 }finally{f.storage.db.close();}
});
test('historical v14 admission inventory retains an authenticated compacted index root',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,heldIssuer:true}),{f,s,ga,config,RetainedPauseClosure}=q,indexed=controlFixture();
 try{
  const indexKey=Buffer.alloc(32,13).toString('base64');indexed.config.indexKey=indexKey;indexed.instance=new V2OperationsControl(indexed.storage,indexed.archive,indexed.history,indexed.config);await indexed.instance.bootstrap();await simulateVerifiedActivation(indexed);
  const request={id:'compacted-burn',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)},held=await indexed.instance.beginScheduler(request);await indexed.instance.finishScheduler(held);await indexed.instance.pause();await indexed.instance.enableAdmissionIndex();await indexed.instance.compactAdmission({id:request.id});
  const source=JSON.parse(indexed.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.match(source.indexRoot,/^hmac-sha256:v2:/);for(const [key,value] of indexed.archive.objects)if(key.startsWith('v2-admission-index/'))f.archive.objects.set(key,value);
  // Build a valid synthetic v14 pause carrying the real retained compacted root.
  const path=n=>`v2-control/${f.config.controlId}/${String(n).padStart(16,'0')}.json`,previous=JSON.parse(f.archive.objects.get(path(s.seq-1))),pause=JSON.parse(f.archive.objects.get(path(s.seq))),key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const sign=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));previous[7].splice(6,0,source.indexRoot,source.indexKeyId);previous[8]=await sign(previous.slice(0,8));pause[4]=previous[8];pause[7].splice(6,0,source.indexRoot,source.indexKeyId);pause[8]=await sign(pause.slice(0,8));f.archive.objects.set(path(s.seq-1),JSON.stringify(previous));f.archive.objects.set(path(s.seq),JSON.stringify(pause));
  f.config.indexKey=indexKey;f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,indexRoot:source.indexRoot,indexKeyId:source.indexKeyId,head:pause[8],lastBody:JSON.stringify(pause)}));
  const candidate={...q.candidate,pauseEvidence:pause[8]},closure=new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:pause[8]});await closure.close(candidate);
  const input={pauseSequence:s.seq,pauseHead:pause[8]},inventory=await f.instance.historicalAdmissionInventory(input);assert.equal(inventory.indexPresent,true);assert.equal(inventory.indexRoot,source.indexRoot);assert.equal(inventory.indexKeyId,source.indexKeyId);assert.equal(inventory.rows.length,1);
  f.config.indexKey=Buffer.alloc(32,14).toString('base64');await assert.rejects(f.instance.historicalAdmissionInventory(input),/index key changed/);f.config.indexKey=indexKey;
  const rootPath=`v2-admission-index/${f.config.controlId}/${source.indexRoot.slice('hmac-sha256:v2:'.length)}.json`,rootBody=f.archive.objects.get(rootPath);assert.ok(rootBody);f.archive.objects.delete(rootPath);await assert.rejects(f.instance.historicalAdmissionInventory(input),/node missing/);f.archive.objects.set(rootPath,rootBody);
 }finally{f.storage.db.close();indexed.storage.db.close();}
});
test('historical v14 admission inventory rejects a valid but oversized source set',async()=>{
 const q=await actualV12V13Closure(14,{v3:true}),{f,s}=q;
 try{
  for(let i=0;i<257;i++)f.storage.sql.exec('INSERT INTO v2_control_admissions VALUES(?,?,?,?,?,?)',`issuer:${String(i).padStart(4,'0')}`,2,'issuer-v2-dispatch','issuer-v2','hmac-sha256:v2:'+'a'.repeat(64),0);
  const rows=f.storage.sql.exec('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions ORDER BY id COLLATE BINARY').toArray(),key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),sign=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields))));
  const admissionSet=await sign(['cygnus.v2-operations.admission-set.v1',f.config.controlId,f.config.targetNamespace,rows]),event=JSON.parse(s.lastBody);event[7][2]=257;event[7][3]=257;event[7][5]=admissionSet;event[8]=await sign(event.slice(0,8));
  const path=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`;f.archive.objects.set(path,JSON.stringify(event));f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,outstanding:257,totalAdmissions:257,admissionSet,head:event[8],lastBody:JSON.stringify(event)}));
  await assert.rejects(f.instance.historicalAdmissionInventory({pauseSequence:s.seq,pauseHead:event[8]}),/exceeds bound/);
 }finally{f.storage.db.close();}
});
test('historical v14 admission inventory rejects a row changed during retained-event verification',async()=>{
 const q=await actualV12V13Closure(14,{v3:true,heldIssuer:true}),{f,s,candidate,closure}=q;
 try{
  await closure.close(candidate);const originalGet=f.archive.get,originalRow=f.storage.sql.exec('SELECT verifier FROM v2_control_admissions WHERE id=?','issuer:held').toArray()[0].verifier,pausePath=`v2-control/${f.config.controlId}/${String(s.seq).padStart(16,'0')}.json`;let changed=false;
  f.archive.get=async key=>{const result=await originalGet(key);if(key===pausePath&&!changed){changed=true;f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?','hmac-sha256:v2:'+'0'.repeat(64),'issuer:held');}return result;};
  await assert.rejects(f.instance.historicalAdmissionInventory({pauseSequence:s.seq,pauseHead:s.head}),/admission set changed|admission set differs/);assert.equal(changed,true);
  f.archive.get=originalGet;f.storage.sql.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',originalRow,'issuer:held');assert.equal((await f.instance.historicalAdmissionInventory({pauseSequence:s.seq,pauseHead:s.head})).rows.length,1);
 }finally{f.storage.db.close();}
});
for(const version of [14,16,17]) test(`source inventory Worker binds the real retained v${version} closure and actual source object`,async()=>{
 const q=await actualV12V13Closure(14,{v3:true,heldIssuer:true,...(version>=16?{v16:true}:{}),...(version===17?{v17:true}:{})}),{f,s,candidate,config}=q;let mf;
 try{
  await q.closure.close(candidate);
  const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),options).outputText;
  const control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'"),closure=(await load('../services/v2-generation-verified-target/src/index.ts')).replace("'./closure'","'./closure.js'"),closureCore=(await load('../services/v2-generation-verified-target/src/closure.ts')).replace("'../../v2-generation-authority/src/journal'","'../../v2-generation-authority/src/journal.js'");
  const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,value:await env[x.binding][x.method](x.input)})}catch(e){return Response.json({ok:false,error:String(e)})}}};`;
  mf=new Miniflare(convertV4MiniflareOptions({unsafeInspectDurableObjects:true,workers:[
   {name:'control',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:controlCode}],durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'control-archive'},bindings:{SOURCE_ADMISSION_INVENTORY_ENABLED:'true',CONTROL_ID:f.config.controlId,TARGET_NAMESPACE:f.config.targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:f.config.admissionKey,ADMISSION_INDEX_KEY:Buffer.alloc(32,13).toString('base64'),GENERATION_AUTHORITY_ID:config.authorityId,GENERATION_SOURCE_ROOT:config.sourceRoot,GENERATION:String(candidate.priorTarget.generation),GENERATION_SEAL_PUBLIC_KEY:f.config.generationSealPublicKey,SCHEDULER_STOP_PUBLIC_KEY:f.config.schedulerStopPublicKey,SCHEDULER_TRIGGER_STOP_PUBLIC_KEY:version>=16?config.schedulerTriggerPublicKey:'',SCHEDULER_STOP_OBJECT_ID:f.config.schedulerStopObjectId,VAULT_STOP_PUBLIC_KEY:f.config.vaultStopPublicKey,VAULT_STOP_OBJECT_ID:candidate.priorTarget.vaultObjectId},serviceBindings:{SOURCE_ADMISSION_CLOSURE:{name:'closure',entrypoint:'GenerationSourceClosureReader'}}},
   {name:'closure',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-generation-verified-target/src/index.js',contents:closure},{type:'ESModule',path:'services/v2-generation-verified-target/src/closure.js',contents:closureCore},{type:'ESModule',path:'services/v2-generation-authority/src/journal.js',contents:await load('../services/v2-generation-authority/src/journal.ts')}],r2Buckets:{CONTROL_JOURNAL:'control-archive',GENERATION_JOURNAL:'generation-archive'},bindings:{GENERATION_VERIFIER_ENABLED:'true',SOURCE_CLOSURE_ENABLED:'false',CONTROL_ID:config.controlId,TARGET_NAMESPACE:config.targetNamespace,PAUSE_SEQUENCE:String(config.pauseSequence),PAUSE_HEAD:config.pauseHead,CONTROL_KEY:config.controlKey,CLOSURE_KEY:config.fenceKey,GENERATION_KEY:config.generationKey,AUTHORITY_ID:config.authorityId,SOURCE_ROOT:config.sourceRoot,SCHEDULER_TRIGGER_PUBLIC_KEY:version>=16?config.schedulerTriggerPublicKey:'',SCHEDULER_OBJECT_ID:version>=16?config.schedulerObjectId:'',REQUIRE_COMPLETED_CLAIMS_SEAL:version===17?'true':'false'}},
   {name:'missing-pin-closure',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-generation-verified-target/src/index.js',contents:closure},{type:'ESModule',path:'services/v2-generation-verified-target/src/closure.js',contents:closureCore},{type:'ESModule',path:'services/v2-generation-authority/src/journal.js',contents:await load('../services/v2-generation-authority/src/journal.ts')}],r2Buckets:{CONTROL_JOURNAL:'control-archive',GENERATION_JOURNAL:'generation-archive'},bindings:{GENERATION_VERIFIER_ENABLED:'true',SOURCE_CLOSURE_ENABLED:'false',CONTROL_ID:config.controlId,TARGET_NAMESPACE:config.targetNamespace,PAUSE_SEQUENCE:String(config.pauseSequence),PAUSE_HEAD:config.pauseHead,CONTROL_KEY:config.controlKey,CLOSURE_KEY:config.fenceKey,GENERATION_KEY:config.generationKey,AUTHORITY_ID:config.authorityId,SOURCE_ROOT:config.sourceRoot,SCHEDULER_TRIGGER_PUBLIC_KEY:'',SCHEDULER_OBJECT_ID:version>=16?config.schedulerObjectId:'',REQUIRE_COMPLETED_CLAIMS_SEAL:version===17?'true':'false'}},
   {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{SOURCE:{name:'control',entrypoint:'V2SourceAdmissionInventory'},READER:{name:'closure',entrypoint:'GenerationSourceClosureReader'},MISSING_PIN:{name:'missing-pin-closure',entrypoint:'GenerationSourceClosureReader'}}}
  ]}));
  const controlArchive=await mf.getR2Bucket('CONTROL_ARCHIVE','control'),generationArchive=await mf.getR2Bucket('GENERATION_JOURNAL','closure');for(const [key,body] of f.archive.objects)await controlArchive.put(key,body);for(const [key,body] of q.ga.objects)await generationArchive.put(key,body);
  const ns=await mf.getDurableObjectNamespace('CONTROL','control'),objectId=ns.idFromName('control').toString(),stub=ns.getByName('control');await assert.rejects(stub.status(),/bootstrapped/);
  const storage=await mf.unsafeGetDurableObjectStorage('control','ControlState',{name:'control'}),saved=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,rows=f.storage.sql.exec('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions').toArray();await storage.exec('INSERT INTO v2_control VALUES(1,?)',saved);for(const row of rows)await storage.exec('INSERT INTO v2_control_admissions VALUES(?,?,?,?,?,?)',row.id,row.epoch,row.kind,row.owner,row.verifier,row.completed);
  const call=async(binding,method,input)=>(await(await(await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method,input})})).json()),input={pauseSequence:s.seq,pauseHead:s.head,objectId,candidate};
  if(version>=16)assert.equal((await call('MISSING_PIN','observe',candidate)).ok,false);assert.equal((await call('READER','close',candidate)).ok,false);assert.equal((await call('SOURCE','observe',{...input,objectId:'0'.repeat(64)})).ok,false);
  const result=await call('SOURCE','observe',input);assert.equal(result.ok,true,result.error);assert.equal(result.value.objectId,objectId);assert.equal(result.value.rows[0].id,'issuer:held');assert.equal(result.value.historical,true);assert.equal(result.value.currentSourceVerified,false);assert.equal(JSON.stringify(result.value).includes('cap:v1:'),false);
  assert.equal((await call('SOURCE','observe',{...input,candidate:{...candidate,pauseEvidence:'hmac-sha256:v2:'+'0'.repeat(64)}})).ok,false);
  const marker=`v2-control/${f.config.controlId}/${String(s.seq+1).padStart(16,'0')}.json`,markerBody=f.archive.objects.get(marker);await controlArchive.delete(marker);assert.equal((await call('SOURCE','observe',input)).ok,false);await controlArchive.put(marker,markerBody);
  await storage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?','hmac-sha256:v2:'+'0'.repeat(64),'issuer:held');assert.equal((await call('SOURCE','observe',input)).ok,false);
 }finally{if(mf)await mf.dispose();f.storage.db.close();}
});
for(const field of ['vaultObjectId','vaultStopKeyId','sealHead','signature']) test(`v14 source closure rejects authenticated but altered guarded ${field}`,async()=>{
 const q=await actualV12V13Closure(14,{v3:true}),{f,s,ga,candidate,config,RetainedPauseClosure}=q;try{
  const path=`v2-control/control-one/${String(s.seq).padStart(16,'0')}.json`,event=JSON.parse(f.archive.objects.get(path)),p=event[6].guardedSealProof;p[field]=field==='vaultObjectId'?'f'.repeat(64):field==='vaultStopKeyId'?'sha256:'+'f'.repeat(64):field==='sealHead'?'hmac-sha256:v2:'+'f'.repeat(64):'ecdsa-p256-sha256:'+'0'.repeat(128);
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);event[8]='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(event.slice(0,8)))));f.archive.objects.set(path,JSON.stringify(event));const changed={...candidate,pauseEvidence:event[8]},closure=new RetainedPauseClosure(f.archive,ga,{...config,pauseHead:event[8]});await assert.rejects(closure.close(changed),/unavailable/);
 }finally{f.storage.db.close();}
});

for(const version of [14,16,17]) test(`real v${version} source and closure feed the multi-source v15 target`,async()=>{
 const q=await actualV12V13Closure(14,{v3:true,heldIssuer:true,...(version>=16?{v16:true}:{}),...(version===17?{v17:true}:{})}),{f,s,ga,config}=q,indexed=controlFixture();let mf;
 try{
  // A real trie root is spliced into a synthetic event; source activation
  // and signer verification are test-only and do not establish live PITR.
  const indexKey=Buffer.alloc(32,13).toString('base64');indexed.config.indexKey=indexKey;indexed.instance=new V2OperationsControl(indexed.storage,indexed.archive,indexed.history,indexed.config);await indexed.instance.bootstrap();await simulateVerifiedActivation(indexed);
  const row={id:'compacted-burn',kind:'scheduler-start',capability:'cap:v1:'+'a'.repeat(64)},held=await indexed.instance.beginScheduler(row);await indexed.instance.finishScheduler(held);await indexed.instance.pause();await indexed.instance.enableAdmissionIndex();await indexed.instance.compactAdmission({id:row.id});
  const idx=JSON.parse(indexed.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);for(const [k,v] of indexed.archive.objects)if(k.startsWith('v2-admission-index/'))f.archive.objects.set(k,v);
  const path=n=>`v2-control/${f.config.controlId}/${String(n).padStart(16,'0')}.json`,prior=JSON.parse(f.archive.objects.get(path(s.seq-1))),pause=JSON.parse(f.archive.objects.get(path(s.seq))),key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),sign=async x=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(x))));
  prior[7].splice(6,0,idx.indexRoot,idx.indexKeyId);prior[8]=await sign(prior.slice(0,8));pause[4]=prior[8];pause[7].splice(6,0,idx.indexRoot,idx.indexKeyId);pause[8]=await sign(pause.slice(0,8));f.archive.objects.set(path(s.seq-1),JSON.stringify(prior));f.archive.objects.set(path(s.seq),JSON.stringify(pause));f.config.indexKey=indexKey;
  f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,indexRoot:idx.indexRoot,indexKeyId:idx.indexKeyId,head:pause[8],lastBody:JSON.stringify(pause)}));
  const candidate={...q.candidate,pauseEvidence:pause[8]},closureConfig={...config,pauseHead:pause[8]},closure=new q.RetainedPauseClosure(f.archive,ga,closureConfig);
  if(version>=16){
   // Even an event reauthenticated with the history key cannot substitute a
   // bad trigger-stop signature. No terminal marker may be created for it.
   const altered=structuredClone(pause);altered[6].schedulerStopProof.signature='ecdsa-p256-sha256:'+'0'.repeat(128);altered[8]=await sign(altered.slice(0,8));f.archive.objects.set(path(s.seq),JSON.stringify(altered));
   const rejected=new q.RetainedPauseClosure(f.archive,ga,{...config,pauseHead:altered[8]});await assert.rejects(rejected.close({...candidate,pauseEvidence:altered[8]}),/unavailable/);assert.equal(f.archive.objects.has(path(s.seq+1)),false);f.archive.objects.set(path(s.seq),JSON.stringify(pause));
  }
  await closure.close(candidate);
  const load=async file=>ts.transpileModule(await readFile(new URL(file,import.meta.url),'utf8'),options).outputText;
  let control=(await load('../services/v2-control/src/index.ts')).replace("'../../shared/v2-operations-control'","'../../shared/v2-operations-control.js'");
  control=control.replace('async historicalAdmissionInventory(input) {','async historicalAdmissionInventory(input) { await this.env.COUNT.put(crypto.randomUUID(), "source-do");').replace('V2SourceAdmissionInventory extends WorkerEntrypoint {\n    async observe(source) {','V2SourceAdmissionInventory extends WorkerEntrypoint {\n    async observe(source) { await this.env.COUNT.put(crypto.randomUUID(), "source-worker");');
  let closureWorker=(await load('../services/v2-generation-verified-target/src/index.ts')).replace("'./closure'","'./closure.js'");closureWorker=closureWorker.replace('GenerationSourceClosureReader extends WorkerEntrypoint {\n    observe(x) { return closure(this.env).observe(x); }','GenerationSourceClosureReader extends WorkerEntrypoint {\n    async observe(x) { await this.env.COUNT.put(crypto.randomUUID(), "closure"); return closure(this.env).observe(x); }');
  const closureCore=(await load('../services/v2-generation-verified-target/src/closure.ts')).replace("'../../v2-generation-authority/src/journal'","'../../v2-generation-authority/src/journal.js'");
  let seed=(await load('../services/v2-quarantine-seed/src/index.ts')).replace("'./seed'","'./seed.js'").replace("'./multi-seed'","'./multi-seed.js'");seed=seed.replace('MultiQuarantineSeedAdmin extends WorkerEntrypoint {\n    initialize() { return multi(this.env).initialize(); }','MultiQuarantineSeedAdmin extends WorkerEntrypoint {\n    async initialize() { await this.env.COUNT.put(crypto.randomUUID(), "seed"); return multi(this.env).initialize(); }');
  const ns=x=>'sha256:'+x.repeat(64),tag=x=>'hmac-sha256:v2:'+x.repeat(64),targetNs=ns('9'),legacyNs=ns('8'),retirementId='11111111-1111-1111-1111-111111111111',rowsKey=Buffer.alloc(32,33).toString('base64'),legacyRows=Array.from({length:13},(_,i)=>({id:`legacy-${String(i).padStart(2,'0')}`,epoch:1,kind:'gateway'}));
  const legacy={retained:true,provisional:true,sourceNamespace:legacyNs,retirementId,commitment:tag('8'),unresolvedAdmissions:legacyRows,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
  const fake=`import {WorkerEntrypoint} from 'cloudflare:workers';export class Legacy extends WorkerEntrypoint{async read(){await this.env.COUNT.put(crypto.randomUUID(),'legacy');return ${JSON.stringify(legacy)}}}export default {fetch(){return new Response(null,{status:404})}};`;
  const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({ok:true,value:(await env[x.service][x.method](x.input))??null});}catch(e){return Response.json({ok:false,error:String(e).slice(0,256)})}}};`;
  const sourceBindings={SOURCE_ADMISSION_INVENTORY_ENABLED:'true',CONTROL_ID:f.config.controlId,TARGET_NAMESPACE:f.config.targetNamespace,HISTORY_KEY:historyKey,ADMISSION_KEY:f.config.admissionKey,ADMISSION_INDEX_KEY:indexKey,GENERATION_AUTHORITY_ID:config.authorityId,GENERATION_SOURCE_ROOT:config.sourceRoot,GENERATION:String(candidate.priorTarget.generation),GENERATION_SEAL_PUBLIC_KEY:f.config.generationSealPublicKey,SCHEDULER_STOP_PUBLIC_KEY:f.config.schedulerStopPublicKey,SCHEDULER_TRIGGER_STOP_PUBLIC_KEY:version>=16?config.schedulerTriggerPublicKey:'',SCHEDULER_STOP_OBJECT_ID:f.config.schedulerStopObjectId,VAULT_STOP_PUBLIC_KEY:f.config.vaultStopPublicKey,VAULT_STOP_OBJECT_ID:candidate.priorTarget.vaultObjectId};
  const seedBindings={MULTI_ENABLED:'true',CONTROL_ID:'target-control',TARGET_NAMESPACE:targetNs,SOURCE_NAMESPACE:legacyNs,RETIREMENT_ID:retirementId,ANCHOR_ID:'anchor',SEED_KEY:Buffer.alloc(32,31).toString('base64'),MULTI_ENCRYPTION_KEY:Buffer.alloc(32,32).toString('base64'),MULTI_ROWS_KEY:rowsKey,V2_SOURCE_CONTROL_ID:f.config.controlId,V2_SOURCE_NAMESPACE:f.config.targetNamespace,V2_SOURCE_OBJECT_ID:'0'.repeat(64),V2_PAUSE_SEQUENCE:String(s.seq),V2_PAUSE_HEAD:pause[8],V2_CANDIDATE:JSON.stringify(candidate)};
  const targetBindings={CONTROL_ID:'target-control',TARGET_NAMESPACE:targetNs,HISTORY_KEY:Buffer.alloc(32,34).toString('base64'),ADMISSION_KEY:Buffer.alloc(32,35).toString('base64'),ADMISSION_INDEX_KEY:Buffer.alloc(32,36).toString('base64'),QUARANTINE_SEED_ENABLED:'true',QUARANTINE_IMPORT_ENABLED:'true',QUARANTINE_SOURCE_NAMESPACE:legacyNs,QUARANTINE_SEED_RETIREMENT_ID:retirementId,MULTI_SEED_ENABLED:'true',MULTI_IMPORT_ENABLED:'true',MULTI_ROWS_KEY:rowsKey,MULTI_SOURCE_CONTROL_ID:f.config.controlId,MULTI_SOURCE_NAMESPACE:f.config.targetNamespace,MULTI_SOURCE_OBJECT_ID:'0'.repeat(64),MULTI_PAUSE_SEQUENCE:String(s.seq),MULTI_PAUSE_HEAD:pause[8]};
  const controlModules=[{type:'ESModule',path:'services/v2-control/src/index.js',contents:control},{type:'ESModule',path:'services/shared/v2-operations-control.js',contents:controlCode}],closureModules=[{type:'ESModule',path:'services/v2-generation-verified-target/src/index.js',contents:closureWorker},{type:'ESModule',path:'services/v2-generation-verified-target/src/closure.js',contents:closureCore},{type:'ESModule',path:'services/v2-generation-authority/src/journal.js',contents:await load('../services/v2-generation-authority/src/journal.ts')}];
  const spec={unsafeInspectDurableObjects:true,workers:[
   {name:'source-control',compatibilityDate:'2026-11-30',modules:controlModules,durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'source-archive',COUNT:'counter'},bindings:sourceBindings,serviceBindings:{SOURCE_ADMISSION_CLOSURE:{name:'closure',entrypoint:'GenerationSourceClosureReader'}}},
   {name:'closure',compatibilityDate:'2026-11-30',modules:closureModules,r2Buckets:{CONTROL_JOURNAL:'source-archive',GENERATION_JOURNAL:'generation-archive',COUNT:'counter'},bindings:{GENERATION_VERIFIER_ENABLED:'true',SOURCE_CLOSURE_ENABLED:'false',CONTROL_ID:config.controlId,TARGET_NAMESPACE:config.targetNamespace,PAUSE_SEQUENCE:String(s.seq),PAUSE_HEAD:pause[8],CONTROL_KEY:config.controlKey,CLOSURE_KEY:config.fenceKey,GENERATION_KEY:config.generationKey,AUTHORITY_ID:config.authorityId,SOURCE_ROOT:config.sourceRoot,SCHEDULER_TRIGGER_PUBLIC_KEY:version>=16?config.schedulerTriggerPublicKey:'',SCHEDULER_OBJECT_ID:version>=16?config.schedulerObjectId:'',REQUIRE_COMPLETED_CLAIMS_SEAL:version===17?'true':'false'}},
   {name:'legacy',compatibilityDate:'2026-11-30',modules:true,script:fake,r2Buckets:{COUNT:'counter'}},
   {name:'seed',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'services/v2-quarantine-seed/src/index.js',contents:seed},{type:'ESModule',path:'services/v2-quarantine-seed/src/seed.js',contents:await load('../services/v2-quarantine-seed/src/seed.ts')},{type:'ESModule',path:'services/v2-quarantine-seed/src/multi-seed.js',contents:await load('../services/v2-quarantine-seed/src/multi-seed.ts')}],r2Buckets:{JOURNAL:'seed-archive',COUNT:'counter'},bindings:seedBindings,serviceBindings:{WITNESS:{name:'legacy',entrypoint:'Legacy'},V2_SOURCE:{name:'source-control',entrypoint:'V2SourceAdmissionInventory'},V2_CLOSURE:{name:'closure',entrypoint:'GenerationSourceClosureReader'}}},
   {name:'target-control',compatibilityDate:'2026-11-30',modules:controlModules,durableObjects:{CONTROL:{className:'ControlState',useSQLite:true}},r2Buckets:{CONTROL_ARCHIVE:'target-archive',COUNT:'counter'},bindings:targetBindings,serviceBindings:{HISTORY:{name:'seed',entrypoint:'MultiQuarantineSeedReader'},QUARANTINE_WITNESS:{name:'legacy',entrypoint:'Legacy'},MULTI_INVENTORY:{name:'seed',entrypoint:'MultiQuarantineSeedInventory'}}},
   {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{SEED:{name:'seed',entrypoint:'MultiQuarantineSeedAdmin'},BOOT:{name:'target-control',entrypoint:'V2OperationsBootstrap'},GATE:{name:'target-control',entrypoint:'V2MigrationGate'},LEGACY:{name:'target-control',entrypoint:'V2QuarantineImport'},MULTI:{name:'target-control',entrypoint:'V2MultiQuarantineImport'}}}
  ]};
  mf=new Miniflare(convertV4MiniflareOptions(spec));const sourceNs=await mf.getDurableObjectNamespace('CONTROL','source-control'),sourceId=sourceNs.idFromName('control').toString();seedBindings.V2_SOURCE_OBJECT_ID=sourceId;targetBindings.MULTI_SOURCE_OBJECT_ID=sourceId;await mf.setOptions(convertV4MiniflareOptions(spec));
  const archive=await mf.getR2Bucket('CONTROL_ARCHIVE','source-control'),generationArchive=await mf.getR2Bucket('GENERATION_JOURNAL','closure');for(const [k,v] of f.archive.objects)await archive.put(k,v);for(const [k,v] of ga.objects)await generationArchive.put(k,v);
  const stub=(await mf.getDurableObjectNamespace('CONTROL','source-control')).getByName('control');await assert.rejects(stub.status(),/bootstrapped/);const storage=await mf.unsafeGetDurableObjectStorage('source-control','ControlState',{name:'control'}),saved=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,rows=f.storage.sql.exec('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions').toArray();await storage.exec('INSERT INTO v2_control VALUES(1,?)',saved);for(const r of rows)await storage.exec('INSERT INTO v2_control_admissions VALUES(?,?,?,?,?,?)',r.id,r.epoch,r.kind,r.owner,r.verifier,r.completed);
  const call=async(service,method,input)=>(await(await(await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({service,method,input})})).json());
  const originalVerifier=rows[0].verifier;await storage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',tag('0'),'issuer:held');assert.equal((await call('SEED','initialize',{})).ok,false);await storage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',originalVerifier,'issuer:held');
  const rootPath=`v2-admission-index/${f.config.controlId}/${idx.indexRoot.slice('hmac-sha256:v2:'.length)}.json`,rootBody=await(await archive.get(rootPath)).text();await archive.delete(rootPath);assert.equal((await call('SEED','initialize',{})).ok,false);await archive.put(rootPath,rootBody);
  const counter=await mf.getR2Bucket('COUNT','seed'),priorCounters=await counter.list();for(const object of priorCounters.objects)await counter.delete(object.key);
  const initialized=await call('SEED','initialize',{});assert.equal(initialized.ok,true,initialized.error);assert.equal(initialized.value.identity.count,13);assert.equal(initialized.value.identity.v2.count,1);assert.equal(initialized.value.identity.v2.indexRoot,idx.indexRoot);assert.equal(initialized.value.activationAuthorized,false);
  const objects=await counter.list(),counts={};for(const object of objects.objects){const category=await(await counter.get(object.key)).text();counts[category]=(counts[category]??0)+1;}assert.deepEqual(counts,{seed:1,closure:9,legacy:3,'source-worker':2,'source-do':4});
  assert.equal((await call('BOOT','bootstrap',{})).ok,true);const lease={id:'migration',capability:'cap:v1:'+'a'.repeat(64),contextDigest:tag('a')},acquired=await call('GATE','acquire',lease);assert.equal(acquired.ok,true,acquired.error);lease.epoch=acquired.value.epoch;lease.evidenceDigest=tag('b');assert.equal((await call('GATE','bindEvidence',lease)).ok,true);
  assert.equal((await call('LEGACY','import',{lease,retirementId,offset:0})).value.nextOffset,8);assert.equal((await call('LEGACY','import',{lease,retirementId,offset:8})).value.complete,true);const imported=await call('MULTI','import',{lease,offset:0});assert.equal(imported.ok,true,imported.error);assert.equal(imported.value.complete,true);const observed=await call('MULTI','assertV2Imported',{lease});assert.equal(observed.ok,true,observed.error);assert.equal(observed.value.indexEnforced,false);assert.equal(observed.value.activationAuthorized,false);
  const targetStorage=await mf.unsafeGetDurableObjectStorage('target-control','ControlState',{name:'control'}),staged=await targetStorage.exec('SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions ORDER BY id');
  const targetKey=await crypto.subtle.importKey('raw',Buffer.alloc(32,35),{name:'HMAC',hash:'SHA-256'},false,['sign']),targetMac=async fields=>'hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',targetKey,enc.encode(JSON.stringify(fields))));
  const expectedLegacy=[];for(const r of legacyRows)expectedLegacy.push({id:r.id,epoch:r.epoch,kind:r.kind,owner:'legacy-v1-quarantine',verifier:await targetMac(['cygnus.v2-operations.quarantine-admission.v1','target-control',targetNs,lease.id,lease.epoch,legacyNs,retirementId,legacy.commitment,r]),completed:2});
  assert.deepEqual(staged.filter(x=>x.owner==='legacy-v1-quarantine'),expectedLegacy);
  const sourceRow=rows.find(x=>x.id==='issuer:held');assert.ok(sourceRow);const expectedV2Id='qv2:'+(await targetMac(['cygnus.v2-operations.source-quarantine-id.v1','target-control',targetNs,f.config.controlId,f.config.targetNamespace,sourceId,sourceRow.id])).slice('hmac-sha256:v2:'.length);
  const expectedV2={id:expectedV2Id,epoch:sourceRow.epoch,kind:'source-v2-admission',owner:'source-v2-quarantine',verifier:await targetMac(['cygnus.v2-operations.source-quarantine-row.v1','target-control',targetNs,initialized.value.digest,initialized.value.identity.v2,expectedV2Id,sourceRow]),completed:2};
  assert.deepEqual(staged.filter(x=>x.owner==='source-v2-quarantine'),[expectedV2]);assert.equal(staged.length,expectedLegacy.length+1);assert.equal(staged.some(x=>x.id==='issuer:held'),false);
  await targetStorage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',tag('0'),expectedV2Id);assert.equal((await call('MULTI','assertV2Imported',{lease})).ok,false);await targetStorage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',expectedV2.verifier,expectedV2Id);assert.equal((await call('MULTI','assertV2Imported',{lease})).ok,true);
  const seedArchive=await mf.getR2Bucket('JOURNAL','seed'),rowsPath=`v2-quarantine-seed/${targetNs}/target-control-multi-rows.json`,encryptedRows=await(await seedArchive.get(rowsPath)).text();await seedArchive.put(rowsPath,encryptedRows+' ');assert.equal((await call('MULTI','assertV2Imported',{lease})).ok,false);await seedArchive.put(rowsPath,encryptedRows);assert.equal((await call('MULTI','assertV2Imported',{lease})).ok,true);
  const marker=path(s.seq+1),markerBody=await(await archive.get(marker)).text();await archive.delete(marker);assert.equal((await call('MULTI','assertV2Imported',{lease})).ok,false);await archive.put(marker,markerBody);
  await storage.exec('UPDATE v2_control_admissions SET verifier=? WHERE id=?',tag('0'),'issuer:held');const later=await call('SEED','initialize',{});assert.equal(later.ok,true);assert.equal(later.value.activationAuthorized,false); // retained historical evidence only
 }finally{if(mf)await mf.dispose();f.storage.db.close();indexed.storage.db.close();}
});

test('v17 completed-claims seal fences the prior v16 control and a restored predecessor',async()=>{
 const x=await v14Fixture(),{f}=x,trigger=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 try{
  f.config.schedulerStopTriggerPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',trigger.publicKey)).toString('base64');
  const proofs=await v14PauseProofs(x);await f.instance.pauseAfterVaultAndGuardedGeneration(proofs.vaultProof,proofs.schedulerProof,proofs.sealProof);await f.instance.enableSchedulerTriggerStop();
  const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  assert.deepEqual(await f.instance.enableCompletedClaimsSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;
  const source=await readFile(new URL('./fixtures/v2-operations-control-before-completed-claims.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);
  assert.deepEqual(await f.instance.enableCompletedClaimsSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
 }finally{f.storage.db.close();}
});

async function v19ControlFixture(){
 const x=await v14Fixture(),{f}=x,trigger=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 f.config.schedulerStopTriggerPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',trigger.publicKey)).toString('base64');
 const v14=await v14PauseProofs(x);await f.instance.pauseAfterVaultAndGuardedGeneration(v14.vaultProof,v14.schedulerProof,v14.sealProof);
 await f.instance.enableSchedulerTriggerStop();await f.instance.enableCompletedClaimsSeal();
 Object.assign(f.config,{drainedClaimsEnabled:true,drainedBridgeObjectId:'e'.repeat(64),drainedVaultId:'a'.repeat(26),drainedStageKeyId:'sha256:'+'8'.repeat(64),drainedBridgeReceiptKeyId:'sha256:'+'9'.repeat(64)});
 return {...x,trigger};
}
async function v19SyntheticRunning(f){
 const s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),fields=['cygnus.v2-operations.control-event.v19-drained-claims-seal',f.config.controlId,f.config.targetNamespace,s.seq+1,s.head,'test-activation',{},[s.epoch,false,0,s.totalAdmissions,null,s.admissionSet,1,s.schedulerStopProtocol,s.generationSealProtocol,s.vaultStopProtocol,1,1,s.schedulerTriggerStopKey,1,s.drainedClaimsProtocol]],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const digest='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),body=JSON.stringify([...fields,digest]);f.archive.objects.set(`v2-control/control-one/${String(s.seq+1).padStart(16,'0')}.json`,body);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...s,seq:s.seq+1,maintenance:false,head:digest,lastBody:body}));
}
function v19SignatureFields(p){return ['cygnus.generation.seal-proof.v5-drained-claims',p.authorityId,p.sourceRoot,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.controlId,p.targetNamespace,p.controlEpoch,p.stageKeyId,p.bridgeReceiptKeyId,p.vaultStopKeyId,p.drainSequence,p.drainHead,p.sealSequence,p.sealHead,p.vaultStopSignature,p.recordedClaimsCompleted,p.quiescenceVerified,p.activationAuthorized];}
async function v19Proofs(x){
 const {f,trigger,vault,seal}=x,s=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),sign=async(pair,fields)=>'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,enc.encode(JSON.stringify(fields))));
 const v={controlId:f.config.controlId,targetNamespace:f.config.targetNamespace,vaultObjectId:f.config.vaultStopObjectId,epoch:s.epoch};v.signature=await sign(vault,['cygnus.v2-vault.local-stop.v1',v.controlId,v.targetNamespace,v.vaultObjectId,v.epoch]);
 const t={controlId:v.controlId,targetNamespace:v.targetNamespace,schedulerObjectId:f.config.schedulerStopObjectId,epoch:s.epoch};t.signature=await sign(trigger,['cygnus.v2-scheduler.local-stop.v2-triggers',t.controlId,t.targetNamespace,t.schedulerObjectId,t.epoch]);
 const pin=s.drainedClaimsProtocol,p={authorityId:f.config.generationAuthorityId,sourceRoot:f.config.generationSourceRoot,generation:f.config.generation,bridgeObjectId:pin.bridgeObjectId,vaultObjectId:pin.vaultObjectId,vaultId:pin.vaultId,controlId:v.controlId,targetNamespace:v.targetNamespace,controlEpoch:v.epoch,stageKeyId:pin.stageKeyId,bridgeReceiptKeyId:pin.bridgeReceiptKeyId,vaultStopKeyId:pin.vaultStopKeyId,drainSequence:3,drainHead:'hmac-sha256:v2:'+'a'.repeat(64),sealSequence:5,sealHead:'hmac-sha256:v2:'+'b'.repeat(64),vaultStopSignature:v.signature,recordedClaimsCompleted:true,quiescenceVerified:false,activationAuthorized:false};
 p.signature=await sign(seal,v19SignatureFields(p));return {v,t,p};
}

test('v19 upgrade is gated, persists exact pins, and rejects the prior reader and a restored predecessor',async()=>{
 const x=await v19ControlFixture(),{f}=x;try{
  const before=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state;f.config.drainedClaimsEnabled=false;await assert.rejects(f.instance.enableDrainedClaimsSeal(),/unavailable/);f.config.drainedClaimsEnabled=true;
  assert.deepEqual(await f.instance.enableDrainedClaimsSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
  const after=f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state,state=JSON.parse(after);assert.equal(JSON.parse(state.lastBody)[0],'cygnus.v2-operations.control-event.v19-drained-claims-seal');
  assert.equal(state.drainedClaimsProtocol.bridgeObjectId,f.config.drainedBridgeObjectId);assert.equal(state.drainedClaimsProtocol.vaultId,f.config.drainedVaultId);assert.equal(state.drainedClaimsProtocol.stageKeyId,f.config.drainedStageKeyId);assert.equal(state.drainedClaimsProtocol.bridgeReceiptKeyId,f.config.drainedBridgeReceiptKeyId);
  const source=await readFile(new URL('./fixtures/v2-operations-control-before-drained-claims.ts',import.meta.url),'utf8'),js=ts.transpileModule(source,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(js).toString('base64')),old=new Old(f.storage,f.archive,f.history,f.config);
  await assert.rejects(old.status(),/current event differs/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',before);await assert.rejects(old.status(),/rollback|missing event/);await assert.rejects(f.instance.status(),/rollback|missing event/);f.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',after);
  f.config.drainedStageKeyId='sha256:'+'7'.repeat(64);await assert.rejects(f.instance.status(),/invalid state/);f.config.drainedStageKeyId=state.drainedClaimsProtocol.stageKeyId;
  assert.deepEqual(await f.instance.enableDrainedClaimsSeal(),{enabled:true,quiescenceVerified:false,activationAuthorized:false});
 }finally{f.storage.db.close();}
});

test('v19 pause requires all pinned v5 fields, exact Vault stop and trigger signature and never accepts v4',async()=>{
 const x=await v19ControlFixture(),{f}=x;try{
  const beforeUpgrade=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);
  await f.instance.enableDrainedClaimsSeal();await v19SyntheticRunning(f);const {v,t,p}=await v19Proofs(x);
  const v4={authorityId:p.authorityId,sourceRoot:p.sourceRoot,controlId:p.controlId,targetNamespace:p.targetNamespace,controlEpoch:p.controlEpoch,generation:p.generation,sealSequence:p.sealSequence,sealHead:p.sealHead,vaultObjectId:p.vaultObjectId,vaultStopKeyId:p.vaultStopKeyId};
  const v4Fields=['cygnus.generation.seal-proof.v4-completed-claims',v4.authorityId,v4.sourceRoot,v4.controlId,v4.targetNamespace,v4.controlEpoch,v4.generation,v4.sealSequence,v4.sealHead,v4.vaultObjectId,v4.vaultStopKeyId];v4.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(v4Fields))));
  // The exact same current-epoch proofs succeed against a separate synthetic
  // v17 control, establishing that v19, not malformed evidence, denies them.
  const oldSource=await readFile(new URL('./fixtures/v2-operations-control-before-drained-claims.ts',import.meta.url),'utf8'),oldCode=ts.transpileModule(oldSource,options).outputText,{V2OperationsControl:Old}=await import('data:text/javascript;base64,'+Buffer.from(oldCode).toString('base64')),oldStorage=fixtureStorage(),oldArchive=fixtureArchive([...f.archive.objects]);
  try{
   const summary=JSON.parse(beforeUpgrade.lastBody)[7];summary[1]=false;const oldEvent=['cygnus.v2-operations.control-event.v17-completed-claims-seal',f.config.controlId,f.config.targetNamespace,beforeUpgrade.seq+1,beforeUpgrade.head,'test-activation',{},summary],key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),head='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(oldEvent))));oldEvent.push(head);
   for(const name of [...oldArchive.objects.keys()])if(name.startsWith('v2-control/control-one/')&&Number(name.split('/').at(-1).slice(0,-5))>beforeUpgrade.seq)oldArchive.objects.delete(name);
   oldArchive.objects.set(`v2-control/control-one/${String(beforeUpgrade.seq+1).padStart(16,'0')}.json`,JSON.stringify(oldEvent));const old=new Old(oldStorage,oldArchive,f.history,f.config);oldStorage.sql.exec('INSERT INTO v2_control (id,state) VALUES (1,?)',JSON.stringify({...beforeUpgrade,seq:beforeUpgrade.seq+1,maintenance:false,head,lastBody:JSON.stringify(oldEvent)}));
   const accepted=await old.pauseAfterVaultAndGuardedGeneration(v,t,v4);assert.equal(accepted.maintenance,true);
  }finally{oldStorage.db.close();}
  await assert.rejects(f.instance.pauseAfterVaultAndGuardedGeneration(v,t,v4),/unavailable/);
  for(const change of [{authorityId:'other'},{sourceRoot:'sha256:'+'f'.repeat(64)},{generation:p.generation+1},{bridgeObjectId:'f'.repeat(64)},{vaultObjectId:'f'.repeat(64)},{vaultId:'b'.repeat(26)},{controlEpoch:p.controlEpoch+1},{stageKeyId:'sha256:'+'7'.repeat(64)},{bridgeReceiptKeyId:'sha256:'+'7'.repeat(64)},{vaultStopKeyId:'sha256:'+'7'.repeat(64)},{drainSequence:5},{drainHead:p.sealHead},{vaultStopSignature:'ecdsa-p256-sha256:'+'0'.repeat(128)},{recordedClaimsCompleted:false},{quiescenceVerified:true},{activationAuthorized:true},{signature:'ecdsa-p256-sha256:'+'0'.repeat(128)}])await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,{...p,...change}),/unavailable/);
  // Re-sign altered evidence with the authority key to exercise pins and shape,
  // rather than merely exercising signature failure.
  for(const change of [{bridgeObjectId:'f'.repeat(64)},{vaultObjectId:'f'.repeat(64)},{vaultId:'b'.repeat(26)},{stageKeyId:'sha256:'+'7'.repeat(64)},{bridgeReceiptKeyId:'sha256:'+'7'.repeat(64)},{vaultStopKeyId:'sha256:'+'7'.repeat(64)},{drainSequence:p.sealSequence},{recordedClaimsCompleted:false},{quiescenceVerified:true},{activationAuthorized:true}]){
   const altered={...p,...change};altered.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(v19SignatureFields(altered)))));await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,altered),/unavailable/);
  }
  const otherStop={...t,schedulerObjectId:'f'.repeat(64)};otherStop.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.trigger.privateKey,enc.encode(JSON.stringify(['cygnus.v2-scheduler.local-stop.v2-triggers',otherStop.controlId,otherStop.targetNamespace,otherStop.schedulerObjectId,otherStop.epoch]))));await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,otherStop,p),/unavailable/);
  const otherVault={...v,vaultObjectId:'f'.repeat(64)};otherVault.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.vault.privateKey,enc.encode(JSON.stringify(['cygnus.v2-vault.local-stop.v1',otherVault.controlId,otherVault.targetNamespace,otherVault.vaultObjectId,otherVault.epoch]))));const otherVaultSeal={...p,vaultObjectId:otherVault.vaultObjectId,vaultStopSignature:otherVault.signature};otherVaultSeal.signature='ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(v19SignatureFields(otherVaultSeal)))));await assert.rejects(f.instance.pauseAfterDrainedGeneration(otherVault,t,otherVaultSeal),/unavailable/);
  await assert.rejects(f.instance.pauseAfterDrainedGeneration({...v,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)},t,p),/unavailable/);await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,{...t,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)},p),/unavailable/);await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,{...t,extra:true},p),/unavailable/);
  f.config.drainedClaimsEnabled=false;await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,p),/unavailable/);f.config.drainedClaimsEnabled=true;
  const result=await f.instance.pauseAfterDrainedGeneration(v,t,p);assert.equal(result.maintenance,true);assert.equal(result.activationAuthorized,false);assert.equal(result.quiescenceVerified,false);
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state),event=JSON.parse(state.lastBody);assert.equal(event[0],'cygnus.v2-operations.control-event.v19-drained-claims-seal');assert.deepEqual(event[6].drainedSealProof,p);assert.equal(event[6].vaultStopProof.signature,p.vaultStopSignature);
  assert.deepEqual(await f.instance.pauseAfterDrainedGeneration(v,t,p),result);await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,{...p,sealHead:'hmac-sha256:v2:'+'f'.repeat(64)}),/unavailable/);const key=`v2-control/control-one/${String(state.seq).padStart(16,'0')}.json`,body=f.archive.objects.get(key);f.archive.objects.delete(key);await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,p),/rollback|missing event/);f.archive.objects.set(key,body);
  await assert.rejects(f.instance.acquireRestore({id:'restore',expectedRevision:12,expectedDigest:'hmac-sha256:v2:'+'e'.repeat(64)}),/unavailable/);
 }finally{f.storage.db.close();}
});

test('v19 pause reconciles only the retained terminal and exact Vault signature after a lost acknowledgement',async()=>{
 const x=await v19ControlFixture(),{f}=x;try{
  await f.instance.enableDrainedClaimsSeal();await v19SyntheticRunning(f);const {v,t,p}=await v19Proofs(x),put=f.archive.put,get=f.archive.get;let unreadable=false;
  f.archive.put=async(k,b,o)=>{const result=await put(k,b,o);if(JSON.parse(b)[5]==='pause'){unreadable=true;throw Error('lost acknowledgement');}return result;};f.archive.get=async k=>{if(unreadable)throw Error('journal read unavailable');return get(k);};
  await assert.rejects(f.instance.pauseAfterDrainedGeneration(v,t,p),/journal read unavailable/);unreadable=false;f.archive.put=put;
  const alternateVault={...v,signature:'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.vault.privateKey,enc.encode(JSON.stringify(['cygnus.v2-vault.local-stop.v1',v.controlId,v.targetNamespace,v.vaultObjectId,v.epoch]))))};
  assert.notEqual(alternateVault.signature,v.signature);await assert.rejects(f.instance.pauseAfterDrainedGeneration(alternateVault,t,p),/unavailable/);
  const fields=['cygnus.generation.seal-proof.v5-drained-claims',p.authorityId,p.sourceRoot,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.controlId,p.targetNamespace,p.controlEpoch,p.stageKeyId,p.bridgeReceiptKeyId,p.vaultStopKeyId,p.drainSequence,p.drainHead,p.sealSequence,p.sealHead,p.vaultStopSignature,p.recordedClaimsCompleted,p.quiescenceVerified,p.activationAuthorized],again={...p,signature:'ecdsa-p256-sha256:'+hex(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},x.seal.privateKey,enc.encode(JSON.stringify(fields))))};
  const result=await f.instance.pauseAfterDrainedGeneration(v,t,again);assert.equal(result.maintenance,true);assert.equal(result.activationAuthorized,false);
  const state=JSON.parse(f.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0].state);assert.equal(JSON.parse(state.lastBody)[6].drainedSealProof.signature,p.signature);
 }finally{f.storage.db.close();}
});
