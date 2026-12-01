import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const options = { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } };
const codec = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-v2.ts', import.meta.url), 'utf8'), options).outputText;
const codecUrl = `data:text/javascript;base64,${Buffer.from(codec).toString('base64')}`;
const { createSchedulerHistorySegment } = await import(codecUrl);
const receipt = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-receipt.ts', import.meta.url), 'utf8'), options).outputText;
const receiptUrl = `data:text/javascript;base64,${Buffer.from(receipt).toString('base64')}`;
const target = ts.transpileModule(await readFile(new URL('../services/shared/scheduler-history-target.ts', import.meta.url), 'utf8'), options).outputText
  .replace("'./scheduler-history-v2'", `'${codecUrl}'`).replace("'./scheduler-history-receipt'", `'${receiptUrl}'`);
const { SchedulerHistoryTarget, parseSnapshot, validateImportedFields } = await import(`data:text/javascript;base64,${Buffer.from(target).toString('base64')}`);

const key = Buffer.alloc(32, 71).toString('base64');
const base = { sourceNamespace: 'sha256:' + 'a'.repeat(64), targetNamespace: 'sha256:' + 'b'.repeat(64), migrationId: 'migration-one', keyId: 'key-one', epoch: 3 };
const anchorId = 'anchor-one', anchorKeyId = 'independent-anchor-key-one', receiptKeyId = 'coordinator-key-one';
const hex = value => Buffer.from(value).toString('hex');
const encoder = new TextEncoder();
async function proof(end, finalCommitment, pair, receiptPair, proofAnchorId = anchorId) {
  const macKey = await crypto.subtle.importKey('raw', Buffer.from(key, 'base64'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = async fields => 'hmac-sha256:v2:' + hex(await crypto.subtle.sign('HMAC', macKey, encoder.encode(JSON.stringify(fields))));
  const keyCommitment = await mac(['cygnus.scheduler-migration.history-key-commitment.v1', base.sourceNamespace, base.targetNamespace, base.migrationId, base.keyId]);
  const anchorFields = ['cygnus.scheduler-migration.high-water-anchor.v2', proofAnchorId, anchorKeyId, base.sourceNamespace, base.targetNamespace,
    base.migrationId, base.epoch, base.keyId, keyCommitment, end, 'operations-bookmark', 'scheduler-bookmark', 'recovery-admission', 'sha256:'+'f'.repeat(64)];
  const signature = 'ecdsa-p256-sha256:' + hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, encoder.encode(JSON.stringify(anchorFields))));
  const signReceipt = async fields => 'ecdsa-p256-sha256:' + hex(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, receiptPair.privateKey, encoder.encode(JSON.stringify(fields))));
  const receiptFields = ['cygnus.scheduler-migration.completion-receipt.v1', proofAnchorId, base.sourceNamespace, base.targetNamespace,
    base.migrationId, base.epoch, base.keyId, end, finalCommitment, signature, receiptKeyId];
  return { anchor: JSON.stringify([...anchorFields, signature]), receipt: JSON.stringify([...receiptFields, await signReceipt(receiptFields)]), signReceipt };
}
function job(id, state = 'complete', path = 'alpha', extra = 0) {
  return { id, path, state, job: JSON.stringify({ jobId: id, path, state, accountId: 'account-one', serviceTokenId: 'token-one', refreshSeconds: extra }) };
}
function snapshot(jobs) { return JSON.stringify({ schedules: [], pendingSchedules: [], jobs, adoption: [] }); }

test('migration field boundary rejects legacy extras without modifying source data', () => {
  const config = { path: 'alpha', consumers: [{ role: 'reader', subject: 'workload' }] };
  const good = { schedules: [{ path: 'alpha', config: JSON.stringify(config), next_due: 0 }], pendingSchedules: [], jobs: [job('job-a')], adoption: [] };
  validateImportedFields(parseSnapshot(JSON.stringify(good)));
  const variants = [
    { ...good, schedules: [{ ...good.schedules[0], config: JSON.stringify({ ...config, secret: 'legacy' }) }] },
    { ...good, schedules: [{ ...good.schedules[0], config: JSON.stringify({ ...config, consumers: [{ ...config.consumers[0], token: 'legacy' }] }) }] },
    { ...good, jobs: [{ ...good.jobs[0], job: JSON.stringify({ ...JSON.parse(good.jobs[0].job), secret: 'legacy' }) }] },
  ];
  for (const value of variants) {
    const source = JSON.stringify(value);
    assert.throws(() => validateImportedFields(parseSnapshot(source)), /legacy fields require reconciliation/);
    assert.equal(JSON.stringify(value), source);
  }
});

async function fixture(snapshots) {
  const objects = new Map(); let previous = null;
  for (let n = 0; n < snapshots.length; n++) {
    const identity = { ...base, firstRevision: n + 1, previousCommitment: previous };
    const value = await createSchedulerHistorySegment(identity, [{ revision: n + 1, snapshot: snapshots[n] }], key);
    previous = JSON.parse(value).at(-1);
    objects.set(`scheduler-history-v2/${base.targetNamespace}/migration-one/${n + 1}.json`, value);
  }
  const db = new DatabaseSync(':memory:');
  const storage = { sql: { exec(query, ...bindings) {
    const statement = db.prepare(query); const rows = statement.columns().length ? statement.all(...bindings) : (statement.run(...bindings), []);
    return { toArray: () => rows };
  } }, transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  const archive = { async get(name) { const value = objects.get(name); return value === undefined ? null : { size: Buffer.byteLength(value), text: async () => value }; } };
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const receiptPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const anchorPublicKey = Buffer.from(await crypto.subtle.exportKey('spki', pair.publicKey)).toString('base64');
  const receiptPublicKey = Buffer.from(await crypto.subtle.exportKey('spki', receiptPair.publicKey)).toString('base64');
  const evidence = await proof(snapshots.length, previous, pair, receiptPair);
  const config = { ...base, anchorId, anchorKeyId, anchorPublicKey, receiptKeyId, receiptPublicKey, anchor: evidence.anchor, receipt: evidence.receipt, key };
  return { db, storage, archive, objects, config, pair, receiptPair, end: snapshots.length, evidence, instance: new SchedulerHistoryTarget(storage, archive, config) };
}
async function importAll(f) {
  await f.instance.begin();
  for (let revision = 1; revision <= f.end; revision++) {
    await f.instance.importRevision(revision);
    while ((await f.instance.status()).phase === 'indexing') await f.instance.indexBatch(revision);
  }
}

test('history import rejects unexpected legacy job fields before indexing', async () => {
  const row = job('job-a');
  row.job = JSON.stringify({ ...JSON.parse(row.job), secret: 'legacy' });
  const f = await fixture([snapshot([row])]);
  try {
    const source = [...f.objects.values()][0];
    await f.instance.begin();
    await assert.rejects(f.instance.importRevision(1), /legacy fields require reconciliation/);
    assert.equal(f.db.prepare('SELECT count(*) AS n FROM scheduler_target_jobs').get().n, 0);
    assert.equal([...f.objects.values()][0], source);
  } finally { f.db.close(); }
});

test('import verifies the chain and indexes jobs missing from later snapshots', async () => {
  const f = await fixture([snapshot([job('job-a', 'reserved'), job('job-b')]), snapshot([job('job-a', 'issuing')]), snapshot([job('job-a', 'complete')])]);
  await importAll(f);
  assert.equal((await f.instance.status()).phase, 'indexed');
  assert.equal((await f.instance.status()).activationAuthorized, false);
  assert.equal((await f.instance.status()).restoreAuthorized, false);
  assert.equal((await f.instance.status()).currentArchiveVerified, false);
  assert.equal((await f.instance.readJob('job-a')).job.state, 'complete');
  assert.equal((await f.instance.readJob('job-b')).job.state, 'complete');
  assert.deepEqual(await f.instance.readJob('job-c'), { job: null, coverage: 'anchored-revision-range', throughRevision: 3,
    currentSourceVerified: false, absenceAuthoritative: false, activationAuthorized: false, restoreAuthorized: false });
  f.db.close();
});

test('transactional batches resume after restart and concurrent attempts cannot skip jobs', async () => {
  const rows = Array.from({ length: 53 }, (_, i) => job(`job-${String(i).padStart(3, '0')}`));
  const f = await fixture([snapshot(rows)]); await f.instance.begin(); await f.instance.importRevision(1);
  await assert.rejects(f.instance.readJob('job-000'), /lookup unavailable/);
  const race = await Promise.allSettled([f.instance.indexBatch(1, 10), f.instance.indexBatch(1, 10)]);
  assert.equal(race.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal((await f.instance.status()).cursor, 10);
  f.instance = new SchedulerHistoryTarget(f.storage, f.archive, f.config);
  while ((await f.instance.status()).phase === 'indexing') await f.instance.indexBatch(1, 10);
  assert.equal((await f.instance.readJob('job-052')).job.jobId, 'job-052');
  f.db.close();
});

test('missing or changed intermediate archives and local index corruption fail closed', async () => {
  const f = await fixture([snapshot([job('job-a')]), snapshot([]), snapshot([job('job-b')])]); await importAll(f);
  const objectKey = `scheduler-history-v2/${base.targetNamespace}/migration-one/2.json`, original = f.objects.get(objectKey);
  f.objects.delete(objectKey);
  await assert.rejects(f.instance.readJob('job-a'), /archive unavailable/);
  await assert.rejects(f.instance.readJob('absent'), /archive unavailable/);
  f.objects.set(objectKey, original.replace('pendingSchedules', 'pendingScheduleX'));
  await assert.rejects(f.instance.readJob('job-a'), /unverifiable/);
  f.objects.set(objectKey, original);
  f.storage.sql.exec('DELETE FROM scheduler_target_jobs WHERE job_id = ?', 'job-a');
  await assert.rejects(f.instance.readJob('job-a'), /index differs/);
  f.db.close();
});

test('conflicting job identity rolls back a batch and leaves the cursor unchanged', async () => {
  const f = await fixture([snapshot([job('job-a')]), snapshot([job('job-a', 'complete', 'different'), job('job-b')])]);
  await f.instance.begin(); await f.instance.importRevision(1); await f.instance.indexBatch(1); await f.instance.importRevision(2);
  await assert.rejects(f.instance.indexBatch(2), /identity conflict/);
  assert.equal((await f.instance.status()).cursor, 0);
  assert.equal(f.storage.sql.exec('SELECT job_id FROM scheduler_target_jobs WHERE job_id = ?', 'job-b').toArray().length, 0);
  await assert.rejects(f.instance.readJob('job-b'), /lookup unavailable/);
  f.db.close();
});

test('wrong trusted final commitment, malformed records and out-of-scope limits fail closed', async () => {
  const f = await fixture([snapshot([job('job-a')])]);
  const wrong = await proof(1, 'hmac-sha256:v2:' + '0'.repeat(64), f.pair, f.receiptPair); f.config.anchor = wrong.anchor; f.config.receipt = wrong.receipt;
  await f.instance.begin(); await assert.rejects(f.instance.importRevision(1), /final commitment differs/);
  const longProof = await proof(4097, 'hmac-sha256:v2:' + '0'.repeat(64), f.pair, f.receiptPair);
  const tooLong = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, anchor: longProof.anchor, receipt: longProof.receipt });
  await assert.rejects(tooLong.begin(), /invalid target configuration/);
  const malformed = await fixture([snapshot([job('job-a'), job('job-a')])]);
  await malformed.instance.begin(); await assert.rejects(malformed.instance.importRevision(1), /invalid job record/);
  f.db.close(); malformed.db.close();
});

test('corrupt target phase and malformed source job payload fail closed', async () => {
  const f = await fixture([snapshot([job('job-a')])]); await importAll(f);
  const row = f.storage.sql.exec('SELECT state FROM scheduler_target_import WHERE id = 1').toArray()[0];
  const state = JSON.parse(row.state); state.revision = 0;
  f.storage.sql.exec('UPDATE scheduler_target_import SET state = ? WHERE id = 1', JSON.stringify(state));
  await assert.rejects(f.instance.status(), /state unavailable/);
  await assert.rejects(f.instance.readJob('job-a'), /state unavailable/);
  const bad = job('job-a'); bad.job = bad.job.replace('{', '{"jobId":"other",');
  const other = await fixture([snapshot([bad])]); await other.instance.begin();
  await assert.rejects(other.instance.importRevision(1), /invalid job payload/);
  f.db.close(); other.db.close();
});

test('a valid signed prefix cannot be substituted for the independently anchored source high-water', async () => {
  const f = await fixture([snapshot([job('job-a')]), snapshot([job('job-a'), job('job-b')]), snapshot([job('job-c')])]);
  const first = f.objects.get(`scheduler-history-v2/${base.targetNamespace}/migration-one/1.json`);
  const prefixTag = JSON.parse(first).at(-1), receipt = JSON.parse(f.config.receipt);
  // Even a caller who can sign migration receipts cannot shorten the range
  // without forging the separately signed high-water anchor.
  receipt[7] = 1; receipt[8] = prefixTag; receipt[11] = await f.evidence.signReceipt(receipt.slice(0, 11));
  const truncated = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, receipt: JSON.stringify(receipt) });
  await assert.rejects(truncated.begin(), /evidence invalid/);
  const attacker = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const forged = await proof(1, prefixTag, attacker, f.receiptPair);
  const wrongSigner = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, anchor: forged.anchor, receipt: forged.receipt });
  await assert.rejects(wrongSigner.begin(), /evidence invalid/);
  const fakeReceipt = await proof(3, JSON.parse(f.config.receipt)[8], f.pair, attacker);
  const wrongCoordinator = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, anchor: fakeReceipt.anchor, receipt: fakeReceipt.receipt });
  await assert.rejects(wrongCoordinator.begin(), /evidence invalid/);
  const staleAnchor = await proof(1, prefixTag, f.pair, f.receiptPair, 'older-anchor');
  const stale = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, anchor: staleAnchor.anchor, receipt: staleAnchor.receipt });
  await assert.rejects(stale.begin(), /evidence invalid/);
  const missing = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, anchor: '' });
  await assert.rejects(missing.begin(), /evidence invalid/);
  const sameAuthority = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, receiptKeyId: anchorKeyId, receiptPublicKey: f.config.anchorPublicKey });
  await assert.rejects(sameAuthority.begin(), /evidence invalid/);
  const alteredKey = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, key: Buffer.alloc(32, 72).toString('base64') });
  await assert.rejects(alteredKey.begin(), /evidence invalid/);
  const wrongTopology = new SchedulerHistoryTarget(f.storage, f.archive, { ...f.config, targetNamespace: 'sha256:' + 'c'.repeat(64) });
  await assert.rejects(wrongTopology.begin(), /evidence invalid/);
  f.db.close();
});

test('anchor and receipt keys must be distinct canonical P-256 identities', async () => {
  const f = await fixture([snapshot([job('job-a')])]);
  // Both proofs are genuinely signed by the same key, but have distinct IDs.
  // This ensures rejection is caused by key separation, not a bad signature.
  const sameKeyProof = await proof(1, JSON.parse(f.config.receipt)[8], f.pair, f.pair);
  const anchor = JSON.parse(sameKeyProof.anchor), receipt = JSON.parse(sameKeyProof.receipt);
  const algorithm = { name: 'ECDSA', hash: 'SHA-256' };
  assert.equal(await crypto.subtle.verify(algorithm, f.pair.publicKey,
    Buffer.from(anchor[14].slice('ecdsa-p256-sha256:'.length), 'hex'), encoder.encode(JSON.stringify(anchor.slice(0, 14)))), true);
  assert.equal(await crypto.subtle.verify(algorithm, f.pair.publicKey,
    Buffer.from(receipt[11].slice('ecdsa-p256-sha256:'.length), 'hex'), encoder.encode(JSON.stringify(receipt.slice(0, 11)))), true);
  const shared = { ...f.config, anchor: sameKeyProof.anchor, receipt: sameKeyProof.receipt };
  const identicalKey = new SchedulerHistoryTarget(f.storage, f.archive, { ...shared, receiptPublicKey: f.config.anchorPublicKey });
  await assert.rejects(identicalKey.begin(), /evidence invalid/);
  const canonical = Buffer.from(f.config.anchorPublicKey, 'base64');
  // Replace DER's short-form outer sequence length with the equivalent BER
  // long-form length. Some WebCrypto implementations import this same key.
  assert.equal(canonical[0], 0x30); assert.equal(canonical[1], 0x59);
  const noncanonical = Buffer.concat([Buffer.from([0x30, 0x81, 0x59]), canonical.subarray(2)]);
  try {
    const imported = await crypto.subtle.importKey('spki', noncanonical, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
    const alias = await crypto.subtle.exportKey('jwk', imported), original = await crypto.subtle.exportKey('jwk', f.pair.publicKey);
    assert.equal(alias.x, original.x); assert.equal(alias.y, original.y);
    assert.equal(await crypto.subtle.verify(algorithm, imported,
      Buffer.from(receipt[11].slice('ecdsa-p256-sha256:'.length), 'hex'), encoder.encode(JSON.stringify(receipt.slice(0, 11)))), true);
  } catch (error) {
    if (error?.name !== 'DataError') throw error;
  }
  const aliasedKey = new SchedulerHistoryTarget(f.storage, f.archive, { ...shared, receiptPublicKey: noncanonical.toString('base64') });
  await assert.rejects(aliasedKey.begin(), /evidence invalid/);
  f.db.close();
});

test('target imports snapshots generated by the actual v1 RotationScheduler', async () => {
  globalThis.TargetRotationBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
  const source = (await readFile(new URL('../services/rotation/src/index.ts', import.meta.url), 'utf8')).replace(
    "import { DurableObject, WorkerEntrypoint, WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from 'cloudflare:workers';",
    'const DurableObject = globalThis.TargetRotationBase, WorkerEntrypoint = globalThis.TargetRotationBase, WorkflowEntrypoint = globalThis.TargetRotationBase;');
  const js = ts.transpileModule(source, options).outputText;
  const { RotationScheduler } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
  const db = new DatabaseSync(':memory:');
  const storage = { async getAlarm() { return null; }, async setAlarm() {}, sql: { exec(query, ...bindings) {
    const statement = db.prepare(query), rows = statement.columns().length ? statement.all(...bindings) : (statement.run(...bindings), []);
    return { toArray: () => rows };
  } }, transactionSync(fn) { db.exec('BEGIN'); try { const result = fn(); db.exec('COMMIT'); return result; } catch (error) { db.exec('ROLLBACK'); throw error; } } };
  const env = { SCHEDULER_AUDIT_KEY:Buffer.alloc(32,55).toString('base64'), OPERATIONS: { async begin({ id }) { return { id, epoch: 1 }; }, async finish() {} } };
  const scheduler = new RotationScheduler({ storage }, env);
  const config = { path: 'access/test', accountId: 'a'.repeat(32), serviceTokenId: 'b'.repeat(36), probeUrl: 'https://probe.example.com/check',
    intervalSeconds: 8000, graceSeconds: 4000, refreshSeconds: 600, consumers: [{ role: 'reader', subject: 'workload' }] };
  await scheduler.configure(config, 'configure'); const first = scheduler.historyState().snapshot;
  await scheduler.activate(config, 'activate');
  const created = await scheduler.start(config.path, undefined, 'start'); const second = scheduler.historyState().snapshot;
  await scheduler.setState(created.jobId, 'needs_recovery'); const third = scheduler.historyState().snapshot;
  const f = await fixture([first, second, third]); await importAll(f);
  const result = await f.instance.readJob(created.jobId);
  assert.equal(result.job.jobId, created.jobId); assert.equal(result.job.state, 'needs_recovery');
  assert.equal(result.absenceAuthoritative, false); assert.equal(result.restoreAuthorized, false);
  db.close(); f.db.close();
});

test('paged lookup verifies more than 16 numeric revisions, resumes, and rejects gaps and forged cursors', async () => {
  const snapshots=Array.from({length:25},(_,index)=>snapshot(index===0 ? [job('job-a','reserved')] : index===8 ? [job('job-a','issuing')] : index===17 ? [job('job-a','complete')] : []));
  const f=await fixture(snapshots); await importAll(f);
  await assert.rejects(f.instance.readJob('job-a'), /use paged lookup/);
  let reads=0; const original=f.archive.get; f.archive.get=async name=>{reads++;return original(name);};
  await f.instance.beginLookup({id:'lookup-one',jobId:'job-a'});
  assert.deepEqual(await f.instance.lookupStatus({id:'lookup-one',jobId:'job-a'}),{id:'lookup-one',jobId:'job-a',phase:'walking',nextRevision:1,coverage:'anchored-revision-range',throughRevision:0,currentArchiveVerified:false,currentSourceVerified:false,absenceAuthoritative:false,activationAuthorized:false,restoreAuthorized:false});
  await assert.rejects(f.instance.lookupNext({id:'wrong',jobId:'job-a',expectedRevision:1}),/cursor differs/);
  await assert.rejects(f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:2}),/cursor differs/);
  await assert.rejects(f.instance.lookupStatus({id:'lookup-one',jobId:'job-b'}),/cursor differs/);
  await assert.rejects(f.instance.beginLookup({id:'other',jobId:'job-b'}),/in progress/);
  for(let revision=1;revision<=9;revision++) await f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:revision});
  assert.equal(reads,9);
  f.instance=new SchedulerHistoryTarget(f.storage,f.archive,f.config);
  const row=f.db.prepare('SELECT state,mac FROM scheduler_target_lookup').get();
  const forged=JSON.parse(row.state); forged.revision=15;
  f.db.prepare('UPDATE scheduler_target_lookup SET state=?').run(JSON.stringify(forged));
  await assert.rejects(f.instance.lookupStatus({id:'lookup-one',jobId:'job-a'}),/cursor invalid/);
  f.db.prepare('UPDATE scheduler_target_lookup SET state=?').run(row.state);
  const name=`scheduler-history-v2/${base.targetNamespace}/migration-one/10.json`,object=f.objects.get(name); f.objects.delete(name);
  await assert.rejects(f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:10}),/archive unavailable/);
  assert.equal((await f.instance.lookupStatus({id:'lookup-one',jobId:'job-a'})).nextRevision,10);
  f.objects.set(name,object.replace('job','Job'));
  await assert.rejects(f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:10}),/unverifiable|invalid/);
  f.objects.set(name,object);
  await f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:10});
  // A restored valid earlier cursor cannot skip the caller's expected page.
  f.db.prepare('UPDATE scheduler_target_lookup SET state=?,mac=?').run(row.state,row.mac);
  await assert.rejects(f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:11}),/cursor differs/);
  await f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:10});
  for(let revision=11;revision<=25;revision++) await f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:revision});
  const result=await f.instance.lookupStatus({id:'lookup-one',jobId:'job-a'});
  assert.equal(result.phase,'complete'); assert.equal(result.job.state,'complete'); assert.equal(result.throughRevision,25);
  assert.equal(result.absenceAuthoritative,false); assert.equal(result.currentArchiveVerified,false); assert.equal(result.currentSourceVerified,false);
  await assert.rejects(f.instance.lookupNext({id:'lookup-one',jobId:'job-a',expectedRevision:25}),/cursor differs/);
  f.db.prepare("UPDATE scheduler_target_jobs SET payload_tag=? WHERE job_id='job-a'").run('0'.repeat(64));
  await assert.rejects(f.instance.lookupStatus({id:'lookup-one',jobId:'job-a'}),/index differs/);
  f.db.close();
});
