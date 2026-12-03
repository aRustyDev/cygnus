import {migrationImports} from './migration-test-imports.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash, createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
globalThis.TestDurableObject = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
globalThis.TestWorkerEntrypoint = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const toUrl = source => `data:text/javascript;base64,${Buffer.from(ts.transpileModule(migrationImports(source), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText).toString('base64')}`;
const integrity = toUrl(await readFile(new URL('../services/shared/integrity.ts', import.meta.url), 'utf8'));
const base = toUrl((await readFile(new URL('../services/kv/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;')
  .replace("'../../shared/integrity'", JSON.stringify(integrity)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'", JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts', import.meta.url).href)));
const v2 = toUrl((await readFile(new URL('../services/kv-v2/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { WorkerEntrypoint } from 'cloudflare:workers';", 'const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;')
  .replace("'../../kv/src/index'", JSON.stringify(base))
  .replace("'../../shared/integrity'", JSON.stringify(integrity)).replaceAll('#stateDigest(', 'stateDigestTest('));
const { VaultV2, KVReadV2, default: KVWorkerV2, RotationKVV2, IssuerKVV2, AuditKVV2, ReplacementVaultReader } = await import(v2);
const { signSecret } = await import(integrity);
const authoritySource=await readFile(new URL('../services/shared/v2-vault-authority.ts', import.meta.url),'utf8');
const { V2VaultAuthority }=await import(toUrl(authoritySource));
const { VaultHistoryTerminal }=await import(toUrl(await readFile(new URL('../services/v2-vault-history-terminal/src/terminal.ts',import.meta.url),'utf8')));
const controlSource=await readFile(new URL('../services/shared/v2-operations-control.ts', import.meta.url),'utf8');
const { V2OperationsControl: NativeControl }=await import(toUrl(controlSource));
// Synthetic fixture defaults; production requires an explicit persisted epoch.
class V2OperationsControl extends NativeControl { beginScheduler(x){return super.beginScheduler({...x,expectedEpoch:x.expectedEpoch??2});} beginVault(x){return super.beginVault({...x,expectedEpoch:x.expectedEpoch??2});} beginIssuer(x){return super.beginIssuer({...x,expectedEpoch:x.expectedEpoch??2});} }
const ledgerSource=await readFile(new URL('../services/ledger-v2/src/ledger.ts',import.meta.url),'utf8');
const { V2Ledger }=await import(toUrl(ledgerSource));
const ledgerAuthoritySource=await readFile(new URL('../services/ledger-v2/src/history-authority.ts',import.meta.url),'utf8');
const { V2LedgerAuthority }=await import(toUrl(ledgerAuthoritySource));
const dispatchSource=(await readFile(new URL('../services/v2-issuer-dispatch/src/index.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;');
const {Dispatch}=await import(toUrl(dispatchSource));
const recoveryKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const recoveryPrivate=Buffer.from(await crypto.subtle.exportKey('pkcs8',recoveryKeys.privateKey)).toString('base64');
const recoveryPublic=Buffer.from(await crypto.subtle.exportKey('spki',recoveryKeys.publicKey)).toString('base64');

// Fixture-only access exercises the inherited admitted primitives; none of
// these methods exists on the deployed VaultV2 RPC surface.
class VaultFixture extends VaultV2 {
 fixtureReserve(input){return this.guardMutation('reserve',()=>this.reserveAdmitted(input),input);}
 fixtureCommit(input){return this.guardMutation('commit',()=>this.commitAdmitted(input),input);}
 fixtureBeginStage(input){return this.guardMutation('beginStage',()=>this.beginStageAdmitted(input),input);}
}
async function fixture(legacyState = false, realHistory = false, options = {}) {
  const db = new DatabaseSync(':memory:');
  if (legacyState) db.exec("CREATE TABLE paths (path TEXT PRIMARY KEY, current_version INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0); INSERT INTO paths VALUES ('legacy',1,0);");
  if (options.schema) db.exec(options.schema);
  let alarm = options.alarm ?? null, current = null, paused = false;
  const records = new Map();
  const storage = {
    sql: { exec(query, ...params) { const s = db.prepare(query); if (s.columns().length) return { toArray: () => s.all(...params) }; s.run(...params); return { toArray: () => [] }; } },
    transactionSync(cb) { db.exec('BEGIN'); try { const x = cb(); db.exec('COMMIT'); return x; } catch (e) { db.exec('ROLLBACK'); throw e; } },
    async list() { return new Map(options.kv ? [['key','value']] : []); }, async getAlarm() { return alarm; }, async setAlarm(x) { alarm = x; }, async sync() {},
  };
  const equal = (a, b) => a && b && a.id === b.id && a.capability === b.capability && a.kind === b.kind && a.epoch === b.epoch;
  const gate = {
    async runningEpoch(){return {epoch:1};},async fencedAbsent(){throw Error('not paused');},
    async begin(input) { if (paused || current) throw Error('unavailable'); current = { ...input, epoch: 1 }; records.set(input.id, { state: 'active', ...current }); return current; },
    async assertEpoch(input) { if (paused || !equal(input, current)) throw Error('fenced'); },
    async finish(input) { if (!equal(input, current)) throw Error('fenced'); records.get(input.id).state = 'completed'; current = null; },
    async reconcile(input) { const r = records.get(input.id); return r ? { state: r.state, epoch: r.epoch } : { state: 'absent' }; },
    async cancel(input) { if (records.has(input.id)) throw Error('unavailable'); records.set(input.id, { state: 'cancelled', epoch: 1 }); return { state: 'cancelled', epoch: 1 }; },
    async cancelUnderRestore(input) { return this.cancel(input); },
  };
  const legacy = { async begin({id}) { return { id, epoch: 1 }; }, async finish() {}, async publicationHighWater() { return 0; }, async publicationRecord() { return null; }, async preparePublication() {}, async completePublication() {}, async prepareDeletion() {}, async completeDeletion() {}, async deletionStatus() { return null; }, async deletionStatuses() { return []; } };
  const startups = [];
  const context = { storage, blockConcurrencyWhile(fn) { const pending = fn(); startups.push(pending); return pending; } };
  const v2Ledger={};let ledgerRevision=0;
  for (const name of ['publicationHighWater','publicationRecord','preparePublication','completePublication','deletionStatus','deletionStatuses','prepareDeletion','completeDeletion']) v2Ledger[name]=async ({admission,...input}) => { await gate.assertEpoch(admission); const result=await legacy[name](input); if (['preparePublication','completePublication','prepareDeletion','completeDeletion'].includes(name)) ledgerRevision++; return result; };
  v2Ledger.assertNeverIssued=async ({admission})=>{await gate.assertEpoch(admission);};
  v2Ledger.nextRevision=async ({admission})=>{await gate.assertEpoch(admission);return ledgerRevision+1;};
  v2Ledger.fenceNeverIssued=async ({admission})=>{await gate.assertEpoch(admission);ledgerRevision++;};
  const env = { V2_VAULT_RECEIPT_SIGNING_KEY:recoveryPrivate, V2_LEDGER:v2Ledger, V2_ISSUER_LEDGER:v2Ledger, V2_LEDGER_RECOVERY:v2Ledger, INTEGRITY_KEY:Buffer.alloc(32,7).toString('base64'), ADAPTER:{ async readVersion() { throw Error('unconfigured adapter'); } }, V2_VAULT_STATE_KEY: Buffer.alloc(32,3).toString('base64'), V2_VAULT_NAMESPACE: 'sha256:' + '1'.repeat(64), OPERATIONS: legacy, RECOVERY_OPERATIONS: {}, V2_VAULT_ADMISSIONS: gate, V2_ISSUER_PROOF: { assertEpoch: gate.assertEpoch.bind(gate) }, V2_VAULT_HISTORY: { head:null, async assertEmptyReady() {}, async assertRecoveryReady() {}, async bootstrap({stateDigest}) { return this.head={revision:0,digest:'hmac-sha256:v2:'+'1'.repeat(64),stateDigest}; }, async current() { return this.head; }, async record({revision,stateDigest}) { return this.head={revision,digest:'hmac-sha256:v2:'+(revision%10).toString().repeat(64),stateDigest}; } } };
  env.ISSUER_WRITER_FENCE={async begin(){},async complete(){}};
  env.V2_STAGE={stage: input=>env.ADAPTER.stageVersion(input)};
  env.V2_STAGE_RECEIPT={async assertIssuerReceipt(input){await gate.assertEpoch(input.admission);}};
  let historyArchive;
  if (realHistory) {
    const journalDb = new DatabaseSync(':memory:'), journal=new Map();
    const journalStorage={sql:{exec(q,...p){const s=journalDb.prepare(q);if(s.columns().length)return {toArray:()=>s.all(...p)};s.run(...p);return {toArray:()=>[]};}},transactionSync(fn){journalDb.exec('BEGIN');try{const x=fn();journalDb.exec('COMMIT');return x;}catch(e){journalDb.exec('ROLLBACK');throw e;}}};
    const archive={async head(k){return journal.has(k)?{}:null;},async get(k){const v=journal.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v){if(!journal.has(k))journal.set(k,v);},async list({prefix,limit}){const keys=[...journal.keys()].filter(key=>key.startsWith(prefix));return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
    historyArchive={archive,journal,journalDb};
    env.V2_VAULT_HISTORY = new V2VaultAuthority(journalStorage,archive,{assertEpoch:gate.assertEpoch.bind(gate)},env.V2_VAULT_NAMESPACE,Buffer.alloc(32,8).toString('base64'),recoveryPublic);
  }
  const vault = new VaultFixture(context, env);
  try { await Promise.all(startups); } catch (e) { options.onFailure?.(db); throw e; }
  return { vault, db, gate, legacy, env, startups, context, historyArchive, issuer: async (jobId='job') => gate.begin({ id: `issuer:${jobId}`,  kind: 'issuer-v2-dispatch', capability: 'cap:v1:' + 'a'.repeat(64) }), pause() { paused = true; }, state: () => current };
}

test('exact rotation reservation stays fenced during issuer admission', async () => {
  const f = await fixture();
  await f.vault.bootstrapEmpty();
  await f.vault.markManaged({ path:'managed', requestId:'manage' });
  await f.vault.reserve({ path:'managed', operationId:'job', kind:'rotation', digest:null });
  const admission = await f.issuer();
  const proof = { admission, path:'managed', operationId:'job', version:1 };
  await f.vault.assertIssuerReservation(proof);
  for (const wrong of [{ ...proof, version:2 }, { ...proof, operationId:'other' }, { ...proof, path:'other' }]) await assert.rejects(f.vault.assertIssuerReservation(wrong), /reservation/);
  await assert.rejects(f.vault.cancelRotation({ path:'managed', jobId:'job' }), /unavailable/);
  assert.equal(f.db.prepare("SELECT operation_id FROM pending WHERE path='managed'").get().operation_id, 'job');
  await f.vault.assertIssuerReservation(proof);
  await f.gate.finish(admission);
  f.pause();
  await f.vault.reconcileV2Admission();
  assert.equal(f.db.prepare("SELECT operation_id FROM pending WHERE path='managed'").get().operation_id, 'job');
});

test('legacy restore and quarantine-reapply cannot bypass v2 gate', async () => {
  const f=await fixture();
  await assert.rejects(f.vault.applyRestore({id:'restore'}), /legacy restore disabled/);
  await assert.rejects(f.vault.verifyRestore({id:'restore',operator:'op',requestId:'request'}), /legacy restore disabled/);
  await assert.rejects(f.vault.reapplyQuarantine({path:'p',jobId:'job',requestId:'r',admissionId:'a',epoch:1}), /legacy recovery disabled/);
});

test('unknown mutation outcome stays admitted and cannot be blindly released', async () => {
  const f=await fixture();
  await f.vault.bootstrapEmpty();
  f.legacy.publicationHighWater = async () => { throw Error('lost remote outcome'); };
  await assert.rejects(f.vault.fixtureReserve({ path:'key', operationId:'op', kind:'write', digest:'x' }), /lost remote outcome/);
  assert.equal(f.state().kind, 'vault-v2-mutation');
  await assert.rejects(f.vault.reconcileV2Admission(), /independent reconciliation/);
  await assert.rejects(f.issuer(), /unavailable/);
});


test('v2 Vault refuses nonempty legacy state without authenticated migration', async () => {
  await assert.rejects(fixture(true), /legacy or partial schema requires an authenticated migration/);
});

test('v2 Vault disables the legacy alarm until admitted recovery is implemented', async () => {
  const f = await fixture();
  await assert.rejects(f.vault.alarm(), /legacy alarm disabled/);
  await assert.rejects(f.vault.ensureRecoveryAlarm(), /legacy alarm disabled/);
});


test('issuer proof fails closed when the independent Vault history witness is unavailable', async () => {
  const f = await fixture();
  await f.vault.bootstrapEmpty();
  await f.vault.markManaged({ path:'managed', requestId:'manage' });
  await f.vault.reserve({ path:'managed', operationId:'job', kind:'rotation', digest:null });
  const admission = await f.issuer();
  f.env.V2_VAULT_HISTORY = undefined;
  await assert.rejects(f.vault.assertIssuerReservation({ admission, path:'managed', operationId:'job', version:1 }));
});

test('a restored stale Vault reservation cannot pass independent history proof', async () => {
  const f=await fixture();
  await f.vault.bootstrapEmpty();
  await f.vault.markManaged({path:'managed',requestId:'manage'});
  await f.vault.reserve({path:'managed',operationId:'job',kind:'rotation',digest:null});
  const head=f.db.prepare('SELECT * FROM v2_vault_head').get();
  const pending=f.db.prepare('SELECT * FROM pending').get();
  const capacity=f.db.prepare('SELECT * FROM v2_capacity_reservations').get();
  await f.vault.cancelRotation({path:'managed',jobId:'job'});
  f.db.prepare('UPDATE v2_vault_head SET revision=?,digest=?,state_digest=?,dirty=? WHERE singleton=1').run(head.revision,head.digest,head.state_digest,head.dirty);
  f.db.prepare('INSERT INTO pending VALUES (?,?,?,?,?,?)').run(pending.path,pending.version,pending.operation_id,pending.digest,pending.kind,pending.created_at);
  f.db.prepare('INSERT INTO v2_capacity_reservations VALUES (?,?,?,?)').run(capacity.path,capacity.job_id,capacity.version,capacity.remaining);
  f.db.prepare("DELETE FROM audit_outbox WHERE id='job:cancel'").run();
  f.db.prepare("DELETE FROM quarantined_paths WHERE path='managed'").run();
  const admission=await f.issuer();
  await assert.rejects(f.vault.assertIssuerReservation({admission,path:'managed',operationId:'job',version:1}),/history diverged/);
});


test('real history authority and Vault fence capture publication without nested admissions', async () => {
  const f=await fixture(false,true);
  await f.vault.bootstrapEmpty();
  await f.vault.fixtureReserve({path:'key',operationId:'write',kind:'write',digest:'pending'});
  await f.vault.fixtureBeginStage({path:'key',operationId:'write'});
  await f.vault.fixtureCommit({path:'key',operationId:'write',itemId:'item',digest:'tag',pendingDigest:'pending'});
  const row=f.db.prepare("SELECT * FROM versions WHERE path='key'").get();
  assert.equal(row.version,1);
  assert.throws(() => f.vault.get({path:'key'}),/legacy reads disabled/);
  assert.equal((await f.env.V2_VAULT_HISTORY.current()).revision,3);
  await f.vault.delete({path:'key',requestId:'deletion'});
  assert.ok(f.db.prepare("SELECT deleted_at FROM versions WHERE path='key'").get().deleted_at);
  assert.equal((await f.env.V2_VAULT_HISTORY.current()).revision,4);
});


test('fenced read holds admission through adapter and never returns bytes after history changes', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  const data={token:'sensitive-value'}, tag=await signSecret(f.env.INTEGRITY_KEY,'key',data,1,'item');
  await f.vault.fixtureReserve({path:'key',operationId:'write',kind:'write',digest:'pending'});
  await f.vault.fixtureCommit({path:'key',operationId:'write',itemId:'item',digest:tag,pendingDigest:'pending'});
  let entered,release; const waiting=new Promise(r=>release=r), started=new Promise(r=>entered=r);
  f.env.ADAPTER.readVersion=async()=>{entered();await waiting;return {data};};
  const api=new KVReadV2({}, {VAULT:{getByName:()=>f.vault}});
  const read=api.read({path:'key'}); await started;
  await assert.rejects(f.vault.delete({path:'key',requestId:'delete'}),/admission/);
  assert.equal(f.state().kind,'vault-v2-mutation');
  f.db.prepare("UPDATE paths SET managed=1 WHERE path='key'").run();
  release();
  await assert.rejects(read,/history diverged/);
  assert.equal(f.state(),null);
  await assert.rejects(api.read({path:'key'}),/history diverged/);
  await assert.rejects(api.list({path:''}),/history diverged/);
});

test('fenced reads return verified values and list only after history confirmation', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  const data={token:'secret'}, tag=await signSecret(f.env.INTEGRITY_KEY,'folder/key',data,1,'item');
  await f.vault.fixtureReserve({path:'folder/key',operationId:'write',kind:'write',digest:'pending'});
  await f.vault.fixtureCommit({path:'folder/key',operationId:'write',itemId:'item',digest:tag,pendingDigest:'pending'});
  f.env.ADAPTER.readVersion=async()=>({data});
  const api=new KVReadV2({}, {VAULT:{getByName:()=>f.vault}});
  assert.deepEqual((await api.read({path:'folder/key'})).data,data);
  assert.deepEqual(await api.list({path:'folder'}),{keys:['key']});
  f.env.ADAPTER.readVersion=async()=>({data:{token:'wrong'}});
  await assert.rejects(api.read({path:'folder/key'}),/integrity differs/);
  assert.equal(f.state(),null);
});


test('v2 KV preserves CAS, versions, verified read, and soft delete with real authority', async () => {
  const f=await fixture(false,true), items=new Map(); await f.vault.bootstrapEmpty();
  f.env.ADAPTER={async findStagedVersion({operationId}){return items.has(operationId)?{itemId:operationId}:null;},async stageVersion({operationId,data}){items.set(operationId,structuredClone(data));return {itemId:operationId};},async readVersion({itemId}){return {data:structuredClone(items.get(itemId))};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  assert.equal((await api.write({path:'key',data:{value:'one'},cas:0,requestId:'one'})).version,1);
  await assert.rejects(api.write({path:'key',data:{value:'wrong'},cas:0,requestId:'bad'}),/check-and-set failed/);
  assert.equal(f.state(),null);
  assert.equal((await api.write({path:'key',data:{value:'two'},cas:1,requestId:'two'})).version,2);
  assert.deepEqual((await api.read({path:'key',version:1})).data,{value:'one'});
  assert.deepEqual((await api.read({path:'key'})).data,{value:'two'});
  await api.delete({path:'key',requestId:'delete'});
  await assert.rejects(api.read({path:'key'}),/not_found/);
  assert.deepEqual((await api.read({path:'key',version:1})).data,{value:'one'});
});

test('Vault history terminal fences a late real KV write and its retained publication',async()=>{
  const f=await fixture(false,true),items=new Map();await f.vault.bootstrapEmpty();
  f.env.ADAPTER={async stageVersion({operationId,data}){items.set(operationId,structuredClone(data));return{itemId:operationId};},async readVersion({itemId}){return{data:structuredClone(items.get(itemId))};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),head=await f.env.V2_VAULT_HISTORY.current(),archive=f.historyArchive.archive,put=archive.put.bind(archive);
  let start,release,write;const entered=new Promise(r=>start=r),wait=new Promise(r=>release=r);
  try{
    archive.put=async(k,v,o)=>{if(v.includes('cygnus.v2-vault-history.v1')){start();await wait;}return put(k,v,o);};
    write=api.write({path:'key',data:{value:'secret'},cas:0,requestId:'one'});await entered;
    const terminal=new VaultHistoryTerminal(archive,{namespace:f.env.V2_VAULT_NAMESPACE,revision:head.revision,digest:head.digest,stateDigest:head.stateDigest,fenceId:'retire-one',historyKey:Buffer.alloc(32,8).toString('base64'),terminalKey:Buffer.alloc(32,9).toString('base64')});
    assert.equal((await terminal.fence({id:'migration-one',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:'hmac-sha256:v2:'+'e'.repeat(64)})).activationAuthorized,false);release();await assert.rejects(write,/unavailable|differs/);
    assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
    await assert.rejects(api.read({path:'key'}),/admission|reconciliation|history/);
    await assert.rejects(f.env.V2_VAULT_HISTORY.current(),/pending|rollback/);
  }finally{release?.();await write?.catch(()=>{});f.db.close();f.historyArchive.journalDb.close();}
});

test('v2 write holds exclusive admission during staging and fences a lost response', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  let entered,release,attempts=0;
  const started=new Promise(r=>entered=r), waiting=new Promise(r=>release=r);
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion(){attempts++;entered();await waiting;throw Error('lost stage response');},async readVersion(){throw Error('unused');}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  const write=api.write({path:'key',data:{value:'secret'},cas:0,requestId:'one'});await started;
  await assert.rejects(api.write({path:'key',data:{value:'other'},cas:0,requestId:'two'}),/admission/);
  release();await assert.rejects(write,/lost stage response/);
  assert.equal(attempts,1);
  await assert.rejects(api.write({path:'key',data:{value:'secret'},cas:0,requestId:'one'}),/reconciliation/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(f.state().kind,'vault-v2-mutation');
});

test('v2 promotion requires the staged-content integrity and immutable issuer receipt', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  const adapter=new Map();f.env.ADAPTER={async readVersion({itemId}){return {data:structuredClone(adapter.get(itemId))};}};
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  const reservation=await rotation.reserveRotation({path:'managed',jobId:'job'});assert.equal(reservation.version,1);
  const data={client_secret:'secret'};adapter.set('item',data);
  const digest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'item');
  const receipt=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'rotation-receipt:job');
  const admission=await f.issuer();
  await issuer.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receipt});
  assert.equal(f.state().kind,'issuer-v2-dispatch');
  await f.gate.finish(admission);
  await rotation.promoteRotation({path:'managed',jobId:'job',itemId:'item',digest});
  assert.equal(f.db.prepare("SELECT current_version FROM paths WHERE path='managed'").get().current_version,1);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM pending WHERE path='managed'").get().n,0);
});


test('issuer receipt requires its held capability and exact reservation; it never releases that admission', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await f.issuer(), digest='hmac-sha256:v2:'+'a'.repeat(64);
  const input={admission,path:'managed',jobId:'job',version:1,digest};
  await assert.rejects(issuer.recordIssuerReceipt({...input,jobId:'other'}),/reservation/);
  await assert.rejects(issuer.recordIssuerReceipt({...input,admission:{...admission,capability:'cap:v1:'+'b'.repeat(64)}}),/fenced/);
  await issuer.recordIssuerReceipt(input);
  assert.equal(f.state().id,admission.id);
  assert.equal(f.db.prepare('SELECT digest FROM rotation_receipts WHERE operation_id=?').get('job').digest,digest);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
});

test('v2 mutation and issuer proofs do not call legacy v1 admission', async () => {
  const f=await fixture(false,true); f.legacy.begin=async()=>{throw Error('legacy must not be called');}; f.legacy.finish=f.legacy.begin;
  await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await f.issuer();
  await f.vault.assertIssuerReservation({admission,path:'managed',operationId:'job',version:1});
});


test('v2 startup atomically initializes empty namespaces and rejects legacy schemas, KV and alarms without writes', async () => {
  for (const options of [{schema:'CREATE TABLE other (id INTEGER)'}, {schema:'CREATE TABLE paths (path TEXT)'}, {schema:'CREATE TABLE v2_vault_identity (id INTEGER)'}, {kv:true}, {alarm:1234}]) {
    let before,after;
    options.onFailure=db=>{after=db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map(x=>x.name);};
    before=options.schema ? [options.schema.match(/CREATE TABLE (\w+)/)[1]] : [];
    await assert.rejects(fixture(false,false,options), /legacy|partial/);
    assert.deepEqual(after,before);
  }
  const f=await fixture(); const before=f.db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
  new VaultV2(f.context,f.env); await Promise.all(f.startups);
  assert.deepEqual(f.db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all(),before);
});

test('legacy receipt and migration RPCs cannot bypass the issuer capability or source fence', async () => {
  const f=await fixture();
  await assert.rejects(f.vault.recordRotationReceipt({path:'p',jobId:'j',version:1,digest:'hmac-sha256:v2:'+'1'.repeat(64)}),/legacy receipt disabled/);
  await assert.rejects(f.vault.migrationSnapshot({id:'i',epoch:1,operationsBookmark:'b'}),/legacy migration source disabled/);
});

test('routine rejected requests do not dirty the head or strand admission', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  const expectClean=async action => {
    const before=f.db.prepare('SELECT * FROM v2_vault_head').get();
    await assert.rejects(action);
    assert.equal(f.state(),null);
    assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_admission').get().n,0);
  };
  await expectClean(() => api.write({path:'managed',data:{value:'x'},requestId:'one'}));
  await expectClean(() => rotation.reserveRotation({path:'unmanaged',jobId:'bad'}));
  await rotation.reserveRotation({path:'managed',jobId:'job'});
  await expectClean(() => rotation.cancelRotation({path:'managed',jobId:'wrong'}));
  await expectClean(() => rotation.promoteRotation({path:'managed',jobId:'job',itemId:'item',digest:'wrong'}));
  await expectClean(() => api.recover({path:'unrelated'}));
  await expectClean(() => f.vault.fixtureBeginStage({path:'managed',operationId:'wrong'}));
  await expectClean(() => api.write({path:'x'.repeat(513),data:{value:'x'},requestId:'length'}));
  await expectClean(() => f.vault.bootstrapEmpty());
});

test('paged history supports more than 1,000 metadata records and rejects capacity before provider writes', async () => {
  const f=await fixture(false,true), items=new Map(); await f.vault.bootstrapEmpty();
  let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}) {
    stages++; items.set(operationId,data);
    const stmt=f.db.prepare('INSERT INTO audit_outbox VALUES (?,?,?,NULL,?)');
    for(let i=0;i<9990;i++) stmt.run('fixture-'+String(i).padStart(5,'0'),'fixture','bulk','now');
    return {itemId:operationId};
  }, async readVersion({itemId}) { return {data:items.get(itemId)}; }};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  await api.write({path:'key',data:{value:'secret'},requestId:'first'});
  assert.deepEqual((await api.read({path:'key'})).data,{value:'secret'});
  const before=f.db.prepare('SELECT * FROM v2_vault_head').get();
  await assert.rejects(api.write({path:'other',data:{value:'other'},requestId:'second'}), /metadata capacity exceeded/);
  assert.equal(stages,1);
  assert.equal(f.state(),null);
  assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);
  assert.deepEqual((await api.read({path:'key'})).data,{value:'secret'});
  await f.vault.ackAudit({ids:Array.from({length:100},(_,i)=>'fixture-'+String(i).padStart(5,'0'))});
  assert.equal(f.state(),null);
});

test('concurrent create-only writes choose one winner under the exclusive admission', async () => {
  const f=await fixture(false,true), items=new Map(); await f.vault.bootstrapEmpty();
  let entered,release; const started=new Promise(r=>entered=r), hold=new Promise(r=>release=r);
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){entered();await hold;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  const first=api.write({path:'key',data:{value:'first'},cas:0,requestId:'first'});await started;
  await assert.rejects(api.write({path:'key',data:{value:'second'},cas:0,requestId:'second'}),/admission/);
  release(); assert.equal((await first).version,1);
  await assert.rejects(api.write({path:'key',data:{value:'second'},cas:0,requestId:'second'}),/check-and-set/);
  assert.deepEqual((await api.read({path:'key'})).data,{value:'first'});
  assert.equal(f.state(),null);
});

test('remote conflict-shaped failures are not treated as safe local preflight rejections', async () => {
  const f=await fixture(false,true); await f.vault.bootstrapEmpty();
  f.legacy.publicationHighWater=async()=>{throw Error('conflict: check-and-set failed');};
  await assert.rejects(f.vault.fixtureReserve({path:'p',operationId:'op',digest:'tag',kind:'write'}),/check-and-set/);
  assert.equal(f.state().kind,'vault-v2-mutation');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  await assert.rejects(f.vault.reconcileV2Admission(),/independent reconciliation/);
});

test('issuer reserves durable receipt and promotion headroom that competing writes cannot consume', async () => {
  const f=await fixture(false,true),items=new Map(); await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){
    items.set(operationId,data);const stmt=f.db.prepare('INSERT INTO audit_outbox VALUES (?,?,?,NULL,?)');
    for(let i=0;i<9982;i++) stmt.run('fill-'+String(i).padStart(5,'0'),'fixture','bulk','now');
    return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  await api.write({path:'ordinary',data:{value:'one'},requestId:'fill'});
  await rotation.reserveRotation({path:'managed',jobId:'job'});
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations WHERE job_id=?').get('job').remaining,8);
  const admission=await f.issuer();
  let providerCalls=0;
  await f.vault.assertIssuerReservation({admission,path:'managed',operationId:'job',version:1});
  providerCalls++;
  const data={client_secret:'value'};items.set('issued-item',data);
  const receipt=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'rotation-receipt:job');
  const digest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'issued-item');
  await issuer.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receipt});
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations WHERE job_id=?').get('job').remaining,6);
  await f.gate.finish(admission);
  await assert.rejects(api.write({path:'competitor',requestId:'compete',data:{value:'x'}}),/metadata capacity exceeded/);
  await rotation.promoteRotation({path:'managed',jobId:'job',itemId:'issued-item',digest});
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_capacity_reservations').get().n,0);
  assert.equal(f.db.prepare("SELECT current_version FROM paths WHERE path='managed'").get().current_version,1);
  assert.equal(providerCalls,1);
});


test('real Ops tombstones an in-flight losing Vault begin before issuer receipt and fences its late reply', async () => {
  const f=await fixture();await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), receipts=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const db=new DatabaseSync(':memory:'), objects=new Map();
  const storage={sql:{exec(q,...p){const s=db.prepare(q);if(s.columns().length)return {toArray:()=>s.all(...p)};s.run(...p);return {toArray:()=>[]};}},transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const archive={async head(k){return objects.has(k)?{}:null;},async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v){if(!objects.has(k))objects.set(k,v);},async list({prefix}){return {objects:[...objects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};}};
  const historyKey=Buffer.alloc(32,11).toString('base64'), namespace='sha256:'+'f'.repeat(64);
  const control=new V2OperationsControl(storage,archive,{async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},{controlId:'test-control',targetNamespace:namespace,historyKey,admissionKey:Buffer.alloc(32,12).toString('base64')});
  await control.bootstrap();
  const before=JSON.parse(storage.sql.exec('SELECT state FROM v2_control').toArray()[0].state);
  const fields=['cygnus.v2-operations.control-event.v2','test-control',namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const body=JSON.stringify([...fields,digest]);objects.set('v2-control/test-control/0000000000000001.json',body);
  storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  let entered,release;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_VAULT_ADMISSIONS={runningEpoch:control.runningEpoch.bind(control),fencedAbsent:control.fencedAbsentVault.bind(control),async begin(input){entered();await held;return control.beginVault(input);},assertEpoch:control.assertVault.bind(control),finish:control.finishVault.bind(control),reconcile:control.reconcileVault.bind(control),cancel:control.cancelVault.bind(control),cancelUnderRestore:control.cancelVaultUnderRestore.bind(control)};
  f.env.V2_ISSUER_PROOF={assertEpoch:control.assertIssuer.bind(control)};
  const ledger={};for(const name of ['publicationHighWater','publicationRecord','preparePublication','completePublication','deletionStatus','deletionStatuses','prepareDeletion','completeDeletion']) ledger[name]=async ({admission,...input})=>{await (admission.kind==='issuer-v2-dispatch'?control.assertIssuer(admission):control.assertVault(admission));return f.legacy[name](input);};ledger.assertNeverIssued=async ({admission})=>control.assertVault(admission);ledger.nextRevision=async ({admission})=>{await control.assertVault(admission);return 1;};ledger.fenceNeverIssued=async ({admission})=>control.assertVault(admission);f.env.V2_LEDGER=ledger;f.env.V2_ISSUER_LEDGER=ledger;f.env.V2_LEDGER_RECOVERY=ledger;
  const loser=f.vault.delete({path:'ordinary',requestId:'loser'});await started;
  const receipt='hmac-sha256:v2:'+'b'.repeat(64);
  await receipts.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receipt});
  assert.equal(f.db.prepare('SELECT digest FROM rotation_receipts WHERE operation_id=?').get('job').digest,receipt);
  await control.assertIssuer(admission);
  release();await assert.rejects(loser,/unavailable/);
  await control.assertIssuer(admission);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_admission').get().n,0);
  await control.finishIssuer(admission);db.close();
});

test('rotation cancellation requires independent never-issued proof and retains evidence after claim or receipt', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  const attempts=new Set(), seen=[];
  f.env.V2_LEDGER.assertNeverIssued=async input=>{await f.gate.assertEpoch(input.admission);seen.push({path:input.path,jobId:input.jobId,version:input.version});if(attempts.has(input.jobId))throw Error('conflict: issuer attempt exists');};
  await rotation.markManaged({path:'managed',requestId:'manage'});
  await rotation.reserveRotation({path:'managed',jobId:'unissued'});
  await rotation.cancelRotation({path:'managed',jobId:'unissued'});
  assert.deepEqual(seen,[{path:'managed',jobId:'unissued',version:1}]);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM pending').get().n,0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_capacity_reservations').get().n,0);
  await assert.rejects(rotation.reserveRotation({path:'managed',jobId:'later'}),/quarantined/);
  await rotation.markManaged({path:'claimed-path',requestId:'manage-claimed'});
  await rotation.reserveRotation({path:'claimed-path',jobId:'claimed'});attempts.add('claimed');
  const head=f.db.prepare('SELECT * FROM v2_vault_head').get();
  await assert.rejects(rotation.cancelRotation({path:'claimed-path',jobId:'claimed'}),/issuer attempt exists/);
  assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),head);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'claimed');
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations').get().remaining,8);
  assert.equal(f.state(),null);
  const admission=await f.issuer('claimed'),digest='hmac-sha256:v2:'+'a'.repeat(64);
  await issuer.recordIssuerReceipt({admission,path:'claimed-path',jobId:'claimed',version:1,digest});
  await f.gate.finish(admission);
  const calls=seen.length;
  await assert.rejects(rotation.cancelRotation({path:'claimed-path',jobId:'claimed'}),/issued rotation requires recovery/);
  assert.equal(seen.length,calls);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'claimed');
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations').get().remaining,6);
});

test('exclusive Vault admission holds never-issued proof stable through cancellation', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  let entered,release;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_LEDGER.assertNeverIssued=async ({admission})=>{await f.gate.assertEpoch(admission);entered();await held;await f.gate.assertEpoch(admission);};
  const cancel=rotation.cancelRotation({path:'managed',jobId:'job'});await started;
  await assert.rejects(f.issuer(),/unavailable/);
  release();await cancel;
  const issuerAdmission=await f.issuer();
  await assert.rejects(f.vault.assertIssuerReservation({admission:issuerAdmission,path:'managed',operationId:'job',version:1}),/reservation/);
});

test('v2 rotation reservation routine conflicts leave the head clean and the admission released', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  const clean=async fn=>{const before=f.db.prepare('SELECT * FROM v2_vault_head').get();await assert.rejects(fn);assert.equal(f.state(),null);assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);};
  await clean(()=>rotation.reserveRotation({path:'unmanaged',jobId:'bad'}));
  await rotation.markManaged({path:'managed',requestId:'manage'});
  await rotation.reserveRotation({path:'managed',jobId:'first'});
  await clean(()=>rotation.reserveRotation({path:'managed',jobId:'second'}));
  await rotation.quarantineRotation({path:'managed',jobId:'first',requestId:'quarantine'});
  await clean(()=>rotation.reserveRotation({path:'managed',jobId:'first'}));
});

test('uncertain ledger tombstone retains the Vault admission, pending rotation and reserved headroom', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  let wrote=false;
  f.env.V2_LEDGER.fenceNeverIssued=async ({admission})=>{await f.gate.assertEpoch(admission);wrote=true;throw Error('lost tombstone acknowledgement');};
  await assert.rejects(rotation.cancelRotation({path:'managed',jobId:'job'}),/lost tombstone acknowledgement/);
  assert.equal(wrote,true);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'job');
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations').get().remaining,8);
  assert.equal(f.db.prepare('SELECT ledger_revision FROM v2_cancel_intents').get().ledger_revision,1);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(f.state().kind,'vault-v2-mutation');
  await assert.rejects(f.issuer(),/unavailable/);
});


async function actualLedgerFixture(realVaultHistory=false,skipVaultBootstrap=false) {
  const f=await fixture();if(!realVaultHistory) await f.vault.bootstrapEmpty();
  const storageFactory=()=>{const db=new DatabaseSync(':memory:');return {db,async list(){return new Map();},async getAlarm(){return null;},sql:{exec(q,...p){const s=db.prepare(q), rows=s.columns().length?s.all(...p):(s.run(...p),[]);return {toArray:()=>rows,one:()=>{if(rows.length!==1)throw Error('not one');return rows[0];}};}},transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}}};};
  const archiveFactory=()=>{const objects=new Map();return {objects,async head(k){return objects.has(k)?{}:null;},async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v){if(!objects.has(k))objects.set(k,v);},async list({prefix}){return {objects:[...objects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};}};};
  const controlStore=storageFactory(),controlArchive=archiveFactory(),historyKey=Buffer.alloc(32,11).toString('base64'),namespace='sha256:'+'f'.repeat(64);
  const control=new V2OperationsControl(controlStore,controlArchive,{async current(){return {revision:1,digest:'hmac-sha256:v2:'+'e'.repeat(64),anchorId:'anchor',restoreAuthorized:false};}},{controlId:'integrated-control',targetNamespace:namespace,historyKey,admissionKey:Buffer.alloc(32,12).toString('base64')});
  await control.bootstrap();const before=JSON.parse(controlStore.sql.exec('SELECT state FROM v2_control').toArray()[0].state);
  const fields=['cygnus.v2-operations.control-event.v2','integrated-control',namespace,1,before.head,'test-activation',{},[2,false,0,0,null,before.admissionSet]];
  const key=await crypto.subtle.importKey('raw',Buffer.from(historyKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
  const body=JSON.stringify([...fields,digest]);controlArchive.objects.set('v2-control/integrated-control/0000000000000001.json',body);
  controlStore.sql.exec('UPDATE v2_control SET state=? WHERE id=1',JSON.stringify({...before,seq:1,epoch:2,maintenance:false,head:digest,lastBody:body}));
  const admissionApi={runningEpoch:control.runningEpoch.bind(control),fencedAbsent:control.fencedAbsentVault.bind(control),begin:control.beginVault.bind(control),assertEpoch:control.assertVault.bind(control),finish:control.finishVault.bind(control),reconcile:control.reconcileVault.bind(control),cancel:control.cancelVault.bind(control),cancelUnderRestore:control.cancelVaultUnderRestore.bind(control)};
  const issuerProof={assertEpoch:control.assertIssuer.bind(control)};
  const ledgerStore=storageFactory(),ledgerArchive=archiveFactory(),authorityStore=storageFactory(),authorityArchive=archiveFactory();let loseAck=null;
  const signing=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',signing.privateKey)).toString('base64'),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',signing.publicKey)).toString('base64');
  const gate={async assertEpoch(a){return a.kind==='issuer-v2-dispatch'?control.assertIssuer(a):control.assertVault(a);},async assertReconcile(a){return a.kind==='issuer-v2-dispatch'?control.assertIssuerReconcile(a):control.assertVaultReconcile(a);}};
  const authority=new V2LedgerAuthority(authorityStore,authorityArchive,gate,namespace,Buffer.alloc(32,9).toString('base64'),publicKey);
  const ledgerHistory={assertBootstrapReady:authority.assertBootstrapReady.bind(authority),current:authority.current.bind(authority),bootstrap:authority.bootstrap.bind(authority),bootstrapReconcile:authority.bootstrapReconcile.bind(authority),recordReconcile:authority.recordReconcile.bind(authority),async record(input){const result=await authority.record(input);if(loseAck==='any'||loseAck===input.revision){loseAck=null;throw Error('lost ledger acknowledgement');}return result;}};
  const ledger=new V2Ledger(ledgerStore,gate,ledgerHistory,ledgerArchive,namespace,Buffer.alloc(32,1).toString('base64'),privateKey);
  const setup=await control.beginVault({id:'ledger-bootstrap',kind:'vault-v2-mutation',capability:'cap:v1:'+'c'.repeat(64)});await ledger.bootstrapEmpty(setup);await control.finishVault(setup);
  f.env.V2_VAULT_ADMISSIONS=admissionApi;f.env.V2_STAGE_RECEIPT={assertIssuerReceipt:input=>control.assertVault(input.admission)};f.env.V2_VAULT_RECONCILE_PROOF={assertReconcile:control.assertVaultReconcile.bind(control)};f.env.V2_ISSUER_PROOF=issuerProof;f.env.V2_ISSUER_RECONCILE_PROOF={assertReconcile:control.assertIssuerReconcile.bind(control)};f.env.V2_LEDGER=ledger;f.env.V2_ISSUER_LEDGER=ledger;f.env.V2_LEDGER_RECOVERY=ledger;
  let loseVaultAck=null, vaultArchive;
  if (realVaultHistory) {
    const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
    f.env.V2_VAULT_RECEIPT_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',pair.privateKey)).toString('base64');
    vaultArchive=archiveFactory();
    const vaultAuthority=new V2VaultAuthority(storageFactory(),vaultArchive,gate,f.env.V2_VAULT_NAMESPACE,Buffer.alloc(32,5).toString('base64'),Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'));
    f.env.V2_VAULT_HISTORY={assertSuccessorMarker:vaultAuthority.assertSuccessorMarker.bind(vaultAuthority),assertRepairMarker:vaultAuthority.assertRepairMarker.bind(vaultAuthority),assertRepairPrior:vaultAuthority.assertRepairPrior.bind(vaultAuthority),assertEmptyReady:vaultAuthority.assertEmptyReady.bind(vaultAuthority),assertRecoveryReady:vaultAuthority.assertRecoveryReady.bind(vaultAuthority),current:vaultAuthority.current.bind(vaultAuthority),bootstrap:vaultAuthority.bootstrap.bind(vaultAuthority),bootstrapReconcile:vaultAuthority.bootstrapReconcile.bind(vaultAuthority),recordReconcile:vaultAuthority.recordReconcile.bind(vaultAuthority),async record(input){if(loseVaultAck==='before'){loseVaultAck=null;throw Error('lost Vault receipt acknowledgement');}const result=await vaultAuthority.record(input);if(loseVaultAck==='after'){loseVaultAck=null;throw Error('lost Vault receipt acknowledgement');}return result;}};
    if (!skipVaultBootstrap) await f.vault.bootstrapEmpty();
  }
  return {f,control,ledger,controlStore,ledgerStore,vaultArchive,loseLedgerAck(revision){loseAck=revision ?? 'any';},loseVaultAck(mode='after'){loseVaultAck=mode;}};
}

test('real Vault, ledger and Ops persist cancellation tombstone against delayed issuer claim', async () => {
  const {f,control,ledger}=await actualLedgerFixture();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  await rotation.cancelRotation({path:'managed',jobId:'job'});
  assert.equal(f.db.prepare('SELECT job_id FROM quarantined_paths WHERE path=?').get('managed').job_id,'job');
  await assert.rejects(rotation.reserveRotation({path:'managed',jobId:'next'}),/quarantined/);
  const admission=await control.beginIssuer({id:'late-issuer',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  const accountId='a'.repeat(32), serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  const intentDigest='sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1','claim','job','managed',1,accountId,serviceTokenId])).digest('hex');
  await assert.rejects(ledger.claimIssue({admission,path:'managed',jobId:'job',version:1,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest}),/fenced/);
});

test('lost real ledger tombstone acknowledgement keeps the Vault pending, revision and Ops admission', async () => {
  const {f,control,ledgerStore,loseLedgerAck}=await actualLedgerFixture();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  loseLedgerAck();
  await assert.rejects(rotation.cancelRotation({path:'managed',jobId:'job'}),/lost ledger acknowledgement/);
  const intent=f.db.prepare('SELECT * FROM v2_cancel_intents').get();
  assert.equal(intent.job_id,'job');assert.equal(intent.ledger_revision,1);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'job');
  assert.equal(f.db.prepare('SELECT remaining FROM v2_capacity_reservations').get().remaining,8);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(ledgerStore.db.prepare('SELECT COUNT(*) AS n FROM ledger_issuance_fences').get().n,1);
  await assert.rejects(control.beginIssuer({id:'late-issuer',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),/unavailable|pending/);
});

test('real ledger accepts 512-character path and item ID and 128-character adapter operation ID', async () => {
  const {f,control,ledgerStore}=await actualLedgerFixture(), items=new Map();
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}), path='p'.repeat(512), operationId='a'.repeat(128), itemId='i'.repeat(512);
  let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion(input){stages++;items.set(itemId,input.data);return {itemId};},async readVersion({itemId:id}){return {data:items.get(id)};}};
  assert.equal((await api.write({path,requestId:operationId,data:{value:'secret'},cas:0})).version,1);
  assert.equal(stages,1);
  assert.deepEqual((await api.read({path})).data,{value:'secret'});
  const before=f.db.prepare('SELECT * FROM v2_vault_head').get(), ledgerBefore=ledgerStore.db.prepare('SELECT * FROM ledger_head').get();
  for (const input of [
    {path:'p'.repeat(513),requestId:'valid',data:{value:'x'}},
    {path:'other',requestId:'a'.repeat(129),data:{value:'x'}},
    {path:'other',requestId:'not_valid',data:{value:'x'}},
  ]) {
    await assert.rejects(api.write(input),/invalid/);
    assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);
    assert.deepEqual(ledgerStore.db.prepare('SELECT * FROM ledger_head').get(),ledgerBefore);
    assert.equal((await control.status()).outstanding,0);
  }
  await assert.rejects(f.vault.fixtureCommit({path,operationId:'other',itemId:'i'.repeat(513),digest:'tag'}),/metadata capacity/);
  assert.equal(stages,1);
  assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);
});

test('unexpected oversized provider item ID retains staging admission and metadata for recovery', async () => {
  const {f,control}=await actualLedgerFixture();
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion(){stages++;return {itemId:'i'.repeat(513)};},async readVersion(){throw Error('must not read');}};
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/item ID exceeds/);
  assert.equal(stages,1);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'operation');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal((await control.status()).outstanding,1);
});

test('issuer reservation proof validates path and operation bounds before a provider call', async () => {
  const {f,control}=await actualLedgerFixture(), path='p'.repeat(512), jobId='j'.repeat(121);
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path,requestId:'manage'});await rotation.reserveRotation({path,jobId});
  const admission=await control.beginIssuer({id:`issuer:${'j'.repeat(121)}`,kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  let providerCalls=0;
  const issue=async input=>{await f.vault.assertIssuerReservation(input);providerCalls++;};
  await assert.rejects(issue({admission,path:'p'.repeat(513),operationId:jobId,version:1}),/invalid issuer reservation/);
  await assert.rejects(issue({admission,path,operationId:'j'.repeat(122),version:1}),/invalid issuer reservation/);
  await assert.rejects(issue({admission,path,operationId:'not_valid',version:1}),/invalid issuer reservation/);
  assert.equal(providerCalls,0);
  await issue({admission,path,operationId:jobId,version:1});assert.equal(providerCalls,1);
  await control.finishIssuer(admission);
});


test('malformed audit acknowledgements are rejected before dirtying the Vault', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), audit=new AuditKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});
  await rotation.quarantineRotation({path:'managed',jobId:'job',requestId:'quarantine'});
  const before=f.db.prepare('SELECT * FROM v2_vault_head').get();
  const invalid=[undefined,null,{}, {ids:null},{ids:'manage'},{ids:[null]},{ids:[123]},{ids:['']},{ids:['x'.repeat(513)]},{ids:['bad\u0000id']},{ids:Array.from({length:101},(_,i)=>String(i))}];
  for (const input of invalid) {
    await assert.rejects(audit.ackAudit(input),/invalid: (request|audit IDs)/);
    assert.equal(f.state(),null);
    assert.deepEqual(f.db.prepare('SELECT * FROM v2_vault_head').get(),before);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM audit_outbox').get().n,2);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_admission').get().n,0);
  }
  await audit.ackAudit({ids:['manage','quarantine:quarantine']});
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM audit_outbox').get().n,0);
  assert.equal(f.state(),null);
});

test('Vault promotion integrates with the current real issuer-capacity ledger and authority', async () => {
  const {f,control,ledger,ledgerStore}=await actualLedgerFixture(), items=new Map();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), receipts=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  const path='managed',jobId='job',version=1,accountId='a'.repeat(32),serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  await rotation.markManaged({path,requestId:'manage'});await rotation.reserveRotation({path,jobId});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  const intent=(step,...fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,jobId,...fields])).digest('hex');
  await ledger.reserveIssuerCapacity({admission,path,jobId,version,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('capacity',path,version)});
  assert.equal(await ledger.claimIssue({admission,path,jobId,version,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('claim',path,version,accountId,serviceTokenId)}),true);
  await f.vault.assertIssuerReservation({admission,path,operationId:jobId,version});
  const data={client_secret:'replacement'}, receipt=await signSecret(f.env.INTEGRITY_KEY,path,data,version,`rotation-receipt:${jobId}`), digest=await signSecret(f.env.INTEGRITY_KEY,path,data,version,'item');
  await receipts.recordIssuerReceipt({admission,path,jobId,version,digest:receipt});
  await ledger.recordReceipt({admission,jobId,digest:receipt,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('receipt',receipt)});
  items.set('item',data);f.env.ADAPTER={async readVersion({itemId}){return {data:items.get(itemId)};}};
  await ledger.completeIssue({admission,jobId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('complete')});
  await control.finishIssuer(admission);
  await rotation.promoteRotation({path,jobId,itemId:'item',digest});
  assert.equal(f.db.prepare('SELECT current_version FROM paths WHERE path=?').get(path).current_version,1);
  assert.equal(ledgerStore.db.prepare('SELECT completed FROM ledger_publications WHERE operation_id=?').get(jobId).completed,1);
  assert.equal(ledgerStore.db.prepare('SELECT COUNT(*) AS n FROM ledger_capacity_reservations').get().n,0);
});

test('lost publication acknowledgement remains fenced pending exact ledger and Vault reconciliation', async () => {
  const {f,control,ledgerStore,loseLedgerAck}=await actualLedgerFixture(), items=new Map();
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  loseLedgerAck();
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost ledger acknowledgement/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(f.db.prepare('SELECT operation_id FROM pending').get().operation_id,'operation');
  assert.equal(ledgerStore.db.prepare('SELECT dirty FROM ledger_head').get().dirty,1);
  assert.equal(ledgerStore.db.prepare('SELECT COUNT(*) AS n FROM ledger_publications').get().n,1);
  assert.equal((await control.status()).outstanding,1);
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/reconciliation/);
});

test('maintenance reconciles a committed prepare acknowledgement without replaying the secret stage', async () => {
  const {f,control,ledgerStore,loseLedgerAck}=await actualLedgerFixture(),items=new Map();let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){stages++;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});loseLedgerAck(1);
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost ledger acknowledgement/);
  const intent=f.db.prepare('SELECT * FROM v2_ledger_intents').get();assert.equal(intent.step,'vault-prepare-publication');assert.equal(intent.revision,1);assert.equal(intent.phase,'pending');
  await assert.rejects(f.vault.reconcileV2LedgerIntent(),/fenced/);
  await control.pause();
  assert.deepEqual(await f.vault.reconcileV2LedgerIntent(),{outcome:'committed',revision:1});
  assert.deepEqual(await f.vault.reconcileV2LedgerIntent(),{outcome:'committed',revision:1});
  assert.equal(f.db.prepare('SELECT phase FROM v2_ledger_intents').get().phase,'committed');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(ledgerStore.db.prepare('SELECT dirty FROM ledger_head').get().dirty,0);
  assert.equal((await control.status()).outstanding,1);assert.equal(stages,1);
});

test('maintenance identifies a lost complete-publication acknowledgement by its exact second intent', async () => {
  const {f,control,loseLedgerAck}=await actualLedgerFixture(),items=new Map();let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){stages++;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});loseLedgerAck(2);
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost ledger acknowledgement/);
  const intents=f.db.prepare('SELECT step,phase,revision FROM v2_ledger_intents ORDER BY revision').all();
  assert.deepEqual(intents.map(x=>({...x})),[{step:'vault-prepare-publication',phase:'acknowledged',revision:1},{step:'vault-complete-publication',phase:'pending',revision:2}]);
  await control.pause();assert.deepEqual(await f.vault.reconcileV2LedgerIntent(),{outcome:'committed',revision:2});
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal((await control.status()).outstanding,1);assert.equal(stages,1);
});

test('maintenance fences an absent delayed publication without replaying staging or releasing the Vault', async () => {
  const {f,control,ledger}=await actualLedgerFixture(),items=new Map();let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){stages++;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  let entered,release;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_LEDGER=new Proxy(ledger,{get(target,name){if(name==='preparePublication')return async input=>{entered();await held;return target.preparePublication(input);};const value=target[name];return typeof value==='function'?value.bind(target):value;}});
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}), write=api.write({path:'key',requestId:'operation',data:{value:'secret'}});await started;
  await control.pause();
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  assert.deepEqual(await restarted.reconcileV2LedgerIntent(),{outcome:'absent',revision:1});
  assert.deepEqual(await restarted.reconcileV2LedgerIntent(),{outcome:'absent',revision:1});
  release();await assert.rejects(write,/fenced|admission/);
  assert.equal(f.db.prepare('SELECT phase FROM v2_ledger_intents').get().phase,'absent');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal((await control.status()).outstanding,1);assert.equal(stages,1);
});


test('maintenance reconciles an exact committed issuer receipt after restart without reissuing', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}), issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  const digest='hmac-sha256:v2:'+'b'.repeat(64);let providerCalls=1;
  loseVaultAck();await assert.rejects(issuer.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),/lost Vault receipt acknowledgement/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal(f.db.prepare('SELECT job_id FROM v2_issuer_receipt_intents').get().job_id,'job');
  await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission:{...admission,id:'issuer:other'},path:'managed',jobId:'job',version:1,digest}),/invalid issuer receipt recovery/);
  await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),/fenced/);
  await control.pause();
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  const signingKey=f.env.V2_VAULT_RECEIPT_SIGNING_KEY,wrong=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  f.env.V2_VAULT_RECEIPT_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',wrong.privateKey)).toString('base64');
  await assert.rejects(restarted.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),/invalid reconciliation proof/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  f.env.V2_VAULT_RECEIPT_SIGNING_KEY=signingKey;
  const result=await restarted.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest});assert.equal(result.revision,3);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
  assert.equal(f.db.prepare('SELECT digest FROM rotation_receipts WHERE operation_id=?').get('job').digest,digest);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_issuer_receipt_intents').get().n,0);
  assert.deepEqual(await restarted.inspectIssuerReceiptRecovery({admission,path:'managed',jobId:'job',version:1,digest}),{outcome:'committed',revision:3});
  await assert.rejects(restarted.inspectIssuerReceiptRecovery({admission,path:'managed',jobId:'job',version:1,digest:'hmac-sha256:v2:'+'c'.repeat(64)}),/outcome differs/);
  assert.equal((await control.status()).outstanding,1);assert.equal(providerCalls,1);
});


test('maintenance can commit a locally durable issuer receipt whose history request was never delivered', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),digest='hmac-sha256:v2:'+'b'.repeat(64);
  loseVaultAck('before');await assert.rejects(issuer.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),/lost Vault receipt acknowledgement/);
  await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  assert.deepEqual(await restarted.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),{revision:3});
  assert.equal(f.db.prepare('SELECT digest FROM rotation_receipts WHERE operation_id=?').get('job').digest,digest);
  assert.equal((await control.status()).outstanding,1);
});

test('maintenance witnesses an absent issuer receipt and rejects a delayed receipt RPC', async () => {
  const {f,control}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),digest='hmac-sha256:v2:'+'b'.repeat(64);
  const input={admission,path:'managed',jobId:'job',version:1,digest};let release;const held=new Promise(r=>release=r);
  const delayed=(async()=>{await held;return issuer.recordIssuerReceipt(input);})();
  await assert.rejects(f.vault.fenceAbsentIssuerReceipt(input),/fenced/);
  await control.pause();
  assert.deepEqual(await f.vault.fenceAbsentIssuerReceipt(input),{revision:3});
  assert.deepEqual(await f.vault.fenceAbsentIssuerReceipt(input),{revision:3});
  assert.deepEqual(await f.vault.inspectIssuerReceiptRecovery(input),{outcome:'absent',revision:3});
  await assert.rejects(f.vault.fenceAbsentIssuerReceipt({...input,digest:'hmac-sha256:v2:'+'c'.repeat(64)}),/absence differs/);
  release();await assert.rejects(delayed,/fenced/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM rotation_receipts').get().n,0);
  assert.equal(f.db.prepare('SELECT job_id FROM v2_issuer_receipt_absences').get().job_id,'job');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
  assert.equal((await control.status()).outstanding,1);
});

test('maintenance cannot claim receipt absence after the receipt has been stored', async () => {
  const {f,control}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),digest='hmac-sha256:v2:'+'b'.repeat(64);
  await issuer.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest});await control.pause();
  await assert.rejects(f.vault.fenceAbsentIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest}),/not absent/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_issuer_receipt_absences').get().n,0);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
  assert.equal((await control.status()).outstanding,1);
});

test('a lost Vault history acknowledgement preserves all completed ledger intents for reconciliation', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),items=new Map();let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){stages++;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});loseVaultAck('after');
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost Vault receipt acknowledgement/);
  const intents=f.db.prepare('SELECT step,phase,revision FROM v2_ledger_intents ORDER BY revision').all().map(row=>({...row}));
  assert.deepEqual(intents,[{step:'vault-prepare-publication',phase:'acknowledged',revision:1},{step:'vault-complete-publication',phase:'acknowledged',revision:2}]);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal((await control.status()).outstanding,1);assert.equal(stages,1);
});

test('issuer preflight rejects a missing or mismatched Vault reconciliation key before provider issuance', async () => {
  const {f,control}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  const input={admission,path:'managed',operationId:'job',version:1}, original=f.env.V2_VAULT_RECEIPT_SIGNING_KEY;let providerCalls=0;
  const issue=async()=>{await f.vault.assertIssuerReservation(input);providerCalls++;};
  f.env.V2_VAULT_RECEIPT_SIGNING_KEY='';await assert.rejects(issue(),/reconciliation key unavailable/);
  const wrong=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.env.V2_VAULT_RECEIPT_SIGNING_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',wrong.privateKey)).toString('base64');
  await assert.rejects(issue(),/invalid reconciliation proof/);assert.equal(providerCalls,0);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
  f.env.V2_VAULT_RECEIPT_SIGNING_KEY=original;await issue();assert.equal(providerCalls,1);
  await control.finishIssuer(admission);
});

test('maintenance fences a delayed managed publication against issuer-owned ledger capacity', async () => {
  const {f,control,ledger}=await actualLedgerFixture(true),items=new Map();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),receipts=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  const path='managed',jobId='job',version=1,accountId='a'.repeat(32),serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
  await rotation.markManaged({path,requestId:'manage'});await rotation.reserveRotation({path,jobId});
  const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
  const intent=(step,...fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,jobId,...fields])).digest('hex');
  await ledger.reserveIssuerCapacity({admission,path,jobId,version,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('capacity',path,version)});
  await ledger.claimIssue({admission,path,jobId,version,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('claim',path,version,accountId,serviceTokenId)});
  const data={client_secret:'replacement'},receipt=await signSecret(f.env.INTEGRITY_KEY,path,data,version,`rotation-receipt:${jobId}`),digest=await signSecret(f.env.INTEGRITY_KEY,path,data,version,'item');
  await receipts.recordIssuerReceipt({admission,path,jobId,version,digest:receipt});
  await ledger.recordReceipt({admission,jobId,digest:receipt,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('receipt',receipt)});
  items.set('item',data);f.env.ADAPTER={async readVersion({itemId}){return {data:items.get(itemId)};}};
  await ledger.completeIssue({admission,jobId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:intent('complete')});await control.finishIssuer(admission);
  let entered,release;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
  f.env.V2_LEDGER=new Proxy(ledger,{get(target,name){if(name==='preparePublication')return async input=>{entered();await held;return target.preparePublication(input);};const value=target[name];return typeof value==='function'?value.bind(target):value;}});
  const promotion=rotation.promoteRotation({path,jobId,itemId:'item',digest});await started;
  await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  assert.deepEqual(await restarted.reconcileV2LedgerIntent(),{outcome:'absent',revision:5});
  release();await assert.rejects(promotion,/fenced|admission/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  assert.equal((await control.status()).outstanding,1);
});

test('issuer capability is bound to the exact Vault job for proof, receipt and recovery', async () => {
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),issuer=new IssuerKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
  const wrong=await f.issuer('other'), digest='hmac-sha256:v2:'+'a'.repeat(64);
  await assert.rejects(f.vault.assertIssuerReservation({admission:wrong,path:'managed',operationId:'job',version:1}),/invalid issuer reservation/);
  await assert.rejects(issuer.recordIssuerReceipt({admission:wrong,path:'managed',jobId:'job',version:1,digest}),/invalid issuer reservation/);
  f.pause();
  await assert.rejects(f.vault.fenceAbsentIssuerReceipt({admission:wrong,path:'managed',jobId:'job',version:1,digest}),/invalid issuer receipt absence/);
  await assert.rejects(f.vault.inspectIssuerReceiptRecovery({admission:wrong,path:'managed',jobId:'job',version:1,digest}),/invalid issuer receipt inspection/);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM rotation_receipts').get().n,0);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_issuer_receipt_absences').get().n,0);
});


test('actual dispatch, Vault, authorities and Operations reconcile a lost receipt delivery after restart', async () => {
  const {f,control,ledger}=await actualLedgerFixture(true),jobId='11111111-1111-4111-8111-111111111111',path='managed',version=1;
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});await rotation.markManaged({path,requestId:'manage'});await rotation.reserveRotation({path,jobId});
  const issuance={jobId,path,version,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',probeUrl:'https://probe.example/',previousExpiresAt:Date.now()+3600000,refreshSeconds:300};
  let state,providerCalls=0,delayedReceipt,durableDigest;
  const storage={async get(){return structuredClone(state);},async put(_key,value){state=structuredClone(value);}};
  const env={DISPATCH_ENABLED:'true',OPERATIONS_RESTORE:{pause:control.pause.bind(control),status:control.status.bind(control)},
    ADMISSIONS:{runningEpoch:control.runningEpoch.bind(control),fencedAbsent:control.fencedAbsentIssuer.bind(control),begin:control.beginIssuer.bind(control),assertEpoch:control.assertIssuer.bind(control),finish:control.finishIssuer.bind(control),reconcile:control.reconcileIssuer.bind(control),cancel:control.cancelIssuer.bind(control),lookup:control.lookupIssuer.bind(control),cancelUnderRestore:control.cancelIssuerUnderRestore.bind(control)},
    SCHEDULER_PROOF:{async assertIssuance({admission,issuance:i}){await f.vault.assertIssuerReservation({admission,path:i.path,operationId:i.jobId,version:i.version});}},
    VAULT_RECEIPT_RECOVERY:{reconcileIssuerReceipt:i=>f.vault.reconcileV2IssuerReceipt(i),fenceAbsentIssuerReceipt:i=>f.vault.fenceAbsentIssuerReceipt(i),inspectIssuerReceiptRecovery:i=>f.vault.inspectIssuerReceiptRecovery(i)},
  };
  env.GUARDED_ISSUER={async issue({issuance:i,admission}){
    const d=new Dispatch({storage},env),intent=(step,...fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,jobId,...fields])).digest('hex');
    const capacityRevision=await ledger.nextRevision({admission}),capacityDigest=intent('capacity',path,version);
    await d.prepareLedgerIntent({admission,step:'capacity',revision:capacityRevision,intentDigest:capacityDigest});
    await ledger.reserveIssuerCapacity({admission,path,jobId,version,expectedRevision:capacityRevision,intentDigest:capacityDigest});
    await d.acknowledgeLedgerIntent({admission,step:'capacity',revision:capacityRevision,intentDigest:capacityDigest});
    const claimRevision=await ledger.nextRevision({admission}),claimDigest=intent('claim',path,version,i.accountId,i.serviceTokenId);
    await d.prepareLedgerIntent({admission,step:'claim',revision:claimRevision,intentDigest:claimDigest});
    await ledger.claimIssue({admission,path,jobId,version,accountId:i.accountId,serviceTokenId:i.serviceTokenId,expectedRevision:claimRevision,intentDigest:claimDigest});
    await d.acknowledgeLedgerIntent({admission,step:'claim',revision:claimRevision,intentDigest:claimDigest});
    providerCalls++;const data={client_secret:'never-persist-this-secret'};
    durableDigest=await signSecret(f.env.INTEGRITY_KEY,path,data,version,`rotation-receipt:${jobId}`);
    const request={admission,path,jobId,version,digest:durableDigest};await d.prepareReceiptIntent(request);
    delayedReceipt=()=>f.vault.recordIssuerReceipt(request);
    throw Error('receipt RPC lost before delivery');
  }};
  const dispatch=new Dispatch({storage},env);await assert.rejects(dispatch.issue(issuance),/lost before delivery/);
  assert.equal(providerCalls,1);assert.equal(state.receiptIntent.digest,durableDigest);assert.equal(JSON.stringify(state).includes('never-persist-this-secret'),false);
  f.vault=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  const restarted=new Dispatch({storage},env);
  assert.deepEqual(await restarted.reconcileReceipt({jobId}),{outcome:'absent',requiresRecovery:true});
  assert.equal(state.receiptIntent.state,'absent');assert.equal((await control.status()).outstanding,1);
  await assert.rejects(delayedReceipt(),/fenced/);assert.equal(providerCalls,1);
  assert.equal(f.db.prepare('SELECT job_id FROM v2_issuer_receipt_absences').get().job_id,jobId);
});

test('completed Vault mutation drains after lost history acknowledgement without restaging', async () => {
  for (const mode of ['before','after']) {
    const {f,control,loseVaultAck}=await actualLedgerFixture(true),items=new Map();let stages=0;
    f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){stages++;items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
    const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});loseVaultAck(mode);
    await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost Vault receipt acknowledgement/);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_commit_intents').get().n,1);
    await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
    const result=await restarted.reconcileCompletedV2Mutation();assert.equal(result.revision,1);
    assert.equal(stages,1);assert.equal((await control.status()).outstanding,0);
    assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_commit_intents').get().n,0);
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_ledger_intents').get().n,0);
  }
});

test('unknown stage or unacknowledged ledger calls cannot use completed mutation drain', async () => {
  const {f,control}=await actualLedgerFixture(true);let stages=0;
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion(){stages++;throw Error('ambiguous stage');},async readVersion(){throw Error('unused');}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/ambiguous stage/);
  await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  await assert.rejects(restarted.reconcileCompletedV2Mutation(),/completed mutation boundary unavailable/);
  assert.equal(stages,1);assert.equal((await control.status()).outstanding,1);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
});

test('completed mutation drain rejects altered state without releasing the admission', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true);
  loseVaultAck();await assert.rejects(f.vault.markManaged({path:'key',requestId:'manage'}),/lost Vault receipt acknowledgement/);
  await control.pause();f.db.prepare("UPDATE paths SET managed=0 WHERE path='key'").run();
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  await assert.rejects(restarted.reconcileCompletedV2Mutation(),/completed mutation state differs/);
  assert.equal((await control.status()).outstanding,1);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
});

test('completed mutation recovery cannot race a delayed in-flight history request', async () => {
  const {f,control}=await actualLedgerFixture(true);
  const record=f.env.V2_VAULT_HISTORY.record;let signal,release;
  const started=new Promise(resolve=>{signal=resolve;}),blocked=new Promise(resolve=>{release=resolve;});
  f.env.V2_VAULT_HISTORY.record=async input=>{signal();await blocked;return record(input);};
  const pending=f.vault.markManaged({path:'key',requestId:'manage'});await started;await control.pause();
  await assert.rejects(f.vault.reconcileCompletedV2Mutation(),/admission in flight/);
  release();await assert.rejects(pending,/admission|fenced|maintenance/);
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  assert.deepEqual(await restarted.reconcileCompletedV2Mutation(),{revision:1});
  assert.equal((await control.status()).outstanding,0);
});

test('lost release acknowledgement after recovered history converges without another mutation', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),finish=f.env.V2_VAULT_ADMISSIONS.finish;
  loseVaultAck();await assert.rejects(f.vault.markManaged({path:'key',requestId:'manage'}),/lost Vault receipt acknowledgement/);
  await control.pause();let calls=0;
  f.env.V2_VAULT_ADMISSIONS.finish=async input=>{await finish(input);calls++;throw Error('lost finish acknowledgement');};
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  await assert.rejects(restarted.reconcileCompletedV2Mutation(),/lost finish acknowledgement/);
  assert.equal(f.db.prepare('SELECT phase FROM v2_vault_admission').get().phase,'finishing');
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,0);
  assert.equal((await control.status()).outstanding,0);
  f.env.V2_VAULT_ADMISSIONS.finish=finish;
  const again=new VaultV2(f.context,f.env);await Promise.all(f.startups);await again.reconcileV2Admission();
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_admission').get().n,0);assert.equal(calls,1);
});

test('completed mutation drain refuses altered ledger intent evidence', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),items=new Map();
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});loseVaultAck();
  await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost Vault receipt acknowledgement/);
  await control.pause();f.db.prepare("UPDATE v2_ledger_intents SET intent_digest=? WHERE step='vault-prepare-publication'").run('sha256:'+'a'.repeat(64));
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  await assert.rejects(restarted.reconcileCompletedV2Mutation(),/ledger intent commitment differs/);
  assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);assert.equal((await control.status()).outstanding,1);
});


test('completed boundary authenticates intent count, order and tuples including the empty set', async () => {
  for (const tamper of ['delete-all','delete-one','reorder','insert-into-empty']) {
    const {f,control,loseVaultAck}=await actualLedgerFixture(true),items=new Map();
    f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
    loseVaultAck();
    if (tamper==='insert-into-empty') await assert.rejects(f.vault.markManaged({path:'key',requestId:'manage'}),/lost Vault receipt acknowledgement/);
    else await assert.rejects(new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}).write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost Vault receipt acknowledgement/);
    await control.pause();
    if (tamper==='delete-all') f.db.prepare('DELETE FROM v2_ledger_intents').run();
    if (tamper==='delete-one') f.db.prepare('DELETE FROM v2_ledger_intents WHERE revision=(SELECT MIN(revision) FROM v2_ledger_intents)').run();
    if (tamper==='reorder') { f.db.prepare('UPDATE v2_ledger_intents SET revision=revision+100').run();f.db.prepare('UPDATE v2_ledger_intents SET revision=CASE revision WHEN 101 THEN 2 ELSE 1 END').run(); }
    if (tamper==='insert-into-empty') {const id=f.db.prepare('SELECT id FROM v2_vault_admission').get().id;f.db.prepare("INSERT INTO v2_ledger_intents VALUES (?,1,'vault-prepare-publication','operation',?,'acknowledged')").run(id,'sha256:'+'a'.repeat(64));}
    const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
    await assert.rejects(restarted.reconcileCompletedV2Mutation(),/ledger intent commitment differs/,tamper);
    assert.equal((await control.status()).outstanding,1,tamper);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1,tamper);
  }
});

test('ledger intent deletion during history recovery cannot release the admission', async () => {
  const {f,control,loseVaultAck}=await actualLedgerFixture(true),items=new Map();
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)};}};
  loseVaultAck('before');await assert.rejects(new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}).write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost Vault receipt acknowledgement/);await control.pause();
  let started,release;const ready=new Promise(resolve=>{started=resolve;}),wait=new Promise(resolve=>{release=resolve;});
  const record=f.env.V2_VAULT_HISTORY.recordReconcile;f.env.V2_VAULT_HISTORY.recordReconcile=async input=>{started();await wait;return record(input);};
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);const recovery=restarted.reconcileCompletedV2Mutation();await ready;
  f.db.prepare('DELETE FROM v2_ledger_intents').run();release();await assert.rejects(recovery,/recovered history differs/);
  assert.equal((await control.status()).outstanding,1);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
});

test('replacement Vault reader is pinned to a single path and job',async()=>{
 let reads=0;const r=new ReplacementVaultReader({}, {REPLACEMENT_PATH:'target/path',REPLACEMENT_JOB_ID:'job',VAULT:{getByName(){return {readValue(i){reads++;return i;},readReceipt(i){reads++;return i;}}}}});
 assert.throws(()=>r.read({path:'other'}),/path differs/);assert.throws(()=>r.getReceipt({path:'target/path',jobId:'other',version:1}),/receipt differs/);
 assert.deepEqual(await r.read({path:'target/path'}),{path:'target/path'});assert.deepEqual(await r.getReceipt({path:'target/path',jobId:'job',version:1}),{path:'target/path',jobId:'job',version:1});assert.equal(reads,2);assert.equal(r.recordIssuerReceipt,undefined);
});

test('interrupted ordinary write records keyed intent and observes a staged value without publishing or restaging', async () => {
  const {f,control}=await actualLedgerFixture(true),items=new Map();let creates=0;
  f.env.ADAPTER={async findStagedVersion({operationId}){return items.has(operationId)?{itemId:operationId}:null;},async findAfterLocalStage({operationId}){return items.has(operationId)?{itemId:operationId}:null;},async stageVersion({operationId,data}){creates++;items.set(operationId,structuredClone(data));throw Error('lost stage response');},async readVersion({itemId}){return {data:items.get(itemId)};}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  await assert.rejects(api.write({path:'key',cas:0,requestId:'operation',data:{value:'secret'}}),/lost stage response/);
  const intent=f.db.prepare('SELECT * FROM v2_write_intents').get();assert.equal(intent.operation_id,'operation');assert.equal(intent.cas,0);assert.ok(!JSON.stringify(intent).includes('secret'));
  await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  assert.deepEqual(await restarted.inspectInterruptedWrite(),{outcome:'found',path:'key',operationId:'operation',version:1});
  assert.equal(creates,1);assert.equal((await control.status()).outstanding,1);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM versions').get().n,0);
});

test('interrupted write observation fails closed for missing, ambiguous or altered stages and changed intent', async () => {
  for(const mode of ['missing','ambiguous','changed','intent']) {
    const {f,control}=await actualLedgerFixture(true);let creates=0;
    f.env.ADAPTER={async findStagedVersion(){if(!creates)return null;if(mode==='missing')return null;if(mode==='ambiguous')throw Error('ambiguous staged operation');return {itemId:'item'};},async findAfterLocalStage(){if(mode==='missing')return null;if(mode==='ambiguous')throw Error('ambiguous staged operation');return {itemId:'item'};},async stageVersion(){creates++;throw Error('lost stage response');},async readVersion(){return {data:{value:mode==='changed'?'wrong':'secret'}};}};
    const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
    await assert.rejects(api.write({path:'key',requestId:'operation',data:{value:'secret'}}),/lost stage response/);await control.pause();
    if(mode==='intent') f.db.prepare("UPDATE v2_write_intents SET cas=12").run();
    const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
    if(mode==='missing') assert.equal((await restarted.inspectInterruptedWrite()).outcome,'unconfirmed');
    else await assert.rejects(restarted.inspectInterruptedWrite(),/ambiguous|staged content differs|write intent differs/,mode);
    assert.equal(creates,1);assert.equal((await control.status()).outstanding,1);assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);
  }
});

test('observation cannot overtake a delayed stage request', async () => {
  const {f,control}=await actualLedgerFixture(true);let entered,release,creates=0;
  const started=new Promise(resolve=>{entered=resolve;}),hold=new Promise(resolve=>{release=resolve;});
  f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion(){creates++;entered();await hold;throw Error('lost stage');},async readVersion(){throw Error('unused');}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),writing=api.write({path:'key',requestId:'operation',data:{value:'secret'}});
  await started;await control.pause();await assert.rejects(f.vault.inspectInterruptedWrite(),/admission in flight/);release();await assert.rejects(writing,/lost stage/);
  assert.equal(creates,1);assert.equal((await control.status()).outstanding,1);
});

test('vault empty bootstrap rejects authority conflict before admitting or changing local state',async()=>{
 const f=await fixture(false,true),{archive,journal}=f.historyArchive,prefix=`v2-vault-history/${f.env.V2_VAULT_NAMESPACE}/`,before=Buffer.from(f.db.serialize()),list=archive.list;
 for(const suffix of ['0000000000000000.json','0000000000000010.json','malformed']){
   journal.set(prefix+suffix,'foreign');await assert.rejects(f.vault.bootstrapEmpty(),/archive prefix/);
   assert.deepEqual(Buffer.from(f.db.serialize()),before);assert.equal(f.state(),null);journal.clear();
 }
 archive.list=async()=>({objects:[],truncated:true});await assert.rejects(f.vault.bootstrapEmpty(),/archive prefix/);
 assert.deepEqual(Buffer.from(f.db.serialize()),before);assert.equal(f.state(),null);archive.list=list;
 await f.vault.bootstrapEmpty();assert.equal(f.state(),null);
});

for (const point of ['before','after']) test(`ambiguous Vault genesis ${point} authority write retains admission and fences delayed work`,async()=>{
 const f=await fixture(false,true),authority=f.env.V2_VAULT_HISTORY;
 let entered,release;const waiting=new Promise(resolve=>entered=resolve),barrier=new Promise(resolve=>release=resolve);
 f.env.V2_VAULT_HISTORY=new Proxy(authority,{get(target,name){const fn=target[name];if(name==='bootstrap')return async input=>{
   entered();await barrier;if(point==='after')await fn.call(target,input);throw Error('lost genesis acknowledgement');
 };return typeof fn==='function'?fn.bind(target):fn;}});
 const attempt=f.vault.bootstrapEmpty();await waiting;
 assert.ok(f.state());assert.equal(f.db.prepare('SELECT count(*) n FROM v2_vault_head').get().n,0);
 await assert.rejects(f.vault.bootstrapEmpty(),/admission/);
 await assert.rejects(f.vault.readValue({path:'some-path'}),/admission/);
 release();await assert.rejects(attempt,/lost genesis acknowledgement/);
 assert.ok(f.state());assert.equal(f.db.prepare('SELECT count(*) n FROM v2_vault_head').get().n,0);
 await assert.rejects(f.vault.bootstrapEmpty(),/admission/);
 const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
 await assert.rejects(restarted.bootstrapEmpty(),/admission/);
});

test('vault releases its admission when the second read-only genesis readiness check fails',async()=>{
 const f=await fixture(false,true),authority=f.env.V2_VAULT_HISTORY;let checks=0;
 f.env.V2_VAULT_HISTORY=new Proxy(authority,{get(target,name){const fn=target[name];if(name==='assertEmptyReady')return async input=>{if(++checks===2)throw Error('readiness unavailable');return fn.call(target,input);};return typeof fn==='function'?fn.bind(target):fn;}});
 await assert.rejects(f.vault.bootstrapEmpty(),/readiness unavailable/);
 assert.equal(f.state(),null);assert.equal(f.db.prepare('SELECT count(*) n FROM v2_vault_admission').get().n,0);
 assert.equal(f.db.prepare('SELECT count(*) n FROM v2_vault_head').get().n,0);
 await f.vault.bootstrapEmpty();
});

for (const mode of ['before','after']) test(`exact empty genesis recovery reconciles a lost ${mode} authority acknowledgement`,async()=>{
 const {f,control}=await actualLedgerFixture(true,true),history=f.env.V2_VAULT_HISTORY,original=history.bootstrap;let captured;
 history.bootstrap=async input=>{captured=input;if(mode==='after')await original(input);throw Error('lost genesis acknowledgement');};
 await assert.rejects(f.vault.bootstrapEmpty(),/lost genesis acknowledgement/);
 assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_genesis_intent').get().n,1);assert.equal((await control.status()).outstanding,1);
 await control.pause();const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
 assert.deepEqual(await restarted.reconcileEmptyGenesis(),{revision:0});assert.equal((await control.status()).outstanding,0);
 assert.equal(f.db.prepare('SELECT revision FROM v2_vault_head').get().revision,0);assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_genesis_intent').get().n,0);
 await assert.rejects(original(captured),/fenced|admission|maintenance/);
});

test('empty genesis recovery rejects changed proof and state without releasing admission',async()=>{
 for(const tamper of ['proof','metadata']) {
  const {f,control}=await actualLedgerFixture(true,true),history=f.env.V2_VAULT_HISTORY;
  history.bootstrap=async()=>{throw Error('lost genesis acknowledgement');};
  await assert.rejects(f.vault.bootstrapEmpty(),/lost genesis acknowledgement/);await control.pause();
  if(tamper==='proof')f.db.prepare("UPDATE v2_vault_genesis_intent SET proof='bad'").run();
  else f.db.prepare("INSERT INTO paths(path) VALUES ('other')").run();
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
  await assert.rejects(restarted.reconcileEmptyGenesis(),/proof|intent unavailable|state differs/);assert.equal((await control.status()).outstanding,1);
 }
});

test('recovered genesis fences a delayed original authority call after it has entered the authority',async()=>{
 const {f,control,vaultArchive}=await actualLedgerFixture(true,true),history=f.env.V2_VAULT_HISTORY,bootstrap=history.bootstrap,list=vaultArchive.list;let phase=false,park=true,entered,release;
 const ready=new Promise(resolve=>entered=resolve),barrier=new Promise(resolve=>release=resolve);
 history.bootstrap=async input=>{phase=true;return bootstrap(input);};
 vaultArchive.list=async input=>{if(phase&&park){park=false;entered();await barrier;}return list(input);};
 const pending=f.vault.bootstrapEmpty();await ready;await control.pause();
 const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);
 assert.deepEqual(await restarted.reconcileEmptyGenesis(),{revision:0});
 release();await assert.rejects(pending,/fenced|admission|maintenance|state changed|archive prefix/);
 assert.equal((await control.status()).outstanding,0);assert.equal(f.db.prepare('SELECT revision FROM v2_vault_head').get().revision,0);
 assert.equal(vaultArchive.objects.size,1);
});

test('genesis recovery survives lost admission release acknowledgement without another genesis',async()=>{
 const {f,control,vaultArchive}=await actualLedgerFixture(true,true),history=f.env.V2_VAULT_HISTORY,finish=f.env.V2_VAULT_ADMISSIONS.finish;
 history.bootstrap=async()=>{throw Error('lost genesis acknowledgement');};await assert.rejects(f.vault.bootstrapEmpty(),/lost genesis acknowledgement/);await control.pause();
 f.env.V2_VAULT_ADMISSIONS.finish=async input=>{await finish(input);throw Error('lost finish acknowledgement');};
 let restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);await assert.rejects(restarted.reconcileEmptyGenesis(),/lost finish acknowledgement/);
 assert.equal(f.db.prepare('SELECT phase FROM v2_vault_admission').get().phase,'finishing');assert.equal((await control.status()).outstanding,0);
 f.env.V2_VAULT_ADMISSIONS.finish=finish;restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);await restarted.reconcileV2Admission();
 assert.equal(vaultArchive.objects.size,1);assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM v2_vault_admission').get().n,0);
});

test('ordinary stage proof binds active admission, path, operation and version and fences pause',async()=>{
 const {f,control}=await actualLedgerFixture(true),items=new Map();let started,release;
 const ready=new Promise(resolve=>started=resolve),hold=new Promise(resolve=>release=resolve);
 f.env.ADAPTER={async findStagedVersion({operationId}){return items.has(operationId)?{itemId:operationId}:null;},async stageVersion({operationId,path,version,data}){
   const row=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get(),admission={...row},input={admission,operationId,path,version,data};
   await f.vault.assertStage(input);
   await assert.rejects(f.vault.assertStage({...input,data:{value:'altered'}}),/intent differs/);
   await assert.rejects(f.vault.assertStage({...input,path:'other'}),/reservation differs/);
   await assert.rejects(f.vault.assertStage({...input,version:version+1}),/reservation differs/);
   await assert.rejects(f.vault.assertStage({...input,operationId:'other'}),/reservation differs/);
   await assert.rejects(f.vault.assertStage({...input,admission:{...admission,capability:'cap:v1:'+'0'.repeat(64)}}),/admission unavailable/);
   started();await hold;await assert.rejects(f.vault.assertStage(input),/fenced|maintenance|admission/);throw Error('stage outcome unknown');
 },async readVersion({itemId}){return {data:items.get(itemId)};}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),pending=api.write({path:'key',requestId:'operation',data:{value:'secret'}});
 await ready;await control.pause();release();await assert.rejects(pending,/stage outcome unknown/);assert.equal((await control.status()).outstanding,1);
});

test('ordinary Vault signer binds its live reservation, exact payload and actual Vault identity',async()=>{
 const {f,control}=await actualLedgerFixture(true),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64'),commitKey=Buffer.alloc(32,61),bridge='b'.repeat(64),vaultObject='c'.repeat(64),vaultId='a'.repeat(26);
 f.context.id={toString:()=>vaultObject};Object.assign(f.env,{V2_STAGE_PROOF_SIGNING_ENABLED:'true',V2_GENERATION_AUTHORITY_ID:'generation-root',V2_GENERATION:'2',V2_BRIDGE_OBJECT_ID:bridge,V2_PROVIDER_VAULT_ID:vaultId,V2_STAGE_COMMIT_KEY:commitKey.toString('base64'),V2_STAGE_SIGNING_PRIVATE_KEY:privateKey});
 let started,release;const ready=new Promise(r=>started=r),hold=new Promise(r=>release=r);
 f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,path,version,data}){
   const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get(),input={admission,operationId,path,version,data};
   const result=await f.vault.signOrdinaryStage(input);assert.equal(result.vaultObjectId,vaultObject);assert.equal(result.bridgeObjectId,bridge);assert.equal(result.vaultId,vaultId);assert.equal(result.generation,2);assert.equal(result.admission.id,admission.id);assert.ok(!JSON.stringify(result).includes(admission.capability));assert.ok(!JSON.stringify(result).includes('secret'));
   const payload=['cygnus.generation.payload.v1','generation-root',2,bridge,vaultObject,vaultId,operationId,path,version,JSON.stringify(data)],expected='hmac-sha256:v2:'+createHmac('sha256',commitKey).update(JSON.stringify(payload)).digest('hex');assert.equal(result.commitment,expected);
   const fields=['cygnus.generation.stage-proof.v1',result.authorityId,result.generation,result.bridgeObjectId,result.vaultObjectId,result.vaultId,result.operationId,result.path,result.version,result.commitment,result.admission.id,result.admission.kind,result.admission.epoch];
   const bytes=Buffer.from(result.signature.slice('ecdsa-p256-sha256:'.length),'hex');assert.equal(bytes.length,64);assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},keys.publicKey,bytes,new TextEncoder().encode(JSON.stringify(fields))),true);
   const changed=[...fields];changed[9]='hmac-sha256:v2:'+'0'.repeat(64);assert.equal(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},keys.publicKey,bytes,new TextEncoder().encode(JSON.stringify(changed))),false);
   await assert.rejects(f.vault.signOrdinaryStage({...input,data:{value:'altered'}}),/intent differs/);await assert.rejects(f.vault.signOrdinaryStage({...input,version:version+1}),/reservation differs/);
   f.env.V2_STAGE_COMMIT_KEY=f.env.INTEGRITY_KEY;await assert.rejects(f.vault.signOrdinaryStage(input),/key invalid/);f.env.V2_STAGE_COMMIT_KEY=commitKey.toString('base64');f.env.V2_STAGE_SIGNING_PRIVATE_KEY=f.env.V2_VAULT_RECEIPT_SIGNING_KEY;await assert.rejects(f.vault.signOrdinaryStage(input),/signing unavailable/);f.env.V2_STAGE_SIGNING_PRIVATE_KEY=privateKey;f.env.V2_STAGE_PROOF_SIGNING_ENABLED='';await assert.rejects(f.vault.signOrdinaryStage(input),/disabled/);f.env.V2_STAGE_PROOF_SIGNING_ENABLED='true';started();await hold;await assert.rejects(f.vault.signOrdinaryStage(input),/fenced|maintenance|admission/);throw Error('outcome unknown');
 },async readVersion(){return {data:{}};}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),pending=api.write({path:'key',requestId:'signer-test',data:{value:'secret'}});await ready;await control.pause();release();await assert.rejects(pending,/outcome unknown/);assert.equal((await control.status()).outstanding,1);
});

test('ordinary signer rejects a pause during its final reservation check',async()=>{
 const {f,control}=await actualLedgerFixture(true),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};
 Object.assign(f.env,{V2_STAGE_PROOF_SIGNING_ENABLED:'true',V2_GENERATION_AUTHORITY_ID:'generation-root',V2_GENERATION:'2',V2_BRIDGE_OBJECT_ID:'b'.repeat(64),V2_PROVIDER_VAULT_ID:'a'.repeat(26),V2_STAGE_COMMIT_KEY:Buffer.alloc(32,61).toString('base64'),V2_STAGE_SIGNING_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 let entered,release;const ready=new Promise(r=>entered=r),hold=new Promise(r=>release=r);f.env.ADAPTER={async findStagedVersion(){return null;},async stageVersion({operationId,path,version,data}){const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get(),history=f.env.V2_VAULT_HISTORY,current=history.current.bind(history);let calls=0;history.current=async()=>{if(++calls===2){entered();await hold;}return current();};await assert.rejects(f.vault.signOrdinaryStage({admission,operationId,path,version,data}),/fenced|maintenance|admission/);throw Error('signer outcome blocked');},async readVersion(){return {data:{}};}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),pending=api.write({path:'key',requestId:'signer-race',data:{value:'secret'}});await ready;await control.pause();release();await assert.rejects(pending,/signer outcome blocked/);assert.equal((await control.status()).outstanding,1);
});

test('maintenance prepares and archives a positive bridge receipt without provider retry or promotion',async()=>{
 const {f,control,ledger,vaultArchive}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
 await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
 const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),accountId='a'.repeat(32),serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
 const digest=(step,fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,'job',...fields])).digest('hex');
 await ledger.reserveIssuerCapacity({admission,jobId:'job',path:'managed',version:1,expectedRevision:await ledger.nextRevision({admission}),intentDigest:digest('capacity',['managed',1])});
 await ledger.claimIssue({admission,jobId:'job',path:'managed',version:1,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:digest('claim',['managed',1,accountId,serviceTokenId])});
 const data={client_id:'id',client_secret:'secret'},receiptDigest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'rotation-receipt:job'),itemDigest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'item');let stages=0,gateChecks=0,providers=0;
 f.env.ADAPTER={async readVersion({itemId}){assert.equal(itemId,'item');return {data};}};
 f.env.V2_RECEIPT_REPAIR_ENABLED='true';f.env.V2_GATE_RECOVERY={async assertConsumedReconcile(x){gateChecks++;await control.assertIssuerReconcile(x.admission);}};f.env.V2_CLAIM_RECOVERY={assertIssuerClaimReconcile:x=>ledger.assertIssuerClaimReconcile(x)};
 f.env.V2_STAGE_RECOVERY={async observe(x){stages++;await control.assertIssuerReconcile(x.admission);return {itemId:'item',receiptDigest,itemDigest,quiescenceProven:false,promotionAuthorized:false};}};
 const issuance={jobId:'job',path:'managed',version:1,accountId,serviceTokenId,probeUrl:'https://probe.example',previousExpiresAt:Date.now()+3600000,refreshSeconds:300},request={issuance,admission,gateProof:{gate:{jobId:'job',generation:1,epoch:2},signature:'hmac-sha256:v2:'+'e'.repeat(64)}};
 await assert.rejects(f.vault.prepareRecoveredIssuerReceipt(request),/fenced/);
 let entered,release;const started=new Promise(r=>entered=r),waiting=new Promise(r=>release=r),actualProof=f.env.V2_ISSUER_PROOF.assertEpoch;
 f.env.V2_ISSUER_PROOF.assertEpoch=async a=>{entered();await waiting;return actualProof(a);};
 const delayed=f.vault.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest});await started;await control.pause();
 await assert.rejects(f.vault.prepareRecoveredIssuerReceipt(request),/admission in flight/);release();await assert.rejects(delayed,/fenced/);f.env.V2_ISSUER_PROOF.assertEpoch=actualProof;
 await assert.rejects(f.vault.prepareRecoveredIssuerReceipt({...request,issuance:{...issuance,accountId:'c'.repeat(32)}}),/claim differs/);
 f.db.prepare("INSERT INTO v2_migration_intent VALUES(1,'fake',1,?,?,'complete',?,?)").run('hmac-sha256:v2:'+'c'.repeat(64),'sha256:'+'d'.repeat(64),'hmac-sha256:v2:'+'e'.repeat(64),'hmac-sha256:v2:'+'f'.repeat(64));await assert.rejects(f.vault.prepareRecoveredIssuerReceipt(request),/genesis marker differs/);f.db.prepare('DELETE FROM v2_migration_intent').run();
 const first=await f.vault.prepareRecoveredIssuerReceipt(request);assert.deepEqual(first,{itemId:'item',digest:receiptDigest,itemDigest,archiveRequired:true,quiescenceProven:false,promotionAuthorized:false});
 assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);assert.equal(f.db.prepare('SELECT digest FROM rotation_receipts WHERE operation_id=?').get('job').digest,receiptDigest);
 assert.deepEqual(await f.vault.prepareRecoveredIssuerReceipt(request),first);
 f.db.prepare("INSERT INTO v2_write_intents VALUES(1,'other','other','op',NULL,?,1,?,?)").run('hmac-sha256:v2:'+'1'.repeat(64),'hmac-sha256:v2:'+'2'.repeat(64),'hmac-sha256:v2:'+'3'.repeat(64));await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/auxiliary state/);f.db.prepare('DELETE FROM v2_write_intents').run();
 f.db.prepare("INSERT INTO paths(path,current_version,managed) VALUES('injected',0,0)").run();await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/pre-state differs/);f.db.prepare("DELETE FROM paths WHERE path='injected'").run();
 f.db.prepare("UPDATE v2_capacity_reservations SET remaining=5 WHERE path='managed'").run();await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/capacity differs/);f.db.prepare("UPDATE v2_capacity_reservations SET remaining=6 WHERE path='managed'").run();
 f.db.prepare("UPDATE rotation_receipts SET digest=? WHERE operation_id='job'").run('hmac-sha256:v2:'+'f'.repeat(64));await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/intent differs/);f.db.prepare("UPDATE rotation_receipts SET digest=? WHERE operation_id='job'").run(receiptDigest);
 f.db.prepare("UPDATE v2_issuer_receipt_intents SET previous_digest=? WHERE singleton=1").run('hmac-sha256:v2:'+'f'.repeat(64));await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/intent unavailable/);f.db.prepare("UPDATE v2_issuer_receipt_intents SET previous_digest=(SELECT digest FROM v2_vault_head WHERE singleton=1) WHERE singleton=1").run();
 const correct=f.env.V2_STAGE_RECOVERY.observe;f.env.V2_STAGE_RECOVERY.observe=async x=>({...await correct(x),receiptDigest:'hmac-sha256:v2:'+'f'.repeat(64)});
 await assert.rejects(f.vault.prepareRecoveredIssuerReceipt(request),/integrity differs/);f.env.V2_STAGE_RECOVERY.observe=correct;
 const put=vaultArchive.put;let blockArchive=true;vaultArchive.put=async(...args)=>{if(blockArchive){blockArchive=false;throw Error('archive unavailable');}return put(...args);};
 await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/journal write unavailable/);vaultArchive.put=put;
 assert.deepEqual(await f.vault.prepareRecoveredIssuerReceipt(request),first);
 const record=f.env.V2_VAULT_HISTORY.recordReconcile;let loseAck=true;f.env.V2_VAULT_HISTORY.recordReconcile=async x=>{const value=await record(x);if(loseAck){loseAck=false;throw Error('lost repair archive acknowledgement');}return value;};
 await assert.rejects(f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),/lost repair archive/);
 assert.equal(f.db.prepare('SELECT dirty FROM v2_vault_head').get().dirty,1);assert.deepEqual(await f.vault.prepareRecoveredIssuerReceipt(request),first);
 assert.deepEqual(await f.vault.reconcileV2IssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest}),{revision:3});
 assert.equal((await f.vault.prepareRecoveredIssuerReceipt(request)).archiveRequired,false);assert.equal((await control.status()).outstanding,1);assert.equal(providers,0);assert.ok(stages>=3);assert.ok(gateChecks>=3);
 await assert.rejects(f.vault.promoteManaged({path:'managed',jobId:'job',itemId:'item',digest:itemDigest}));
});

test('Vault digest framing remains identical at page boundaries and reverses receipt insertions',async()=>{
 const tables=[['paths',['path']],['versions',['path','version']],['pending',['path']],['audit_outbox',['id']],['operations',['operation_id']],['stage_attempts',['operation_id']],['rotation_receipts',['operation_id']],['publication_outbox',['operation_id']],['deletion_outbox',['operation_id']],['quarantined_paths',['path']],['v2_capacity_reservations',['path']],['v2_cancel_intents',['singleton']],['v2_issuer_receipt_absences',['path']]];
 const original=(f)=>{const sign=x=>createHmac('sha256',Buffer.from(f.env.V2_VAULT_STATE_KEY,'base64')).update(JSON.stringify(x)).digest('hex');let chain=sign(['cygnus.v2-vault-state.v2',f.env.V2_VAULT_NAMESPACE]);for(const [table,keys] of tables){const rows=f.db.prepare(`SELECT * FROM ${table} ORDER BY ${keys.join(',')}`).all();for(let n=0;n<rows.length;n+=32)chain=sign(['cygnus.v2-vault-state-page.v2',chain,table,rows.slice(n,n+32)]);chain=sign(['cygnus.v2-vault-state-table.v2',chain,table,rows.length]);}return 'hmac-sha256:v2:'+chain;};
 for(const count of [31,32,33,63,64,65])for(const position of [0,31,32,63,64]){
  const f=await fixture(),db=f.db,receipt='hmac-sha256:v2:'+'b'.repeat(64);
  for(let n=0;n<count;n++)db.prepare('INSERT INTO rotation_receipts VALUES(?,?,?,?)').run(`item-${String(n*2).padStart(4,'0')}`,'other',1,receipt);
  db.prepare('INSERT INTO v2_capacity_reservations VALUES(?,?,?,?)').run('managed','job',1,8);
  const before=original(f);assert.equal(await f.vault.stateDigestTest(),before,`before ${count}/${position}`);
  const id=`item-${String(Math.min(position,count)*2+1).padStart(4,'0')}`;db.prepare('INSERT INTO rotation_receipts VALUES(?,?,?,?)').run(id,'managed',1,receipt);db.prepare('UPDATE v2_capacity_reservations SET job_id=?,remaining=6 WHERE path=?').run(id,'managed');
  assert.equal(await f.vault.stateDigestTest(),original(f),`after ${count}/${position}`);
  // The reverse projection recreates the authenticated pre-repair capacity row.
  db.prepare('UPDATE v2_capacity_reservations SET job_id=? WHERE path=?').run(id,'managed');
  const restoredRef=()=>{db.prepare('DELETE FROM rotation_receipts WHERE operation_id=?').run(id);db.prepare('UPDATE v2_capacity_reservations SET remaining=8 WHERE path=?').run('managed');const value=original(f);db.prepare('INSERT INTO rotation_receipts VALUES(?,?,?,?)').run(id,'managed',1,receipt);db.prepare('UPDATE v2_capacity_reservations SET remaining=6 WHERE path=?').run('managed');return value;};
  const expected=restoredRef();assert.equal(await f.vault.stateDigestTest({path:'managed',jobId:id,version:1,digest:receipt}),expected,`undo ${count}/${position}`);
 }
});
test('an independently archived absence fence blocks positive receipt repair',async()=>{
 const {f,control,ledger}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});await rotation.markManaged({path:'managed',requestId:'manage'});await rotation.reserveRotation({path:'managed',jobId:'job'});
 const admission=await control.beginIssuer({id:'issuer:job',kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)}),accountId='a'.repeat(32),serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
 const digest=(step,fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,'job',...fields])).digest('hex');
 await ledger.reserveIssuerCapacity({admission,jobId:'job',path:'managed',version:1,expectedRevision:await ledger.nextRevision({admission}),intentDigest:digest('capacity',['managed',1])});await ledger.claimIssue({admission,jobId:'job',path:'managed',version:1,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:digest('claim',['managed',1,accountId,serviceTokenId])});
 const data={client_id:'id',client_secret:'secret'},receiptDigest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'rotation-receipt:job'),itemDigest=await signSecret(f.env.INTEGRITY_KEY,'managed',data,1,'item');
 f.env.ADAPTER={async readVersion(){return {data};}};f.env.V2_RECEIPT_REPAIR_ENABLED='true';f.env.V2_GATE_RECOVERY={async assertConsumedReconcile(x){await control.assertIssuerReconcile(x.admission);}};f.env.V2_CLAIM_RECOVERY={assertIssuerClaimReconcile:x=>ledger.assertIssuerClaimReconcile(x)};f.env.V2_STAGE_RECOVERY={async observe(){return {itemId:'item',receiptDigest,itemDigest,quiescenceProven:false,promotionAuthorized:false};}};
 const request={issuance:{jobId:'job',path:'managed',version:1,accountId,serviceTokenId,probeUrl:'https://probe.example',previousExpiresAt:Date.now()+3600000,refreshSeconds:300},admission,gateProof:{gate:{jobId:'job',generation:1,epoch:2},signature:'hmac-sha256:v2:'+'e'.repeat(64)}};
 await control.pause();await f.vault.fenceAbsentIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:receiptDigest});await assert.rejects(f.vault.prepareRecoveredIssuerReceipt(request),/reservation differs/);
 assert.equal(f.db.prepare('SELECT COUNT(*) n FROM rotation_receipts').get().n,0);assert.equal((await control.status()).outstanding,1);
});

test('held successor observes actual Vault, Ledger and 1Password item without authorizing release',async()=>{
 const {f,control,ledger,ledgerStore}=await actualLedgerFixture(true),rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}}),prior='11111111-1111-4111-8111-111111111111',next='22222222-2222-4222-8222-222222222222',path='managed',accountId='a'.repeat(32),serviceTokenId='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
 const mk=(step,job,fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,job,...fields])).digest('hex');
 const data={client_id:'id',client_secret:'secret'};let item=structuredClone(data);f.env.ADAPTER={async readVersion({itemId}){assert.equal(itemId,'item');return {data:structuredClone(item)};}};
 await rotation.markManaged({path,requestId:'manage'});await rotation.reserveRotation({path,jobId:prior});
 const old=await control.beginIssuer({id:`issuer:${prior}`,kind:'issuer-v2-dispatch',capability:'cap:v1:'+'a'.repeat(64)});
 await ledger.reserveIssuerCapacity({admission:old,jobId:prior,path,version:1,expectedRevision:await ledger.nextRevision({admission:old}),intentDigest:mk('capacity',prior,[path,1])});
 await ledger.claimIssue({admission:old,jobId:prior,path,version:1,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission:old}),intentDigest:mk('claim',prior,[path,1,accountId,serviceTokenId])});
 const receipt=await signSecret(f.env.INTEGRITY_KEY,path,data,1,`rotation-receipt:${prior}`),itemDigest=await signSecret(f.env.INTEGRITY_KEY,path,data,1,'item');
 await f.vault.recordIssuerReceipt({admission:old,path,jobId:prior,version:1,digest:receipt});
 await ledger.recordReceipt({admission:old,jobId:prior,digest:receipt,expectedRevision:await ledger.nextRevision({admission:old}),intentDigest:mk('receipt',prior,[receipt])});
 await ledger.completeIssue({admission:old,jobId:prior,expectedRevision:await ledger.nextRevision({admission:old}),intentDigest:mk('complete',prior,[])});await control.finishIssuer(old);
 await rotation.promoteRotation({path,jobId:prior,itemId:'item',digest:itemDigest});await rotation.reserveRotation({path,jobId:next});
 const admission=await control.beginIssuer({id:`issuer:${next}`,kind:'issuer-v2-dispatch',capability:'cap:v1:'+'b'.repeat(64)});
 await ledger.reserveIssuerCapacity({admission,jobId:next,path,version:2,expectedRevision:await ledger.nextRevision({admission}),intentDigest:mk('capacity',next,[path,2])});
 await ledger.claimIssue({admission,jobId:next,path,version:2,accountId,serviceTokenId,expectedRevision:await ledger.nextRevision({admission}),intentDigest:mk('claim',next,[path,2,accountId,serviceTokenId])});
 f.env.V2_SUCCESSOR_OBSERVATION_ENABLED='true';f.env.V2_SUCCESSOR_LEDGER={assertSuccessorPublication:x=>ledger.assertSuccessorPublication(x)};
 const issuance={jobId:next,path,version:2,accountId,serviceTokenId,probeUrl:'https://probe.example',previousExpiresAt:Date.now()+3600000,refreshSeconds:300},request={admission,issuance,previousJobId:prior,previousVersion:1};
 const observed=await f.vault.observeSuccessor(request);assert.equal(observed.itemId,'item');assert.equal(observed.itemDigest,itemDigest);assert.equal(observed.receiptDigest,receipt);assert.equal(observed.historyVerified,true);assert.equal(observed.providerCurrentVerified,false);assert.equal(observed.quiescenceProven,false);assert.equal(observed.successorAuthorized,false);
 item={...data,client_secret:'tampered'};await assert.rejects(f.vault.observeSuccessor(request),/integrity differs/);item=structuredClone(data);
 ledgerStore.db.prepare('UPDATE ledger_publications SET completed=0 WHERE operation_id=?').run(prior);await assert.rejects(f.vault.observeSuccessor(request),/diverged|differs/);ledgerStore.db.prepare('UPDATE ledger_publications SET completed=1 WHERE operation_id=?').run(prior);
 await assert.rejects(f.vault.observeSuccessor({...request,issuance:{...issuance,accountId:'c'.repeat(32)}}),/publication differs/);
 await assert.rejects(f.vault.observeSuccessor({...request,admission:{...admission,capability:'cap:v1:'+'c'.repeat(64)}}),/fenced/);
 f.db.prepare('UPDATE rotation_receipts SET digest=? WHERE operation_id=?').run('hmac-sha256:v2:'+'f'.repeat(64),prior);await assert.rejects(f.vault.observeSuccessor(request),/history diverged/);f.db.prepare('UPDATE rotation_receipts SET digest=? WHERE operation_id=?').run(receipt,prior);
 f.db.prepare('UPDATE versions SET deleted_at=? WHERE path=? AND version=1').run('2026-01-01',path);await assert.rejects(f.vault.observeSuccessor(request),/history diverged/);f.db.prepare('UPDATE versions SET deleted_at=NULL WHERE path=? AND version=1').run(path);
 f.db.prepare("INSERT INTO v2_migration_intent VALUES(1,'fake',1,?,?,'complete',?,?)").run('hmac-sha256:v2:'+'c'.repeat(64),'sha256:'+'d'.repeat(64),'hmac-sha256:v2:'+'e'.repeat(64),'hmac-sha256:v2:'+'f'.repeat(64));await assert.rejects(f.vault.observeSuccessor(request),/genesis marker differs/);f.db.prepare('DELETE FROM v2_migration_intent').run();
 ledgerStore.db.prepare('INSERT INTO ledger_quarantines VALUES(?,?,?,?)').run(path,'different',accountId,serviceTokenId);await assert.rejects(f.vault.observeSuccessor(request),/diverged|differs/);ledgerStore.db.prepare('DELETE FROM ledger_quarantines WHERE path=?').run(path);
 let entered,release;const started=new Promise(r=>entered=r),waiting=new Promise(r=>release=r);f.env.ADAPTER.readVersion=async()=>{entered();await waiting;return {data};};const delayed=f.vault.observeSuccessor(request);await started;await control.pause();release();await assert.rejects(delayed,/fenced/);assert.equal((await control.status()).outstanding,1);
});

// Exercise the real Vault receipt, Vault history and writer registry together.
test('ambiguous Vault history write keeps the receipt writer fenced despite exact readback', async()=>{
  const source=(await readFile(new URL('../services/ledger-writer-fence/src/index.ts',import.meta.url),'utf8')).replace("import {DurableObject,WorkerEntrypoint} from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject,WorkerEntrypoint=globalThis.TestWorkerEntrypoint;');
  const {LedgerWriterFence}=await import(toUrl(source));
  const f=await fixture(false,true);await f.vault.bootstrapEmpty();await f.vault.markManaged({path:'managed',requestId:'manage'});await f.vault.reserve({path:'managed',operationId:'job',kind:'rotation',digest:null});
  const admission=await f.issuer();let state;const objects=new Map();
  const fenceArchive={async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v;}};},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix}){return {objects:[...objects.keys()].filter(k=>k.startsWith(prefix)).map(key=>({key})),truncated:false};}};
  const gate=new LedgerWriterFence({id:{toString:()=> 'fence-id'},storage:{async get(){return structuredClone(state);},async put(_k,v){state=structuredClone(v);}}},{FENCE_ENABLED:'true',FENCE_NAMESPACE:'sha256:'+'d'.repeat(64),FENCE_KEY:Buffer.alloc(32,44).toString('base64'),FENCE_ARCHIVE:fenceArchive,FENCE:{idFromName:()=>({toString:()=> 'fence-id'})},ISSUER_PROOF:{assertEpoch:f.gate.assertEpoch.bind(f.gate)}});
  f.env.ISSUER_WRITER_FENCE=gate;
  const put=f.historyArchive.archive.put;let release,late;const wait=new Promise(r=>release=r);
  f.historyArchive.archive.put=async(k,v,o)=>{await put(k,v,o);late=(async()=>{await wait;return put(k,v,o);})();throw Error('unknown history write');};
  await assert.rejects(f.vault.recordIssuerReceipt({admission,path:'managed',jobId:'job',version:1,digest:'hmac-sha256:v2:'+'b'.repeat(64)}),/journal write unavailable/);
  assert.equal(state.writers.length,1);assert.equal(state.writers[0].method,'recordIssuerReceipt');await assert.rejects(gate.seal({admission}));
  release();await late;await assert.rejects(gate.seal({admission}));assert.equal(state.writers.length,1);
});

test('receipt snapshots caller input before registration and seals before mutation',async()=>{
  const f=await fixture();await f.vault.bootstrapEmpty();await f.vault.markManaged({path:'managed',requestId:'manage'});await f.vault.reserve({path:'managed',operationId:'job',kind:'rotation',digest:null});const admission=await f.issuer();
  let entered,release,registered,completed;const start=new Promise(r=>entered=r),wait=new Promise(r=>release=r);
  f.env.ISSUER_WRITER_FENCE={async begin(x){registered=structuredClone(x);entered();await wait;},async complete(x){completed=structuredClone(x);}};
  const input={admission:structuredClone(admission),path:'managed',jobId:'job',version:1,digest:'hmac-sha256:v2:'+'b'.repeat(64)},writing=f.vault.recordIssuerReceipt(input);await start;input.path='altered';input.admission.id='issuer:altered';release();await writing;
  assert.equal(registered.admission.id,'issuer:job');assert.deepEqual(completed,registered);assert.equal(f.db.prepare('SELECT path FROM rotation_receipts').get().path,'managed');
});

test('ordinary Vault write stays fenced when wired to unreceipted generation stage',async()=>{
 const {f,control}=await actualLedgerFixture(true),objects=new Map(),items=new Map(),vaultObject='c'.repeat(64),bridgeObject='b'.repeat(64),vaultId='a'.repeat(26),authorityId='generation-root',commitKey=Buffer.alloc(32,61).toString('base64'),transportKey=Buffer.alloc(32,62).toString('base64'),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),seal=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 f.context.id={toString:()=>vaultObject};Object.assign(f.env,{V2_STAGE_PROOF_SIGNING_ENABLED:'true',V2_GENERATION_AUTHORITY_ID:authorityId,V2_GENERATION:'1',V2_BRIDGE_OBJECT_ID:bridgeObject,V2_PROVIDER_VAULT_ID:vaultId,V2_STAGE_COMMIT_KEY:commitKey,V2_STAGE_SIGNING_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 const source=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),{GenerationAuthority}=await import(toUrl(source));
 const archive={async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v}},async put(k,v,{onlyIf}){assert.equal(onlyIf.get('If-None-Match'),'*');if(objects.has(k))return null;objects.set(k,v);return {}},async list({prefix,limit}){const keys=[...objects.keys()].filter(x=>x.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit}}};
 // Synthetic verifier: this setup is not a claim of live activation or isolation.
 const verifier={async assertTarget(input){return {...input,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}};
 const authority=new GenerationAuthority(archive,verifier,authorityId,'sha256:'+'1'.repeat(64),Buffer.alloc(32,63).toString('base64'),Buffer.from(await crypto.subtle.exportKey('pkcs8',seal.privateKey)).toString('base64'));
 await authority.activate({target:{generation:1,bridgeObjectId:bridgeObject,vaultObjectId:vaultObject,vaultId,stagePublicKey:Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64'),controlId:'integrated-control',targetNamespace:'sha256:'+'f'.repeat(64),controlEpoch:2},evidence:'hmac-sha256:v2:'+'2'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});
 const bridgeSource=(await readFile(new URL('../services/adapter/src/index.ts',import.meta.url),'utf8')).replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";','const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;'),{GenerationPasswordBridge}=await import(toUrl(bridgeSource));
 let dispatched=0,captured;const container={running:true,async setInactivityTimeout(){},getTcpPort(){return {async fetch(request){const url=new URL(typeof request==='string'?request:request.url);if(url.pathname==='/health')return new Response(null,{status:200});assert.equal(request.headers.get('x-cygnus-container-key'),transportKey);const data=await request.json();assert.equal(data.expectedVaultId,vaultId);if(url.pathname==='/read-staged-bound'){const item=items.get(data.itemId);return Response.json({operationId:data.itemId,path:'key',version:1,data:item});}assert.equal(url.pathname,'/stage-bound');dispatched++;items.set(data.operationId,data.data);return Response.json({itemId:data.operationId});}}}};
 const bridge=new GenerationPasswordBridge({id:{toString:()=>bridgeObject},container},{GENERATION_STAGE_ENABLED:'true',GENERATION_AUTHORITY_ID:authorityId,GENERATION:'1',GENERATION_PAYLOAD_KEY:commitKey,GENERATION_CONTAINER_KEY:transportKey,GENERATION_AUTHORITY:authority,OP_VAULT_ID:vaultId,OP_SERVICE_ACCOUNT_TOKEN:'synthetic'});
 const {OrdinaryStageProof}=await import(v2),clientSource=(await readFile(new URL('../services/adapter-generation-client/src/index.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;'),{GenerationStageClient}=await import(toUrl(clientSource));
 const signer=new OrdinaryStageProof({}, {VAULT:{getByName:()=>f.vault}}),client=new GenerationStageClient({}, {GENERATION_CLIENT_ENABLED:'true',SIGNER:{async signStage(input){const proof=await signer.signStage(input);captured={proof,data:structuredClone(input.data)};return proof}},BRIDGE:{getByName:()=>({fetch:(url,init)=>bridge.fetch(new Request(url,init))})}});
 f.env.V2_STAGE={stage:input=>client.stage(input)};
 // Independent read adapter is a fake. The protected generation bridge still
 // has no action-bound general read or publication path.
 f.env.ADAPTER={async readVersion({itemId}){return {data:items.get(itemId)}}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});await assert.rejects(api.write({path:'key',requestId:'real-composition',data:{value:'synthetic'}}),/unavailable|reconciliation/);assert.equal(dispatched,0);assert.equal(captured,undefined);assert.equal((await authority.status()).claims,0);
 await authority.seal({controlId:'integrated-control',targetNamespace:'sha256:'+'f'.repeat(64),controlEpoch:2});assert.equal(dispatched,0);
});

async function configureReservationSigner(f) {
 const keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};
 Object.assign(f.env,{V2_STAGE_PROOF_SIGNING_ENABLED:'true',V2_GENERATION_AUTHORITY_ID:'generation-root',V2_GENERATION:'2',V2_BRIDGE_OBJECT_ID:'b'.repeat(64),V2_PROVIDER_VAULT_ID:'a'.repeat(26),V2_STAGE_COMMIT_KEY:Buffer.alloc(32,61).toString('base64'),V2_STAGE_SIGNING_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
}

test('ordinary stage signer rejects changed reservation, path generation and quarantine state',async()=>{
 const cases=[
  {name:'pending version',change:f=>f.db.prepare('UPDATE pending SET version=2 WHERE path=?').run('key'),version:2},
  {name:'current version',change:f=>f.db.prepare('UPDATE paths SET current_version=1 WHERE path=?').run('key')},
  {name:'managed path',change:f=>f.db.prepare('UPDATE paths SET managed=1 WHERE path=?').run('key')},
  {name:'path quarantine',change:f=>f.db.prepare('INSERT INTO quarantined_paths VALUES (?,?)').run('key','quarantine')},
  {name:'empty quarantine job',change:f=>f.db.prepare('INSERT INTO quarantined_paths VALUES (?,?)').run('key','')},
  {name:'completed operation',change:f=>f.db.prepare('INSERT INTO operations VALUES (?,?,?,?)').run('tamper-op','key',1,'hmac-sha256:v2:'+'a'.repeat(64))},
  {name:'missing stage marker',change:f=>f.db.prepare('DELETE FROM stage_attempts WHERE operation_id=?').run('tamper-op')},
 ];
 for(const item of cases){const {f,control}=await actualLedgerFixture(true);await configureReservationSigner(f);let staged=0;f.env.ADAPTER={async stageVersion({operationId,path,version,data}){const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get();item.change(f);await assert.rejects(f.vault.signOrdinaryStage({admission,operationId,path,version:item.version??version,data}),/stage reservation differs/,item.name);throw Error('no provider dispatch');},async readVersion(){staged++;throw Error('unexpected read');}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});await assert.rejects(api.write({path:'key',requestId:'tamper-op',cas:0,data:{value:'secret'}}),/no provider dispatch/,item.name);assert.equal(staged,0,item.name);assert.equal((await control.status()).outstanding,1,item.name);
 }
});

test('ordinary signer detects reservation state changed during async authority check',async()=>{
 const {f,control}=await actualLedgerFixture(true);await configureReservationSigner(f);let entered,release;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);const history=f.env.V2_VAULT_HISTORY,current=history.current.bind(history);
 f.env.ADAPTER={async stageVersion({operationId,path,version,data}){const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get();let calls=0;history.current=async()=>{if(++calls===1){entered();await held;}return current();};await assert.rejects(f.vault.signOrdinaryStage({admission,operationId,path,version,data}),/stage proof changed/);throw Error('no provider dispatch');},async readVersion(){throw Error('unexpected read');}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),pending=api.write({path:'key',requestId:'race-op',cas:0,data:{value:'secret'}});await started;f.db.prepare('UPDATE paths SET current_version=1 WHERE path=?').run('key');release();await assert.rejects(pending,/no provider dispatch/);assert.equal((await control.status()).outstanding,1);
});

test('ordinary stage signer accepts create-only CAS and next version after a soft deletion',async()=>{
 const {f}=await actualLedgerFixture(true);await configureReservationSigner(f);const items=new Map(),versions=[];
 f.env.ADAPTER={async stageVersion({operationId,path,version,data}){const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get(),proof=await f.vault.signOrdinaryStage({admission,operationId,path,version,data});versions.push(proof.version);items.set(operationId,data);return {itemId:operationId};},async readVersion({itemId}){return {data:items.get(itemId)}}};
 const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});assert.equal((await api.write({path:'key',requestId:'first',cas:0,data:{value:'one'}})).version,1);await api.delete({path:'key',requestId:'delete-first'});assert.equal((await api.write({path:'key',requestId:'second',cas:1,data:{value:'two'}})).version,2);assert.deepEqual(versions,[1,2]);
});

test('empty-job quarantine blocks Vault preflight without dispatching provider writes', async () => {
  const f=await fixture();await f.vault.bootstrapEmpty();
  f.db.prepare('INSERT INTO quarantined_paths VALUES (?,?)').run('blocked','');
  const digest=await f.vault.stateDigestTest();
  f.db.prepare('UPDATE v2_vault_head SET state_digest=? WHERE singleton=1').run(digest);
  f.env.V2_VAULT_HISTORY.head.stateDigest=digest;
  let stages=0;f.env.ADAPTER={async stageVersion(){stages++;throw Error('unexpected stage');},async readVersion(){throw Error('unexpected read');}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}});
  const rotation=new RotationKVV2({}, {VAULT:{getByName:()=>f.vault}});
  await assert.rejects(api.write({path:'blocked',requestId:'blocked-write',data:{value:'synthetic'}}),/quarantined/);
  await assert.rejects(rotation.markManaged({path:'blocked',requestId:'blocked-manage'}),/unresolved work/);
  await assert.rejects(rotation.quarantineRotation({path:'blocked',jobId:'other',requestId:'blocked-quarantine'}),/quarantined by another job/);
  assert.equal(stages,0);assert.equal(f.state(),null);
});

test('empty-job quarantine prevents issuer proof before provider dispatch', async () => {
  const f=await fixture();await f.vault.bootstrapEmpty();
  await f.vault.markManaged({path:'managed',requestId:'manage'});
  await f.vault.reserve({path:'managed',operationId:'job',kind:'rotation',digest:null});
  const admission=await f.issuer();
  f.db.prepare('INSERT INTO quarantined_paths VALUES (?,?)').run('managed','');
  let providerCalls=0;
  const issue=async()=>{await f.vault.assertIssuerReservation({admission,path:'managed',operationId:'job',version:1});providerCalls++;};
  await assert.rejects(issue(),/reservation unavailable/);assert.equal(providerCalls,0);
});

test('local Vault stop waits for an admitted publication before installing triggers', async()=>{
  const {f,control}=await actualLedgerFixture(true),items=new Map(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
  f.env.ADAPTER={async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId}},async readVersion({itemId}){return {data:items.get(itemId)}}};
  let entered,release,calls=0;const started=new Promise(r=>entered=r),hold=new Promise(r=>release=r);
  f.vault.scheduleRecovery=async()=>{if(++calls===2){entered();await hold;}};
  const api=new KVWorkerV2({}, {VAULT:{getByName:()=>f.vault}}),write=api.write({path:'stopped',requestId:'stop-race',cas:0,data:{value:'synthetic'}});await started;
  await assert.rejects(f.vault.stopLocalPublications({epoch:2}),/vault operation in flight/);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,0);
  release();await write;
  assert.equal((await control.status()).outstanding,0);
  const proof=await f.vault.stopLocalPublications({epoch:2});assert.equal(proof.vaultObjectId,'c'.repeat(64));
  assert.throws(()=>f.db.prepare("UPDATE paths SET current_version=8 WHERE path='stopped'").run(),/vault local stop held/);
  assert.throws(()=>f.db.prepare("INSERT INTO v2_vault_admission VALUES (1,'later','vault-v2-mutation','cap:v1:later',2,'beginning')").run(),/vault local stop held/);
  const restarted=new VaultV2(f.context,f.env);await Promise.all(f.startups);const retry=await restarted.stopLocalPublications({epoch:2});assert.equal(retry.vaultObjectId,proof.vaultObjectId);
});

test('stopped Vault refuses external recovery and issuer calls before side effects',async()=>{
 const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 await f.vault.bootstrapEmpty();
 const capability='cap:v1:'+'a'.repeat(64),admission={id:'issuer:job',kind:'issuer-v2-dispatch',epoch:1,capability};
 f.db.prepare("INSERT INTO v2_vault_admission VALUES (1,?,?,?,1,'active')").run('pending','vault-v2-mutation',capability);
 f.db.prepare('UPDATE v2_vault_head SET dirty=1').run();
 f.db.prepare("INSERT INTO v2_ledger_intents VALUES (?,?,?,?,?,'pending')").run('pending',1,'vault-prepare-publication','job','sha256:'+'a'.repeat(64));
 let remote=0;
 f.env.ISSUER_WRITER_FENCE={async begin(){remote++},async complete(){remote++}};
 f.env.V2_VAULT_RECONCILE_PROOF={async assertReconcile(){remote++}};
 f.env.V2_LEDGER_RECOVERY={async reconcile(){remote++},async fenceAbsent(){remote++}};
 await f.vault.stopLocalPublications({epoch:1});
 for(const call of [()=>f.vault.recordIssuerReceipt({admission,path:'key',jobId:'job',version:1,digest:'hmac-sha256:v2:'+'b'.repeat(64)}),()=>f.vault.reconcileV2LedgerIntent(),()=>f.vault.reconcileV2Admission(),()=>f.vault.bootstrapMigration({}),()=>f.vault.markManaged({path:'key',requestId:'stopped'})])await assert.rejects(call(),/vault local stop held/);
 assert.equal(remote,0);
 assert.equal(f.db.prepare("SELECT phase FROM v2_ledger_intents WHERE admission_id='pending'").get().phase,'pending');
 f.db.close();
});

test('late begin acknowledgement cannot resume after settlement and local stop',async()=>{
 const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 await f.vault.bootstrapEmpty();
 let entered,release,assertions=0;const started=new Promise(r=>entered=r),held=new Promise(r=>release=r);
 f.gate.begin=async input=>{entered();await held;return {...input,epoch:input.expectedEpoch};};
 f.gate.cancel=async()=>({state:'cancelled',epoch:1});
 f.env.V2_ISSUER_PROOF={async assertEpoch(){}};
 f.gate.assertEpoch=async()=>{assertions++;};
 const pending=f.vault.markManaged({path:'late',requestId:'late-ack'});await started;
 await assert.rejects(f.vault.assertIssuerReservation({admission:{id:'issuer:job',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'a'.repeat(64)},path:'missing',operationId:'job',version:1}),/reservation/);
 assert.equal(f.db.prepare('SELECT count(*) AS n FROM v2_vault_admission').get().n,0);
 await f.vault.stopLocalPublications({epoch:1});
 release();await assert.rejects(pending,/vault local stop held|beginning admission changed/);
 assert.equal(assertions,0);
 assert.equal(f.db.prepare("SELECT count(*) AS n FROM paths WHERE path='late'").get().n,0);
 f.db.close();
});

test('Vault stop refuses unsupported KV, alarms and unknown schema',async()=>{
 for(const kind of ['kv','alarm','schema']){
  const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
  if(kind==='kv')f.context.storage.list=async()=>new Map([['unknown','value']]);if(kind==='alarm')f.context.storage.getAlarm=async()=>123;if(kind==='schema')f.db.exec('CREATE TABLE unsupported_table (v TEXT)');
  await assert.rejects(f.vault.stopLocalPublications({epoch:1}),/unsupported KV or alarm|schema differs/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='v2_vault_local_stop'").get().n,0,kind);
 }
});

test('Vault stop refuses a late unsupported KV appearance after installing triggers',async()=>{
 const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 let calls=0;f.context.storage.list=async()=>++calls===1?new Map():new Map([['late','value']]);await assert.rejects(f.vault.stopLocalPublications({epoch:1}),/unsupported KV or alarm/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='v2_vault_local_stop'").get().n,1);assert.throws(()=>f.db.exec("INSERT INTO paths(path) VALUES('late')"),/vault local stop held/);
});

test('Vault stop triggers fence a write already executing in the exact prior binary',async()=>{
 const {f,control}=await actualLedgerFixture(true),items=new Map(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 const oldBase=toUrl((await readFile(new URL('./fixtures/kv-before-vault-stop.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../shared/integrity'",JSON.stringify(integrity)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url).href)));
 const oldSource=(await readFile(new URL('./fixtures/kv-v2-before-vault-stop.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../kv/src/index'",JSON.stringify(oldBase)).replace("'../../shared/integrity'",JSON.stringify(integrity)),{VaultV2:Old}=await import(toUrl(oldSource)),old=new Old(f.context,f.env);await Promise.all(f.startups);
 f.env.ADAPTER={async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId}},async readVersion({itemId}){return {data:items.get(itemId)}}};let calls=0,entered,release;const start=new Promise(r=>entered=r),held=new Promise(r=>release=r);old.scheduleRecovery=async()=>{if(++calls===2){entered();await held;}};
 const pending=old.writeValue({path:'legacy',requestId:'legacy-race',cas:0,data:{value:'synthetic'}});await start;await f.vault.stopLocalPublications({epoch:2});release();await assert.rejects(pending,/vault local stop held/);
 assert.equal(f.db.prepare("SELECT current_version FROM paths WHERE path='legacy'").get().current_version,0);assert.equal((await control.status()).outstanding,1);
});

test('a legacy restore path can schedule PITR after a stop without independent deployment fencing',async()=>{
 const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 let scheduled=0;f.context.storage.sync=async()=>{};f.context.storage.getCurrentBookmark=async()=>'z';f.context.storage.onNextSessionRestoreBookmark=async()=>{scheduled++;return 'undo'};f.context.abort=()=>{throw Error('synthetic abort')};f.env.RECOVERY_OPERATIONS={async consumeRestore(){return {bookmark:'a'}},async recordRestoreBaseline(){},async recordRestoreUndo(){}};
 const source=(await readFile(new URL('./fixtures/kv-before-vault-stop.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../shared/integrity'",JSON.stringify(integrity)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url).href)),{Vault:Old}=await import(toUrl(source)),old=new Old(f.context,f.env);await Promise.all(f.startups);
 await f.vault.stopLocalPublications({epoch:1});await assert.rejects(old.applyRestore({id:'legacy-restore'}),/synthetic abort/);assert.equal(scheduled,1);
});

test('Vault stop refuses altered schema during signing and on retry',async()=>{
 const f=await fixture(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});let reads=0;f.context.storage.list=async()=>{if(++reads===2)f.db.exec('CREATE TABLE late_table (v TEXT)');return new Map();};
 await assert.rejects(f.vault.stopLocalPublications({epoch:1}),/schema differs/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='v2_vault_local_stop'").get().n,1);await assert.rejects(f.vault.stopLocalPublications({epoch:1}),/schema differs/);
});
test('Vault stop checks its signing key before installing irreversible triggers',async()=>{
 for(const key of ['invalid-key',recoveryPrivate]){const f=await fixture();f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:key,V2_VAULT_RECEIPT_SIGNING_KEY:recoveryPrivate});await assert.rejects(f.vault.stopLocalPublications({epoch:1}),/signing key unavailable/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='v2_vault_local_stop'").get().n,0);}
});

async function retiredStartupFixture(){
 const f=await fixture(),journalSource=await readFile(new URL('../services/v2-generation-authority/src/journal.ts',import.meta.url),'utf8'),{GenerationAuthority}=await import(toUrl(journalSource)),objects=new Map();
 const archive={async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),async text(){return v}}},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {}},async list({prefix,limit}){const keys=[...objects.keys()].filter(k=>k.startsWith(prefix)).sort();return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit}}};
 const pair=()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),[stop,stage,bridge,seal]=await Promise.all([pair(),pair(),pair(),pair()]),exportKey=async(k,fmt)=>Buffer.from(await crypto.subtle.exportKey(fmt,fmt==='spki'?k.publicKey:k.privateKey)).toString('base64');
 const objectId='c'.repeat(64),root='sha256:'+'a'.repeat(64),targetNamespace='sha256:'+'b'.repeat(64),authorityId='generation-root',controlId='control-one',epoch=2,env=f.env;
 f.context.id={toString:()=>objectId};Object.assign(env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:controlId,V2_VAULT_STOP_TARGET_NAMESPACE:targetNamespace,V2_VAULT_STOP_PRIVATE_KEY:await exportKey(stop,'pkcs8'),V2_VAULT_RETIREMENT_REPAIR_ENABLED:'true',V2_GENERATION_AUTHORITY_ID:authorityId,V2_GENERATION_SOURCE_ROOT:root,V2_GENERATION:'1'});
 const verifier={async assertTarget(x){return {...x,verified:true,sourceCurrentVerified:true,topologyVerified:true,vaultIsolationVerified:true,quarantineVerified:true,unknownPathsVerifiedAbsent:true}}};
 const authority=new GenerationAuthority(archive,verifier,authorityId,root,Buffer.alloc(32,19).toString('base64'),await exportKey(seal,'pkcs8'));
 const target={generation:1,bridgeObjectId:'d'.repeat(64),vaultObjectId:objectId,vaultId:'a'.repeat(26),stagePublicKey:await exportKey(stage,'spki'),bridgeReceiptPublicKey:await exportKey(bridge,'spki'),vaultStopPublicKey:await exportKey(stop,'spki'),controlId,targetNamespace,controlEpoch:epoch};
 await authority.activate({target,evidence:'hmac-sha256:v2:'+'e'.repeat(64),pauseEvidence:null,quarantinedOperationIds:[],quarantinedPaths:[]});env.V2_VAULT_RETIREMENT_OBSERVER={observe:x=>authority.observeVaultRetirement(x)};
 const sealNow=async()=>{const stopProof=await f.vault.stopLocalPublications({epoch});await authority.sealGuarded({controlId,targetNamespace,controlEpoch:epoch,vaultStop:stopProof});};
 const resetStop=()=>{for(const {name} of f.db.prepare("SELECT name FROM sqlite_schema WHERE type='trigger' AND name LIKE 'v2_stop_%'").all())f.db.exec(`DROP TRIGGER "${name.replaceAll('"','""')}"`);f.db.exec('DROP TABLE IF EXISTS v2_vault_local_stop');};
 const restart=async()=>{const index=f.startups.length,instance=new VaultFixture(f.context,env);await Promise.all(f.startups.slice(index));return instance;};
 return {...f,objects,authority,env,sealNow,resetStop,restart,root,authorityId,target,epoch,stage,bridge,seal,stop,exportKey};
}

async function drainedRetirementFixture(){
 const f=await retiredStartupFixture(),{target,authority,epoch}=f;
 const identity={authorityId:f.authorityId,sourceRoot:f.root,generation:target.generation,bridgeObjectId:target.bridgeObjectId,vaultObjectId:target.vaultObjectId,vaultId:target.vaultId,controlId:target.controlId,targetNamespace:target.targetNamespace,controlEpoch:epoch};
 authority.reserveDrain=true;
 const stop=await f.vault.stopLocalPublications({epoch});await authority.drain(identity);await authority.sealDrained({...identity,vaultStop:stop});f.resetStop();
 const keyId=async key=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',key.publicKey))).toString('hex');
 Object.assign(f.env,{V2_VAULT_RETIREMENT_REPAIR_ENABLED:'',V2_VAULT_DRAIN_REPAIR_ENABLED:'true',V2_VAULT_DRAIN_CONTROL_EPOCH:String(epoch),V2_BRIDGE_OBJECT_ID:target.bridgeObjectId,V2_PROVIDER_VAULT_ID:target.vaultId,V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY:await f.exportKey(f.seal,'spki'),V2_VAULT_DRAIN_STOP_PUBLIC_KEY:target.vaultStopPublicKey,V2_VAULT_DRAIN_STAGE_KEY_ID:await keyId(f.stage),V2_VAULT_DRAIN_BRIDGE_RECEIPT_KEY_ID:await keyId(f.bridge),V2_VAULT_DRAIN_PROOF:{proveDrained:x=>authority.proveDrained(x)}});
 return f;
}

test('v5 retirement startup rejects changed proof bindings and configuration across awaits',async()=>{
 for(const field of ['V2_VAULT_DRAIN_REPAIR_ENABLED','V2_VAULT_RETIREMENT_REPAIR_ENABLED','V2_RETIRED_CAPTURE_ENABLED','V2_VAULT_STOP_ENABLED','V2_GENERATION_AUTHORITY_ID','V2_GENERATION_SOURCE_ROOT','V2_GENERATION','V2_VAULT_DRAIN_CONTROL_EPOCH','V2_BRIDGE_OBJECT_ID','V2_PROVIDER_VAULT_ID','V2_VAULT_STOP_CONTROL_ID','V2_VAULT_STOP_TARGET_NAMESPACE','V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY','V2_VAULT_DRAIN_STOP_PUBLIC_KEY','V2_VAULT_DRAIN_STAGE_KEY_ID','V2_VAULT_DRAIN_BRIDGE_RECEIPT_KEY_ID','V2_VAULT_DRAIN_PROOF','V2_VAULT_STOP_PRIVATE_KEY','V2_VAULT_NAMESPACE','V2_VAULT_STATE_KEY','INTEGRITY_KEY']){
  const f=await drainedRetirementFixture();try{const original=f.env.V2_VAULT_DRAIN_PROOF;f.env.V2_VAULT_DRAIN_PROOF={async proveDrained(input){const value=await original.proveDrained(input);f.env[field]=field==='V2_VAULT_DRAIN_PROOF'?{}:'changed';return value;}};await assert.rejects(f.restart(),/drained retirement startup changed/,field);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,0,field);}finally{f.db.close()}
 }
});

test('v5 retirement startup re-observes the terminal after installing the stop',async()=>{
 const f=await drainedRetirementFixture();try{const original=f.env.V2_VAULT_DRAIN_PROOF;let calls=0;f.env.V2_VAULT_DRAIN_PROOF={async proveDrained(input){const result=await original.proveDrained(input);if(++calls===2)return {...result,sealHead:'hmac-sha256:v2:'+'a'.repeat(64)};return result;}};await assert.rejects(f.restart(),/drained retirement proof unavailable/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,1);assert.throws(()=>f.db.prepare("INSERT INTO paths(path) VALUES('late')").run(),/vault local stop held/);}finally{f.db.close()}
});

test('v5 retirement startup rejects changed key configuration during the second observation',async()=>{
 const f=await drainedRetirementFixture();try{const original=f.env.V2_VAULT_DRAIN_PROOF;let calls=0;f.env.V2_VAULT_DRAIN_PROOF={async proveDrained(input){const result=await original.proveDrained(input);if(++calls===2)f.env.V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY='changed';return result;}};await assert.rejects(f.restart(),/drained retirement proof changed/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,1);}finally{f.db.close()}
});

test('retirement-only startup re-installs the stop after a simulated restored Vault loses it',async()=>{
 const f=await retiredStartupFixture();try{await f.sealNow();f.resetStop();await assert.rejects(f.restart(),/retired Vault remains quarantined/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='trigger' AND name LIKE 'v2_stop_%'").get().n,66);assert.throws(()=>f.db.prepare("INSERT INTO paths(path) VALUES('late')").run(),/vault local stop held/);}finally{f.db.close()}
});

test('retirement startup fails closed on active prefix, deleted seal and mismatched actual object',async()=>{
 const f=await retiredStartupFixture();try{
  const tables=()=>f.db.prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name").all().map(x=>x.name);
  const before=tables();await assert.rejects(f.restart(),/generation authority unavailable/);assert.deepEqual(tables(),before);
  await f.sealNow();f.resetStop();f.context.id={toString:()=> 'd'.repeat(64)};await assert.rejects(f.restart(),/generation authority unavailable/);f.context.id={toString:()=> 'c'.repeat(64)};f.objects.delete(`v2-generation/${f.root}/${f.authorityId}/00000001.json`);await assert.rejects(f.restart(),/generation authority unavailable/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,0);
  // A configured but misspelled mode must not silently fall back to normal startup.
  f.env.V2_VAULT_RETIREMENT_REPAIR_ENABLED='TRUE';await assert.rejects(f.restart(),/retirement startup mode invalid/);
 }finally{f.db.close()}
});

test('retirement startup handles restore-to-before-initialization only after positive seal',async()=>{
 const f=await retiredStartupFixture();try{await f.sealNow();f.resetStop();for(const {name} of f.db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").all())f.db.exec(`DROP TABLE "${name.replaceAll('"','""')}"`);await assert.rejects(f.restart(),/retired Vault remains quarantined/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='trigger' AND name LIKE 'v2_stop_%'").get().n,66);assert.throws(()=>f.db.prepare("INSERT INTO paths(path) VALUES('late')").run(),/vault local stop held/);}finally{f.db.close()}
});

test('retirement startup fails closed for wrong stop key and a restore-to-empty without a seal',async()=>{
 const f=await retiredStartupFixture();try{
  await f.sealNow();f.resetStop();const replacement=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.env.V2_VAULT_STOP_PRIVATE_KEY=Buffer.from(await crypto.subtle.exportKey('pkcs8',replacement.privateKey)).toString('base64');await assert.rejects(f.restart(),/retirement stop key differs/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,1);
  f.resetStop();for(const {name} of f.db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").all())f.db.exec(`DROP TABLE "${name.replaceAll('"','""')}"`);f.objects.delete(`v2-generation/${f.root}/${f.authorityId}/00000001.json`);await assert.rejects(f.restart(),/generation authority unavailable/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'").get().n,0);
 }finally{f.db.close()}
});

test('exact prior Vault binary ignores retirement-only startup configuration',async()=>{
 const f=await retiredStartupFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();
  const oldBase=toUrl((await readFile(new URL('./fixtures/kv-before-retirement-startup.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../shared/integrity'",JSON.stringify(integrity)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url).href)));
  const oldSource=(await readFile(new URL('./fixtures/kv-v2-before-retirement-startup.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../kv/src/index'",JSON.stringify(oldBase)).replace("'../../shared/integrity'",JSON.stringify(integrity)),{VaultV2:Old}=await import(toUrl(oldSource));
  const count=f.startups.length,old=new Old(f.context,f.env);await Promise.all(f.startups.slice(count));
  const items=new Map();f.env.ADAPTER={async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId}},async readVersion({itemId}){return {data:items.get(itemId)}}};
  // The test gate remains synthetically running. The previous binary ignores
  // the new deployment flag and can write after a simulated restored marker.
  assert.equal((await old.writeValue({path:'old-writer',requestId:'old-operation',cas:0,data:{v:'synthetic'}})).version,1);assert.equal(f.db.prepare("SELECT current_version FROM paths WHERE path='old-writer'").get().current_version,1);
 }finally{f.db.close()}
});

test('retirement startup does not silently fall back when configuration changes during observation',async()=>{
 const f=await retiredStartupFixture();try{await f.sealNow();f.resetStop();const observed=f.env.V2_VAULT_RETIREMENT_OBSERVER.observe;f.env.V2_VAULT_RETIREMENT_OBSERVER.observe=async input=>{const value=await observed(input);f.env.V2_VAULT_RETIREMENT_REPAIR_ENABLED='';return value;};await assert.rejects(f.restart(),/retirement startup unavailable/);assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='v2_vault_local_stop'").get().n,0);}finally{f.db.close()}
});

test('a deleted seal after positive observation cannot turn the repaired Vault writable',async()=>{
 const f=await retiredStartupFixture();try{await f.sealNow();f.resetStop();const observed=f.env.V2_VAULT_RETIREMENT_OBSERVER.observe;f.env.V2_VAULT_RETIREMENT_OBSERVER.observe=async input=>{const value=await observed(input);f.objects.delete(`v2-generation/${f.root}/${f.authorityId}/00000001.json`);return value;};await assert.rejects(f.restart(),/retired Vault remains quarantined/);assert.throws(()=>f.db.prepare("INSERT INTO paths(path) VALUES('late')").run(),/vault local stop held/);f.resetStop();await assert.rejects(f.restart(),/generation authority unavailable/);}finally{f.db.close()}
});

test('counterexample: thaw after remote finish lets exact prior Vault commit',async()=>{
 const {f,control}=await actualLedgerFixture(true),items=new Map(),keys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);f.context.id={toString:()=> 'c'.repeat(64)};Object.assign(f.env,{V2_VAULT_STOP_ENABLED:'true',V2_VAULT_STOP_CONTROL_ID:'control-one',V2_VAULT_STOP_TARGET_NAMESPACE:'sha256:'+'f'.repeat(64),V2_VAULT_STOP_PRIVATE_KEY:Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64')});
 const oldBase=toUrl((await readFile(new URL('./fixtures/kv-before-vault-stop.ts',import.meta.url),'utf8')).replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';",'const DurableObject=globalThis.TestDurableObject; const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../shared/integrity'",JSON.stringify(integrity)).replace("'../../shared/v2-source-manifest'",JSON.stringify(new URL('../services/shared/v2-source-manifest.ts',import.meta.url).href)).replace("'../../shared/migration-inventory-schema'",JSON.stringify(new URL('../services/shared/migration-inventory-schema.ts',import.meta.url).href)));
 const oldSource=(await readFile(new URL('./fixtures/kv-v2-before-vault-stop.ts',import.meta.url),'utf8')).replace("import { WorkerEntrypoint } from 'cloudflare:workers';",'const WorkerEntrypoint=globalThis.TestWorkerEntrypoint;').replace("'../../kv/src/index'",JSON.stringify(oldBase)).replace("'../../shared/integrity'",JSON.stringify(integrity)),{VaultV2:Old}=await import(toUrl(oldSource)),old=new Old(f.context,f.env);await Promise.all(f.startups);
 f.env.ADAPTER={async stageVersion({operationId,data}){items.set(operationId,data);return {itemId:operationId}},async readVersion({itemId}){return {data:items.get(itemId)}}};let calls=0,entered,release;const start=new Promise(r=>entered=r),held=new Promise(r=>release=r);old.scheduleRecovery=async()=>{if(++calls===2){entered();await held;}};
 const pending=old.writeValue({path:'legacy',requestId:'legacy-race',cas:0,data:{value:'synthetic'}});await start;await f.vault.stopLocalPublications({epoch:2});
 // Synthetic legacy active control: finish another call using the retained admission.
 const admission=f.db.prepare('SELECT id,kind,epoch,capability FROM v2_vault_admission').get();await control.finishVault(admission);assert.equal((await control.status()).outstanding,0);
 // Model a hypothetical thaw after acknowledgement; this is not actual PITR.
 for(const row of f.db.prepare("SELECT name FROM sqlite_schema WHERE type='trigger' AND name LIKE 'v2_stop_%'").all())f.db.exec('DROP TRIGGER '+row.name);
 f.db.exec('DROP TABLE v2_vault_local_stop');release();await assert.rejects(pending);
 assert.equal(f.db.prepare("SELECT current_version FROM paths WHERE path='legacy'").get().current_version,1);assert.equal((await control.status()).outstanding,0);
});

async function retiredCaptureFixture(){
 const f=await retiredStartupFixture(),objects=new Map(),archive={async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v}},async put(k,v){if(objects.has(k))return null;objects.set(k,v);return {} }};
 Object.assign(f.env,{V2_RETIRED_CAPTURE_ENABLED:'true',V2_RETIRED_CAPTURE_ID:'capture-one',V2_RETIRED_CAPTURE_TARGET_CLAIM:'e'.repeat(64),V2_RETIRED_CAPTURE_COMMIT_KEY:Buffer.alloc(32,51).toString('base64'),V2_RETIRED_CAPTURE_ENCRYPTION_KEY:Buffer.alloc(32,52).toString('base64'),V2_RETIRED_CAPTURE_ARCHIVE:archive});
 const mod=await import(toUrl(await readFile(new URL('../services/shared/v2-retired-vault-capture.ts',import.meta.url),'utf8')));
 const scope=async()=>{const o=await f.authority.observeVaultRetirement({authorityId:f.authorityId,sourceRoot:f.root,generation:1,vaultObjectId:'c'.repeat(64),controlId:'control-one',targetNamespace:'sha256:'+'b'.repeat(64)});return {sourceNamespace:f.env.V2_VAULT_NAMESPACE,sourceObjectId:'c'.repeat(64),authorityId:f.authorityId,sourceRoot:f.root,generation:1,sealHead:o.sealHead,sealSequence:o.sealSequence,targetClaim:'e'.repeat(64),captureId:'capture-one'};};
 return {...f,captureObjects:objects,captureArchive:archive,decode:mod.decodeRetiredVaultInventory,scope};
}

test('retired capture retains full encrypted metadata and quarantines unknown admission without exporting capability',async()=>{
 const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.vault.fixtureReserve({path:'literal/%雪',operationId:'pending-op',kind:'write',digest:'hmac-sha256:v2:'+'a'.repeat(64)});
  const cap='cap:v1:'+'9'.repeat(64);f.db.prepare("INSERT INTO v2_vault_admission VALUES(1,'unresolved','vault-v2-mutation',?,2,'active')").run(cap);
  await f.sealNow();f.resetStop();await assert.rejects(f.restart(),/retired Vault remains quarantined/);
  const result=await f.decode(await f.scope(),f.captureArchive,{commit:f.env.V2_RETIRED_CAPTURE_COMMIT_KEY,encryption:f.env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY});
  assert.equal(result.provisional,true);assert.equal(result.sourceCurrentVerified,false);assert.equal(result.importAuthorized,false);assert.equal(result.activationAuthorized,false);
  assert.deepEqual(result.inventory.quarantine,{knownPaths:['literal/%雪'],unknownLocal:true,vaultWide:true,operationsInventoryVerified:false});
  const tables=new Map(result.inventory.tables),admission=tables.get('v2_vault_admission');assert.equal(admission.length,1);assert.match(admission[0].capability,/^hmac-sha256:v2:[0-9a-f]{64}$/);assert.notEqual(admission[0].capability,cap);
  assert.equal(tables.size,22);assert.ok(!JSON.stringify([...f.captureObjects.values()]).includes(cap));assert.ok(!JSON.stringify([...f.captureObjects.values()]).includes('literal/%雪'));
 }finally{f.db.close()}
});

test('retired capture exact retry reconciles lost payload response without repeating dispatch',async()=>{
 const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();let payloadPuts=0,lost=true;const put=f.captureArchive.put;
  f.captureArchive.put=async(k,v,o)=>{if(k.endsWith('/payload.json')){payloadPuts++;const x=await put(k,v,o);if(lost){lost=false;throw Error('lost payload acknowledgement');}return x;}return put(k,v,o);};
  await assert.rejects(f.restart(),/retired Vault capture unavailable/);await assert.rejects(f.restart(),/retired Vault remains quarantined/);assert.equal(payloadPuts,1);
  const result=await f.decode(await f.scope(),f.captureArchive,{commit:f.env.V2_RETIRED_CAPTURE_COMMIT_KEY,encryption:f.env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY});assert.equal(result.provisional,true);
 }finally{f.db.close()}
});

test('retired capture never retries a missing ambiguous payload after dispatch',async()=>{
 const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();let payloadPuts=0;const put=f.captureArchive.put;
  f.captureArchive.put=async(k,v,o)=>{if(k.endsWith('/payload.json')){payloadPuts++;throw Error('unknown write');}return put(k,v,o);};
  await assert.rejects(f.restart(),/retired Vault capture unavailable/);await assert.rejects(f.restart(),/retired Vault capture unavailable/);assert.equal(payloadPuts,1);
 }finally{f.db.close()}
});

test('retired capture rejects dirty history, invalid UTF-8 and a removed seal',async()=>{
 for(const kind of ['dirty','utf8','seal']){const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();if(kind==='dirty')f.db.prepare('UPDATE v2_vault_head SET dirty=1').run();if(kind==='utf8')f.db.exec("INSERT INTO paths(path) VALUES(CAST(X'80' AS TEXT))");
  await f.sealNow();f.resetStop();if(kind==='seal'){const observe=f.env.V2_VAULT_RETIREMENT_OBSERVER.observe;let calls=0;f.env.V2_VAULT_RETIREMENT_OBSERVER.observe=async x=>{const result=await observe(x);if(++calls===1)f.objects.delete(`v2-generation/${f.root}/${f.authorityId}/00000001.json`);return result;};}
  await assert.rejects(f.restart());assert.equal(f.captureObjects.size,0,kind);
 }finally{f.db.close()}}
});

test('retired capture rejects a local change during its asynchronous seal recheck',async()=>{
 const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();const observe=f.env.V2_VAULT_RETIREMENT_OBSERVER.observe;let calls=0;
  f.env.V2_VAULT_RETIREMENT_OBSERVER.observe=async x=>{const value=await observe(x);if(++calls===2){for(const row of f.db.prepare("SELECT name FROM sqlite_schema WHERE type='trigger' AND name LIKE 'v2_stop_%'").all())f.db.exec('DROP TRIGGER '+row.name);f.db.exec("INSERT INTO paths(path) VALUES('late')");}return value;};
  await assert.rejects(f.restart(),/vault stop schema differs/);assert.equal(f.captureObjects.size,0);
 }finally{f.db.close()}
});

test('retired capture reader rejects archive replacement during decryption',async()=>{
 const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();await assert.rejects(f.restart(),/retired Vault remains quarantined/);
  const get=f.captureArchive.get;let reads=0;f.captureArchive.get=async k=>{if(k.endsWith('/intent.json')&&++reads===2)f.captureObjects.set(k,'changed');return get(k);};
  await assert.rejects(f.decode(await f.scope(),f.captureArchive,{commit:f.env.V2_RETIRED_CAPTURE_COMMIT_KEY,encryption:f.env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY}),/retired Vault capture unavailable/);
 }finally{f.db.close()}
});

test('retired capture rejects use of the stage commitment key and changes during observation',async()=>{
 for(const mode of ['commit','encryption','changed']){const f=await retiredCaptureFixture();try{
  await f.vault.bootstrapEmpty();await f.sealNow();f.resetStop();
  if(mode==='commit')f.env.V2_STAGE_COMMIT_KEY=f.env.V2_RETIRED_CAPTURE_COMMIT_KEY;
  if(mode==='encryption')f.env.V2_STAGE_COMMIT_KEY=f.env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY;
  if(mode==='changed'){f.env.V2_STAGE_COMMIT_KEY=Buffer.alloc(32,55).toString('base64');const observe=f.env.V2_VAULT_RETIREMENT_OBSERVER.observe;let calls=0;f.env.V2_VAULT_RETIREMENT_OBSERVER.observe=async x=>{const result=await observe(x);if(++calls===2)f.env.V2_STAGE_COMMIT_KEY=f.env.V2_RETIRED_CAPTURE_COMMIT_KEY;return result;};}
  await assert.rejects(f.restart(),/retired capture/);assert.equal(f.captureObjects.size,0);
 }finally{f.db.close()}}
});
