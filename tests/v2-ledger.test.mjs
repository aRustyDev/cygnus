import {migrationImports} from './migration-test-imports.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import {createHash,createHmac} from 'node:crypto';
import ts from 'typescript';

const source = await readFile(new URL('../services/ledger-v2/src/ledger.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(migrationImports(source), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { V2Ledger } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const proofKeys=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
const privateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',proofKeys.privateKey)).toString('base64');
const mac='hmac-sha256:v2:'+'a'.repeat(64), namespace='sha256:'+'a'.repeat(64);
const vault={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
const issuer={id:'issue',kind:'issuer-v2-dispatch',epoch:1,capability:'cap:v1:'+'b'.repeat(64)};
function exactLedger(ledger) {
  const specs={preparePublication:['vault-prepare-publication',i=>[i.path,i.version,i.itemId,i.digest]],completePublication:['vault-complete-publication',i=>[i.path,i.version,i.itemId,i.digest]],prepareDeletion:['vault-prepare-deletion',i=>[i.path,i.version,i.deletedAt]],completeDeletion:['vault-complete-deletion',i=>[i.path,i.version,i.deletedAt]],fenceNeverIssued:['vault-fence-never-issued',i=>[i.path,i.version]]};
  return new Proxy(ledger,{get(target,name){const fn=target[name];if(name in specs)return async input=>{const [step,fields]=specs[name],id=input.jobId ?? input.operationId,revision=input.expectedRevision ?? await target.nextRevision({admission:input.admission});const intentDigest='sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,id,...fields(input)])).digest('hex');return fn.call(target,{...input,expectedRevision:revision,intentDigest});};return typeof fn==='function'?fn.bind(target):fn;}});
}
function fixture() {
  const db=new DatabaseSync(':memory:');
  const storage={async getAlarm(){return null;},async list(){return new Map();},sql:{exec(sql,...args) {const s=db.prepare(sql); const rows=s.columns().length?s.all(...args):(s.run(...args),[]); return {toArray:()=>rows,one:()=>{if(rows.length!==1) throw Error('not one');return rows[0];}};}},transactionSync(f){db.exec('BEGIN');try{const r=f();db.exec('COMMIT');return r;}catch(e){db.exec('ROLLBACK');throw e;}}};
  const archive=new Map();
  const bucket={async put(k,v){if(archive.has(k)) return null;archive.set(k,v);return {};},async get(k){const v=archive.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async head(k){return archive.has(k)?{}:null;},async list({prefix,limit}){const keys=[...archive.keys()].filter(key=>key.startsWith(prefix));return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
  let head=null, failRecord=false, loseAck=false, accepted=vault, paused=false;
  const gate={async assertEpoch(a){if(paused || JSON.stringify(a)!==JSON.stringify(accepted)) throw Error('fenced');},async assertReconcile(a){if(!paused || JSON.stringify(a)!==JSON.stringify(accepted)) throw Error('fenced');}};
  const history={async assertBootstrapReady(){},async current(){if(!head) throw Error('unavailable');return head;},async bootstrap({stateDigest}){if(head) throw Error('exists');return head={revision:0,digest:mac,stateDigest};},async record({revision,previousDigest,stateDigest}){if(failRecord) throw Error('lost');if(head?.revision===revision && head.stateDigest===stateDigest) return head;if(!head || revision!==head.revision+1 || previousDigest!==head.digest) throw Error('history');head={revision,digest:mac,stateDigest};if(loseAck){loseAck=false;throw Error('ack lost');}return head;}};
  history.recordReconcile=async input=>{await gate.assertReconcile(input.admission);return history.record(input);};
  history.bootstrapReconcile=async input=>{await gate.assertReconcile(input.admission);if(head?.revision===0 && head.stateDigest===input.stateDigest)return head;return history.bootstrap(input);};
  const ledger=new V2Ledger(storage,gate,history,bucket,namespace,Buffer.alloc(32,1).toString('base64'),privateKey);
  return {ledger:exactLedger(ledger),rawLedger:ledger,storage,db,bucket,gate,history,archive,rebaseForTest(stateDigest){head={...head,stateDigest};},accept(a){accepted=a;},fail(){failRecord=true;},recover(){failRecord=false;},loseAck(){loseAck=true;},pause(){paused=true;},resume(){paused=false;}};
}
const publication={operationId:'one',path:'p',version:1,itemId:'item',digest:mac};
const attempt={jobId:'job',path:'p',version:2,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'};
test('publication history, deletion and high-water remain coupled to held admission',async()=>{
  const f=fixture(),l=f.ledger; await l.bootstrapEmpty(vault);
  await l.preparePublication({...publication,admission:vault});
  assert.equal(await l.publicationHighWater({path:'p',admission:vault}),1);
  await l.completePublication({...publication,admission:vault});
  const deletion={operationId:'delete',path:'p',version:1,deletedAt:'2026-01-01T00:00:00.000Z',admission:vault};
  await l.prepareDeletion(deletion); await l.completeDeletion(deletion);
  assert.equal((await l.deletionStatus({path:'p',version:1,admission:vault})).completed,true);
  await assert.rejects(l.preparePublication({...publication,operationId:'other',admission:vault}),/high-water/);
  await assert.rejects(l.publicationHighWater({path:'p',admission:issuer}),/fenced/);
});
const intent=(step,job,...fields)=>'sha256:'+createHash('sha256').update(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,job,...fields])).digest('hex');
test('issuer claim proofs validate a single captured request before asynchronous work',async()=>{
  const f=fixture();
  const request=()=>({
    get jobId(){this.admission.id='other';return 'job';},
    path:'p',version:2,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
    admission:{...issuer,id:'issuer:job'},
  });
  await assert.rejects(f.rawLedger.assertIssuerClaim(request()),/invalid issuer claim proof/);
  await assert.rejects(f.rawLedger.assertIssuerClaimReconcile(request()),/invalid issuer claim proof/);
  f.db.close();
});
async function capacity(l,a=attempt){const expectedRevision=await l.nextRevision({admission:issuer});return l.reserveIssuerCapacity({...a,admission:issuer,expectedRevision,intentDigest:intent('capacity',a.jobId,a.path,a.version)});}
async function claimArgs(l,a=attempt){return {...a,admission:issuer,expectedRevision:await l.nextRevision({admission:issuer}),intentDigest:intent('claim',a.jobId,a.path,a.version,a.accountId.toLowerCase(),a.serviceTokenId.toLowerCase())};}
async function receiptArgs(l){return {jobId:'job',digest:mac,admission:issuer,expectedRevision:await l.nextRevision({admission:issuer}),intentDigest:intent('receipt','job',mac)};}
async function completeArgs(l){return {jobId:'job',admission:issuer,expectedRevision:await l.nextRevision({admission:issuer}),intentDigest:intent('complete','job')};}
test('ledger mutations commit the exact input authenticated before asynchronous work',async()=>{
  const f=fixture(),l=f.rawLedger;await l.bootstrapEmpty(vault);
  const envelope=async(admission,step,id,fields,body)=>({...body,admission:{...admission},expectedRevision:await l.nextRevision({admission}),intentDigest:intent(step,id,...fields)});
  const invoke=async(method,input,change)=>{const pending=l[method](input);change(input);return pending;};
  const never=await envelope(vault,'vault-fence-never-issued','never',['blocked',1],{jobId:'never',path:'blocked',version:1});
  await invoke('fenceNeverIssued',never,x=>{x.path='changed';x.admission.capability='cap:v1:'+'e'.repeat(64);});
  assert.equal(f.storage.sql.exec('SELECT path FROM ledger_issuance_fences WHERE job_id=?','never').one().path,'blocked');
  for(const [method,step] of [['preparePublication','vault-prepare-publication'],['completePublication','vault-complete-publication']]){
    const x=await envelope(vault,step,'one',[publication.path,publication.version,publication.itemId,publication.digest],publication);
    await invoke(method,x,value=>{value.itemId='changed';});
  }
  assert.equal(f.storage.sql.exec('SELECT item_id FROM ledger_publications WHERE operation_id=?','one').one().item_id,publication.itemId);
  const highWater={admission:{...vault},path:'p'},highWaterResult=l.publicationHighWater(highWater);
  highWater.path='different';highWater.admission.capability='cap:v1:'+'e'.repeat(64);
  assert.equal(await highWaterResult,1);
  const deletion={operationId:'delete',path:'p',version:1,deletedAt:'2026-01-01T00:00:00.000Z'};
  for(const [method,step] of [['prepareDeletion','vault-prepare-deletion'],['completeDeletion','vault-complete-deletion']]){
    const x=await envelope(vault,step,deletion.operationId,[deletion.path,deletion.version,deletion.deletedAt],deletion);
    await invoke(method,x,value=>{value.deletedAt='2027-01-01T00:00:00.000Z';});
  }
  assert.equal(f.storage.sql.exec('SELECT deleted_at FROM ledger_deletions WHERE operation_id=?','delete').one().deleted_at,deletion.deletedAt);
  f.accept(issuer);
  const cap=await envelope(issuer,'capacity',attempt.jobId,[attempt.path,attempt.version],attempt);
  await invoke('reserveIssuerCapacity',cap,value=>{value.path='changed';});
  assert.equal(f.storage.sql.exec('SELECT path FROM ledger_capacity_reservations WHERE job_id=?',attempt.jobId).one().path,attempt.path);
  const claim=await envelope(issuer,'claim',attempt.jobId,[attempt.path,attempt.version,attempt.accountId,attempt.serviceTokenId],attempt);
  await invoke('claimIssue',claim,value=>{value.serviceTokenId='cccccccc-cccc-cccc-cccc-cccccccccccc';});
  assert.equal(f.storage.sql.exec('SELECT token_id FROM ledger_attempts WHERE job_id=?',attempt.jobId).one().token_id,attempt.serviceTokenId);
  const receipt=await envelope(issuer,'receipt',attempt.jobId,[mac],{jobId:attempt.jobId,digest:mac});
  await invoke('recordReceipt',receipt,value=>{value.digest='hmac-sha256:v2:'+'b'.repeat(64);});
  assert.equal(f.storage.sql.exec('SELECT receipt FROM ledger_attempts WHERE job_id=?',attempt.jobId).one().receipt,mac);
  const done=await envelope(issuer,'complete',attempt.jobId,[],{jobId:attempt.jobId});
  await invoke('completeIssue',done,value=>{value.jobId='changed';});
  assert.equal(f.storage.sql.exec('SELECT settled FROM ledger_attempts WHERE job_id=?',attempt.jobId).one().settled,1);
});
test('a malformed service token ID cannot create an unrecoverable issuer claim',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);f.accept(issuer);await capacity(l);
  const claim=await claimArgs(l),before=await l.nextRevision({admission:issuer});
  for(const malformed of ['b'.repeat(36),'bbbbbbbbbbbb-bbbb-bbbb-bbbbbbbbbbbb','-'.repeat(36)])
    await assert.rejects(l.claimIssue({...claim,serviceTokenId:malformed}),/invalid issue claim/);
  assert.equal(await l.nextRevision({admission:issuer}),before);
  assert.equal(f.storage.sql.exec('SELECT COUNT(*) AS n FROM ledger_attempts').one().n,0);
  assert.equal(await l.claimIssue({...claim,serviceTokenId:claim.serviceTokenId.toUpperCase()}),true);
  assert.equal(f.storage.sql.exec('SELECT token_id FROM ledger_attempts').one().token_id,attempt.serviceTokenId);
});
test('one-use issuer attempt remains fenced even on retry, receipt precedes settlement',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);await l.preparePublication({...publication,admission:vault});await l.completePublication({...publication,admission:vault});
  f.accept(issuer);await capacity(l);assert.equal(await l.claimIssue(await claimArgs(l)),true);assert.equal(await l.claimIssue(await claimArgs(l)),false);
  const second={...attempt,jobId:'second'};await assert.rejects(l.reserveIssuerCapacity({...second,admission:issuer,expectedRevision:await l.nextRevision({admission:issuer}),intentDigest:intent('capacity',second.jobId,second.path,second.version)}),/fenced/);
  await assert.rejects(l.completeIssue(await completeArgs(l)),/differs/);
  await l.recordReceipt(await receiptArgs(l));await l.completeIssue(await completeArgs(l));
  assert.equal(await l.claimIssue(await claimArgs(l)),false);
});
test('archive failure fences dirty mutation and does not silently retry issuer claim',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);f.accept(issuer);await capacity(l);const claim=await claimArgs(l);f.fail();
  await assert.rejects(l.claimIssue(claim),/lost/);
  await assert.rejects(l.claimIssue(claim),/reconciliation/);
  f.recover(); f.pause(); await l.reconcile({admission:issuer,expectedRevision:claim.expectedRevision,step:'claim',intentDigest:claim.intentDigest});f.resume();
  assert.equal(await l.claimIssue(await claimArgs(l)),false);
});
test('lost journal acknowledgement reconciles exactly under the same capability',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);f.accept(issuer);await capacity(l);const claim=await claimArgs(l);f.loseAck();
  await assert.rejects(l.claimIssue(claim),/ack lost/);
  f.pause();const wrong={...issuer,capability:'cap:v1:'+'c'.repeat(64)};f.accept(wrong);
  await assert.rejects(l.reconcile({admission:wrong,expectedRevision:claim.expectedRevision,step:'claim',intentDigest:claim.intentDigest}),/dirty admission differs/);
  f.accept(issuer);await l.reconcile({admission:issuer,expectedRevision:claim.expectedRevision,step:'claim',intentDigest:claim.intentDigest});f.resume();
  assert.equal(await l.claimIssue(await claimArgs(l)),false);
});
test('tampered independent snapshot fails closed',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);
  const key=[...f.archive.keys()][0];f.archive.set(key,'corrupted');
  await assert.rejects(l.publicationHighWater({path:'p',admission:vault}),/archive diverged/);
});

test('namespace preflight rejects existing SQL, KV, alarm, partial schema, and identity mismatch without mutation',async()=>{
  for (const mode of ['sql','kv','alarm']) {
    const f=fixture();
    if(mode==='sql') f.db.exec('CREATE TABLE legacy (value TEXT)');
    if(mode==='kv') f.storage.list=async()=>new Map([['legacy','value']]);
    if(mode==='alarm') f.storage.getAlarm=async()=>1;
    const before=f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all();
    await assert.rejects(f.ledger.bootstrapEmpty(vault),/namespace/);
    assert.deepEqual(f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all(),before);
  }
  const f=fixture();await f.ledger.bootstrapEmpty(vault);
  const wrong=new V2Ledger(f.storage,f.gate,f.history,f.bucket,'sha256:'+'b'.repeat(64),Buffer.alloc(32,1).toString('base64'),privateKey);
  const before=f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all();
  await assert.rejects(wrong.nextRevision({admission:vault}),/identity differs/);
  assert.deepEqual(f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all(),before);
  f.db.exec('DROP TABLE ledger_capacity_reservations');
  const partial=new V2Ledger(f.storage,f.gate,f.history,f.bucket,namespace,Buffer.alloc(32,1).toString('base64'),privateKey);
  const partialBefore=f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all();
  await assert.rejects(partial.nextRevision({admission:vault}),/partial/);
  assert.deepEqual(f.db.prepare("SELECT type,name,sql FROM sqlite_schema ORDER BY type,name").all(),partialBefore);
});
test('schema creation failure rolls back all tables and succeeds on a clean restart',async()=>{
  const f=fixture(),original=f.storage.sql.exec;let once=true;
  f.storage.sql.exec=function(sql,...args){if(once && sql.startsWith('CREATE TABLE ledger_deletions')){once=false;throw Error('injected schema crash');}return original.call(this,sql,...args);};
  await assert.rejects(f.ledger.bootstrapEmpty(vault),/schema crash/);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get().n,0);
  f.storage.sql.exec=original;
  const restarted=new V2Ledger(f.storage,f.gate,f.history,f.bucket,namespace,Buffer.alloc(32,1).toString('base64'),privateKey);
  await restarted.bootstrapEmpty(vault);
  assert.equal(await restarted.nextRevision({admission:vault}),1);
});
test('invalid private proof key is rejected before any schema is created',async()=>{
  const f=fixture();
  const bad=new V2Ledger(f.storage,f.gate,f.history,f.bucket,namespace,Buffer.alloc(32,1).toString('base64'),Buffer.from('not a key').toString('base64'));
  await assert.rejects(bad.bootstrapEmpty(vault));
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get().n,0);
});

test('reserved issuer slots survive unrelated pressure and fund receipt through publication',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);
  // Existing retained completion receipts represent a nearly full ledger.
  const insert=f.db.prepare("INSERT INTO ledger_completed_receipts VALUES (?,?,?,?,?,?,?,'mutation',NULL,NULL)");
  for(let i=0;i<993;i++) insert.run(`old-${i}`,'vault-v2-mutation',1,mac,i+1,mac,mac);
  f.accept(issuer);await capacity(l);await l.claimIssue(await claimArgs(l));await l.recordReceipt(await receiptArgs(l));await l.completeIssue(await completeArgs(l));
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM ledger_completed_receipts').get().n,998);
  assert.equal(f.db.prepare('SELECT receipt_slots FROM ledger_capacity_reservations WHERE job_id=?').get('job').receipt_slots,2);
  f.accept(vault);
  await assert.rejects(l.preparePublication({operationId:'unrelated',path:'other',version:1,itemId:'id',digest:mac,admission:vault}),/capacity/);
  const row={operationId:'job',path:'p',version:2,itemId:'staged',digest:mac,admission:vault};
  await l.preparePublication(row);await l.completePublication(row);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM ledger_completed_receipts').get().n,1000);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM ledger_capacity_reservations').get().n,0);
});
test('issuer intent is recomputed and reconciliation rejects wrong step or input commitment',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);f.accept(issuer);await capacity(l);
  const claim=await claimArgs(l);
  await assert.rejects(l.claimIssue({...claim,intentDigest:'sha256:'+'0'.repeat(64)}),/intent differs/);
  assert.equal(await l.nextRevision({admission:issuer}),claim.expectedRevision);
  f.fail();await assert.rejects(l.claimIssue(claim),/lost/);f.recover();f.pause();
  await assert.rejects(l.reconcile({admission:issuer,expectedRevision:claim.expectedRevision,step:'receipt',intentDigest:claim.intentDigest}),/dirty admission differs/);
  await assert.rejects(l.reconcile({admission:issuer,expectedRevision:claim.expectedRevision,step:'claim',intentDigest:'sha256:'+'0'.repeat(64)}),/dirty admission differs/);
  await l.reconcile({admission:issuer,expectedRevision:claim.expectedRevision,step:'claim',intentDigest:claim.intentDigest});
});

test('multiple reservations cannot overbook completion slots; failed reservation rolls back',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);
  const insert=f.db.prepare("INSERT INTO ledger_completed_receipts VALUES (?,?,?,?,?,?,?,'mutation',NULL,NULL)");
  for(let i=0;i<990;i++) insert.run(`old-${i}`,'vault-v2-mutation',1,mac,i+1,mac,mac);
  f.accept(issuer);await capacity(l);
  const second={...attempt,jobId:'job2',path:'p2'};
  await assert.rejects(capacity(l,second),/capacity/);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM ledger_capacity_reservations').get().n,1);
  assert.equal(f.db.prepare('SELECT count(*) AS n FROM ledger_dirty_admission').get().n,0);
  assert.equal(await l.claimIssue(await claimArgs(l)),true);
});

test('multiple durable reservations hold independent row and byte headroom',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);f.accept(issuer);
  const second={jobId:'job2',path:'p2',version:1,accountId:'c'.repeat(32),serviceTokenId:'dddddddd-dddd-dddd-dddd-dddddddddddd'};
  await capacity(l);await capacity(l,second);
  let slots=f.db.prepare('SELECT count(*) AS n,sum(attempt_slot) AS a,sum(publication_slot) AS p,sum(receipt_slots) AS r,sum(remaining) AS bytes FROM ledger_capacity_reservations').get();
  assert.deepEqual({...slots},{n:2,a:2,p:2,r:10,bytes:65536});
  await l.claimIssue(await claimArgs(l));await l.claimIssue(await claimArgs(l,second));
  slots=f.db.prepare('SELECT count(*) AS n,sum(attempt_slot) AS a,sum(publication_slot) AS p,sum(receipt_slots) AS r,sum(remaining) AS bytes FROM ledger_capacity_reservations').get();
  assert.equal(slots.n,2);assert.equal(slots.a,0);assert.equal(slots.p,2);assert.equal(slots.r,8);assert.ok(slots.bytes>0 && slots.bytes<65536);
});

test('near byte ceiling unrelated writes cannot consume escrowed issuer headroom',async()=>{
  const f=fixture(),l=f.ledger;await l.bootstrapEmpty(vault);
  // Seed a test-only authenticated baseline representing retained history.
  const insFence=f.db.prepare('INSERT INTO ledger_issuance_fences VALUES (?,?,?)');
  const insPub=f.db.prepare('INSERT INTO ledger_publications VALUES (?,?,?,?,?,1)');
  f.db.exec('BEGIN');
  for(let i=0;i<900;i++) insFence.run('f'+String(i).padStart(4,'0')+'x'.repeat(500),'j'+String(i).padStart(4,'0')+'y'.repeat(500),1);
  for(let i=0;i<600;i++) insPub.run('o'+String(i).padStart(4,'0')+'x'.repeat(500),'p'+String(i).padStart(4,'0')+'y'.repeat(500),1,'i'+String(i).padStart(4,'0')+'z'.repeat(500),mac);
  f.db.exec('COMMIT');
  const tables=[['ledger_publications','operation_id'],['ledger_deletions','operation_id'],['ledger_attempts','job_id'],['ledger_quarantines','path'],['ledger_issuance_fences','path,version'],['ledger_capacity_reservations','job_id'],['ledger_operation_intents','admission_id,revision'],['ledger_absence_fences','admission_id,revision']];
  const snapshot=()=>JSON.stringify(['cygnus.v2-ledger-state.v1',tables.map(([table,order])=>[table,f.db.prepare(`SELECT * FROM ${table} ORDER BY ${order}`).all()])]);
  let body=snapshot(),i=600;
  while(Buffer.byteLength(body)<1_964_000 && i<990){
    insPub.run('o'+String(i).padStart(4,'0')+'x'.repeat(500),'p'+String(i).padStart(4,'0')+'y'.repeat(500),1,'i'+String(i).padStart(4,'0')+'z'.repeat(500),mac);i++;body=snapshot();
  }
  assert.ok(Buffer.byteLength(body)>=1_964_000 && Buffer.byteLength(body)<1_967_000);
  const digest='hmac-sha256:v2:'+createHmac('sha256',Buffer.alloc(32,1)).update(body).digest('hex');
  f.storage.sql.exec('UPDATE ledger_head SET state_digest=? WHERE id=1',digest);f.rebaseForTest(digest);
  const key=[...f.archive.keys()][0];f.archive.set(key,JSON.stringify(['cygnus.v2-ledger-snapshot.v1',namespace,0,digest,body]));
  f.accept(issuer);await capacity(l);
  f.accept(vault);
  const huge='\u0001'.repeat(500);
  await assert.rejects(l.preparePublication({operationId:huge,path:'other'+huge,version:1,itemId:'item'+huge,digest:mac,admission:vault}),/capacity|inventory exceeds/);
  f.accept(issuer);await l.claimIssue(await claimArgs(l));await l.recordReceipt(await receiptArgs(l));await l.completeIssue(await completeArgs(l));
  f.accept(vault);const published={operationId:'job',path:'p',version:2,itemId:'staged',digest:mac,admission:vault};await l.preparePublication(published);await l.completePublication(published);
});
