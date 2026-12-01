import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import config from '../services/v2-migration-signer/cloudflare.config.ts';

const compile = source => ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const load = async (path, replacements = []) => { let source = await readFile(new URL(path, import.meta.url), 'utf8'); for (const [from, to] of replacements) source = source.replace(from, to); return compile(source); };
const modules = [
  { type:'ESModule', path:'services/v2-migration-signer/src/index.js', contents:await load('../services/v2-migration-signer/src/index.ts', [["'../../ledger-v2/src/migration-signer'", "'../../ledger-v2/src/migration-signer.js'"]]) },
  { type:'ESModule', path:'services/ledger-v2/src/migration-signer.js', contents:await load('../services/ledger-v2/src/migration-signer.ts', [["'./reconcile-source'", "'./reconcile-source.js'"],["'../../shared/v2-migration-rpc'", "'../../shared/v2-migration-rpc.js'"]]) },
  { type:'ESModule', path:'services/ledger-v2/src/reconcile-source.js', contents:await load('../services/ledger-v2/src/reconcile-source.ts', [["'../../shared/migration-inventory-schema'", "'../../shared/migration-inventory-schema.js'"]]) },
  { type:'ESModule', path:'services/shared/migration-inventory-schema.js', contents:await load('../services/shared/migration-inventory-schema.ts') },
  { type:'ESModule', path:'services/shared/v2-migration-rpc.js', contents:await load('../services/shared/v2-migration-rpc.ts') },
];
const names = { migrationId:'migration', sourceOpsNamespace:'sha256:'+'1'.repeat(64), sourceVaultNamespace:'sha256:'+'2'.repeat(64), targetLedgerNamespace:'sha256:'+'3'.repeat(64), targetVaultNamespace:'sha256:'+'4'.repeat(64) };
const lease = { id:'target', epoch:3, capability:'cap:v1:'+'a'.repeat(64) };
const operations = JSON.stringify(['cygnus.v1-ledger-inventory.v2', ['vault_publications','vault_deletions','issuer_attempts','quarantined_targets','bootstrap_sessions','admissions','retirement','retirement_admissions','bridge_cutovers','restore_previews','recovery_manifests','control','token_registry','token_writers','token_replay'].map(name=>[name,name==='admissions'?[{id:'source',epoch:2,kind:'scheduler-history-recovery',completed:0}]:name==='control'?[{id:1,epoch:2,maintenance:1}]:name==='token_replay'?[{id:1,cursor:'',next_generation:0}]:[]])]);
const archive = JSON.stringify(['cygnus.v1-ledger-archive.v1', []]);
const vault = JSON.stringify(['cygnus.v2-vault-state.v1', ['paths','versions','pending','audit_outbox','operations','stage_attempts','rotation_receipts','publication_outbox','deletion_outbox','quarantined_paths'].map(name=>[name,[]])]);
const sources = `import {WorkerEntrypoint} from 'cloudflare:workers';
export class Operations extends WorkerEntrypoint { sourceIdentity(){return this.env.OPS_ID;} sourceState(){return {epoch:2,bookmark:this.env.BOOKMARK,end:0,maintenance:true,outstanding:1};} vaultLedgerSnapshot(){return this.env.OPERATIONS;} vaultLedgerArchive(){return this.env.ARCHIVE;} }
export class Vault extends WorkerEntrypoint { sourceIdentity(){return this.env.VAULT_ID;} capture(){const value=JSON.parse(this.env.VAULT);value[1][0][1]=Array.from({length:Number(this.env.PAD_COUNT)},(_,i)=>({path:String(i).padStart(4,'0')+'x'.repeat(240),current_version:0,managed:0}));return {bookmark:'vault-bookmark',snapshot:JSON.stringify(value)};} }
export class Proof extends WorkerEntrypoint { assertMigration(input){if(JSON.stringify(input)!==this.env.PROOF && JSON.stringify(input)!==this.env.ALT_PROOF)throw Error('invalid target lease');} assertSignerKey(input){this.assertMigration({...input.lease,names:input.names});if(input.publicKey!==this.env.SIGNER_KEY)throw Error('invalid signer key');} }
export default {fetch(){return new Response(null,{status:404})}};`;
const client = `export default { async fetch(req,env){try {const {method,lease}=await req.json();const result=await env.SIGNER[method](lease);return Response.json({ok:true,result});}catch(e){return Response.json({ok:false,error:String(e)});} } };`;
const keys = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'}, true, ['sign','verify']);
const privateKey = Buffer.from(await crypto.subtle.exportKey('pkcs8',keys.privateKey)).toString('base64');
const publicKey = Buffer.from(await crypto.subtle.exportKey('spki',keys.publicKey)).toString('base64');
const stateKey = Buffer.alloc(32,17).toString('base64');
function options(directory, bookmark='ops-bookmark', inspect=false, signerPublicKey=publicKey, signerPrivateKey=privateKey, padCount=0, operationsSnapshot=operations) { return convertV4MiniflareOptions({ unsafeInspectDurableObjects:inspect, durableObjectsPersist:join(directory,'do'), r2Persist:join(directory,'r2'), workers:[
  { name:'sources', compatibilityDate:'2026-11-30', modules:true, script:sources, bindings:{OPS_ID:names.sourceOpsNamespace,VAULT_ID:names.sourceVaultNamespace,OPERATIONS:operationsSnapshot,ARCHIVE:archive,VAULT:vault,PAD_COUNT:String(padCount),BOOKMARK:bookmark,PROOF:JSON.stringify({...lease,names}),ALT_PROOF:JSON.stringify({...lease,epoch:4,names}),SIGNER_KEY:publicKey} },
  { name:'signer', compatibilityDate:'2026-11-30', modules, durableObjects:{SIGNER:{className:'SignerState',useSQLite:true}}, r2Buckets:{SIGNER_ARCHIVE:'signer-anchor'}, bindings:{MIGRATION_NAMES:JSON.stringify(names),SOURCE_LEASE_ID:'source',SOURCE_LEASE_EPOCH:'2',SIGNER_PRIVATE_KEY:signerPrivateKey,SIGNER_PUBLIC_KEY:signerPublicKey,SIGNER_STATE_KEY:stateKey}, serviceBindings:{SOURCE_OPS:{name:'sources',entrypoint:'Operations'},SOURCE_VAULT:{name:'sources',entrypoint:'Vault'},TARGET_PROOF:{name:'sources',entrypoint:'Proof'}} },
  { name:'client', compatibilityDate:'2026-11-30', modules:true, script:client, serviceBindings:{SIGNER:{name:'signer',entrypoint:'V2SignerCapture'}} },
] }); }
async function call(mf, method, value=lease) { return (await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({method,lease:value})})).json(); }

test('private signer binds only narrow source, lease, and anchor resources by default', () => {
  assert.equal(config.worker.workersDev,false); assert.equal(config.worker.previewUrls,false); assert.equal(config.worker.triggers,undefined);
  assert.equal(config.worker.env.SOURCE_OPS.exportName,'OperationsMigration'); assert.equal(config.worker.env.SOURCE_VAULT.exportName,'VaultMigrationSource');
  assert.equal(config.worker.env.TARGET_PROOF.exportName,'V2MigrationProof');
  for (const name of ['SIGNER_PRIVATE_KEY','SIGNER_STATE_KEY']) assert.equal(config.worker.env[name].type,'secret');
  for (const name of ['MIGRATION_NAMES','SOURCE_LEASE_ID','SOURCE_LEASE_EPOCH','SIGNER_PUBLIC_KEY']) assert.equal(config.worker.env[name].value,'');
  assert.match(config.worker.env.SIGNER_ARCHIVE.name,/-unconfigured$/);
});

test('workerd capture survives a lost acknowledgement and restart without widening RPC authority', async () => {
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-rpc-')); let mf;
  try {
    mf=new Miniflare(options(directory));
    for (const method of ['activate','release','sign','getByName','idFromName','fetch']) assert.equal((await call(mf,method)).ok,false,method);
    assert.equal((await call(mf,'capture',{...lease,capability:'cap:v1:'+'b'.repeat(64)})).ok,false);
    // The response body is discarded, simulating a lost acknowledgement after the R2 write.
    const response=await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({method:'capture',lease})});
    assert.equal(response.status,200); await response.body.cancel();
    const bucket=await mf.getR2Bucket('SIGNER_ARCHIVE','signer'); const anchor=await bucket.get('v2-migration-anchors/migration.json');
    assert.ok(anchor); const saved=JSON.parse(await anchor.text());
    assert.equal(JSON.stringify(saved).includes(lease.capability),false); assert.equal(JSON.stringify(saved).includes(privateKey),false);
    await mf.unsafeEvictDurableObject('signer','SignerState',{name:'default'});
    const restored=await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'); assert.ok(restored, 'anchor lost at restart'); assert.equal(await restored.text(),JSON.stringify(saved));
    const retry=await call(mf,'capture'); assert.equal(retry.ok,true,retry.error);
    assert.equal(retry.result.signature,saved.at(-1));
    assert.equal(JSON.stringify(retry.result).includes(lease.capability),false);
    assert.equal((await call(mf,'capture',{...lease,epoch:4})).ok,false);
    const unchanged=await (await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json')).text();
    assert.deepEqual(JSON.parse(unchanged),saved);
  } finally { if(mf) await mf.dispose(); await rm(directory,{recursive:true,force:true}); }
});


test('namespace preflight rejects a foreign SQL object without modifying it', async () => {
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-dirty-')); const mf=new Miniflare(options(directory,'ops-bookmark',true));
  try {
    const store=await mf.unsafeGetDurableObjectStorage('signer','SignerState',{name:'default'});
    await store.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    await store.exec("CREATE TABLE foreign_table (value TEXT)");
    await store.exec("INSERT INTO foreign_table VALUES ('preserve')");
    await mf.unsafeEvictDurableObject('signer','SignerState',{name:'default'});
    const result=await call(mf,'capture'); assert.equal(result.ok,false);
    assert.deepEqual(await store.exec('SELECT value FROM foreign_table'),[{value:'preserve'}]);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
  } finally { await mf.dispose(); await rm(directory,{recursive:true,force:true}); }
});


test('a signer key not pinned by the target lease writes neither local context nor anchor', async () => {
  const other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const wrongPublicKey=Buffer.from(await crypto.subtle.exportKey('spki',other.publicKey)).toString('base64');
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-wrong-key-')); const mf=new Miniflare(options(directory,'ops-bookmark',true,wrongPublicKey));
  try {
    const store=await mf.unsafeGetDurableObjectStorage('signer','SignerState',{name:'default'});
    await store.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    await mf.unsafeEvictDurableObject('signer','SignerState',{name:'default'});
    assert.equal((await call(mf,'capture')).ok,false);
    assert.deepEqual(await store.exec("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name <> '_cf_METADATA' AND name <> '__miniflare_do_name'"),[]);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
  } finally { await mf.dispose(); await rm(directory,{recursive:true,force:true}); }
});


test('a private key that does not match the pinned public key writes no context or anchor', async () => {
  const other=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
  const wrongPrivateKey=Buffer.from(await crypto.subtle.exportKey('pkcs8',other.privateKey)).toString('base64');
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-wrong-private-')); const mf=new Miniflare(options(directory,'ops-bookmark',true,publicKey,wrongPrivateKey));
  try {
    const store=await mf.unsafeGetDurableObjectStorage('signer','SignerState',{name:'default'});
    await store.exec('DROP TABLE IF EXISTS __miniflare_do_name');
    await mf.unsafeEvictDurableObject('signer','SignerState',{name:'default'});
    assert.equal((await call(mf,'capture')).ok,false);
    assert.deepEqual(await store.exec("SELECT name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name <> '_cf_METADATA' AND name <> '__miniflare_do_name'"),[]);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
  } finally { await mf.dispose(); await rm(directory,{recursive:true,force:true}); }
});


test('workerd signer rejects a valid >64 KiB source before the immutable anchor', async () => {
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-large-')),mf=new Miniflare(options(directory,'ops-bookmark',false,publicKey,privateKey,300));
  try {
    const result=await call(mf,'capture');assert.equal(result.ok,false);assert.match(result.error,/migration bundle exceeds ledger RPC capacity/);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
    const again=await call(mf,'capture');assert.equal(again.ok,false);assert.match(again.error,/migration bundle exceeds ledger RPC capacity/);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
  } finally {await mf.dispose();await rm(directory,{recursive:true,force:true});}
});

test('workerd signer accepts a nonempty source that fits the complete transport', async () => {
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-fits-')),mf=new Miniflare(options(directory,'ops-bookmark',false,publicKey,privateKey,100));
  try {
    const result=await call(mf,'capture');assert.equal(result.ok,true,result.error);
    assert.equal(JSON.parse(result.result.vaultSnapshot)[1][0][1].length,100);
    assert.ok(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'));
  } finally {await mf.dispose();await rm(directory,{recursive:true,force:true});}
});

test('workerd signer rejects inconsistent source admissions without anchoring', async () => {
  const value=JSON.parse(operations);value[1].find(([name])=>name==='admissions')[1].push({id:'other',epoch:1,kind:'issuer',completed:0});
  value[1].find(([name])=>name==='admissions')[1].sort((a,b)=>a.id<b.id?-1:1);
  const directory=await mkdtemp(join(tmpdir(),'cygnus-signer-admissions-')),mf=new Miniflare(options(directory,'ops-bookmark',false,publicKey,privateKey,0,JSON.stringify(value)));
  try {
    const result=await call(mf,'capture');assert.equal(result.ok,false);assert.match(result.error,/source admission fence differs/);
    assert.equal(await (await mf.getR2Bucket('SIGNER_ARCHIVE','signer')).get('v2-migration-anchors/migration.json'),null);
  } finally {await mf.dispose();await rm(directory,{recursive:true,force:true});}
});
