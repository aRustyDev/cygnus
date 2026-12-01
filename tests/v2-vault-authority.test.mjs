import {migrationImports} from './migration-test-imports.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
const source=await readFile(new URL('../services/shared/v2-vault-authority.ts',import.meta.url),'utf8');
const js=ts.transpileModule(migrationImports(source),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {V2VaultAuthority}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
const admission={id:'id',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
const genesis='hmac-sha256:v2:'+'0'.repeat(64), next='hmac-sha256:v2:'+'1'.repeat(64);
async function fixture() {
 const db=new DatabaseSync(':memory:'), objects=new Map();
 const storage={sql:{exec(q,...p){const s=db.prepare(q); if(s.columns().length)return {toArray:()=>s.all(...p)};s.run(...p);return {toArray:()=>[]};}},transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}}};
 const archive={async head(k){return objects.has(k)?{}:null;}, async get(k){const body=objects.get(k);return body===undefined?null:{size:Buffer.byteLength(body),async text(){return body;}};}, async put(k,body){if(!objects.has(k))objects.set(k,body);},async list({prefix,limit}){const keys=[...objects.keys()].filter(key=>key.startsWith(prefix));return {objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
 let allowed=true;
 const control={async assertEpoch(a){if(!allowed||JSON.stringify(a)!==JSON.stringify(admission))throw Error('fenced');}};
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']);
 const namespace='sha256:'+'f'.repeat(64),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64');
 const fields=['cygnus.v2-vault-empty-genesis.v1',namespace,admission.id,admission.kind,admission.epoch,admission.capability,genesis];
 const proof='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const authority=new V2VaultAuthority(storage,archive,control,namespace,Buffer.alloc(32,4).toString('base64'),publicKey);
 return {authority,db,objects,archive,proof,fence(){allowed=false;},unfence(){allowed=true;}};
}
test('vault authority commits exact authenticated history and detects local rollback', async()=>{
 const f=await fixture();const head=await f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof});
 const saved=f.db.prepare('SELECT state FROM v2_vault_authority').get().state;
 const result=await f.authority.record({revision:1,previousDigest:head.digest,stateDigest:next,admission});
 assert.deepEqual(await f.authority.current(),result);
 assert.deepEqual(await f.authority.record({revision:1,previousDigest:head.digest,stateDigest:next,admission}),result);
 await assert.rejects(f.authority.record({revision:1,previousDigest:head.digest,stateDigest:genesis,admission}),/differs/);
 f.db.prepare('UPDATE v2_vault_authority SET state=?').run(saved);
 await assert.rejects(f.authority.current(),/rollback/);
});
test('lost journal acknowledgement is resumed exactly; altered retry is refused',async()=>{
 const f=await fixture(),head=await f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof});
 const put=f.archive.put.bind(f.archive);let first=true;
 f.archive.put=async(...args)=>{await put(...args);if(first){first=false;f.fence();}};
 const input={revision:1,previousDigest:head.digest,stateDigest:next,admission};
 await assert.rejects(f.authority.record(input),/fenced/);
 await assert.rejects(f.authority.current(),/pending/);
 f.unfence();
 await assert.rejects(f.authority.record({...input,stateDigest:genesis}),/differs/);
 const completed=await f.authority.record(input);
 assert.equal(completed.revision,1);
 assert.deepEqual(await f.authority.current(),completed);
});
test('missing or modified journal and fenced admission are rejected',async()=>{
 const f=await fixture(),head=await f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof});
 f.fence();await assert.rejects(f.authority.record({revision:1,previousDigest:head.digest,stateDigest:next,admission}),/fenced/);f.unfence();
 const k=[...f.objects.keys()][0];f.objects.set(k,'corrupt');
 await assert.rejects(f.authority.current(),/journal differs/);
});

test('empty vault genesis rejects any preexisting or truncated archive prefix',async()=>{
 const f=await fixture(),prefix=`v2-vault-history/${'sha256:'+'f'.repeat(64)}/`,before=Buffer.from(f.db.serialize()),list=f.archive.list;
 for(const key of ['0000000000000010.json','malformed']){
   f.objects.set(prefix+key,'existing');
   await assert.rejects(f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof}),/archive prefix/);
   assert.deepEqual(Buffer.from(f.db.serialize()),before);f.objects.clear();
 }
 f.archive.list=async()=>({objects:[],truncated:true});
 await assert.rejects(f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof}),/archive prefix/);
 assert.deepEqual(Buffer.from(f.db.serialize()),before);f.archive.list=list;
 const put=f.archive.put;let race=true;
 f.archive.put=async(...args)=>{const result=await put(...args);if(race){race=false;f.objects.set(prefix+'malformed','concurrent');}return result;};
 await assert.rejects(f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof}),/archive prefix/);
 f.objects.delete(prefix+'malformed');await f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof});
 f.objects.set(prefix+'0000000000000010.json','late');
 await assert.rejects(f.authority.bootstrap({stateDigest:genesis,admission,proof:f.proof}),/archive prefix/);
});

test('empty genesis proof binds state and exact admission before any authority mutation',async()=>{
 const f=await fixture(),before=Buffer.from(f.db.serialize());
 await assert.rejects(f.authority.bootstrap({stateDigest:next,admission,proof:f.proof}),/invalid reconciliation proof/);
 assert.deepEqual(Buffer.from(f.db.serialize()),before);assert.equal(f.objects.size,0);
 const wrong={...admission,capability:'cap:v1:'+'b'.repeat(64)};
 await assert.rejects(f.authority.bootstrap({stateDigest:genesis,admission:wrong,proof:f.proof}),/fenced/);
 assert.deepEqual(Buffer.from(f.db.serialize()),before);assert.equal(f.objects.size,0);
});
