import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {migrationImports} from './migration-test-imports.mjs';
const load=async(path,transform=x=>x)=>{const s=transform(await readFile(new URL(path,import.meta.url),'utf8'));const js=ts.transpileModule(s,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);};
const {V2VaultAuthority}=await load('../services/shared/v2-vault-authority.ts',migrationImports);
const {VaultHistoryTerminal}=await load('../services/v2-vault-history-terminal/src/terminal.ts');
const admission={id:'one',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)}, namespace='sha256:'+'f'.repeat(64), genesis='hmac-sha256:v2:'+'0'.repeat(64), next='hmac-sha256:v2:'+'1'.repeat(64), historyKey=Buffer.alloc(32,4).toString('base64');
async function fixture(){
 const db=new DatabaseSync(':memory:'),objects=new Map(),storage={sql:{exec(q,...p){const s=db.prepare(q);if(s.columns().length)return{toArray:()=>s.all(...p)};s.run(...p);return{toArray:()=>[]};}},transactionSync(fn){db.exec('BEGIN');try{const x=fn();db.exec('COMMIT');return x;}catch(e){db.exec('ROLLBACK');throw e;}}};
 const archive={objects,async head(k){return objects.has(k)?{}:null;},async get(k){const v=objects.get(k);return v===undefined?null:{size:Buffer.byteLength(v),text:async()=>v};},async put(k,v,o){assert.equal(o.onlyIf.get('if-none-match'),'*');if(objects.has(k))return null;objects.set(k,v);return {};},async list({prefix,limit}){const keys=[...objects.keys()].filter(x=>x.startsWith(prefix)).sort();return{objects:keys.slice(0,limit).map(key=>({key})),truncated:keys.length>limit};}};
 const pair=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify']),publicKey=Buffer.from(await crypto.subtle.exportKey('spki',pair.publicKey)).toString('base64'),fields=['cygnus.v2-vault-empty-genesis.v1',namespace,admission.id,admission.kind,admission.epoch,admission.capability,genesis],proof='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pair.privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
 const authority=new V2VaultAuthority(storage,archive,{async assertEpoch(){},async assertReconcile(){}},namespace,historyKey,publicKey),head=await authority.bootstrap({stateDigest:genesis,admission,proof}),snapshot=db.prepare('SELECT state FROM v2_vault_authority').get().state,config={namespace,revision:head.revision,digest:head.digest,stateDigest:head.stateDigest,fenceId:'retire-one',historyKey,terminalKey:Buffer.alloc(32,5).toString('base64')};
 return{db,archive,authority,head,snapshot,config,terminal:c=>new VaultHistoryTerminal(archive,c??config)};
}
const lease={id:'migration-one',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:'hmac-sha256:v2:'+'e'.repeat(64)};
const result={fenced:true,scope:'vault-history-next-slot',leaseCurrent:false,sourceCurrentVerified:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
test('terminal wins over a delayed real Vault history writer, including restored local state',async()=>{
 const f=await fixture();let release,write;try{const put=f.archive.put.bind(f.archive);let start;const entered=new Promise(r=>start=r),wait=new Promise(r=>release=r);f.archive.put=async(k,v,o)=>{if(v.includes('cygnus.v2-vault-history.v1')){start();await wait;}return put(k,v,o);};
  write=f.authority.record({revision:1,previousDigest:f.head.digest,stateDigest:next,admission});await entered;
  f.db.prepare('UPDATE v2_vault_authority SET state=?').run(f.snapshot);
  assert.deepEqual(await f.terminal().fence(lease),result);release();await assert.rejects(write,/unavailable|differs|state changed/);
  await assert.rejects(f.authority.current(),/rollback|differs/);await assert.rejects(f.authority.record({revision:1,previousDigest:f.head.digest,stateDigest:next,admission}),/rollback|differs/);
 }finally{release?.();await write?.catch(()=>{});f.db.close();}
});
test('real writer wins the conditional slot before a delayed terminal',async()=>{
 const f=await fixture();let release,closing;try{const put=f.archive.put.bind(f.archive);let start;const entered=new Promise(r=>start=r),wait=new Promise(r=>release=r);f.archive.put=async(k,v,o)=>{if(v.includes('history-terminal')){start();await wait;}return put(k,v,o);};
  closing=f.terminal().fence(lease);await entered;await f.authority.record({revision:1,previousDigest:f.head.digest,stateDigest:next,admission});release();await assert.rejects(closing,/unavailable/);await assert.rejects(f.terminal().observe(lease),/unavailable/);
 }finally{release?.();await closing?.catch(()=>{});f.db.close();}
});
test('exact lost acknowledgement retry authenticates predecessor and rejects competing or later evidence',async()=>{
 const f=await fixture();try{const put=f.archive.put.bind(f.archive);let lose=true;f.archive.put=async(...a)=>{const x=await put(...a);if(lose){lose=false;throw Error('ack lost');}return x;};assert.deepEqual(await f.terminal().fence(lease),result);assert.deepEqual(await f.terminal().fence(lease),result);assert.deepEqual(await f.terminal().observe(lease),result);
  await assert.rejects(f.terminal({...f.config,fenceId:'other'}).fence(lease),/unavailable/);await assert.rejects(f.terminal({...f.config,stateDigest:next}).observe(lease),/unavailable/);
  const p=`v2-vault-history/${namespace}/0000000000000000.json`,prior=f.archive.objects.get(p);f.archive.objects.set(p,prior+' ');await assert.rejects(f.terminal().observe(lease),/unavailable/);f.archive.objects.set(p,prior);
  const marker=`v2-vault-history/${namespace}/0000000000000001.json`,original=f.archive.objects.get(marker);f.archive.objects.set(marker,original.replace('retire-one','retire-two'));await assert.rejects(f.terminal().observe(lease),/unavailable/);f.archive.objects.set(marker,original);
  f.archive.objects.set(`v2-vault-history/${namespace}/0000000000000002.json`,'later');await assert.rejects(f.terminal().observe(lease),/unavailable/);
  assert.throws(()=>f.terminal({...f.config,revision:Number.MAX_SAFE_INTEGER}),/unavailable/);
 }finally{f.db.close();}
});
test('a non-genesis predecessor is authenticated and a competing marker cannot replace it',async()=>{
 const f=await fixture();try{const h=await f.authority.record({revision:1,previousDigest:f.head.digest,stateDigest:next,admission}),config={...f.config,revision:1,digest:h.digest,stateDigest:h.stateDigest};assert.deepEqual(await f.terminal(config).fence(lease),result);await assert.rejects(f.terminal({...config,fenceId:'rival'}).fence(lease),/unavailable/);await assert.rejects(f.authority.current(),/rollback/);}finally{f.db.close();}
});
test('pending issuer repair accepts only its exact retained successor and rejects the terminal',async()=>{
 for(const mode of ['normal','terminal']){const f=await fixture();let release,write;try{const issuer={...admission,kind:'issuer-v2-dispatch'},put=f.archive.put.bind(f.archive);let start;const entered=new Promise(r=>start=r),wait=new Promise(r=>release=r);f.archive.put=async(k,v,o)=>{if(v.includes('cygnus.v2-vault-history.v1')){if(mode==='normal')await put(k,v,o);start();await wait;if(mode==='normal')return {}; }return put(k,v,o);};write=f.authority.record({revision:1,previousDigest:f.head.digest,stateDigest:next,admission:issuer});await entered;
  const input={revision:0,digest:f.head.digest,stateDigest:genesis,nextStateDigest:next,admission:issuer};
  if(mode==='normal')await f.authority.assertRepairPrior(input);else{await f.terminal().fence(lease);await assert.rejects(f.authority.assertRepairPrior(input),/repair successor differs/);}
  release();if(mode==='normal')await write;else await assert.rejects(write,/unavailable|differs/);
 }finally{release?.();await write?.catch(()=>{});f.db.close();}}
});

test('prior v1 markers and different leases are never treated as an exact v2 retry',async()=>{
 const f=await fixture();try{const path=`v2-vault-history/${namespace}/0000000000000001.json`,fields=['cygnus.v2-vault-history-terminal.v1',namespace,f.head.revision,f.head.digest,f.head.stateDigest,'retire-one'],key=await crypto.subtle.importKey('raw',Buffer.from(f.config.terminalKey,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']),signature='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),legacy=JSON.stringify([...fields,signature]);f.archive.objects.set(path,legacy);await assert.rejects(f.terminal().observe(lease),/unavailable/);await assert.rejects(f.terminal().fence(lease),/unavailable/);assert.equal(f.archive.objects.get(path),legacy);f.archive.objects.delete(path);await f.terminal().fence(lease);for(const altered of [{...lease,id:'other'},{...lease,epoch:2},{...lease,capability:'cap:v1:'+'a'.repeat(64)},{...lease,contextDigest:'hmac-sha256:v2:'+'f'.repeat(64)}]){await assert.rejects(f.terminal().observe(altered),/unavailable/);await assert.rejects(f.terminal().fence(altered),/unavailable/);}}finally{f.db.close();}
});
