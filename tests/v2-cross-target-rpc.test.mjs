import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

test('private cross-target observation verifies signed target heads over Workers RPC', async () => {
  const options={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
  const load=async path=>ts.transpileModule(await readFile(new URL(path,import.meta.url),'utf8'),options).outputText;
  const source=(await load('../services/v2-cross-target-observation/src/index.ts'))
    .replace("'../../shared/v2-migration-target'","'./target.js'")
    .replace("'../../shared/v2-migration-observation'","'./observation.js'");
  const modules=[{type:'ESModule',path:'index.js',contents:source},
    {type:'ESModule',path:'target.js',contents:await load('../services/shared/v2-migration-target.ts')},
    {type:'ESModule',path:'observation.js',contents:await load('../services/shared/v2-migration-observation.ts')}];
  const pairs=await Promise.all([0,1].map(()=>crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign','verify'])));
  const keys=await Promise.all(pairs.map(async p=>Buffer.from(await crypto.subtle.exportKey('spki',p.publicKey)).toString('base64')));
  const names={targetLedgerNamespace:'sha256:'+'a'.repeat(64),targetVaultNamespace:'sha256:'+'b'.repeat(64)};
  const bundle={fields:{names},payload:'synthetic'},lease={id:'lease',epoch:4,capability:'cap:v1:'+'c'.repeat(64)},nonce='nonce-one';
  const hash=async input=>'sha256:'+Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(input)))).toString('hex');
  const bundleDigest=await hash(bundle), head={revision:0,digest:'hmac-sha256:v2:'+'d'.repeat(64),stateDigest:'hmac-sha256:v2:'+'e'.repeat(64)};
  const observations=await Promise.all(['ledger','vault'].map(async (kind,i)=>{
    const observation={kind,namespace:i?names.targetVaultNamespace:names.targetLedgerNamespace,bundleDigest,leaseId:lease.id,leaseEpoch:lease.epoch,...head,nonce};
    const fields=['cygnus.v2-migration.genesis-observation.v1',kind,observation.namespace,bundleDigest,lease.id,lease.epoch,head.revision,head.digest,head.stateDigest,nonce];
    const signature='ecdsa-p256-sha256:'+Buffer.from(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},pairs[i].privateKey,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex');
    return {...observation,signature};
  }));
  const fixtures=`import {WorkerEntrypoint} from 'cloudflare:workers';
    export class Proof extends WorkerEntrypoint {assertBound(x){if(x.lease.capability!==this.env.CAP)throw Error('fenced')} assertTargetKey(x){this.assertBound(x)}}
    export class LedgerIdentity extends WorkerEntrypoint {targetIdentity(){return this.env.LEDGER_ID}}
    export class VaultIdentity extends WorkerEntrypoint {targetIdentity(){return this.env.VAULT_ID}}
    export class LedgerTarget extends WorkerEntrypoint {observeMigrationGenesis(){return JSON.parse(this.env.LEDGER_OBS)}}
    export class VaultTarget extends WorkerEntrypoint {observeMigrationGenesis(){return JSON.parse(this.env.VAULT_OBS)}}
    export class History extends WorkerEntrypoint {current(){return JSON.parse(this.env.HEAD)}}
    export default {fetch(){return new Response(null,{status:404})}};`;
  const client=`export default {async fetch(req,env){const x=await req.json();try{return Response.json({value:await env.OBS[x.method](x.input)});}catch(e){return Response.json({error:String(e)},{status:409});}}};`;
  const bindings={MIGRATION_PROOF:'Proof',LEDGER_IDENTITY:'LedgerIdentity',VAULT_IDENTITY:'VaultIdentity',LEDGER_TARGET:'LedgerTarget',VAULT_TARGET:'VaultTarget',LEDGER_HISTORY:'History',VAULT_HISTORY:'History'};
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {name:'fixtures',modules:true,script:fixtures,compatibilityDate:'2026-11-30',bindings:{CAP:lease.capability,LEDGER_ID:names.targetLedgerNamespace,VAULT_ID:names.targetVaultNamespace,LEDGER_OBS:JSON.stringify(observations[0]),VAULT_OBS:JSON.stringify(observations[1]),HEAD:JSON.stringify(head)}},
    {name:'observer',modules,compatibilityDate:'2026-11-30',bindings:{LEDGER_PUBLIC_KEY:keys[0],VAULT_PUBLIC_KEY:keys[1]},serviceBindings:Object.fromEntries(Object.entries(bindings).map(([name,entrypoint])=>[name,{name:'fixtures',entrypoint}]))},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{OBS:{name:'observer',entrypoint:'V2CrossTargetObservation'}}},
  ]}));
  try {
    const call=async(method,input)=>{const res=await (await mf.getWorker('client')).fetch('http://localhost/',{method:'POST',body:JSON.stringify({method,input})});return {status:res.status,body:await res.json()};};
    const result=await call('observe',{lease,bundle,nonce}); assert.equal(result.status,200);assert.equal(result.body.value.activationAuthorized,false);assert.equal(result.body.value.topologyVerified,false);assert.equal(result.body.value.revocationVerified,false);
    assert.equal((await call('observe',{lease:{...lease,capability:'cap:v1:'+'f'.repeat(64)},bundle,nonce})).status,409);
    assert.equal((await call('observe',{lease,bundle,nonce:'different'})).status,409);
    for(const method of ['release','activate','gate','ctx','env']) assert.equal((await call(method,{lease,bundle,nonce})).status,409,method);
  } finally {await mf.dispose();}
});
