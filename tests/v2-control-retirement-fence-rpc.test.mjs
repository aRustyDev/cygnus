import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('private Operations fence competes with a create-only writer in workerd R2',async()=>{
  const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}},load=async p=>ts.transpileModule(await readFile(new URL(p,import.meta.url),'utf8'),opts).outputText;
  const main=(await load('../services/v2-control-retirement-fence/src/index.ts')).replace("'./fence'","'./fence.js'"),core=await load('../services/v2-control-retirement-fence/src/fence.ts');
  const secret=Buffer.alloc(32,11).toString('base64'),tag='hmac-sha256:v2:'+'b'.repeat(64),ns='sha256:'+'a'.repeat(64);
  const lease={kind:'migration',id:'lease',epoch:1,revision:1,digest:tag,anchorId:'anchor',contextDigest:tag,migrationVerifier:tag};
  const fields=['cygnus.v2-operations.control-event.v2','control-one',ns,1,tag,'migration',{},[1,true,0,0,lease,tag]],key=await crypto.subtle.importKey('raw',Buffer.from(secret,'base64'),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const head='hmac-sha256:v2:'+Buffer.from(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(fields)))).toString('hex'),body=JSON.stringify([...fields,head]);
  const client=`export default{async fetch(req,env){const x=await req.json();try{return Response.json({value:await env.FENCE[x.method]()})}catch(e){return Response.json({error:String(e)},{status:409})}}}`;
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {name:'fence',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:main},{type:'ESModule',path:'fence.js',contents:core}],r2Buckets:{CONTROL_JOURNAL:'journal'},bindings:{ENABLED:'true',CONTROL_ID:'control-one',TARGET_NAMESPACE:ns,PREDECESSOR_SEQ:'1',PREDECESSOR_HEAD:head,FENCE_ID:'retire-one',CONTROL_KEY:secret,FENCE_KEY:Buffer.alloc(32,13).toString('base64')}},
    {name:'client',compatibilityDate:'2026-11-30',modules:true,script:client,serviceBindings:{FENCE:{name:'fence',entrypoint:'OperationsRetirementFence'}}}
  ]}));
  const call=async method=>{const res=await(await mf.getWorker('client')).fetch('http://test',{method:'POST',body:JSON.stringify({method})});return {status:res.status,body:await res.json()};};
  try{const bucket=await mf.getR2Bucket('CONTROL_JOURNAL','fence'),path='v2-control/control-one/',slot=path+'0000000000000002.json';await bucket.put(path+'0000000000000001.json',body);
    const [decision,old]=await Promise.all([call('fence'),bucket.put(slot,'old-event',{onlyIf:new Headers({'If-None-Match':'*'})})]);
    const stored=await(await bucket.get(slot)).text();
    if(decision.status===200){assert.equal(old,null);assert.ok(stored.includes('retirement-fence'));assert.equal(decision.body.value.activationAuthorized,false);assert.equal((await call('observe')).status,200);}
    else {assert.ok(old);assert.equal(stored,'old-event');assert.equal((await call('observe')).status,409);}
    // Local test fixture reset only; production must retain the slot forever.
    await bucket.delete(slot);assert.equal((await call('fence')).status,200);
    assert.equal(await bucket.put(slot,'old-event',{onlyIf:new Headers({'If-None-Match':'*'})}),null);
    assert.equal((await call('observe')).status,200);
    await bucket.delete(slot);assert.ok(await bucket.put(slot,'old-event',{onlyIf:new Headers({'If-None-Match':'*'})}));
    assert.equal((await call('fence')).status,409);
  }finally{await mf.dispose();}
});
