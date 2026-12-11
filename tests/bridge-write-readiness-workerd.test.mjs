import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

test('workerd requires the new bridge RPC before issuer write readiness',async()=>{
  const opts={compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}};
  const current=ts.transpileModule(await readFile(new URL('../services/adapter/src/index.ts',import.meta.url),'utf8'),opts).outputText;
  const legacy=ts.transpileModule(await readFile(new URL('./fixtures/adapter-before-write-readiness.ts',import.meta.url),'utf8'),opts).outputText;
  const client=`export default {async fetch(req,env){const {binding,raw}=await req.json();try{if(raw)await env[binding].getByName('vault').writeReadiness();else await env[binding].ensureReady();return Response.json({ok:true});}catch(e){return Response.json({error:String(e)});}}};`;
  const spec={workers:[
    {name:'newbridge',modules:true,script:current,compatibilityDate:'2026-11-30',bindings:{OP_BRIDGE_READ_ONLY:'true'},durableObjects:{BRIDGE:{className:'PasswordBridge',useSQLite:true}}},
    {name:'oldbridge',modules:true,script:legacy,compatibilityDate:'2026-11-30',bindings:{OP_BRIDGE_READ_ONLY:'true'},durableObjects:{BRIDGE:{className:'PasswordBridge',useSQLite:true}}},
    {name:'generationbridge',modules:true,script:current,compatibilityDate:'2026-11-30',durableObjects:{BRIDGE:{className:'GenerationPasswordBridge',useSQLite:true}}},
    {name:'oldadapter',modules:true,script:current,compatibilityDate:'2026-11-30',durableObjects:{BRIDGE:{className:'PasswordBridge',scriptName:'oldbridge'}}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{NEW_RAW:{className:'PasswordBridge',scriptName:'newbridge'},OLD_RAW:{className:'PasswordBridge',scriptName:'oldbridge'},GEN_RAW:{className:'GenerationPasswordBridge',scriptName:'generationbridge'}},serviceBindings:{NEW:{name:'newbridge'},OLD:{name:'oldadapter'},READ:{name:'newbridge',entrypoint:'PasswordReadAdapter'}}},
  ]};
  const mf=new Miniflare(convertV4MiniflareOptions(spec));
  try{
    const clientWorker=await mf.getWorker('client');
    const call=async(binding,raw=false)=>await(await clientWorker.fetch('http://local/',{method:'POST',body:JSON.stringify({binding,raw})})).json();
    assert.match((await call('NEW_RAW',true)).error,/bridge writes unavailable/);
    assert.ok((await call('OLD_RAW',true)).error);
    assert.match((await call('GEN_RAW',true)).error,/legacy stage unavailable/);
    assert.match((await call('NEW')).error,/readiness unavailable/);
    assert.match((await call('OLD')).error,/readiness unavailable/);
    // There is no container in this fixture: read-only health reaches the
    // container boundary instead of being rejected as a write.
    assert.match((await call('READ')).error,/readiness unavailable/);
  }finally{await mf.dispose();}
});
