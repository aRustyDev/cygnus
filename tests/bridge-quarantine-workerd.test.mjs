import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

test('raw workerd bridge binding rejects writes in quarantine before reaching a container',async()=>{
  const source=await readFile(new URL('../services/adapter/src/index.ts',import.meta.url),'utf8');
  const script=ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
  // This client owns the raw DO binding; no adapter entrypoint mediates it.
  const client=`export default {async fetch(request,env){const {method,path}=await request.json();try{const r=await env.RAW.getByName('vault').fetch('http://container'+path,{method,body:method==='POST'?'{}':undefined});return Response.json({status:r.status,cache:r.headers.get('cache-control')});}catch(e){return Response.json({error:String(e)});}}}`;
  const spec={workers:[{name:'bridge',modules:true,script,compatibilityDate:'2026-11-30',bindings:{OP_BRIDGE_READ_ONLY:'false'},durableObjects:{BRIDGE:{className:'PasswordBridge',useSQLite:true}}},{name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{RAW:{className:'PasswordBridge',scriptName:'bridge'}}}]};
  const mf=new Miniflare(convertV4MiniflareOptions(spec));
  try{
    let worker=await mf.getWorker('client');
    const call=async(method,path)=>await(await worker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,path})})).json();
    for(const path of ['/stage','/stage-bound','/unknown','/stage?x=1']) assert.deepEqual(await call('POST',path),{status:503,cache:'no-store'});
    // A nonempty value, even the literal "false", activates quarantine.
    // Workerd has no attached container here: allowed reads reach the bridge's
    // normal container boundary and fail there, rather than being forwarded.
    for(const [method,path] of [['GET','/health'],['POST','/find'],['POST','/find-after-local-stage'],['POST','/read'],['POST','/read-staged']]) assert.match((await call(method,path)).error,/container is unavailable/i);
    spec.workers[0].bindings.OP_BRIDGE_READ_ONLY='';
    await mf.setOptions(convertV4MiniflareOptions(spec));
    worker=await mf.getWorker('client');
    assert.match((await call('POST','/stage')).error,/container is unavailable/i);
  }finally{await mf.dispose();}
});
