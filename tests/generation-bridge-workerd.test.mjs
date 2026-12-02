import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {build} from 'vite';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

test('isolated generation entrypoint only exports the protected DO and denies raw legacy paths',async()=>{
 const result=await build({configFile:false,logLevel:'silent',build:{write:false,minify:false,lib:{entry:fileURLToPath(new URL('../services/adapter/src/generation-entrypoint.ts',import.meta.url)),formats:['es']},rollupOptions:{external:['cloudflare:workers']}}});
 const entry=(Array.isArray(result)?result[0]:result).output.find(x=>x.type==='chunk'&&x.isEntry);assert.ok(entry);assert.deepEqual([...entry.exports].sort(),['GenerationPasswordBridge','default']);
 const client=`export default {async fetch(request,env){const {method,path}=await request.json();try{const r=await env.RAW.getByName('vault').fetch('http://container'+path,{method,body:method==='POST'?'{}':undefined});return Response.json({status:r.status,cache:r.headers.get('cache-control')});}catch(e){return Response.json({error:String(e)});}}}`;
 const spec={workers:[{name:'generation',modules:true,script:entry.code,compatibilityDate:'2026-11-30',bindings:{GENERATION_STAGE_ENABLED:'false'},durableObjects:{BRIDGE:{className:'GenerationPasswordBridge',useSQLite:true}}},{name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',durableObjects:{RAW:{className:'GenerationPasswordBridge',scriptName:'generation'}}}]};
 const mf=new Miniflare(convertV4MiniflareOptions(spec));
 try {const clientWorker=await mf.getWorker('client');const call=async(method,path)=>await(await clientWorker.fetch('http://local/',{method:'POST',body:JSON.stringify({method,path})})).json();for(const path of ['/stage','/stage-bound','/read-staged-bound','/read','/read-staged','/find','/stage-generation','/stage-generation-completed','/stage-generation?x=1','/unknown'])assert.deepEqual(await call('POST',path),{status:503,cache:'no-store'});assert.match((await call('GET','/health')).error,/container is unavailable/i);} finally {await mf.dispose();}
});
