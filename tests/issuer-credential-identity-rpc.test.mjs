import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';
import ts from 'typescript';

test('only the private identity entrypoint can verify its bound credential over Workers RPC',async()=>{
  const compile=s=>ts.transpileModule(s,{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
  const source=await readFile(new URL('../services/issuer/src/index.ts',import.meta.url),'utf8');
  const code=compile(source.replace("'../../shared/integrity'","'./integrity.js'").replace('const response=await fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/tokens/verify`,{','const response=await this.env.TEST_PROVIDER.fetch(`https://api.cloudflare.com/client/v4/accounts/${account}/tokens/verify`,{'));
  const integrity=compile(await readFile(new URL('../services/shared/integrity.ts',import.meta.url),'utf8'));
  const provider=`export default {fetch(req){if(req.url!=='https://api.cloudflare.com/client/v4/accounts/${'a'.repeat(32)}/tokens/verify'||req.method!=='GET'||req.headers.get('Authorization')!=='Bearer synthetic-bound-token')return new Response(null,{status:403});return Response.json({success:true,result:{id:'${'b'.repeat(32)}',status:'active',extra:'synthetic-bound-token'}})}}`;
  const client=`export default {async fetch(req,env){try{const {binding,method}=await req.json();return Response.json({value:await env[binding][method]()});}catch{return new Response(null,{status:409})}}}`;
  const mf=new Miniflare(convertV4MiniflareOptions({workers:[
    {name:'provider',modules:true,script:provider,compatibilityDate:'2026-11-30'},
    {name:'issuer',compatibilityDate:'2026-11-30',modules:[{type:'ESModule',path:'index.js',contents:code},{type:'ESModule',path:'integrity.js',contents:integrity}],bindings:{CLOUDFLARE_API_TOKEN:'synthetic-bound-token',ISSUER_CREDENTIAL_IDENTITY_ENABLED:'true',ISSUER_CREDENTIAL_IDENTITY_ACCOUNT:'a'.repeat(32)},serviceBindings:{TEST_PROVIDER:'provider'}},
    {name:'client',modules:true,script:client,compatibilityDate:'2026-11-30',serviceBindings:{IDENTITY:{name:'issuer',entrypoint:'IssuerCredentialIdentity'},ISSUER:'issuer'}},
  ]}));
  try {
    const call=async(binding,method)=>{const response=await (await mf.getWorker('client')).fetch('http://local/',{method:'POST',body:JSON.stringify({binding,method})});return {status:response.status,text:await response.text()};};
    const response=await call('IDENTITY','credentialIdentity');assert.equal(response.status,200);assert.deepEqual(JSON.parse(response.text),{value:{id:'b'.repeat(32),status:'active'}});assert.equal(response.text.includes('synthetic-bound-token'),false);
    for(const [binding,method] of [['ISSUER','credentialIdentity'],['IDENTITY','issue'],['IDENTITY','inspectToken'],['IDENTITY','verify'],['IDENTITY','env'],['IDENTITY','ctx']]) assert.equal((await call(binding,method)).status,409,`${binding}.${method}`);
  } finally {await mf.dispose();}
});
