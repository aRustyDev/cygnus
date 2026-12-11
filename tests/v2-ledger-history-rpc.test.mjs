import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import { stubMigrationImports } from './migration-test-imports.mjs';

const transpile = source => ts.transpileModule(stubMigrationImports(source), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const load = async path => transpile(await readFile(new URL(path, import.meta.url), 'utf8'));
const productionIndex = await readFile(new URL('../services/ledger-v2/src/index.ts', import.meta.url), 'utf8');
const index = transpile(productionIndex).replace("from './ledger'", "from './ledger.js'").replace("from './history-authority'", "from './history-authority.js'").replace("from '../../shared/v2-migration-rpc'", "from './rpc.js'")+"\nexport default {fetch(){return new Response(null,{status:404})}};";
const modules = [
  { type: 'ESModule', path: 'index.js', contents: index },
  { type: 'ESModule', path: 'ledger.js', contents: await load('../services/ledger-v2/src/ledger.ts') },
  { type: 'ESModule', path: 'history-authority.js', contents: await load('../services/ledger-v2/src/history-authority.ts') },
  { type: 'ESModule', path: 'rpc.js', contents: await load('../services/shared/v2-migration-rpc.ts') },
];
const keyPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const privateKey = Buffer.from(await crypto.subtle.exportKey('pkcs8', keyPair.privateKey)).toString('base64');
const publicKey = Buffer.from(await crypto.subtle.exportKey('spki', keyPair.publicKey)).toString('base64');
const namespace = `sha256:${'a'.repeat(64)}`;
const fixture = `
import { DurableObject } from 'cloudflare:workers';
import { V2Ledger } from './ledger.js';
const admission={id:'vault',kind:'vault-v2-mutation',epoch:1,capability:'cap:v1:'+'a'.repeat(64)};
export class Fixture extends DurableObject {
  constructor(ctx,env) { super(ctx,env);
    const call=async(method,input)=>{const role='history',data=JSON.stringify(['cygnus.v2-ledger-rpc.v1',role,method,input]),key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(env.HISTORY_RPC_KEY),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);const mac=Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(data))),b=>b.toString(16).padStart(2,'0')).join('');return env.HISTORY.invoke({role,method,input,mac});};
    this.history={current:()=>call('current',null),assertBootstrapReady:x=>call('assertBootstrapReady',x),bootstrap:x=>call('bootstrap',x),bootstrapReconcile:x=>call('bootstrapReconcile',x),record:x=>call('record',x),recordReconcile:x=>call('recordReconcile',x)};
    this.ledger=new V2Ledger(ctx.storage,env.GATE,this.history,env.ARCHIVE,env.NAMESPACE,env.STATE_KEY,env.PRIVATE_KEY);
  }
  async run() {
    await this.ledger.bootstrapEmpty(admission);
    const head=await this.history.current();
    const denied=[];
    for (const method of ['getByName','idFromName','state','storage']) {
      try { await this.env.HISTORY[method]('default'); denied.push(false); } catch { denied.push(true); }
    }
    return { head, denied };
  }
}
export default { async fetch(req,env) { try { return Response.json({ok:true,result:await env.FIXTURE.getByName('default').run()}); } catch(e) { return Response.json({ok:false,error:String(e)}); } } };
`;
const gate = `import {WorkerEntrypoint} from 'cloudflare:workers'; export class Gate extends WorkerEntrypoint { async assertEpoch(){} async assertReconcile(){} } export default {fetch(){return new Response(null,{status:404})}};`;

test('ledger uses the history writer RPC and cannot obtain its Durable Object stub', async () => {
  const stateClass = productionIndex.slice(productionIndex.indexOf('export class LedgerStateV2'), productionIndex.indexOf('export class LedgerIdentityV2'));
  assert.match(stateClass, /new V2Ledger\(ctx\.storage,gate\(env\.VAULT_PROOF,env\.ISSUER_PROOF\),historyClient\(env\),env\.ARCHIVE/);
  assert.doesNotMatch(stateClass, /LEDGER_HISTORY\.getByName/);
  const mf = new Miniflare(convertV4MiniflareOptions({ workers: [
    { name: 'gate', compatibilityDate: '2026-11-30', modules: true, script: gate },
    { name: 'history', compatibilityDate: '2026-11-30', modules, durableObjects: { LEDGER_HISTORY: { className: 'LedgerHistoryV2', useSQLite: true } }, r2Buckets: { HISTORY_ARCHIVE: 'history-archive' }, bindings: { NAMESPACE: namespace, HISTORY_KEY: Buffer.alloc(32, 2).toString('base64'), PROOF_PUBLIC_KEY: publicKey, HISTORY_RPC_KEY:Buffer.alloc(32,3).toString('base64') }, serviceBindings: { VAULT_PROOF: { name: 'gate', entrypoint: 'Gate' }, ISSUER_PROOF:{name:'gate',entrypoint:'Gate'} } },
    { name: 'ledger-fixture', compatibilityDate: '2026-11-30', modules: [{ type: 'ESModule', path: 'fixture.js', contents: fixture }, { type: 'ESModule', path: 'ledger.js', contents: await load('../services/ledger-v2/src/ledger.ts') }], durableObjects: { FIXTURE: { className: 'Fixture', useSQLite: true } }, r2Buckets: { ARCHIVE: 'ledger-archive' }, bindings: { NAMESPACE: namespace, STATE_KEY: Buffer.alloc(32, 1).toString('base64'), PRIVATE_KEY: privateKey, HISTORY_RPC_KEY:Buffer.alloc(32,3).toString('base64') }, serviceBindings: { GATE: { name: 'gate', entrypoint: 'Gate' }, HISTORY: { name: 'history', entrypoint: 'LedgerHistoryWriterV2' } } },
  ] }));
  try {
    const response = await (await mf.getWorker('ledger-fixture')).fetch('http://local/');
    const result = await response.json();
    assert.equal(result.ok, true, result.error);
    assert.equal(result.result.head.revision, 0);
    assert.match(result.result.head.digest, /^hmac-sha256:v2:[0-9a-f]{64}$/);
    assert.deepEqual(result.result.denied, [true, true, true, true]);
  } finally { await mf.dispose(); }
});
