import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile,readdir} from 'node:fs/promises';

test('v19 control is a private default-disabled entrypoint without configured callers',async()=>{
 const config=await readFile(new URL('../services/v2-control/cloudflare.config.ts',import.meta.url),'utf8');
 const source=await readFile(new URL('../services/v2-control/src/index.ts',import.meta.url),'utf8');
 assert.match(config,/workersDev:\s*false/);
 assert.match(config,/V2DrainedClaimsSeal:\s*exports\.worker\(\)/);
 assert.match(config,/DRAINED_CLAIMS_SEAL_UPGRADE_ENABLED:\s*bindings\.text\('false'\)/);
 for(const key of ['DRAINED_BRIDGE_OBJECT_ID','DRAINED_VAULT_ID','DRAINED_STAGE_KEY_ID','DRAINED_BRIDGE_RECEIPT_KEY_ID'])assert.match(config,new RegExp(key+":\\s*bindings\\.text\\(''\\)"));
 assert.match(source,/export class V2DrainedClaimsSeal extends WorkerEntrypoint/);
 const services=new URL('../services/',import.meta.url);
 for(const name of await readdir(services)) {
  if(name==='v2-control')continue;
  let file;try{file=await readFile(new URL(`${name}/cloudflare.config.ts`,services),'utf8');}catch(error){if(error.code==='ENOENT'||error.code==='ENOTDIR')continue;throw error;}
  assert.doesNotMatch(file,/exportName:\s*['"]V2DrainedClaimsSeal['"]/);
 }
});
