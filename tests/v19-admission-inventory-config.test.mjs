import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

test('v19 inventory uses its own default-off private closure reader',async()=>{
 const control=await readFile(new URL('../services/v2-control/cloudflare.config.ts',import.meta.url),'utf8');
 const closure=await readFile(new URL('../services/v2-generation-verified-target/cloudflare.config.ts',import.meta.url),'utf8');
 assert.match(control,/DRAINED_SOURCE_ADMISSION_INVENTORY_ENABLED:bindings\.text\('false'\)/);
 assert.match(control,/DRAINED_SOURCE_ADMISSION_CLOSURE:bindings\.worker\(\{worker:'cygnus-v2-generation-drained-closure-unconfigured',exportName:'GenerationDrainedSourceClosureReader'\}\)/);
 assert.match(control,/V2DrainedSourceAdmissionInventory: exports\.worker\(\)/);
 assert.match(closure,/GenerationDrainedSourceClosureReader:exports\.worker\(\)/);
 assert.match(closure,/REQUIRE_DRAINED_CLAIMS_SEAL:bindings\.text\('false'\)/);
 assert.match(control,/workersDev:\s*false,\s*previewUrls:\s*false/);
 assert.match(closure,/workersDev:false,previewUrls:false/);
});
