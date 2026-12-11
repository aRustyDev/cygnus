import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import ts from 'typescript';
import {migrationImports} from './migration-test-imports.mjs';
import {namespace,sourceNamespace,controlNamespace,lease,retirementId,observation} from './fixtures/retired-ledger-stage-data.mjs';
const source=await readFile(new URL('../services/retired-ledger-evidence/src/evidence.ts',import.meta.url),'utf8');
const js=ts.transpileModule(migrationImports(source),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {RetiredLedgerEvidence}=await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
function fixture(){
 const data=observation(),ops=new Map(JSON.parse(data.operationsSnapshot)[1]),ret=ops.get('retirement')[0],objects=new Map();
 const capture={retained:true,provisional:true,sourceNamespace,retirementId,commitment:data.captureCommitment,unresolvedAdmissions:data.unresolvedAdmissions,currentSourceVerified:false,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
 const observed={bookmark:'bookmark',epoch:2,maintenance:true,outstanding:13,snapshot:data.operationsSnapshot,retirementArchive:ret.evidence};
 const context={matched:true,controlId:'control',sourceNamespace,controlNamespace,retirementId,captureCommitment:capture.commitment,currentSourceVerified:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
 let allowed=true;
 const deps={context:{async context(input){if(!allowed||JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('denied');return structuredClone({...context,capture,observation:observed})}}};
 const journal={async get(key){const body=objects.get(key);return body===undefined?null:{size:Buffer.byteLength(body),text:async()=>body}},async put(key,body,options){assert.equal(options.onlyIf.get('If-None-Match'),'*');if(objects.has(key))return null;objects.set(key,body);return {}}};
 const config={controlId:'control',sourceNamespace,controlNamespace,targetNamespace:namespace,encryptionKey:Buffer.alloc(32,3).toString('base64'),commitmentKey:Buffer.alloc(32,4).toString('base64')};
 const service=new RetiredLedgerEvidence(journal,deps,config),input={lease,retirementId,targetNamespace:namespace,vaultSnapshot:data.vaultSnapshot,operationsArchive:data.operationsArchive};
 return {service,input,objects,journal,capture,observed,context,config,deny(){allowed=false}};
}
test('retired Ledger evidence is encrypted, lease-bound, idempotent and never authorizes import',async()=>{
 const f=fixture();const result=await f.service.stage(f.input);
 assert.equal(result.staged,true);for(const k of ['sourceAuthenticated','currentSourceVerified','quiescenceVerified','importAuthorized','restoreAuthorized','activationAuthorized'])assert.equal(result[k],false);
 const body=[...f.objects.values()][0];for(const text of [lease.capability,'operation','item','issuer-admission'])assert.equal(body.includes(text),false);
 assert.deepEqual(await f.service.stage(f.input),result);
 const bound={lease,retirementId},value=await f.service.read(bound,namespace);
 assert.equal(value.operationsSnapshot,f.observed.snapshot);assert.equal(value.vaultSnapshot,f.input.vaultSnapshot);
 const proof=await f.service.assertBound(bound,value,namespace);assert.equal(proof.matched,true);assert.equal(proof.captureCommitment,f.capture.commitment);assert.equal(proof.activationAuthorized,false);
 await assert.rejects(f.service.read({...bound,lease:{...lease,capability:'cap:v1:'+'e'.repeat(64)}},namespace));
 await assert.rejects(f.service.read(bound,'sha256:'+'f'.repeat(64)));
 f.deny();await assert.rejects(f.service.read(bound,namespace));
});
test('lost acknowledgement reconciles by readback; changed evidence and tampering fail closed',async()=>{
 const f=fixture(),put=f.journal.put;f.journal.put=async(...args)=>{await put(...args);throw Error('lost')};
 assert.equal((await f.service.stage(f.input)).staged,true);
 await assert.rejects(f.service.stage({...f.input,vaultSnapshot:f.input.vaultSnapshot+' '}));
 const key=[...f.objects.keys()][0],body=f.objects.get(key);f.objects.set(key,body.replace(/.$/,' '));
 await assert.rejects(f.service.read({lease,retirementId},namespace));
 f.objects.set(key,body);f.observed.retirementArchive='changed';
 await assert.rejects(f.service.read({lease,retirementId},namespace));
});
test('retired Ledger evidence rejects unbound context and invalid key separation',async()=>{
 const f=fixture();f.context.controlNamespace='sha256:'+'f'.repeat(64);await assert.rejects(f.service.stage(f.input));
 assert.equal(f.objects.size,0);
 assert.throws(()=>new RetiredLedgerEvidence(f.journal,{capture:{read:async()=>{}},context:{context:async()=>{}}},{...f.config,commitmentKey:f.config.encryptionKey}));
});
