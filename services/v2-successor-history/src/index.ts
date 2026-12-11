import {WorkerEntrypoint} from 'cloudflare:workers';
import {verifyRestoreHistory,type Local} from '../../shared/scheduler-restore-validation';
import type {ExpectedMigrationEvidence} from '../../shared/scheduler-history-receipt';
type Admission={id:string;kind:'issuer-v2-dispatch';epoch:number;capability:string};
type Batch={objects:Array<{key:string;size:number;body:string}>;inventory:{objects:Array<{key:string}>;truncated:boolean}};
type Archive={batch(input:{keys:string[]}):Promise<Batch>};
interface Env {
 SUCCESSOR_HISTORY_ENABLED:string;ISSUER_PROOF:{assertEpoch(a:Admission):Promise<void>};MIGRATION_ARCHIVE:Archive;HISTORY_ARCHIVE:Archive;
 DELTA_AUTHORITY:{current():Promise<{revision:number;digest:string;anchorId:string;restoreAuthorized:false}>};
 MIGRATION_SOURCE:string;MIGRATION_TARGET:string;MIGRATION_ID:string;MIGRATION_EPOCH:string;MIGRATION_KEY_ID:string;MIGRATION_ANCHOR_ID:string;MIGRATION_ANCHOR_KEY_ID:string;MIGRATION_ANCHOR_PUBLIC_KEY:string;MIGRATION_RECEIPT_KEY_ID:string;MIGRATION_RECEIPT_PUBLIC_KEY:string;MIGRATION_HISTORY_KEY:string;
}
function fail():never{throw Error('conflict: successor history unavailable');}
function memory(batch:Batch,keys:string[],root:string){
 if(!batch || !Array.isArray(batch.objects) || batch.objects.length!==keys.length || !batch.inventory || batch.inventory.truncated!==false || !Array.isArray(batch.inventory.objects) || batch.inventory.objects.length!==keys.length || new Set(batch.inventory.objects.map(x=>x.key)).size!==keys.length || batch.inventory.objects.some(x=>!keys.includes(x.key)))fail();
 const map=new Map<string,{size:number;body:string}>();let total=0;for(let i=0;i<keys.length;i++){const o=batch.objects[i];if(!o || o.key!==keys[i] || !Number.isSafeInteger(o.size) || o.size<1 || (total+=o.size)>4*1024*1024 || typeof o.body!=='string' || new TextEncoder().encode(o.body).length!==o.size)fail();map.set(o.key,{size:o.size,body:o.body});}
 return {async get(key:string){const o=map.get(key);return o?{size:o.size,async text(){return o.body;}}:null;},async list(input:{prefix:string;limit:number}){if(input.prefix!==root || input.limit!==keys.length+1)fail();return batch.inventory;}} as unknown as R2Bucket;
}
/** Private, bounded replay of the exact supplied Scheduler snapshot. */
export class SuccessorHistoryProof extends WorkerEntrypoint<Env>{
 fetch():Response{return new Response(null,{status:404});}
 async verify(source:{admission:Admission;local:Local}):Promise<{revision:number;digest:string;anchorId:string;historyVerified:true;successorAuthorized:false}>{
  if(this.env.SUCCESSOR_HISTORY_ENABLED!=='true')fail();let input:typeof source;try{input=structuredClone(source);if(new TextEncoder().encode(JSON.stringify(input)).length>2*1024*1024)fail();}catch{return fail();}
  const a=input?.admission;if(!a || a.kind!=='issuer-v2-dispatch' || typeof a.id!=='string' || !/^issuer:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(a.id) || !Number.isSafeInteger(a.epoch) || a.epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(a.capability))fail();
  if(!/^[1-9][0-9]{0,15}$/.test(this.env.MIGRATION_EPOCH)||!Number.isSafeInteger(Number(this.env.MIGRATION_EPOCH)) || !/^sha256:[0-9a-f]{64}$/.test(this.env.MIGRATION_TARGET) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(this.env.MIGRATION_ID))fail();
  let bootstrap:{evidence?:{end?:number}};try{bootstrap=JSON.parse(input.local.bootstrap);}catch{return fail();}
  const end=bootstrap?.evidence?.end,revision=input.local?.head?.revision;if(!Number.isSafeInteger(end)||!Number.isSafeInteger(revision)||!end||end<1||end>16 || revision<end || revision-end>32 || revision+5>40)fail();
  const migrationRoot=`scheduler-history-v2/${this.env.MIGRATION_TARGET}/${this.env.MIGRATION_ID}/`,historyRoot=`v2-history-authority/${this.env.MIGRATION_TARGET}/${this.env.MIGRATION_ID}/`;
  const migrationKeys=Array.from({length:end},(_,i)=>`${migrationRoot}${i+1}.json`),historyKeys=Array.from({length:revision-end+1},(_,i)=>`${historyRoot}${String(i).padStart(16,'0')}.json`);
  await this.env.ISSUER_PROOF.assertEpoch(a);
  const migration=await this.env.MIGRATION_ARCHIVE.batch({keys:migrationKeys}),history=await this.env.HISTORY_ARCHIVE.batch({keys:historyKeys});
  const expected:ExpectedMigrationEvidence={sourceNamespace:this.env.MIGRATION_SOURCE,targetNamespace:this.env.MIGRATION_TARGET,migrationId:this.env.MIGRATION_ID,epoch:Number(this.env.MIGRATION_EPOCH),keyId:this.env.MIGRATION_KEY_ID,anchorId:this.env.MIGRATION_ANCHOR_ID,anchorKeyId:this.env.MIGRATION_ANCHOR_KEY_ID,anchorPublicKey:this.env.MIGRATION_ANCHOR_PUBLIC_KEY,receiptKeyId:this.env.MIGRATION_RECEIPT_KEY_ID,receiptPublicKey:this.env.MIGRATION_RECEIPT_PUBLIC_KEY,historyKey:this.env.MIGRATION_HISTORY_KEY};
  const verified=await verifyRestoreHistory(input.local,expected,{MIGRATION_HISTORY_KEY:this.env.MIGRATION_HISTORY_KEY,MIGRATION_ARCHIVE:memory(migration,migrationKeys,migrationRoot),RESTORE_HISTORY_ARCHIVE:memory(history,historyKeys,historyRoot),DELTA_AUTHORITY:this.env.DELTA_AUTHORITY,checkFence:()=>this.env.ISSUER_PROOF.assertEpoch(a)});
  const migrationAfter=await this.env.MIGRATION_ARCHIVE.batch({keys:migrationKeys}),historyAfter=await this.env.HISTORY_ARCHIVE.batch({keys:historyKeys});
  if(JSON.stringify(migrationAfter)!==JSON.stringify(migration)||JSON.stringify(historyAfter)!==JSON.stringify(history))fail();
  await this.env.ISSUER_PROOF.assertEpoch(a);
  return {revision:verified.revision,digest:verified.digest,anchorId:verified.anchorId,historyVerified:true,successorAuthorized:false};
 }
}
export default {fetch():Response{return new Response(null,{status:404});}};
