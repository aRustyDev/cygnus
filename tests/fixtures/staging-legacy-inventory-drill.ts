// Synthetic staging drill only. Never bind this Worker to a real control namespace or publicly expose its RPC.
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { LegacyOperationsInventory } from '../../services/shared/v2-operations-control';
const sourceNamespace='sha256:'+'a'.repeat(64),targetNamespace='sha256:'+'b'.repeat(64),commitment='hmac-sha256:v2:'+'c'.repeat(64),retirementId='33333333-3333-4333-8333-333333333333';
const lease={id:'fixture-lease',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:commitment,evidenceDigest:commitment};
const rows=Array.from({length:13},(_,i)=>({id:'synthetic-'+String(i).padStart(2,'0'),epoch:1,kind:'gateway'}));
const capture={retained:true,provisional:true,sourceNamespace,retirementId,commitment,unresolvedAdmissions:rows,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false} as const;
const observation={bookmark:'synthetic-bookmark',epoch:2,maintenance:true,outstanding:13,snapshot:'["synthetic inventory"]',retirementArchive:'synthetic archive'} as const;
interface Env { TEST: DurableObjectNamespace<Fixture>; PROBE: DurableObjectNamespace<ExportProbe>; JOURNAL:R2Bucket; CONTROL_ID:string }
export class Fixture extends DurableObject<Env> {
 private importer(inject:boolean) {
  let failRead=false;
  const journal={get:async (key:string)=>{if(failRead){failRead=false;throw Error('injected readback loss');}return this.env.JOURNAL.get(key);},put:async (key:string,value:string,options:R2PutOptions)=>{const r=await this.env.JOURNAL.put(key,value,options);if(inject){failRead=true;throw Error('injected acknowledgement loss');}return r;}};
  const inventory={read:async()=>({capture:structuredClone(capture),observation:structuredClone(observation)})};
  const source={sourceIdentity:async()=>sourceNamespace,observe:async()=>structuredClone(observation)};
  const gate={assertQuarantineImported:async(input:{lease:typeof lease})=>{if(JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('invalid synthetic lease');return {matched:true as const,quiescenceVerified:false as const,activationAuthorized:false as const};}};
  return new LegacyOperationsInventory(this.ctx.storage,journal,inventory,source,gate,{controlId:this.env.CONTROL_ID,sourceNamespace,targetNamespace,key:btoa('X'.repeat(32))});
 }
 async bookmark(){this.importer(false);return this.ctx.storage.getCurrentBookmark();}
 async arm(bookmark:string){return this.ctx.storage.onNextSessionRestoreBookmark(bookmark);}
 abort(){this.ctx.abort();}
 async inspect(){const row=this.ctx.storage.sql.exec<{state:string}>('SELECT state FROM v2_legacy_operations_inventory WHERE id=1').toArray()[0];const retained=await this.env.JOURNAL.get(`v2-legacy-operations/${this.env.CONTROL_ID}/inventory.json`);return {phase:row?JSON.parse(row.state).phase:'missing',retained:!!retained,activationAuthorized:false};}
 async run(mode:string){const imp=this.importer(mode==='inject');try {if(mode==='verify')return {ok:true,result:await imp.verify({lease,retirementId})};if(mode==='inject'||mode==='retry')return {ok:true,result:await imp.import({lease,retirementId})};if(mode==='simulate_restore'){this.ctx.storage.sql.exec('DELETE FROM v2_legacy_operations_inventory WHERE id=1');return {ok:true};}throw Error('invalid mode');}catch{return {ok:false,activationAuthorized:false};}}
}
/** Synthetic counter detects whether an export causes an object restart. */
export class ExportProbe extends DurableObject<Env> {
 constructor(ctx:DurableObjectState,env:Env){
  super(ctx,env);
  ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS probe (id INTEGER PRIMARY KEY, starts INTEGER NOT NULL)');
  ctx.storage.sql.exec('INSERT INTO probe VALUES (1,1) ON CONFLICT(id) DO UPDATE SET starts=starts+1');
 }
 count(){return this.ctx.storage.sql.exec<{starts:number}>('SELECT starts FROM probe WHERE id=1').one().starts;}
 abort(){this.ctx.abort();}
}
export class Drill extends WorkerEntrypoint<Env>{
 run(mode:string){return this.env.TEST.getByName('pitr-fixture').run(mode)}
 inspect(){return this.env.TEST.getByName('pitr-fixture').inspect()}
 bookmark(){return this.env.TEST.getByName('pitr-fixture').bookmark()}
 arm(bookmark:string){return this.env.TEST.getByName('pitr-fixture').arm(bookmark)}
 abort(){return this.env.TEST.getByName('pitr-fixture').abort()}
 probe(){return this.env.PROBE.getByName('export-probe').count()}
 probeId(){return this.env.PROBE.idFromName('export-probe').toString()}
 probeAbort(){return this.env.PROBE.getByName('export-probe').abort()}
}
export default {fetch(){return new Response(null,{status:404})}};
