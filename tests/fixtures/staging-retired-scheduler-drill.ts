// Synthetic data only. Never bind this fixture to the real migration journal.
import { WorkerEntrypoint } from 'cloudflare:workers';
import { RetiredSchedulerImport, RotationSchedulerV2 } from '../../services/rotation-v2/src/index';

const sourceNamespace='sha256:'+'a'.repeat(64), targetNamespace='sha256:'+'b'.repeat(64);
const tag='hmac-sha256:v2:'+'c'.repeat(64), retirementId='33333333-3333-4333-8333-333333333333';
const exportId='44444444-4444-4444-8444-444444444444';
const lease={id:'synthetic-lease',epoch:1,capability:'cap:v1:'+'d'.repeat(64),contextDigest:tag,evidenceDigest:tag};
const flags={provisional:true as const,quiescenceVerified:false as const,currentSourceVerified:false as const,topologyVerified:false as const,archiveInventoryComplete:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};
const start={cursor:'cursor-0',end:1,sourceNamespace,retirementId,bookmark:'synthetic-bookmark',epoch:1,quarantineCommitment:tag,manifestTag:tag,unresolvedAdmissions:[{id:'synthetic-admission',epoch:1,kind:'gateway'}],...flags};
const job={id:'synthetic-job',path:'synthetic/test',state:'complete',job:JSON.stringify({jobId:'synthetic-job',path:'synthetic/test',state:'complete',accountId:'synthetic-account',serviceTokenId:'synthetic-token'})};
const snapshot=JSON.stringify({schedules:[],pendingSchedules:[],jobs:[job],adoption:[]});
interface DrillEnv { FIXTURE:DurableObjectNamespace<SyntheticScheduler>; JOURNAL:R2Bucket }

export class SyntheticScheduler extends RotationSchedulerV2 {
  private fixture(inject:boolean):RetiredSchedulerImport {
    const env=this.env as unknown as DrillEnv;let failRead=false;
    const journal={
      get:async (key:string)=>{if(failRead){failRead=false;throw Error('synthetic readback failure');}return env.JOURNAL.get(key);},
      put:async (key:string,value:string,options:R2PutOptions)=>{const result=await env.JOURNAL.put(key,value,options);if(inject && key.endsWith('/00000001.json')){failRead=true;throw Error('synthetic lost acknowledgement');}return result;},
    } as R2Bucket;
    const source={readStart:async()=>structuredClone(start),readNext:async()=>({cursor:'cursor-1',record:{revision:1,snapshot,archive:JSON.stringify({revision:1,snapshot})},...flags})};
    const gate={assertImported:async(input:{lease:typeof lease})=>{if(JSON.stringify(input.lease)!==JSON.stringify(lease))throw Error('synthetic lease differs');return {matched:true as const,quiescenceVerified:false as const,activationAuthorized:false as const};}};
    return new RetiredSchedulerImport(this.ctx.storage,journal,source,gate,btoa('S'.repeat(32)),this.ctx.id.toString(),'true',sourceNamespace,targetNamespace);
  }
  async run(mode:string) {
    const importer=this.fixture(mode==='lost');
    try {
      if(mode==='begin')return {ok:true,result:await importer.begin({exportId,lease})};
      if(mode==='lost' || mode==='retry')return {ok:true,result:await importer.next({lease})};
      if(mode==='commit')return {ok:true,result:await importer.commit({lease})};
      if(mode==='inspect')return {ok:true,result:await importer.inspect({lease})};
      throw Error('invalid synthetic action');
    } catch {return {ok:false,activationAuthorized:false as const};}
  }
  async raw() {
    const row=this.ctx.storage.sql.exec<{state:string;pending:string|null}>('SELECT state,pending FROM v2_retired_import WHERE id=1').toArray()[0];
    const state=row ? JSON.parse(row.state) as {revision:number;snapshot:string|null} : null;
    const key=`retired-scheduler-import/${this.ctx.id.toString()}/00000001.json`;
    return {revision:state?.revision??null,pending:row ? row.pending!==null : null,snapshotPresent:state?.snapshot!==null && state!==null,retainedNext:!!await (this.env as unknown as DrillEnv).JOURNAL.get(key),activationAuthorized:false as const};
  }
  async probeLock() {
    const bucket=(this.env as unknown as DrillEnv).JOURNAL,key=`retired-scheduler-import/${this.ctx.id.toString()}/00000001.json`;
    const before=await bucket.get(key);if(!before)throw Error('synthetic journal missing');const body=await before.text();
    let threw=false,accepted=false;
    try {accepted=!!await bucket.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});} catch {threw=true;}
    const after=await bucket.get(key);
    return {threw,accepted,unchanged:!!after && await after.text()===body};
  }
  bookmark(){return this.ctx.storage.getCurrentBookmark();}
  arm(bookmark:string){return this.ctx.storage.onNextSessionRestoreBookmark(bookmark);}
  abortFixture(){this.ctx.abort();}
}
export class Drill extends WorkerEntrypoint<DrillEnv> {
  id(name:string){return this.env.FIXTURE.idFromName(name).toString();}
  run(name:string,mode:string){return this.env.FIXTURE.getByName(name).run(mode);}
  raw(name:string){return this.env.FIXTURE.getByName(name).raw();}
  probeLock(name:string){return this.env.FIXTURE.getByName(name).probeLock();}
  bookmark(name:string){return this.env.FIXTURE.getByName(name).bookmark();}
  arm(name:string,bookmark:string){return this.env.FIXTURE.getByName(name).arm(bookmark);}
  abort(name:string){return this.env.FIXTURE.getByName(name).abortFixture();}
}
export default {fetch(){return new Response(null,{status:404})}};
