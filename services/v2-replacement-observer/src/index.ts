import { WorkerEntrypoint } from 'cloudflare:workers';
import { verifySecret } from '../../shared/integrity';
const domain='cygnus.v2-restore.replacement-observation.v1',enc=new TextEncoder();
const uuid=(v:unknown):v is string=>typeof v==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
const hex32=(v:unknown):v is string=>typeof v==='string' && /^[0-9a-f]{32}$/.test(v);
const tag=(v:unknown):v is string=>typeof v==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(v);
const challenge=(v:unknown):v is string=>typeof v==='string' && /^[0-9a-f]{64}$/.test(v);
const integer=(v:unknown):v is number=>Number.isSafeInteger(v) && (v as number)>0;
type Consumer={role:string;subject:string};
type Manifest={id:string;epoch:number;createdAt:string;path:string;accountId:string;serviceTokenId:string;probeUrl:string;consumers:Consumer[];schedulerRevision:number;schedulerBookmark:string};
type Claim={rootId:string;claimId:string;operationId:string;target:string;generation:number;epoch:number;operationsEpoch:number;operationsRevision:number;operationsDigest:string;anchorId:string;restored:string;undo:string};
type Frozen={rootId:string;operationId:string;target:string;selected:string;before:string;restored:string;undo:string;claim:Claim;claimDigest:string;activationAuthorized:false};
type Job={jobId:string;path:string;accountId:string;serviceTokenId:string;probeUrl:string;intervalSeconds:number;graceSeconds:number;refreshSeconds:number;consumers:Consumer[];state:string};
type Adoption={version:number;jobId:string;deadline:number;consumers:Consumer[];acknowledgements:Consumer[]};
type SchedulerFacts={job:Job;adoption:Adoption|null;revision:number;digest:string};
type SchedulerHead={revision:number;digest:string;anchorId:string;restoreAuthorized:false};
type VaultHead={revision:number;digest:string;stateDigest:string};
type Active={data:Record<string,unknown>;metadata:{version:number;deletion_time:string;destroyed:boolean}};
interface Env {
  OBSERVATION_ENABLED:string; RESTORE_ROOT_ID:string; SOURCE_MANIFEST_ID:string; REPLACEMENT_JOB_ID:string; TARGET_NAMESPACE:string; ALLOWED_PROBE_HOSTS:string;
  CONSUMER_KEY_ID:string; CONSUMER_PRIVATE_KEY:string; CONSUMER_PUBLIC_KEY:string; HISTORY_PUBLIC_KEY:string; INTEGRITY_KEY:string; CLOUDFLARE_API_TOKEN:string;
  RESTORE_EVIDENCE:{frozen(input:{id:string}):Promise<Frozen>}; SOURCE_MANIFEST:{recoveryManifest(input:{id:string}):Promise<Manifest>};
  TARGET_SCHEDULER:{observe(input:{jobId:string}):Promise<SchedulerFacts>}; TARGET_HISTORY:{current():Promise<SchedulerHead>};
  TARGET_VAULT:{read(input:{path:string}):Promise<Active>}; TARGET_RECEIPTS:{getReceipt(input:{path:string;jobId:string;version:number}):Promise<string|null>};
  TARGET_VAULT_HISTORY:{current():Promise<VaultHead>};
  SOURCE_GATE:{status():Promise<{generation:number;epoch:number;paused:boolean;outstanding:number;drained:boolean}>};
  SOURCE_GATE_RESTORE:{lease(input:{id:string}):Promise<{id:string;target:string;generation:number;epoch:number;selected:string;before:string;state:string}|null>;claim(input:{id:string}):Promise<{claim:Claim;claimDigest:string}|null>};
  SOURCE_CONTROL:{assertRestore(input:{id:string;epoch:number}):Promise<{id:string;epoch:number;revision:number;digest:string;anchorId:string}>};
  SOURCE_HISTORY:{current():Promise<SchedulerHead>}; SOURCE_SCHEDULER:{currentBookmark():Promise<string>};
}
const sortedRoster=(r:unknown):string[]=>{
  if(!Array.isArray(r)||!r.length||r.length>100)throw Error('consumer roster invalid');
  const values=r.map((x:Consumer)=>{if(!x||typeof x.role!=='string'||!x.role||x.role.length>512||typeof x.subject!=='string'||!x.subject||x.subject.length>512)throw Error('consumer roster invalid');return JSON.stringify([x.role,x.subject]);}).sort();
  if(new Set(values).size!==values.length)throw Error('consumer roster invalid');return values;
};
const digest=async(v:unknown)=>'sha256:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(JSON.stringify(v)))),x=>x.toString(16).padStart(2,'0')).join('');
function decoded(s:string):Uint8Array<ArrayBuffer>{if(typeof s!=='string'||s.length>4096||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))throw Error('observation key invalid');let r:string;try{r=atob(s);}catch{throw Error('observation key invalid');}if(btoa(r)!==s)throw Error('observation key invalid');return Uint8Array.from(r,c=>c.charCodeAt(0));}
async function publicKey(s:string){return crypto.subtle.importKey('spki',decoded(s),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);}
function validProbe(url:string,allowed:string):boolean{try{const p=new URL(url);return p.protocol==='https:'&&!p.username&&!p.password&&!p.port&&!p.search&&!p.hash&&allowed.split(',').map(x=>x.trim().toLowerCase()).includes(p.hostname.toLowerCase());}catch{return false;}}
function jsonEqual(a:unknown,b:unknown){return JSON.stringify(a)===JSON.stringify(b);}
/** Private, independently deployed observational signer; cannot authorize release. */
export class ReplacementObservation extends WorkerEntrypoint<Env> {
  async #context(id:string){
    const [f,m,sh,vh]=await Promise.all([this.env.RESTORE_EVIDENCE.frozen({id}),this.env.SOURCE_MANIFEST.recoveryManifest({id:this.env.SOURCE_MANIFEST_ID}),this.env.TARGET_HISTORY.current(),this.env.TARGET_VAULT_HISTORY.current()]);
    if(!f||f.operationId!==id||f.rootId!==this.env.RESTORE_ROOT_ID||f.target!==this.env.TARGET_NAMESPACE||f.activationAuthorized!==false||!f.claim||!uuid(f.claim.claimId)||!Number.isSafeInteger(f.claim.generation)||f.claim.generation<0||!Number.isSafeInteger(f.claim.epoch)||f.claim.epoch<0||!integer(f.claim.operationsEpoch)||!Number.isSafeInteger(f.claim.operationsRevision)||f.claim.operationsRevision<0||typeof f.claim.operationsDigest!=='string'||!f.claim.operationsDigest||typeof f.claim.anchorId!=='string'||!f.claim.anchorId||f.claim.rootId!==f.rootId||f.claim.operationId!==id||f.claim.target!==f.target||!/^sha256:[0-9a-f]{64}$/.test(f.claimDigest))throw Error('restore fence unavailable');
    if(!m||m.id!==this.env.SOURCE_MANIFEST_ID||!integer(m.epoch)||!Number.isFinite(Date.parse(m.createdAt))||!hex32(m.accountId.toLowerCase())||!uuid(m.serviceTokenId.toLowerCase())||typeof m.path!=='string'||!m.path||!validProbe(m.probeUrl,this.env.ALLOWED_PROBE_HOSTS))throw Error('source manifest invalid');
    const c=f.claim,canonical=['cygnus.issuer-gate.restore-release-claim.v1',c.rootId,c.claimId,c.operationId,c.target,c.generation,c.epoch,c.restored,c.undo,c.operationsEpoch,c.operationsRevision,c.operationsDigest,c.anchorId];
    if(await digest(canonical)!==f.claimDigest||c.restored!==f.restored||c.undo!==f.undo)throw Error('restore claim differs');
    const [gate,lease,claim,control,sourceHistory,bookmark]=await Promise.all([this.env.SOURCE_GATE.status(),this.env.SOURCE_GATE_RESTORE.lease({id:f.rootId}),this.env.SOURCE_GATE_RESTORE.claim({id:f.rootId}),this.env.SOURCE_CONTROL.assertRestore({id:f.rootId,epoch:c.operationsEpoch}),this.env.SOURCE_HISTORY.current(),this.env.SOURCE_SCHEDULER.currentBookmark()]);
    if(!gate||!gate.paused||!gate.drained||gate.outstanding!==0||gate.generation!==c.generation||gate.epoch!==c.epoch||!lease||lease.state!=='held'||lease.id!==f.rootId||lease.target!==f.target||lease.generation!==c.generation||lease.epoch!==c.epoch||lease.selected!==f.selected||lease.before!==f.before||!claim||claim.claimDigest!==f.claimDigest||!jsonEqual(claim.claim,c)||!control||control.id!==f.rootId||control.epoch!==c.operationsEpoch||control.revision!==c.operationsRevision||control.digest!==c.operationsDigest||control.anchorId!==c.anchorId||!sourceHistory||sourceHistory.restoreAuthorized!==false||sourceHistory.revision!==c.operationsRevision||sourceHistory.digest!==c.operationsDigest||sourceHistory.anchorId!==c.anchorId||bookmark!==f.restored)throw Error('restore fence changed');
    const roster=sortedRoster(m.consumers);
    if(!sh||!Number.isSafeInteger(sh.revision)||sh.revision<0||!tag(sh.digest)||sh.restoreAuthorized!==false||!sh.anchorId||!vh||!Number.isSafeInteger(vh.revision)||vh.revision<0||!tag(vh.digest)||!tag(vh.stateDigest))throw Error('target history unavailable');
    return {f,m,sh,vh,roster};
  }
  async #provider(job:Job){
    const response=await fetch(`https://api.cloudflare.com/client/v4/accounts/${job.accountId}/access/service_tokens/${job.serviceTokenId}`,{method:'GET',cache:'no-store',headers:{Authorization:`Bearer ${this.env.CLOUDFLARE_API_TOKEN}`},redirect:'manual',signal:AbortSignal.timeout(15000)});
    if(!response.ok)throw Error('provider inspection unavailable');
    const body=await response.json() as {success?:boolean;result?:{id?:string;client_id?:string;created_at?:string;expires_at?:string;duration?:string;enabled?:boolean;leak_reported_at?:string}};
    const v=body.result;if(!body.success||!v||v.id?.toLowerCase()!==job.serviceTokenId.toLowerCase()||typeof v.client_id!=='string'||!v.client_id||v.client_id.length>512||v.enabled!==true||v.leak_reported_at||!Number.isFinite(Date.parse(v.created_at??'')))throw Error('provider token invalid');
    const expires=v.expires_at?Date.parse(v.expires_at):v.duration==='forever'?Infinity:NaN;
    const until=Date.now()+(job.intervalSeconds+job.graceSeconds)*1000;
    if(!Number.isSafeInteger(until)||Number.isNaN(expires)||expires<=until)throw Error('provider token expires too soon');
    return {id:v.id!.toLowerCase(),clientId:v.client_id,createdAt:v.created_at!,expiresAt:Number.isFinite(expires)?v.expires_at!:null};
  }
  async observe(input:{id:string;challenge:string}):Promise<string>{
    if(this.env.OBSERVATION_ENABLED!=='true')throw Error('replacement observation disabled');
    try { return await this.#observe(input); } catch { throw Error('replacement observation unavailable'); }
  }
  async #observe(input:{id:string;challenge:string}):Promise<string>{
    if(!input||!uuid(input.id)||!challenge(input.challenge)||!uuid(this.env.RESTORE_ROOT_ID)||!uuid(this.env.SOURCE_MANIFEST_ID)||!uuid(this.env.REPLACEMENT_JOB_ID)||!hex32(this.env.TARGET_NAMESPACE)||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(this.env.CONSUMER_KEY_ID))throw Error('observation request invalid');
    const before=await this.#context(input.id), facts=await this.env.TARGET_SCHEDULER.observe({jobId:this.env.REPLACEMENT_JOB_ID}),job=facts?.job,adoption=facts?.adoption;
    if(!job||job.jobId!==this.env.REPLACEMENT_JOB_ID||job.state!=='complete'||typeof job.path!=='string'||!job.path||job.path===before.m.path||typeof job.accountId!=='string'||job.accountId.toLowerCase()!==before.m.accountId.toLowerCase()||typeof job.serviceTokenId!=='string'||!uuid(job.serviceTokenId.toLowerCase())||job.serviceTokenId.toLowerCase()===before.m.serviceTokenId.toLowerCase()||job.probeUrl!==before.m.probeUrl||!integer(job.intervalSeconds)||!integer(job.graceSeconds)||!integer(job.refreshSeconds)||facts.revision!==before.sh.revision||facts.digest!==before.sh.digest)throw Error('replacement job differs');
    if(!adoption||adoption.jobId!==job.jobId||!integer(adoption.version)||!jsonEqual(sortedRoster(job.consumers),before.roster)||!jsonEqual(sortedRoster(adoption.consumers),before.roster)||!jsonEqual(sortedRoster(adoption.acknowledgements),before.roster))throw Error('consumer acknowledgements incomplete');
    const [active,receipt,provider]=await Promise.all([this.env.TARGET_VAULT.read({path:job.path}),this.env.TARGET_RECEIPTS.getReceipt({path:job.path,jobId:job.jobId,version:adoption.version}),this.#provider(job)]);
    if(!active||active.metadata.version!==adoption.version||active.metadata.destroyed!==false||active.metadata.deletion_time!==''||!tag(receipt)||typeof active.data?.client_id!=='string'||!active.data.client_id||typeof active.data?.client_secret!=='string'||!active.data.client_secret||active.data.client_id!==provider.clientId||!await verifySecret(this.env.INTEGRITY_KEY,job.path,active.data,receipt,adoption.version,`rotation-receipt:${job.jobId}`)||Date.parse(provider.createdAt)<=Date.parse(before.m.createdAt))throw Error('replacement credential differs');
    const denied=[301,302,303,307,308,401,403],anon=await fetch(job.probeUrl,{method:'GET',cache:'no-store',redirect:'manual',signal:AbortSignal.timeout(15000)});
    if(!denied.includes(anon.status))throw Error('probe does not enforce authentication');
    const invalid=await fetch(job.probeUrl,{method:'GET',cache:'no-store',redirect:'manual',signal:AbortSignal.timeout(15000),headers:{'CF-Access-Client-Id':provider.clientId,'CF-Access-Client-Secret':crypto.randomUUID()}});
    if(!denied.includes(invalid.status))throw Error('probe accepts invalid credential');
    const good=await fetch(job.probeUrl,{method:'GET',cache:'no-store',redirect:'manual',signal:AbortSignal.timeout(15000),headers:{'CF-Access-Client-Id':provider.clientId,'CF-Access-Client-Secret':active.data.client_secret}});
    if(!good.ok)throw Error('replacement probe failed');
    const [after,factsAfter,receiptAfter,providerAfter]=await Promise.all([this.#context(input.id),this.env.TARGET_SCHEDULER.observe({jobId:job.jobId}),this.env.TARGET_RECEIPTS.getReceipt({path:job.path,jobId:job.jobId,version:adoption.version}),this.#provider(job)]);
    if(!jsonEqual(before,after)||!jsonEqual(facts,factsAfter)||receiptAfter!==receipt||!jsonEqual(provider,providerAfter))throw Error('replacement evidence changed');
    const [consumerKey,historyKey]=await Promise.all([publicKey(this.env.CONSUMER_PUBLIC_KEY),publicKey(this.env.HISTORY_PUBLIC_KEY)]),[c,h]=await Promise.all([crypto.subtle.exportKey('jwk',consumerKey),crypto.subtle.exportKey('jwk',historyKey)]);
    if(c.x===h.x&&c.y===h.y)throw Error('observation authorities must be independent');
    const issued=Date.now(),body=[domain,before.f.rootId,input.id,before.f.claim.claimId,before.f.target,before.f.claim.generation,before.f.claim.epoch,before.f.claim.operationsEpoch,before.f.claim.operationsRevision,before.f.claim.operationsDigest,before.f.claim.anchorId,before.f.claimDigest,await digest(before.f),before.m.id,job.jobId,job.path,job.serviceTokenId.toLowerCase(),adoption.version,await digest(before.m),await digest(before.roster),await digest(provider.clientId),receipt,facts.revision,facts.digest,before.vh.revision,before.vh.digest,before.vh.stateDigest,provider.createdAt,provider.expiresAt,input.challenge,issued,issued+60000,this.env.CONSUMER_KEY_ID,false,false];
    const key=await crypto.subtle.importKey('pkcs8',decoded(this.env.CONSUMER_PRIVATE_KEY),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
    const sig=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc.encode(JSON.stringify(body))));
    if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},consumerKey,sig,enc.encode(JSON.stringify(body))))throw Error('observation key differs');
    // This observation is not current-state proof or a release permit. A
    // cross-service fence and control-plane isolation are still required.
    const final=await this.#context(input.id);if(!jsonEqual(final,before))throw Error('replacement evidence changed');
    return JSON.stringify([...body,'ecdsa-p256-sha256:'+Array.from(sig,x=>x.toString(16).padStart(2,'0')).join('')]);
  }
}
export default {fetch():Response{return new Response('Not Found',{status:404});}};
