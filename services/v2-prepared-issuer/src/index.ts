import { WorkerEntrypoint } from 'cloudflare:workers';
import { signSecret } from '../../shared/integrity';
import type { Issuance } from '../../v2-issuer/src/index';
type Admission={id:string;kind:'issuer-v2-dispatch';epoch:number;capability:string};
type GateProof={gate:{jobId:string;generation:number;epoch:number};signature:string};
type Request={issuance:Issuance;admission:Admission;gateProof:GateProof};
interface Env {
  PREPARED_ISSUER_ENABLED:string; CLOUDFLARE_API_TOKEN:string; INTEGRITY_KEY:string; ALLOWED_PROBE_HOSTS:string;
  PERMIT:{assertPrepared(input:Request):Promise<void>};
  CLAIM:{assertIssuerClaim(input:{admission:Admission;jobId:string;path:string;version:number;accountId:string;serviceTokenId:string}):Promise<void>};
  GATE:{consume(input:Request):Promise<void>};
  CONTROL:{assertEpoch(input:Admission):Promise<void>};
  ADAPTER:{ensureReady():Promise<void>};
  STAGE:{stage(input:{request:Request;data:{client_id:string;client_secret:string}}):Promise<{itemId:string}>};
}
function fail():never{throw Error('conflict: prepared issuer requires recovery');}
function allowed(url:string,hosts:string):boolean {try{const p=new URL(url);return p.protocol==='https:'&&!p.username&&!p.password&&!p.port&&hosts.split(',').map(x=>x.trim().toLowerCase()).includes(p.hostname.toLowerCase());}catch{return false;}}
function grace(input:Issuance):void {const deadline=Date.now()+(input.refreshSeconds+30)*1000;if(!Number.isSafeInteger(deadline)||!Number.isSafeInteger(input.previousExpiresAt)||input.previousExpiresAt<=deadline)fail();}
/** Private one-shot provider response handler. Never accepts caller-supplied credential bytes. */
export class PreparedIssuerDispatch extends WorkerEntrypoint<Env>{
  fetch():Response{return new Response(null,{status:404});}
  // The added stage writer checks push this request graph past the Worker
  // invocation limit. A feature flag must never enable the provider POST.
  #dispatchGraphVerified():boolean{return false;}
  async issue(source:Request):Promise<{itemId:string;digest:string;promotionAuthorized:false}> {
    if(this.env.PREPARED_ISSUER_ENABLED!=='true')throw Error('prepared issuer disabled');
    if(!this.#dispatchGraphVerified())throw Error('prepared issuer request graph not verified');
    try {
      const request=structuredClone(source),i=request?.issuance,a=request?.admission;
      if(!i || !a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || typeof i.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(i.accountId) || typeof i.serviceTokenId!=='string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(i.serviceTokenId) || !Number.isSafeInteger(i.refreshSeconds) || i.refreshSeconds<1 || !allowed(i.probeUrl,this.env.ALLOWED_PROBE_HOSTS))fail();
      // The retained permit is only a prerequisite. The exclusive Operations
      // admission and separately restricted same-capability writers must keep
      // the Scheduler/Vault observation current through this request.
      await this.env.PERMIT.assertPrepared(request);
      await this.env.CLAIM.assertIssuerClaim({admission:a,jobId:i.jobId,path:i.path,version:i.version,accountId:i.accountId,serviceTokenId:i.serviceTokenId});
      await signSecret(this.env.INTEGRITY_KEY,i.path,{},i.version,i.jobId);
      grace(i);await this.env.ADAPTER.ensureReady();grace(i);
      const endpoint=`https://api.cloudflare.com/client/v4/accounts/${i.accountId}/access/service_tokens/${i.serviceTokenId}`;
      const metadata=await fetch(endpoint,{method:'GET',headers:{Authorization:`Bearer ${this.env.CLOUDFLARE_API_TOKEN}`},redirect:'manual',signal:AbortSignal.timeout(15000)});
      if(!metadata.ok)fail();
      const body=await metadata.json() as {success?:boolean;result?:{id?:string;client_id?:string;enabled?:boolean;duration?:string;expires_at?:string;leak_reported_at?:string}};
      const item=body.result,expires=Date.parse(item?.expires_at??'');
      if(!body.success || !item || typeof item.id!=='string' || item.id.toLowerCase()!==i.serviceTokenId.toLowerCase() || typeof item.client_id!=='string' || !item.client_id || item.client_id.length>4096 || item.enabled!==true || item.leak_reported_at || (!Number.isFinite(expires)&&item.duration!=='forever') || (Number.isFinite(expires)&&expires<=i.previousExpiresAt))fail();
      grace(i);
      // Only the successful create-once gate consumption may issue the POST.
      await this.env.GATE.consume(request);
      await this.env.CONTROL.assertEpoch(a);
      grace(i);
      const response=await fetch(endpoint+'/rotate',{method:'POST',headers:{Authorization:`Bearer ${this.env.CLOUDFLARE_API_TOKEN}`,'Content-Type':'application/json'},body:JSON.stringify({previous_client_secret_expires_at:new Date(i.previousExpiresAt).toISOString()}),redirect:'manual',signal:AbortSignal.timeout(15000)});
      if(!response.ok)fail();
      const rotated=await response.json() as {success?:boolean;result?:{id?:unknown;client_id?:unknown;client_secret?:unknown}};
      if(!rotated.success || typeof rotated.result?.id!=='string' || rotated.result.id.toLowerCase()!==i.serviceTokenId.toLowerCase() || typeof rotated.result.client_id!=='string' || rotated.result.client_id!==item.client_id || typeof rotated.result.client_secret!=='string' || !rotated.result.client_secret || rotated.result.client_secret.length>4096)fail();
      const data={client_id:rotated.result.client_id,client_secret:rotated.result.client_secret};
      const digest=await signSecret(this.env.INTEGRITY_KEY,i.path,data,i.version,`rotation-receipt:${i.jobId}`);
      const staged=await this.env.STAGE.stage({request,data});
      if(!staged || typeof staged.itemId!=='string' || !staged.itemId || staged.itemId.length>512)fail();
      // This result is only evidence; promotion, release and completion are separate.
      return {itemId:staged.itemId,digest,promotionAuthorized:false};
    } catch {return fail();}
  }
}
export default {fetch():Response{return new Response(null,{status:404});}};
