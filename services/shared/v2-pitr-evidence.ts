/**
 * Standalone, non-authorizing PITR evidence primitive. The caller must fence
 * all writers, control dispatch and obtain the provider's actual undo value.
 * Archive immutability and independent key custody are deployment assumptions.
 */
export interface PitrEvidenceArchive {
  get(key:string):Promise<{size:number;text():Promise<string>}|null>;
  put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown|null>;
}
export type PitrCapture = {rootId:string;operationId:string;target:string;gateGeneration:number;gateEpoch:number;selected:string;before:string;operationsEpoch:number;operationsRevision:number;operationsDigest:string;operationsAnchorId:string};
type Phase='capture'|'armed'|'consumed'|'dispatch'|'scheduling'|'undo';
type RecordValue = {capture:PitrCapture;phase:Phase;baseline:string|null;undo:string|null};
const encoder=new TextEncoder();
const uuid=(s:unknown):s is string=>typeof s==='string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s);
const bookmark=(s:unknown):s is string=>typeof s==='string' && /^[A-Za-z0-9-]{1,1024}$/.test(s);
const safe=(n:unknown):n is number=>typeof n==='number' && Number.isSafeInteger(n) && n>=0;
function fail():never {throw new Error('PITR evidence unavailable');}
function capture(input:PitrCapture):PitrCapture {
  if(!input || Object.keys(input).sort().join(',')!=='before,gateEpoch,gateGeneration,operationId,operationsAnchorId,operationsDigest,operationsEpoch,operationsRevision,rootId,selected,target' || !uuid(input.rootId) || !uuid(input.operationId) || typeof input.target!=='string' || !/^[0-9a-f]{32}$/.test(input.target) || !safe(input.gateGeneration) || !safe(input.gateEpoch) || !safe(input.operationsEpoch) || input.operationsEpoch<1 || !safe(input.operationsRevision) || typeof input.operationsDigest!=='string' || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(input.operationsDigest) || typeof input.operationsAnchorId!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.operationsAnchorId) || !bookmark(input.selected) || !bookmark(input.before) || input.selected>=input.before) fail();
  return {rootId:input.rootId,operationId:input.operationId,target:input.target,gateGeneration:input.gateGeneration,gateEpoch:input.gateEpoch,selected:input.selected,before:input.before,operationsEpoch:input.operationsEpoch,operationsRevision:input.operationsRevision,operationsDigest:input.operationsDigest,operationsAnchorId:input.operationsAnchorId};
}
function fields(value:RecordValue):unknown[] {
  const c=value.capture;
  return ['cygnus.v2-pitr-evidence.v1',value.phase,c.rootId,c.operationId,c.target,c.gateGeneration,c.gateEpoch,c.selected,c.before,value.baseline,value.undo,c.operationsEpoch,c.operationsRevision,c.operationsDigest,c.operationsAnchorId];
}
function record(c:PitrCapture,phase:Phase,baseline:string|null,undo:string|null):RecordValue {
  if((phase==='capture' || phase==='armed' || phase==='consumed') && (baseline!==null || undo!==null)) fail();
  if((phase==='dispatch' || phase==='scheduling') && (!bookmark(baseline) || baseline<=c.before || undo!==null)) fail();
  if(phase==='undo' && (!bookmark(baseline) || baseline<=c.before || !bookmark(undo) || undo<baseline)) fail();
  return {capture:c,phase,baseline,undo};
}
export class PitrEvidenceJournal {
  readonly #key!:Uint8Array<ArrayBuffer>;
  constructor(private readonly archive:PitrEvidenceArchive,key:string) {
    if(typeof key!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(key)) fail();
    let binary:string;try {binary=atob(key);} catch {return fail();}
    if(binary.length!==32 || btoa(binary)!==key) fail();
    this.#key=Uint8Array.from(binary,c=>c.charCodeAt(0));
  }
  // The operation is unique within this archive, including across root leases.
  #path(c:PitrCapture,phase:Phase):string {return `v2-pitr-evidence/${c.operationId}/${phase}.json`;}
  async #body(value:RecordValue):Promise<string> {
    const data=fields(value),key=await crypto.subtle.importKey('raw',this.#key,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const tag=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(data)));
    return JSON.stringify([...data,'hmac-sha256:v2:'+Array.from(new Uint8Array(tag),x=>x.toString(16).padStart(2,'0')).join('')]);
  }
  async #exact(value:RecordValue):Promise<boolean> {
    const body=await this.#body(value),item=await this.archive.get(this.#path(value.capture,value.phase));
    if(!item) return false;
    if(!Number.isSafeInteger(item.size) || item.size!==encoder.encode(body).byteLength || item.size>8192 || await item.text()!==body) fail();
    return true;
  }
  async #put(value:RecordValue):Promise<void> {
    if(await this.#exact(value)) return;
    const body=await this.#body(value);let result:unknown;
    try {result=await this.archive.put(this.#path(value.capture,value.phase),body,{onlyIf:new Headers({'If-None-Match':'*'})});} catch {return fail();}
    if(!result || !await this.#exact(value)) fail();
  }
  /** Stores evidence only; a successful return does not authorize PITR. */
  async recordCapture(input:PitrCapture):Promise<{dispatchAuthorized:false}> {
    await this.#put(record(capture(input),'capture',null,null));return {dispatchAuthorized:false};
  }
  async assertCapture(input:PitrCapture):Promise<void> {
    const c=capture(input);if(!await this.#exact(record(c,'capture',null,null))) fail();
  }
  /** One-shot durable dispatch fence. Never infer a permit from an existing record. */
  async armDispatch(input:PitrCapture):Promise<void> {
    const c=capture(input), prior=record(c,'capture',null,null), armed=record(c,'armed',null,null);
    if(!await this.#exact(prior) || await this.#exact(armed)) fail();
    const body=await this.#body(armed);let result:unknown;
    try { result=await this.archive.put(this.#path(c,'armed'),body,{onlyIf:new Headers({'If-None-Match':'*'})}); } catch { return fail(); }
    if(!result || !await this.#exact(armed) || !await this.#exact(prior)) fail();
  }
  async assertArmed(input:PitrCapture):Promise<void> {
    const c=capture(input);
    if(!await this.#exact(record(c,'capture',null,null)) || !await this.#exact(record(c,'armed',null,null))) fail();
  }
  /** A Scheduler receives the permit once, even after coordinator rollback. */
  async consumePermit(input:PitrCapture):Promise<void> {
    const c=capture(input),consumed=record(c,'consumed',null,null);
    await this.assertArmed(c);
    if(await this.#exact(consumed)) fail();
    const body=await this.#body(consumed);let result:unknown;
    try {result=await this.archive.put(this.#path(c,'consumed'),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail();}
    if(!result || !await this.#exact(consumed)) fail();
    await this.assertArmed(c);
  }
  /** One immutable successor per prior restore, even if coordinator state rolls back. */
  async recordSuccessor(previous:PitrCapture,baseline:string,undo:string,next:PitrCapture):Promise<void> {
    const a=capture(previous),b=capture(next);
    if(a.operationId===b.operationId || a.rootId!==b.rootId || a.target!==b.target || a.gateGeneration!==b.gateGeneration || a.gateEpoch!==b.gateEpoch || a.operationsEpoch!==b.operationsEpoch || a.operationsRevision!==b.operationsRevision || a.operationsDigest!==b.operationsDigest || a.operationsAnchorId!==b.operationsAnchorId || b.selected!==undo) fail();
    await this.assertUndo(a,baseline,undo);
    const key=await crypto.subtle.importKey('raw',this.#key,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const data=['cygnus.v2-pitr-successor.v1',fields(record(a,'undo',baseline,undo)),fields(record(b,'capture',null,null))];
    const mac=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(data)));
    const body=JSON.stringify([...data,'hmac-sha256:v2:'+Array.from(new Uint8Array(mac),x=>x.toString(16).padStart(2,'0')).join('')]);
    const path=`v2-pitr-evidence/${a.operationId}/successor.json`;
    const exact=async()=>{const item=await this.archive.get(path);if(!item)return false;if(item.size!==encoder.encode(body).byteLength || item.size>8192 || await item.text()!==body) fail();return true;};
    if(!await exact()) {let created:unknown;try{created=await this.archive.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail();}if(!created || !await exact()) fail();}
    await this.assertUndo(a,baseline,undo);
  }
  /** A dispatch observation is not a permit and must not trigger provider calls. */
  async recordDispatch(input:PitrCapture,baseline:string):Promise<{dispatchAuthorized:false}> {
    const c=capture(input), prior=record(c,'capture',null,null), next=record(c,'dispatch',baseline,null);
    if(!await this.#exact(prior) || !await this.#exact(record(c,'armed',null,null)) || !await this.#exact(record(c,'consumed',null,null))) fail();await this.#put(next);return {dispatchAuthorized:false};
  }
  /** A scheduling permit is returned only on the first confirmed create. */
  async consumeScheduling(input:PitrCapture,baseline:string):Promise<void> {
    const c=capture(input),pending=record(c,'scheduling',baseline,null);
    if(!await this.#exact(record(c,'capture',null,null)) || !await this.#exact(record(c,'armed',null,null)) || !await this.#exact(record(c,'consumed',null,null)) || !await this.#exact(record(c,'dispatch',baseline,null)) || await this.#exact(pending)) fail();
    const body=await this.#body(pending);let result:unknown;
    try{result=await this.archive.put(this.#path(c,'scheduling'),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail();}
    if(!result || !await this.#exact(pending)) fail();
  }
  /** Exact retained scheduling evidence; never grants another permit. */
  async assertScheduling(input:PitrCapture,baseline:string):Promise<void> {
    const c=capture(input);if(!await this.#exact(record(c,'capture',null,null)) || !await this.#exact(record(c,'armed',null,null)) || !await this.#exact(record(c,'consumed',null,null)) || !await this.#exact(record(c,'dispatch',baseline,null)) || !await this.#exact(record(c,'scheduling',baseline,null))) fail();
  }
  /** Records the supplied provider response; this primitive cannot authenticate its origin. */
  async recordUndo(input:PitrCapture,baseline:string,undo:string):Promise<{dispatchAuthorized:false;activationAuthorized:false}> {
    const c=capture(input),prior=record(c,'dispatch',baseline,null),next=record(c,'undo',baseline,undo);
    if(!await this.#exact(record(c,'capture',null,null)) || !await this.#exact(record(c,'armed',null,null)) || !await this.#exact(record(c,'consumed',null,null)) || !await this.#exact(prior)) fail();
    await this.#put(next);return {dispatchAuthorized:false,activationAuthorized:false};
  }
  /** Verify exact retained evidence. No method may release a fence or replay PITR. */
  async assertUndo(input:PitrCapture,baseline:string,undo:string):Promise<{activationAuthorized:false}> {
    const c=capture(input);
    if(!await this.#exact(record(c,'capture',null,null)) || !await this.#exact(record(c,'armed',null,null)) || !await this.#exact(record(c,'consumed',null,null)) || !await this.#exact(record(c,'dispatch',baseline,null)) || !await this.#exact(record(c,'undo',baseline,undo))) fail();
    return {activationAuthorized:false};
  }
  /** Recover only an exact authenticated baseline; it does not prove PITR was dispatched. */
  async readDispatch(input:PitrCapture):Promise<{baseline:string;dispatchAuthorized:false;activationAuthorized:false}> {
    const c=capture(input),item=await this.archive.get(this.#path(c,'dispatch'));
    if(!item || !Number.isSafeInteger(item.size) || item.size<1 || item.size>8192) fail();
    const body=await item.text();if(encoder.encode(body).byteLength!==item.size) fail();
    let value:unknown;try {value=JSON.parse(body);} catch {return fail();}
    if(!Array.isArray(value) || value.length!==16 || !bookmark(value[9])) fail();
    const baseline=value[9] as string;
    if(body!==await this.#body(record(c,'dispatch',baseline,null))) fail();
    await this.assertArmed(c);
    if(!await this.#exact(record(c,'consumed',null,null)) || !await this.#exact(record(c,'dispatch',baseline,null))) fail();
    return {baseline,dispatchAuthorized:false,activationAuthorized:false};
  }
  /** Recover the exact retained undo after an interrupted acknowledgement. */
  async readUndo(input:PitrCapture,baseline:string):Promise<{undo:string;activationAuthorized:false}> {
    const c=capture(input),item=await this.archive.get(this.#path(c,'undo'));
    if(!item || !Number.isSafeInteger(item.size) || item.size<1 || item.size>8192) fail();
    const body=await item.text();if(encoder.encode(body).byteLength!==item.size) fail();
    let value:unknown;try {value=JSON.parse(body);} catch {return fail();}
    if(!Array.isArray(value) || value.length!==16 || !bookmark(value[10])) fail();
    const undo=value[10] as string;
    if(body!==await this.#body(record(c,'undo',baseline,undo))) fail();
    await this.assertUndo(c,baseline,undo);return {undo,activationAuthorized:false};
  }
}
