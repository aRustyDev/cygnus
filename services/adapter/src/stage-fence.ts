/** Isolated prototype: no deployment or provider-quiescence claim. */
export type BridgeAdmission={id:string;kind:string;epoch:number;capability:string};
export type StageInput={admission:BridgeAdmission;operationId:string;path:string;version:number;data:Record<string,unknown>};
type Metadata={operationId:string;path:string;version:number;data:Record<string,unknown>};
interface Storage {sql:SqlStorage;transactionSync<T>(fn:()=>T):T}
interface Archive {get(key:string):Promise<{size:number;text():Promise<string>}|null>;put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown|null>}
interface Gate {assertEpoch(input:BridgeAdmission):Promise<void>;assertStage(input:StageInput):Promise<void>;assertFinal?(input:StageInput):Promise<void>;assertReconcile?(input:BridgeAdmission):Promise<void>}
interface Provider {stage(input:Omit<StageInput,'admission'>):Promise<{itemId:string}>;readStaged(input:{itemId:string}):Promise<Metadata>;find?(input:{operationId:string}):Promise<{itemId:string}|null>}
const enc=new TextEncoder();
function fail():never {throw new Error('conflict: bridge stage requires reconciliation');}

/**
 * One-use dispatch fence. An unresolved intent never authorizes retry, absence,
 * publication, admission release, or a claim that the remote provider drained.
 * Call only from a private isolated DO bound to the same Operations admission.
 */
export class StageFence {
  #busy=false;
  constructor(private storage:Storage,private archive:Archive,private gate:Gate,private provider:Provider,private namespace:string,private key:string) {
    if(!/^sha256:[0-9a-f]{64}$/.test(namespace) || !/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length!==32 || btoa(atob(key))!==key) fail();
    storage.sql.exec('CREATE TABLE IF NOT EXISTS v2_bridge_stage_intents (operation_key TEXT PRIMARY KEY, commitment TEXT NOT NULL, admission_verifier TEXT NOT NULL, phase TEXT NOT NULL, item_id TEXT, receipt TEXT)');
  }
  async #mac(fields:unknown[]):Promise<string> {
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.key),x=>x.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)))),x=>x.toString(16).padStart(2,'0')).join('');
  }
  async #exact(key:string,body:string):Promise<boolean>{const o=await this.archive.get(key);return !!o && o.size===enc.encode(body).byteLength && await o.text()===body;}
  /** Positive readback is a candidate, never proof that in-flight writes stopped. */
  async observeIssuerStage(input:{admission:BridgeAdmission;operationId:string;path:string;version:number},sign:(itemId:string,data:Record<string,unknown>)=>Promise<{receiptDigest:string;itemDigest:string}>):Promise<{itemId:string;commitment:string;receiptDigest:string;itemDigest:string;quiescenceProven:false;promotionAuthorized:false}> {
    if(this.#busy) fail();this.#busy=true;
    try {
      const captured=structuredClone(input),a=captured?.admission;
      if(!a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${captured.operationId}` || !/^[A-Za-z0-9-]{1,121}$/.test(captured.operationId) ||
         !Number.isSafeInteger(a.epoch) || a.epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(a.capability) || typeof captured.path!=='string' || !captured.path || captured.path.length>512 || !Number.isSafeInteger(captured.version) || captured.version<1 || !this.gate.assertReconcile || !this.provider.find)fail();
      await this.gate.assertReconcile(a);
      const found=await this.provider.find({operationId:captured.operationId});
      if(!found || typeof found.itemId!=='string' || !found.itemId || found.itemId.length>512)fail();
      const item=await this.provider.readStaged({itemId:found.itemId});
      if(!item || item.operationId!==captured.operationId || item.path!==captured.path || item.version!==captured.version || !item.data || typeof item.data!=='object' || Array.isArray(item.data))fail();
      const payload=JSON.stringify(item.data);if(enc.encode(payload).length>1_000_000)fail();
      const opKey=await this.#mac(['cygnus.v2-bridge-operation.v1',this.namespace,captured.operationId]);
      const commitment=await this.#mac(['cygnus.v2-bridge-stage.v2',this.namespace,a.kind,captured.operationId,captured.path,captured.version,payload]);
      const verifier=await this.#mac(['cygnus.v2-bridge-admission.v1',this.namespace,a.id,a.kind,a.epoch,a.capability]);
      const body=JSON.stringify(['cygnus.v2-bridge-intent.v1',this.namespace,opKey,commitment,verifier]);
      if(!await this.#exact(`v2-bridge/${this.namespace}/${opKey}/intent.json`,body))fail();
      await this.gate.assertReconcile(a);
      const signed=await sign(found.itemId,item.data);
      if(!signed || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(signed.receiptDigest) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(signed.itemDigest))fail();
      await this.gate.assertReconcile(a);
      if(!await this.#exact(`v2-bridge/${this.namespace}/${opKey}/intent.json`,body))fail();
      await this.gate.assertReconcile(a);
      return {itemId:found.itemId,commitment,receiptDigest:signed.receiptDigest,itemDigest:signed.itemDigest,quiescenceProven:false,promotionAuthorized:false};
    } catch{return fail();} finally{this.#busy=false;}
  }
  /** Prove a prior issuer stage to the current exclusive Vault admission. */
  async assertIssuerReceipt(input:{admission:BridgeAdmission;operationId:string;path:string;version:number;itemId:string;data:Record<string,unknown>}):Promise<void> {
    if(this.#busy) fail();this.#busy=true;
    try {
      if(!input || input.admission?.kind!=='vault-v2-mutation' || typeof input.operationId!=='string' || !/^[A-Za-z0-9-]{1,121}$/.test(input.operationId) || typeof input.path!=='string' || !input.path || input.path.length>512 || !Number.isSafeInteger(input.version) || input.version<1 || typeof input.itemId!=='string' || !input.itemId || input.itemId.length>512 || !input.data || typeof input.data!=='object' || Array.isArray(input.data)) fail();
      let payload:string;try{payload=JSON.stringify(input.data);}catch{return fail();}if(enc.encode(payload).byteLength>1_000_000)fail();
      await this.gate.assertEpoch(input.admission);
      const opKey=await this.#mac(['cygnus.v2-bridge-operation.v1',this.namespace,input.operationId]);
      const commitment=await this.#mac(['cygnus.v2-bridge-stage.v2',this.namespace,'issuer-v2-dispatch',input.operationId,input.path,input.version,payload]);
      const rows=this.storage.sql.exec<{commitment:string;admission_verifier:string;phase:string;item_id:string|null;receipt:string|null}>('SELECT commitment,admission_verifier,phase,item_id,receipt FROM v2_bridge_stage_intents WHERE operation_key=?',opKey).toArray(),row=rows[0];
      if(rows.length!==1 || row.phase!=='acknowledged' || row.commitment!==commitment || row.item_id!==input.itemId || !row.receipt)fail();
      const prefix=`v2-bridge/${this.namespace}/${opKey}/`,intent=JSON.stringify(['cygnus.v2-bridge-intent.v1',this.namespace,opKey,commitment,row.admission_verifier]);
      const receipt=await this.#mac(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,row.admission_verifier,input.itemId]);
      if(row.receipt!==receipt || !await this.#exact(prefix+'intent.json',intent) || !await this.#exact(prefix+'receipt.json',JSON.stringify(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,row.admission_verifier,input.itemId,receipt])))fail();
      const item=await this.provider.readStaged({itemId:input.itemId});
      if(!item || item.operationId!==input.operationId || item.path!==input.path || item.version!==input.version || JSON.stringify(item.data)!==payload)fail();
      await this.gate.assertEpoch(input.admission);
      if(JSON.stringify(rows)!==JSON.stringify(this.storage.sql.exec('SELECT commitment,admission_verifier,phase,item_id,receipt FROM v2_bridge_stage_intents WHERE operation_key=?',opKey).toArray()))fail();
    } catch{return fail();} finally{this.#busy=false;}
  }
  stage(input:StageInput):Promise<{itemId:string}> { return this.#stage(input,false); }
  /** The private prepared issuer proves the exact held gate and retained permit.
   * It never treats an existing intent as permission for a second bridge call. */
  stagePrepared(input:StageInput):Promise<{itemId:string}> { return this.#stage(input,true); }
  async #stage(input:StageInput,prepared:boolean):Promise<{itemId:string}> {
    if(this.#busy) fail();this.#busy=true;
    try {
      if(!input || !['vault-v2-mutation','issuer-v2-dispatch'].includes(input.admission?.kind) || typeof input.admission.id!=='string' || !input.admission.id || input.admission.id.length>512 || !Number.isSafeInteger(input.admission.epoch) || input.admission.epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(input.admission.capability) || typeof input.operationId!=='string' || !/^[A-Za-z0-9-]{1,128}$/.test(input.operationId) || (input.admission.kind==='issuer-v2-dispatch' && (!/^[A-Za-z0-9-]{1,121}$/.test(input.operationId) || input.admission.id!==`issuer:${input.operationId}`)) || typeof input.path!=='string' || !input.path || input.path.length>512 || !Number.isSafeInteger(input.version) || input.version<1 || !input.data || typeof input.data!=='object' || Array.isArray(input.data)) fail();
      let payload:string,stableData:Record<string,unknown>;try{payload=JSON.stringify(input.data);stableData=JSON.parse(payload);}catch{return fail();}if(!stableData || typeof stableData!=='object' || Array.isArray(stableData) || enc.encode(payload).byteLength>1_000_000) fail();
      const admission=input.admission, opKey=await this.#mac(['cygnus.v2-bridge-operation.v1',this.namespace,input.operationId]);
      const commitment=await this.#mac(['cygnus.v2-bridge-stage.v2',this.namespace,input.admission.kind,input.operationId,input.path,input.version,payload]);
      const verifier=await this.#mac(['cygnus.v2-bridge-admission.v1',this.namespace,admission.id,admission.kind,admission.epoch,admission.capability]);
      const path=`v2-bridge/${this.namespace}/${opKey}/`,intentBody=JSON.stringify(['cygnus.v2-bridge-intent.v1',this.namespace,opKey,commitment,verifier]);
      await this.gate.assertEpoch(admission);
      await this.gate.assertStage({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});
      const sql=this.storage.sql,existing=sql.exec<{commitment:string;admission_verifier:string;phase:string;item_id:string|null;receipt:string|null}>('SELECT commitment,admission_verifier,phase,item_id,receipt FROM v2_bridge_stage_intents WHERE operation_key=?',opKey).toArray()[0];
      if(existing) {
        if(prepared) fail();
        if(existing.commitment!==commitment || existing.admission_verifier!==verifier || existing.phase!=='acknowledged' || !existing.item_id || !existing.receipt || !await this.#exact(path+'intent.json',intentBody)) fail();
        const receipt=await this.#mac(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,verifier,existing.item_id]);
        if(receipt!==existing.receipt || !await this.#exact(path+'receipt.json',JSON.stringify(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,verifier,existing.item_id,receipt]))) fail();
        const item=await this.provider.readStaged({itemId:existing.item_id});
        if(!item || item.operationId!==input.operationId || item.path!==input.path || item.version!==input.version || !item.data || typeof item.data!=='object' || Array.isArray(item.data) || JSON.stringify(item.data)!==payload) fail();
        await this.gate.assertEpoch(admission);
        await this.gate.assertStage({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});
        await this.gate.assertEpoch(admission);return {itemId:existing.item_id};
      }
      // Independently retained intent prevents replay after a local rollback.
      if(await this.archive.get(path+'intent.json') || await this.archive.get(path+'receipt.json')) fail();
      await this.gate.assertEpoch(admission);
      this.storage.transactionSync(()=>{if(sql.exec('SELECT operation_key FROM v2_bridge_stage_intents WHERE operation_key=?',opKey).toArray().length) fail();sql.exec("INSERT INTO v2_bridge_stage_intents VALUES (?,?,?,'uncertain',NULL,NULL)",opKey,commitment,verifier);});
      // A lost conditional-write acknowledgement is uncertain. Never dispatch
      // merely because an exact object later appears.
      let created:unknown;try{created=await this.archive.put(path+'intent.json',intentBody,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail();}
      if(!created || !await this.#exact(path+'intent.json',intentBody)) fail();
      await this.gate.assertEpoch(admission);
      if(prepared) {if(!this.gate.assertFinal) fail();await this.gate.assertFinal({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});}
      else await this.gate.assertStage({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});
      const {itemId}=await this.provider.stage({operationId:input.operationId,path:input.path,version:input.version,data:stableData});
      if(typeof itemId!=='string' || !itemId || itemId.length>512) fail();
      const item=await this.provider.readStaged({itemId});
      if(!item || item.operationId!==input.operationId || item.path!==input.path || item.version!==input.version || !item.data || typeof item.data!=='object' || Array.isArray(item.data) || JSON.stringify(item.data)!==payload) fail();
      await this.gate.assertEpoch(admission);
      if(!prepared) await this.gate.assertStage({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});
      const receipt=await this.#mac(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,verifier,itemId]);
      const body=JSON.stringify(['cygnus.v2-bridge-receipt.v1',this.namespace,opKey,commitment,verifier,itemId,receipt]);
      let saved:unknown;try{saved=await this.archive.put(path+'receipt.json',body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail();}
      if(!saved || !await this.#exact(path+'receipt.json',body)) fail();
      await this.gate.assertEpoch(admission);
      if(prepared) {if(!this.gate.assertFinal) fail();await this.gate.assertFinal({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});await this.gate.assertEpoch(admission);}
      else {await this.gate.assertStage({admission,operationId:input.operationId,path:input.path,version:input.version,data:stableData});await this.gate.assertEpoch(admission);}
      // Prepared stages are evidence only. Legacy Vault promotion accepts only
      // acknowledged rows and must not accept this before independent drain.
      this.storage.transactionSync(()=>{const rows=sql.exec("UPDATE v2_bridge_stage_intents SET phase=?,item_id=?,receipt=? WHERE operation_key=? AND commitment=? AND admission_verifier=? AND phase='uncertain' RETURNING operation_key",prepared?'observed':'acknowledged',itemId,receipt,opKey,commitment,verifier).toArray();if(rows.length!==1) fail();});
      return {itemId};
    } catch { return fail(); } finally {this.#busy=false;}
  }
}
