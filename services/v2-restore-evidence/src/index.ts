import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
const DOMAIN = 'cygnus.v2-restore.history-observation.v1';
const enc = new TextEncoder();
const uuid = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
const nonce = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
const hash = (v: unknown): v is string => typeof v === 'string' && /^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(v);
const integer = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0;
const ident = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(v);
const mark = (v: unknown): v is string => typeof v === 'string' && /^[A-Za-z0-9-]{1,1024}$/.test(v);
type Claim = { rootId: string; claimId: string; operationId: string; target: string; generation: number; epoch: number; restored: string; undo: string; operationsEpoch: number; operationsRevision: number; operationsDigest: string; anchorId: string };
type Frozen = { rootId: string; operationId: string; target: string; selected: string; before: string; restored: string; undo: string; claim: Claim; claimDigest: string; activationAuthorized: false };
type GateState = { generation: number; epoch: number; paused: boolean; outstanding: number; drained: boolean };
type Lease = { id: string; generation: number; epoch: number; target: string; selected: string; before: string; state: string };
type OpsLease = { id: string; epoch: number; revision: number; digest: string; anchorId: string };
type Authority = { revision: number; digest: string; anchorId: string; restoreAuthorized: false };
interface Env {
  VERIFIER: DurableObjectNamespace<ObservationVerifier>;
  OBSERVATION_ARCHIVE: R2Bucket;
  OBSERVATION_NAMESPACE: string;
  RESTORE_EVIDENCE: { frozen(input: { id: string }): Promise<Frozen> };
  GATE_ADMIN: { status(): Promise<GateState> };
  GATE_RESTORE: { lease(input: { id: string }): Promise<Lease | null>; claim(input: { id: string }): Promise<{ claim: Claim; claimDigest: string } | null> };
  OPERATIONS_CONTROL: { assertRestore(input: { id: string; epoch: number }): Promise<OpsLease> };
  OPERATIONS_AUTHORITY: { current(): Promise<Authority> };
  SCHEDULER: { currentBookmark(): Promise<string> };
  TARGET_NAMESPACE: string; HISTORY_KEY_ID: string; HISTORY_PRIVATE_KEY: string; HISTORY_PUBLIC_KEY: string; CONSUMER_PUBLIC_KEY: string;
}
function decode(encoded: string): Uint8Array<ArrayBuffer> {
  if (typeof encoded !== 'string' || encoded.length > 4096 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) throw new Error('invalid evidence key');
  let raw: string; try { raw = atob(encoded); } catch { throw new Error('invalid evidence key'); }
  if (btoa(raw) !== encoded) throw new Error('invalid evidence key');
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}
async function publicKey(encoded: string): Promise<CryptoKey> { return crypto.subtle.importKey('spki', decode(encoded), { name:'ECDSA', namedCurve:'P-256' }, true, ['verify']); }
const textHash = async (body: string) => 'sha256:' + Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(body))), x => x.toString(16).padStart(2,'0')).join('');
function bodyOf(f: Frozen, challenge: string, issued: number, expires: number, keyId: string): unknown[] {
  const c=f.claim;
  if (!uuid(f.rootId) || !uuid(f.operationId) || !/^[0-9a-f]{32}$/.test(f.target) || !mark(f.selected) || !mark(f.before) || !mark(f.restored) || !mark(f.undo) || f.selected>=f.before || f.restored===f.before || f.activationAuthorized!==false || !c || !uuid(c.claimId) || c.rootId!==f.rootId || c.operationId!==f.operationId || c.target!==f.target || c.restored!==f.restored || c.undo!==f.undo || !integer(c.generation) || !integer(c.epoch) || !integer(c.operationsEpoch) || !integer(c.operationsRevision) || !hash(c.operationsDigest) || !ident(c.anchorId) || !/^sha256:[0-9a-f]{64}$/.test(f.claimDigest) || !nonce(challenge) || !ident(keyId) || !integer(issued) || !integer(expires) || expires<=issued || expires-issued>60000) throw new Error('invalid frozen observation');
  return [DOMAIN,'history',f.rootId,f.operationId,c.claimId,f.target,c.generation,c.epoch,f.selected,f.before,f.restored,f.undo,c.operationsEpoch,c.operationsRevision,c.operationsDigest,c.anchorId,f.claimDigest,challenge,issued,expires,keyId,false];
}
/** Independently observes real frozen bindings; issues no release receipt. */
export class HistoryObservationSigner extends WorkerEntrypoint<Env> {
  async #observe(id: string): Promise<Frozen> {
    const f=await this.env.RESTORE_EVIDENCE.frozen({id});
    if (!f || f.target!==this.env.TARGET_NAMESPACE || f.operationId!==id) throw new Error('restore target differs');
    const c=f.claim;
    const claimDigest=await textHash(JSON.stringify(['cygnus.issuer-gate.restore-release-claim.v1',c.rootId,c.claimId,c.operationId,c.target,c.generation,c.epoch,c.restored,c.undo,c.operationsEpoch,c.operationsRevision,c.operationsDigest,c.anchorId]));
    if (claimDigest!==f.claimDigest) throw new Error('restore claim digest differs');
    const [gate,lease,gateClaim,ops,history,bookmark] = await Promise.all([this.env.GATE_ADMIN.status(),this.env.GATE_RESTORE.lease({id:f.rootId}),this.env.GATE_RESTORE.claim({id:f.rootId}),this.env.OPERATIONS_CONTROL.assertRestore({id:f.rootId,epoch:c.operationsEpoch}),this.env.OPERATIONS_AUTHORITY.current(),this.env.SCHEDULER.currentBookmark()]);
    if (!gate || !gate.paused || !gate.drained || gate.outstanding!==0 || gate.generation!==c.generation || gate.epoch!==c.epoch || !lease || lease.state!=='held' || lease.id!==f.rootId || lease.target!==f.target || lease.generation!==c.generation || lease.epoch!==c.epoch || lease.selected!==f.selected || lease.before!==f.before || !gateClaim || JSON.stringify(gateClaim.claim)!==JSON.stringify(c) || gateClaim.claimDigest!==f.claimDigest || !ops || ops.id!==f.rootId || ops.epoch!==c.operationsEpoch || ops.revision!==c.operationsRevision || ops.digest!==c.operationsDigest || ops.anchorId!==c.anchorId || !history || history.restoreAuthorized!==false || history.revision!==c.operationsRevision || history.digest!==c.operationsDigest || history.anchorId!==c.anchorId || bookmark!==f.restored) throw new Error('restore evidence changed');
    return f;
  }
  async observe(input: { id: string; challenge: string }): Promise<string> {
    if (!input || !uuid(input.id) || !nonce(input.challenge) || !ident(this.env.HISTORY_KEY_ID)) throw new Error('invalid observation request');
    const before=await this.#observe(input.id), issued=Date.now(), body=bodyOf(before,input.challenge,issued,issued+60000,this.env.HISTORY_KEY_ID);
    const key=await crypto.subtle.importKey('pkcs8',decode(this.env.HISTORY_PRIVATE_KEY),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
    const signature=new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc.encode(JSON.stringify(body))));
    const pinned=await publicKey(this.env.HISTORY_PUBLIC_KEY);
    if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},pinned,signature,enc.encode(JSON.stringify(body)))) throw new Error('observation key differs');
    const after=await this.#observe(input.id);
    if (JSON.stringify(before)!==JSON.stringify(after)) throw new Error('restore evidence changed');
    return JSON.stringify([...body,'ecdsa-p256-sha256:'+Array.from(signature,x=>x.toString(16).padStart(2,'0')).join('')]);
  }
}
/** Independent provider/consumer reconciliation is not yet available. */
export class ConsumerObservationSigner extends WorkerEntrypoint<Env> {
  observe(): never { throw new Error('provider and consumer evidence unavailable'); }
}

/** One-use observation challenges; no operation activates a Worker or gate. */
export class ObservationVerifier extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx,env);
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS restore_observation_challenges (id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, challenge TEXT NOT NULL UNIQUE, expires INTEGER NOT NULL, consumed INTEGER NOT NULL)');
  }
  issue(input: { operationId: string }): { id: string; challenge: string; expires: number } {
    if (!input || !uuid(input.operationId)) throw new Error('invalid observation operation');
    const id=crypto.randomUUID(), challenge=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join(''), expires=Date.now()+60000;
    this.ctx.storage.sql.exec('INSERT INTO restore_observation_challenges VALUES (?,?,?,?,0)',id,input.operationId,challenge,expires);
    return {id,challenge,expires};
  }
  async verify(input: { id: string; evidence: string }): Promise<{ verified: true; evidenceDigest: string; currentStateVerified: false; providerConsumerVerified: false; activationAuthorized: false }> {
    if (!input || !uuid(input.id) || typeof input.evidence!=='string' || input.evidence.length>8192) throw new Error('invalid observation');
    const row=this.ctx.storage.sql.exec<{ operation_id:string; challenge:string; expires:number; consumed:number }>('SELECT operation_id,challenge,expires,consumed FROM restore_observation_challenges WHERE id=?',input.id).toArray()[0];
    if (!row || row.consumed!==0 || row.expires<=Date.now()) throw new Error('observation challenge unavailable');
    let a: unknown; try { a=JSON.parse(input.evidence); } catch { throw new Error('invalid observation'); }
    if (!Array.isArray(a) || a.length!==23 || JSON.stringify(a)!==input.evidence || a[0]!==DOMAIN || a[1]!=='history' || a[3]!==row.operation_id || a[5]!==this.env.TARGET_NAMESPACE || a[17]!==row.challenge || a[20]!==this.env.HISTORY_KEY_ID || a[21]!==false || typeof a[22]!=='string' || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(a[22])) throw new Error('observation differs');
    const claim: Claim={rootId:a[2],operationId:a[3],claimId:a[4],target:a[5],generation:a[6],epoch:a[7],restored:a[10],undo:a[11],operationsEpoch:a[12],operationsRevision:a[13],operationsDigest:a[14],anchorId:a[15]};
    const frozen: Frozen={rootId:a[2],operationId:a[3],target:a[5],selected:a[8],before:a[9],restored:a[10],undo:a[11],claim,claimDigest:a[16],activationAuthorized:false};
    if (await textHash(JSON.stringify(['cygnus.issuer-gate.restore-release-claim.v1',claim.rootId,claim.claimId,claim.operationId,claim.target,claim.generation,claim.epoch,claim.restored,claim.undo,claim.operationsEpoch,claim.operationsRevision,claim.operationsDigest,claim.anchorId]))!==a[16]) throw new Error('observation claim digest differs');
    if (JSON.stringify(bodyOf(frozen,a[17],a[18],a[19],a[20]))!==JSON.stringify(a.slice(0,22)) || a[18]>Date.now() || a[19]<=Date.now() || a[19]>row.expires+60000) throw new Error('observation expired');
    const [history, consumer]=await Promise.all([publicKey(this.env.HISTORY_PUBLIC_KEY),publicKey(this.env.CONSUMER_PUBLIC_KEY)]);
    const [h,c]=await Promise.all([crypto.subtle.exportKey('jwk',history),crypto.subtle.exportKey('jwk',consumer)]);
    if (h.x===c.x && h.y===c.y) throw new Error('observation authorities must be independent');
    const sig=Uint8Array.from((a[22] as string).slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},history,sig,enc.encode(JSON.stringify(a.slice(0,22))))) throw new Error('observation signature invalid');
    const digest=await textHash(input.evidence);
    if (!ident(this.env.OBSERVATION_NAMESPACE)) throw new Error('observation archive unavailable');
    const key=`v2-restore-observation/${this.env.OBSERVATION_NAMESPACE}/${this.env.TARGET_NAMESPACE}/${row.challenge}`;
    // This independently retained create-only marker must be protected from
    // deletion and replacement by control-plane policy. A lost put response
    // fails closed: retry cannot consume the same observation again.
    const marker=JSON.stringify(['cygnus.v2-restore.observation-consumed.v1',row.operation_id,row.challenge,digest]);
    const written=await this.env.OBSERVATION_ARCHIVE.put(key,marker,{onlyIf:new Headers({'If-None-Match':'*'})});
    if (!written) throw new Error('observation already consumed');
    this.ctx.storage.transactionSync(()=>{
      const updated=this.ctx.storage.sql.exec('UPDATE restore_observation_challenges SET consumed=1 WHERE id=? AND operation_id=? AND challenge=? AND expires=? AND consumed=0 AND expires>? RETURNING id',input.id,row.operation_id,row.challenge,row.expires,Date.now()).toArray();
      if (updated.length!==1 || a[19]<=Date.now()) throw new Error('observation challenge unavailable');
    });
    return {verified:true,evidenceDigest:digest,currentStateVerified:false,providerConsumerVerified:false,activationAuthorized:false};
  }
}
export class EvidenceVerification extends WorkerEntrypoint<Env> {
  #state() { return this.env.VERIFIER.getByName('verification'); }
  issue(input: { operationId:string }) { return this.#state().issue(input); }
  verify(input: { id:string; evidence:string }) { return this.#state().verify(input); }
}
export default { fetch(): Response { return new Response('Not Found',{status:404}); } };
