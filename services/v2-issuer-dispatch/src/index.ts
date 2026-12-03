import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import type { Issuance } from '../../issuer/src/index';

type Admission = { id: string; kind: 'issuer-v2-dispatch'; epoch: number; capability: string };
type Result = { itemId: string; digest: string };
type LedgerStep = 'capacity' | 'claim' | 'receipt' | 'complete';
type LedgerIntent = { step: LedgerStep; revision: number; intentDigest: string; state: 'pending' | 'acknowledged' | 'reconciled' | 'fencing_absent' | 'absent' };
type ReceiptIntent = {path:string;version:number;digest:string;state:'pending'|'acknowledged'|'reconciled'|'absent'};
type State = { target:{path:string;version:number}; issuanceBytes?:string; receiptIntent?:ReceiptIntent; ledgerIntent?: LedgerIntent; id: string; capability: string; expectedEpoch?:number; epoch: number | null; phase: 'epoch-fenced' | 'beginning' | 'admitted' | 'dispatching' | 'recovered' | 'result' | 'finished' | 'cancelled' | 'draining' | 'drained' | 'cancelling'; result?: Result };
interface Env {
  DISPATCH: DurableObjectNamespace<Dispatch>;
  DISPATCH_ENABLED: string;
  DISPATCH_COMPLETION_RECOVERY_ENABLED:string;
  ISSUER_RECONCILE_PROOF:{assertReconcile(input:Admission):Promise<void>};
  GATE_COMPLETION_RECOVERY:{reconcile(input:{issuance:Issuance;admission:Admission}):Promise<{itemId:string;digest:string;receiptDigest:string;quiescenceProven:false;promotionAuthorized:false}>};
  OPERATIONS_RESTORE: { pause(): Promise<{ epoch: number; maintenance: boolean; outstanding: number }>; status(): Promise<{ epoch: number; maintenance: boolean; outstanding: number; restoreLease: unknown | null }> };
  ADMISSIONS: { runningEpoch():Promise<{epoch:number}>; fencedAbsent(input:{id:string;kind:'issuer-v2-dispatch';capability:string;expectedEpoch:number}):Promise<{state:'fenced_absent';epoch:number}>; begin(input: { id: string; kind: 'issuer-v2-dispatch'; capability: string; expectedEpoch:number }): Promise<Admission>; assertEpoch(input: Admission): Promise<void>; finish(input: Admission): Promise<void>; reconcile(input: { id: string; kind: 'issuer-v2-dispatch'; capability: string }): Promise<{ state: 'absent' } | { state: 'active' | 'completed' | 'cancelled'; epoch: number }>; cancel(input: { id: string; kind: 'issuer-v2-dispatch'; capability: string }): Promise<{ state: 'cancelled'; epoch: number }>; lookup(input: { id: string; kind: 'issuer-v2-dispatch'; capability: string }): Promise<{ state: 'absent' } | { state: 'active' | 'completed' | 'cancelled'; epoch: number }>; cancelUnderRestore(input: { id: string; kind: 'issuer-v2-dispatch'; capability: string; restoreId: string; restoreEpoch: number }): Promise<{ state: 'cancelled'; epoch: number }> };
  ISSUER_LEDGER: { reconcile(input: { admission: Admission; expectedRevision: number; step: LedgerStep; intentDigest: string }): Promise<void>; fenceAbsent(input: { admission: Admission; expectedRevision: number; step: LedgerStep; intentDigest: string; jobId: string }): Promise<void> };
  VAULT_RECEIPT_RECOVERY: {reconcileIssuerReceipt(input:{admission:Admission;path:string;jobId:string;version:number;digest:string}):Promise<{revision:number}>; fenceAbsentIssuerReceipt(input:{admission:Admission;path:string;jobId:string;version:number;digest:string}):Promise<{revision:number}>; inspectIssuerReceiptRecovery(input:{admission:Admission;path:string;jobId:string;version:number;digest:string}):Promise<{outcome:'committed'|'absent';revision:number}>};
  SCHEDULER_PROOF: { assertIssuance(input: { admission: Admission; issuance: Issuance }): Promise<void> };
  GUARDED_ISSUER: { issue(input: { issuance: Issuance; admission: Admission }): Promise<Result> };
}
const uuid = (v: unknown): v is string => typeof v === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
const validResult = (r: Result): boolean => !!r && typeof r.itemId === 'string' && r.itemId.length > 0 && r.itemId.length <= 512 && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(r.digest);
const issuanceFields=['accountId','jobId','path','previousExpiresAt','probeUrl','refreshSeconds','serviceTokenId','version'] as const;
/** Preserve exactly the JSON signed by the gate, while excluding unknown data. */
function issuanceBytes(input:Issuance,allowLegacyExtras=false):string {
  if(!input || typeof input!=='object' || Array.isArray(input) ||
    !issuanceFields.every(field=>Object.hasOwn(input,field)) || (!allowLegacyExtras && Object.keys(input).sort().join(',')!==issuanceFields.join(',')) ||
    !uuid(input.jobId) || typeof input.path!=='string' || !input.path || input.path.length>512 ||
    typeof input.accountId!=='string' || !input.accountId || typeof input.serviceTokenId!=='string' || !input.serviceTokenId ||
    typeof input.probeUrl!=='string' || !input.probeUrl || !Number.isSafeInteger(input.version) || input.version<1 ||
    !Number.isSafeInteger(input.previousExpiresAt) || !Number.isSafeInteger(input.refreshSeconds) || input.refreshSeconds<1)throw Error('invalid issuer job');
  let body:string;try{body=JSON.stringify(input);}catch{throw Error('invalid issuer job');}
  if(typeof body!=='string' || new TextEncoder().encode(body).byteLength>32768)throw Error('invalid issuer job');return body;
}
function retainedIssuance(body:unknown):Issuance {
  if(typeof body!=='string' || new TextEncoder().encode(body).byteLength>32768)throw Error('issuer original request unavailable');
  let value:Issuance;try{value=JSON.parse(body);}catch{throw Error('issuer original request unavailable');}
  if(issuanceBytes(value)!==body)throw Error('issuer original request unavailable');return value;
}
function admission(state: State): Admission {
  if (!Number.isSafeInteger(state.epoch) || (state.epoch ?? 0) < 1) throw new Error('conflict: issuer admission unavailable');
  return { id: state.id, kind: 'issuer-v2-dispatch', epoch: state.epoch as number, capability: state.capability };
}
/** One durable dispatch per job. This namespace is excluded from Scheduler PITR. */
export class Dispatch extends DurableObject<Env> {
  #busy = false;
  #intentBusy = false;
  #reconcilingLedger = false;
  async issue(input: Issuance): Promise<Result> {
    if (this.env.DISPATCH_ENABLED !== 'true') throw new Error('conflict: issuer dispatch disabled');
    input=structuredClone(input);const originalBytes=issuanceBytes(input);input=retainedIssuance(originalBytes);
    if (this.#busy) throw new Error('conflict: issuer dispatch busy');
    this.#busy = true;
    try {
      const id = `issuer:${input.jobId}`;
      if (await this.ctx.storage.get<State>('state')) throw new Error('conflict: issuer dispatch already recorded');
      const observed=await this.env.ADMISSIONS.runningEpoch();
      if(!observed||!Number.isSafeInteger(observed.epoch)||observed.epoch<1) throw new Error('conflict: issuer running epoch unavailable');
      const random = crypto.getRandomValues(new Uint8Array(32));
      const state: State = { target:{path:input.path,version:input.version}, issuanceBytes:originalBytes, id, capability: `cap:v1:${Array.from(random, x => x.toString(16).padStart(2, '0')).join('')}`, epoch: null, expectedEpoch:observed.epoch, phase: 'beginning' };
      await this.ctx.storage.put('state', state);
      const held = await this.env.ADMISSIONS.begin({ id, kind: 'issuer-v2-dispatch', capability: state.capability, expectedEpoch:observed.epoch });
      if (!held || held.id !== id || held.kind !== 'issuer-v2-dispatch' || held.capability !== state.capability || !Number.isSafeInteger(held.epoch) || held.epoch !== observed.epoch) throw new Error('conflict: issuer admission differs');
      state.epoch = held.epoch; state.phase = 'admitted'; await this.ctx.storage.put('state', state);
      await this.env.ADMISSIONS.assertEpoch(held);
      await this.env.SCHEDULER_PROOF.assertIssuance({ admission: held, issuance: retainedIssuance(originalBytes) });
      await this.env.ADMISSIONS.assertEpoch(held);
      // A crash after this marker never automatically re-enters the provider.
      state.phase = 'dispatching'; await this.ctx.storage.put('state', state);
      const result = await this.env.GUARDED_ISSUER.issue({ issuance: retainedIssuance(originalBytes), admission: held });
      if (!validResult(result)) throw new Error('conflict: issuer result invalid');
      const finished = await this.ctx.storage.get<State>('state');
      if (!finished || finished.phase !== 'dispatching' || finished.id !== state.id || finished.capability !== state.capability || finished.ledgerIntent?.step !== 'complete' || finished.ledgerIntent.state !== 'acknowledged' || finished.receiptIntent?.state !== 'acknowledged') throw new Error('conflict: issuer ledger outcome requires recovery');
      finished.result = result; finished.phase = 'result'; await this.ctx.storage.put('state', finished);
      await this.env.ADMISSIONS.finish(held);
      finished.phase = 'finished'; await this.ctx.storage.put('state', finished);
      return result;
    } finally { this.#busy = false; }
  }
  // This private callback is bound only to the isolated issuer. Persist the
  // exact ledger step before sending a request that could commit it.
  async prepareLedgerIntent(input: { admission: Admission; step: LedgerStep; revision: number; intentDigest: string }): Promise<void> {
    if (!input || !['capacity', 'claim', 'receipt', 'complete'].includes(input.step) || !Number.isSafeInteger(input.revision) || input.revision < 1 || !/^sha256:[0-9a-f]{64}$/.test(input.intentDigest) || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer ledger intent unavailable');
    this.#intentBusy = true;
    try {
      await this.env.ADMISSIONS.assertEpoch(input.admission);
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.phase !== 'dispatching' || state.id !== input.admission.id || state.capability !== input.admission.capability || state.epoch !== input.admission.epoch || input.admission.kind !== 'issuer-v2-dispatch') throw new Error('conflict: issuer ledger admission differs');
      const prior = state.ledgerIntent;
      if (prior && prior.step === input.step && prior.revision === input.revision && prior.intentDigest === input.intentDigest && prior.state === 'pending') return;
      const sequence: LedgerStep[] = ['capacity', 'claim', 'receipt', 'complete'];
      if ((!prior && input.step !== 'capacity') || (prior && (prior.state !== 'acknowledged' || sequence.indexOf(input.step) !== sequence.indexOf(prior.step) + 1 || input.revision !== prior.revision + 1))) throw new Error('conflict: issuer ledger intent differs');
      if (input.step==='receipt' && state.receiptIntent?.state!=='acknowledged') throw new Error('conflict: Vault receipt intent unavailable');
      state.ledgerIntent = { step: input.step, revision: input.revision, intentDigest: input.intentDigest, state: 'pending' };
      await this.ctx.storage.put('state', state);
    } finally { this.#intentBusy = false; }
  }
  async acknowledgeLedgerIntent(input: { admission: Admission; step: LedgerStep; revision: number; intentDigest: string }): Promise<void> {
    if (!input || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer ledger intent unavailable');
    this.#intentBusy = true;
    try {
      await this.env.ADMISSIONS.assertEpoch(input.admission);
      const state = await this.ctx.storage.get<State>('state'), current = state?.ledgerIntent;
      if (!state || state.phase !== 'dispatching' || state.id !== input.admission.id || state.capability !== input.admission.capability || state.epoch !== input.admission.epoch || input.admission.kind !== 'issuer-v2-dispatch' || !current || current.step !== input.step || current.revision !== input.revision || current.intentDigest !== input.intentDigest || !['pending', 'acknowledged'].includes(current.state)) throw new Error('conflict: issuer ledger intent differs');
      current.state = 'acknowledged'; await this.ctx.storage.put('state', state);
    } finally { this.#intentBusy = false; }
  }
  /** The issuer stores only this digest and target before the Vault RPC. */
  async prepareReceiptIntent(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<void> {
    if (!input || !uuid(input.jobId) || input.admission?.id!==`issuer:${input.jobId}` || typeof input.path!=='string' || !input.path || input.path.length>512 || !Number.isSafeInteger(input.version) || input.version<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest) || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer receipt intent unavailable');
    this.#intentBusy=true;
    try {
      await this.env.ADMISSIONS.assertEpoch(input.admission);
      const state=await this.ctx.storage.get<State>('state');
      if (!state || state.phase!=='dispatching' || state.id!==input.admission.id || state.capability!==input.admission.capability || state.epoch!==input.admission.epoch || input.admission.kind!=='issuer-v2-dispatch' || state.target?.path!==input.path || state.target?.version!==input.version || state.ledgerIntent?.step!=='claim' || state.ledgerIntent.state!=='acknowledged') throw new Error('conflict: issuer receipt admission differs');
      const prior=state.receiptIntent;
      if (prior && prior.path===input.path && prior.version===input.version && prior.digest===input.digest && prior.state==='pending') return;
      if (prior) throw new Error('conflict: issuer receipt intent differs');
      state.receiptIntent={path:input.path,version:input.version,digest:input.digest,state:'pending'};
      await this.ctx.storage.put('state',state);
    } finally { this.#intentBusy=false; }
  }
  async acknowledgeReceiptIntent(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<void> {
    if (!input || !uuid(input.jobId) || input.admission?.id!==`issuer:${input.jobId}` || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer receipt intent unavailable');
    this.#intentBusy=true;
    try {
      await this.env.ADMISSIONS.assertEpoch(input.admission);
      const state=await this.ctx.storage.get<State>('state'),intent=state?.receiptIntent;
      if (!state || state.phase!=='dispatching' || state.id!==input.admission.id || state.capability!==input.admission.capability || state.epoch!==input.admission.epoch || input.admission.kind!=='issuer-v2-dispatch' || state.target?.path!==input.path || state.target?.version!==input.version || !intent || intent.path!==input.path || intent.version!==input.version || intent.digest!==input.digest || !['pending','acknowledged'].includes(intent.state)) throw new Error('conflict: issuer receipt intent differs');
      intent.state='acknowledged';await this.ctx.storage.put('state',state);
    } finally { this.#intentBusy=false; }
  }
  /** Resolve only the durable receipt tuple; provider outcome remains unknown. */
  async reconcileReceipt(input:{jobId:string}):Promise<{outcome:'committed'|'absent';requiresRecovery:true}> {
    if (!input || !uuid(input.jobId) || this.#busy || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer receipt recovery unavailable');
    this.#reconcilingLedger=true;
    try {
      const state=await this.ctx.storage.get<State>('state'),intent=state?.receiptIntent;
      if (!state || state.id!==`issuer:${input.jobId}` || state.phase!=='dispatching' || !intent || !state.target || state.target.path!==intent.path || state.target.version!==intent.version || !['pending','acknowledged','reconciled','absent'].includes(intent.state)) throw new Error('conflict: issuer receipt outcome requires recovery');
      const held=admission(state),request={admission:held,path:intent.path,jobId:input.jobId,version:intent.version,digest:intent.digest};
      try { await this.env.OPERATIONS_RESTORE.pause(); }
      catch { await this.env.ADMISSIONS.reconcile({id:held.id,kind:held.kind,capability:held.capability});await this.env.OPERATIONS_RESTORE.pause(); }
      const status=await this.env.OPERATIONS_RESTORE.status();
      if (!status.maintenance || status.restoreLease) throw new Error('conflict: issuer maintenance unavailable');
      let observed:{outcome:'committed'|'absent';revision:number};
      try { observed=await this.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery(request); }
      catch {
        try { await this.env.VAULT_RECEIPT_RECOVERY.reconcileIssuerReceipt(request); observed=await this.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery(request); }
        catch { await this.env.VAULT_RECEIPT_RECOVERY.fenceAbsentIssuerReceipt(request); observed=await this.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery(request); }
      }
      if (!observed || !['committed','absent'].includes(observed.outcome) || !Number.isSafeInteger(observed.revision) || observed.revision<1) throw new Error('conflict: issuer receipt recovery differs');
      const after=await this.ctx.storage.get<State>('state');
      if (!after || after.phase!=='dispatching' || after.id!==state.id || after.epoch!==state.epoch || after.capability!==state.capability || JSON.stringify(after.target)!==JSON.stringify(state.target) || JSON.stringify(after.receiptIntent)!==JSON.stringify(state.receiptIntent)) throw new Error('conflict: issuer receipt intent changed');
      after.receiptIntent!.state=observed.outcome==='committed'?'reconciled':'absent';await this.ctx.storage.put('state',after);
      return {outcome:observed.outcome,requiresRecovery:true};
    } finally { this.#reconcilingLedger=false; }
  }
  async reconcileLedger(input: { jobId: string }): Promise<{ reconciled: true; requiresRecovery: true }> {
    if (!input || !uuid(input.jobId) || this.#busy || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer ledger recovery unavailable');
    this.#reconcilingLedger = true;
    try {
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.id !== `issuer:${input.jobId}` || state.phase !== 'dispatching' || !state.ledgerIntent || !['pending', 'acknowledged', 'reconciled', 'fencing_absent'].includes(state.ledgerIntent.state)) throw new Error('conflict: issuer ledger outcome requires recovery');
      const held = admission(state);
      try { await this.env.OPERATIONS_RESTORE.pause(); }
      catch { await this.env.ADMISSIONS.reconcile({ id: held.id, kind: held.kind, capability: held.capability }); await this.env.OPERATIONS_RESTORE.pause(); }
      const status = await this.env.OPERATIONS_RESTORE.status();
      if (!status.maintenance || status.restoreLease) throw new Error('conflict: issuer maintenance unavailable');
      await this.env.ISSUER_LEDGER.reconcile({ admission: held, expectedRevision: state.ledgerIntent.revision, step: state.ledgerIntent.step, intentDigest: state.ledgerIntent.intentDigest });
      const after = await this.ctx.storage.get<State>('state');
      if (!after || after.phase !== 'dispatching' || after.id !== state.id || after.epoch !== state.epoch || after.capability !== state.capability || JSON.stringify(after.ledgerIntent) !== JSON.stringify(state.ledgerIntent)) throw new Error('conflict: issuer ledger intent changed');
      after.ledgerIntent!.state = 'reconciled'; await this.ctx.storage.put('state', after);
      return { reconciled: true, requiresRecovery: true };
    } finally { this.#reconcilingLedger = false; }
  }
  // The ledger atomically burns this exact unsent revision. A committed or
  // in-flight original action cannot be mistaken for absence. This never
  // resolves provider issuance and never releases either admission.
  async fenceAbsentLedger(input: { jobId: string }): Promise<{ fenced: true; requiresRecovery: true }> {
    if (!input || !uuid(input.jobId) || this.#busy || this.#intentBusy || this.#reconcilingLedger) throw new Error('conflict: issuer ledger recovery unavailable');
    this.#reconcilingLedger = true;
    try {
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.id !== `issuer:${input.jobId}` || state.phase !== 'dispatching' || !state.ledgerIntent || !['pending', 'fencing_absent', 'absent'].includes(state.ledgerIntent.state)) throw new Error('conflict: issuer ledger outcome requires recovery');
      const held = admission(state);
      try { await this.env.OPERATIONS_RESTORE.pause(); }
      catch { await this.env.ADMISSIONS.reconcile({ id: held.id, kind: held.kind, capability: held.capability }); await this.env.OPERATIONS_RESTORE.pause(); }
      const status = await this.env.OPERATIONS_RESTORE.status();
      if (!status.maintenance || status.restoreLease) throw new Error('conflict: issuer maintenance unavailable');
      if (state.ledgerIntent.state === 'pending') { state.ledgerIntent.state = 'fencing_absent'; await this.ctx.storage.put('state', state); }
      await this.env.ISSUER_LEDGER.fenceAbsent({ admission: held, expectedRevision: state.ledgerIntent.revision, step: state.ledgerIntent.step, intentDigest: state.ledgerIntent.intentDigest, jobId: input.jobId });
      const after = await this.ctx.storage.get<State>('state');
      if (!after || after.phase !== 'dispatching' || after.id !== state.id || after.epoch !== state.epoch || after.capability !== state.capability || JSON.stringify(after.ledgerIntent) !== JSON.stringify(state.ledgerIntent)) throw new Error('conflict: issuer ledger intent changed');
      after.ledgerIntent!.state = 'absent'; await this.ctx.storage.put('state', after);
      return { fenced: true, requiresRecovery: true };
    } finally { this.#reconcilingLedger = false; }
  }
  // Admin-only recovery. A durable local phase proves that no provider call
  // was sent; a paused Operations admission fences any delayed continuation.
  async reconcileUndispatched(input: { jobId: string }): Promise<{ drained: true }> {
    if (!input || !uuid(input.jobId) || this.#busy) throw new Error('conflict: issuer reconciliation unavailable');
    this.#busy = true;
    try {
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.id !== `issuer:${input.jobId}` || !['epoch-fenced', 'beginning', 'admitted', 'draining', 'cancelling', 'drained', 'cancelled'].includes(state.phase)) throw new Error('conflict: issuer outcome requires recovery');
      const request = { id: state.id, kind: 'issuer-v2-dispatch' as const, capability: state.capability };
      // A pending exact begin can prevent pause; reconcile only that same
      // capability-bound journal action, then pause before any drain.
      try { await this.env.OPERATIONS_RESTORE.pause(); }
      catch { await this.env.ADMISSIONS.reconcile(request); await this.env.OPERATIONS_RESTORE.pause(); }
      const status = await this.env.OPERATIONS_RESTORE.status();
      if (!status.maintenance || status.restoreLease) throw new Error('conflict: issuer maintenance unavailable');
      const observed = await this.env.ADMISSIONS.reconcile(request);
      if(state.phase==='epoch-fenced') {if(observed.state!=='absent' || !Number.isSafeInteger(state.expectedEpoch)) throw new Error('conflict: issuer epoch evidence unavailable');const proof=await this.env.ADMISSIONS.fencedAbsent({...request,expectedEpoch:state.expectedEpoch!});if(proof.state!=='fenced_absent'||proof.epoch<=state.expectedEpoch!) throw new Error('conflict: issuer epoch evidence invalid');return {drained:true};}
      if (state.phase === 'drained' || state.phase === 'cancelled') {
        if ((state.phase === 'drained' && (observed.state !== 'completed' || observed.epoch !== state.epoch)) || (state.phase === 'cancelled' && (observed.state !== 'cancelled' || observed.epoch !== state.epoch))) throw new Error('conflict: issuer reconciliation differs');
        return { drained: true };
      }
      if (observed.state === 'active') {
        if (state.phase === 'cancelling' || (state.epoch !== null && state.epoch !== observed.epoch)) throw new Error('conflict: issuer admission differs');
        state.epoch = observed.epoch; state.phase = 'draining'; await this.ctx.storage.put('state', state);
        await this.env.ADMISSIONS.finish(admission(state));
        state.phase = 'drained'; await this.ctx.storage.put('state', state);
        return { drained: true };
      }
      if (observed.state === 'completed' && state.phase === 'draining' && state.epoch === observed.epoch) {
        state.phase = 'drained'; await this.ctx.storage.put('state', state); return { drained: true };
      }
      if ((observed.state === 'absent' || observed.state === 'cancelled') && ['beginning', 'cancelling'].includes(state.phase)) {
        if(observed.state==='absent' && Number.isSafeInteger(state.expectedEpoch)) {try {const proof=await this.env.ADMISSIONS.fencedAbsent({...request,expectedEpoch:state.expectedEpoch!});if(proof.state!=='fenced_absent'||proof.epoch<=state.expectedEpoch!) throw new Error('invalid epoch proof');state.phase='epoch-fenced';await this.ctx.storage.put('state',state);return {drained:true};}catch{/* exact cancellation remains the legacy fallback */}}
        state.phase = 'cancelling'; await this.ctx.storage.put('state', state);
        const cancelled = await this.env.ADMISSIONS.cancel(request);
        if (!cancelled || cancelled.state !== 'cancelled' || !Number.isSafeInteger(cancelled.epoch) || cancelled.epoch < 1 || (observed.state === 'cancelled' && observed.epoch !== cancelled.epoch)) throw new Error('conflict: issuer cancellation differs');
        state.epoch = cancelled.epoch; state.phase = 'cancelled'; await this.ctx.storage.put('state', state); return { drained: true };
      }
      throw new Error('conflict: issuer admission requires reconciliation');
    } finally { this.#busy = false; }
  }
  // Only a lease-scoped immutable cancellation can rule out a delayed begin.
  // Active, completed, admitted, and dispatching outcomes stay fenced; these
  // require independent gate/provider reconciliation before any drain.
  async cancelUndispatched(input: { jobId: string; restoreId: string; restoreEpoch: number }): Promise<{ cancelled: true }> {
    if (!input || !uuid(input.jobId) || !uuid(input.restoreId) || !Number.isSafeInteger(input.restoreEpoch) || input.restoreEpoch < 1 || this.#busy) throw new Error('conflict: issuer cancellation unavailable');
    this.#busy = true;
    try {
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.id !== `issuer:${input.jobId}` || !['epoch-fenced', 'beginning', 'cancelled'].includes(state.phase)) throw new Error('conflict: issuer outcome requires recovery');
      const request = { id: state.id, kind: 'issuer-v2-dispatch' as const, capability: state.capability };
      const observed = await this.env.ADMISSIONS.lookup(request);
      if (observed.state !== 'absent' && observed.state !== 'cancelled') throw new Error('conflict: issuer admission requires reconciliation');
      if(observed.state==='absent' && Number.isSafeInteger(state.expectedEpoch)) {try {const proof=await this.env.ADMISSIONS.fencedAbsent({...request,expectedEpoch:state.expectedEpoch!});if(proof.state!=='fenced_absent'||proof.epoch<=state.expectedEpoch!)throw new Error('invalid epoch proof');state.phase='epoch-fenced';await this.ctx.storage.put('state',state);return {cancelled:true};}catch{/* exact cancellation remains the legacy fallback */}}
      if(state.phase==='epoch-fenced') throw new Error('conflict: issuer epoch evidence unavailable');
      const cancelled = await this.env.ADMISSIONS.cancelUnderRestore({ ...request, restoreId: input.restoreId, restoreEpoch: input.restoreEpoch });
      if (!cancelled || cancelled.state !== 'cancelled' || !Number.isSafeInteger(cancelled.epoch) || cancelled.epoch < 1 || (observed.state === 'cancelled' && observed.epoch !== cancelled.epoch)) throw new Error('conflict: issuer cancellation differs');
      state.epoch = cancelled.epoch; state.phase = 'cancelled'; await this.ctx.storage.put('state', state);
      return { cancelled: true };
    } finally { this.#busy = false; }
  }
  /** Capture a positively journaled result while retaining the Operations fence. */
  async reconcileCompleted(source:{issuance:Issuance}):Promise<{itemId:string;digest:string;quiescenceProven:false;promotionAuthorized:false}> {
    if(this.env.DISPATCH_COMPLETION_RECOVERY_ENABLED!=='true')throw Error('issuer completion recovery disabled');
    const input=structuredClone(source);if(!input || typeof input!=='object' || Array.isArray(input) || Object.keys(input).join(',')!=='issuance')throw Error('issuer completion recovery unavailable');
    const supplied=input.issuance;issuanceBytes(supplied,true);
    if(this.#busy || this.#intentBusy || this.#reconcilingLedger)throw Error('issuer completion recovery unavailable');
    this.#busy=true;
    try {
      const state=await this.ctx.storage.get<State>('state');
      if(!state)throw Error('issuer completion state unavailable');
      // Legacy records have no stored bytes. They may recover only if the
      // caller supplies the original serialization that the gate signed.
      const hasRetainedBytes=Object.hasOwn(state,'issuanceBytes');
      if(hasRetainedBytes)issuanceBytes(supplied);
      const i=hasRetainedBytes ? retainedIssuance(state.issuanceBytes) : supplied;
      if(issuanceFields.some(field=>i[field]!==supplied[field]) || state.id!==`issuer:${i.jobId}` || !['dispatching','recovered'].includes(state.phase) || state.target?.path!==i.path || state.target?.version!==i.version || state.ledgerIntent?.step!=='complete' || !['acknowledged','reconciled'].includes(state.ledgerIntent.state) || !state.receiptIntent || !['acknowledged','reconciled'].includes(state.receiptIntent.state) || state.receiptIntent.path!==i.path || state.receiptIntent.version!==i.version)throw Error('issuer completion state unavailable');
      const held=admission(state),ops=()=>this.env.ISSUER_RECONCILE_PROOF.assertReconcile(held);
      const maintenance=await this.env.OPERATIONS_RESTORE.status();if(!maintenance.maintenance || maintenance.restoreLease)throw Error('issuer maintenance unavailable');
      await ops();
      const exact=await this.env.GATE_COMPLETION_RECOVERY.reconcile({issuance:i,admission:held});
      if(!exact || !validResult(exact) || exact.quiescenceProven!==false || exact.promotionAuthorized!==false || exact.receiptDigest!==state.receiptIntent.digest)throw Error('issuer completion result differs');
      await this.env.ISSUER_LEDGER.reconcile({admission:held,expectedRevision:state.ledgerIntent.revision,step:'complete',intentDigest:state.ledgerIntent.intentDigest});
      const receipt=await this.env.VAULT_RECEIPT_RECOVERY.inspectIssuerReceiptRecovery({admission:held,path:i.path,jobId:i.jobId,version:i.version,digest:exact.receiptDigest});
      if(!receipt || receipt.outcome!=='committed' || !Number.isSafeInteger(receipt.revision) || receipt.revision<1)throw Error('issuer receipt differs');
      await ops();const result={itemId:exact.itemId,digest:exact.digest};
      await this.ctx.storage.transaction(async txn=>{const current=await txn.get<State>('state');if(JSON.stringify(current)!==JSON.stringify(state))throw Error('issuer completion state changed');if(state.phase==='recovered'){if(JSON.stringify(state.result)!==JSON.stringify(result))throw Error('issuer completion result changed');return;}await txn.put('state',{...state,phase:'recovered',result} satisfies State);});
      await ops();return {...result,quiescenceProven:false,promotionAuthorized:false};
    } finally {this.#busy=false;}
  }
  // Only finish an already durably captured provider result; never issue again.
  async reconcile(input: { jobId: string }): Promise<Result> {
    if (!input || !uuid(input.jobId) || this.#busy) throw new Error('conflict: issuer dispatch unavailable');
    this.#busy = true;
    try {
      const state = await this.ctx.storage.get<State>('state');
      if (!state || state.id !== `issuer:${input.jobId}` || !state.result || !validResult(state.result) || !['result', 'finished'].includes(state.phase)) throw new Error('conflict: issuer outcome requires recovery');
      if (state.phase === 'result') { await this.env.ADMISSIONS.finish(admission(state)); state.phase = 'finished'; await this.ctx.storage.put('state', state); }
      return state.result;
    } finally { this.#busy = false; }
  }
}
/** Only the rotation Workflow receives this binding. */
export class V2IssuerDispatch extends WorkerEntrypoint<Env> {
  issue(input: Issuance) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).issue(input); }
  reconcile(input: { jobId: string }) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).reconcile(input); }
}
/** Separate, restore-coordinator-only binding. */
export class V2IssuerLedgerIntents extends WorkerEntrypoint<Env> {
  prepare(input: { jobId: string; admission: Admission; step: LedgerStep; revision: number; intentDigest: string }) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).prepareLedgerIntent(input); }
  acknowledge(input: { jobId: string; admission: Admission; step: LedgerStep; revision: number; intentDigest: string }) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).acknowledgeLedgerIntent(input); }
}
/** Only the issuer may persist a provider-response commitment. */
export class V2IssuerReceiptIntents extends WorkerEntrypoint<Env> {
  prepare(input:{admission:Admission;path:string;jobId:string;version:number;digest:string}) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job');return this.env.DISPATCH.getByName(input.jobId).prepareReceiptIntent(input); }
  acknowledge(input:{admission:Admission;path:string;jobId:string;version:number;digest:string}) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job');return this.env.DISPATCH.getByName(input.jobId).acknowledgeReceiptIntent(input); }
}
export class V2IssuerDispatchRecovery extends WorkerEntrypoint<Env> {
  reconcileCompleted(input:{issuance:Issuance}) { if(!input?.issuance || !uuid(input.issuance.jobId))throw new Error('invalid issuer job');return this.env.DISPATCH.getByName(input.issuance.jobId).reconcileCompleted(input); }
  reconcileReceipt(input:{jobId:string}) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).reconcileReceipt(input); }
  fenceAbsentLedger(input: { jobId: string }) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).fenceAbsentLedger(input); }
  reconcileLedger(input: { jobId: string }) { if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job'); return this.env.DISPATCH.getByName(input.jobId).reconcileLedger(input); }
  reconcileUndispatched(input: { jobId: string }) {
    if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job');
    return this.env.DISPATCH.getByName(input.jobId).reconcileUndispatched(input);
  }
  cancelUndispatched(input: { jobId: string; restoreId: string; restoreEpoch: number }) {
    if (!input || !uuid(input.jobId)) throw new Error('invalid issuer job');
    return this.env.DISPATCH.getByName(input.jobId).cancelUndispatched(input);
  }
}
export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
