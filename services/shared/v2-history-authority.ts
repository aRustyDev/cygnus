import { verifyMigrationEvidence, type ExpectedMigrationEvidence } from './scheduler-history-receipt';
import { validateSchedulerDelta } from './scheduler-history-v2';
export { validateSchedulerDelta } from './scheduler-history-v2';

// The R2 journal is an independent rollback detector, not a substitute for
// administrative access controls or an independently pinned bootstrap anchor.
const DOMAIN = 'cygnus.scheduler-history.authority-event.v1';
const MAX_DELTA = 512 * 1024;
const encoder = new TextEncoder();
const tagPattern = /^hmac-sha256:v2:[0-9a-f]{64}$/;
type Sql = { exec(query: string, ...bindings: (string | number | null)[]): { toArray(): unknown[] } };
export interface AuthorityStorage { sql: Sql; transactionSync<T>(fn: () => T): T }
export interface AuthorityArchive {
  put(key: string, body: string, options: { onlyIf: Headers }): Promise<unknown | null>;
  get(key: string): Promise<{ size: number; text(): Promise<string> } | null>;
  head(key: string): Promise<unknown | null>;
  list(options: { prefix: string; limit: number }): Promise<{ objects: Array<{ key: string }>; truncated: boolean }>;
}
type Admission = { id: string; epoch: number; kind: string; capability: string };
type AdmissionVerifier = { id: string; epoch: number; kind: string; verifier: string };
export interface AuthorityControl { assertHistory(input: Admission): Promise<void>; assertHistoryReconcile(input: Admission): Promise<void>; assertAuditRead(input:Admission):Promise<void>; assertAuditDelivery(input:Admission):Promise<void> }
type State = { source: string; target: string; migration: string; anchor: string; anchorEvidence: string; receiptEvidence: string; base: number; baseTag: string; revision: number; head: string; lastBody: string; pending: string | null; pendingRevision: number | null; pendingAdmission: AdmissionVerifier | null; lastAdmission?: AdmissionVerifier | null };
export interface AuthorityConfig extends ExpectedMigrationEvidence {}

function fail(message: string): never { throw new Error(`scheduler history authority: ${message}`); }
function bytes(value: string): number { return encoder.encode(value).byteLength; }
function encodeKey(secret: string): Uint8Array<ArrayBuffer> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) fail('invalid key');
  let decoded: string;
  try { decoded = atob(secret); } catch { return fail('invalid key'); }
  if (decoded.length !== 32 || btoa(decoded) !== secret) fail('invalid key');
  return Uint8Array.from(decoded, c => c.charCodeAt(0));
}
async function mac(secret: string, fields: unknown[]): Promise<string> {
  const key = await crypto.subtle.importKey('raw', encodeKey(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const result = await crypto.subtle.sign('HMAC', key, encoder.encode(JSON.stringify(fields)));
  return 'hmac-sha256:v2:' + Array.from(new Uint8Array(result), b => b.toString(16).padStart(2, '0')).join('');
}
async function verifyMac(secret: string, fields: unknown[], value: string): Promise<boolean> {
  if (!tagPattern.test(value)) return false;
  const raw = Uint8Array.from(value.slice('hmac-sha256:v2:'.length).match(/../g)!, part => parseInt(part, 16));
  const key = await crypto.subtle.importKey('raw', encodeKey(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  return crypto.subtle.verify('HMAC', key, raw, encoder.encode(JSON.stringify(fields)));
}

/**
 * An independently deployed, append-only v2 history ledger. R2 objects must
 * be externally protected against overwrite/deletion and other writers.
 * Administrative ability to roll back or bypass both controls is out of scope.
 */
export class V2HistoryAuthority {
  constructor(private storage: AuthorityStorage, private archive: AuthorityArchive, private config: AuthorityConfig, private control: AuthorityControl) {
    storage.sql.exec('CREATE TABLE IF NOT EXISTS v2_history_authority (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)');
  }
  private prefix(): string { return `v2-history-authority/${this.config.targetNamespace}/${this.config.migrationId}/`; }
  private key(sequence: number): string { return `${this.prefix()}${String(sequence).padStart(16, '0')}.json`; }
  private state(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM v2_history_authority WHERE id=1').toArray()[0] as { state: string } | undefined;
    if (!row) return null;
    let state: State;
    try { state = JSON.parse(row.state) as State; } catch { return fail('invalid state'); }
    if (!state || state.source !== this.config.sourceNamespace || state.target !== this.config.targetNamespace || state.migration !== this.config.migrationId || state.anchor !== this.config.anchorId ||
        typeof state.anchorEvidence !== 'string' || state.anchorEvidence.length > 8192 || typeof state.receiptEvidence !== 'string' || state.receiptEvidence.length > 8192 ||
        typeof state.lastBody !== 'string' || state.lastBody.length > MAX_DELTA + 4096 ||
        !Number.isSafeInteger(state.base) || state.base < 1 || state.base >= Number.MAX_SAFE_INTEGER || !tagPattern.test(state.baseTag) || !Number.isSafeInteger(state.revision) || state.revision < state.base ||
        !tagPattern.test(state.head) || (state.pending === null) !== (state.pendingRevision === null) ||
        (state.pending !== null && (typeof state.pending !== 'string' || state.pendingRevision !== state.revision + 1)) ||
        ((state.pending === null || state.pending === 'bootstrap') ? state.pendingAdmission !== null :
          (!state.pendingAdmission || typeof state.pendingAdmission.id !== 'string' || !state.pendingAdmission.id || state.pendingAdmission.id.length > 256 ||
            !Number.isSafeInteger(state.pendingAdmission.epoch) || state.pendingAdmission.epoch < 1 || state.pendingAdmission.kind !== 'scheduler-v2-history-drain' || !tagPattern.test(state.pendingAdmission.verifier)))) fail('invalid state');
    return state;
  }
  private same(before: State): void { if (JSON.stringify(this.state()) !== JSON.stringify(before)) fail('state changed'); }
  private async event(state: State, revision: number, delta: string | null): Promise<{ body: string; digest: string }> {
    const fields = [DOMAIN, state.source, state.target, state.migration, state.anchor, state.base, state.baseTag, revision, state.head, delta];
    const digest = await mac(this.config.historyKey, fields);
    return { body: JSON.stringify([...fields, digest]), digest };
  }
  private async readExact(key: string, expected: string): Promise<boolean> {
    const object = await this.archive.get(key);
    if (!object || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > MAX_DELTA + 4096) return false;
    const body = await object.text();
    return bytes(body) === object.size && body === expected;
  }
  private async createExact(key: string, body: string): Promise<void> {
    try { await this.archive.put(key, body, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* Reconcile an uncertain write by exact readback. */ }
    if (!await this.readExact(key, body)) fail('archive write unavailable or differs');
  }
  private async verifyCurrent(state: State): Promise<void> {
    const sequence = state.revision - state.base;
    const evidence = await verifyMigrationEvidence(state.anchorEvidence, state.receiptEvidence, this.config);
    if (evidence.end !== state.base || evidence.finalCommitment !== state.baseTag) fail('bootstrap evidence differs');
    if (sequence === 0) {
      const expectedHead = await mac(this.config.historyKey, [DOMAIN, 'genesis', state.source, state.target, state.migration, state.anchor, state.base, state.baseTag, state.anchorEvidence, state.receiptEvidence]);
      if (state.head !== expectedHead || state.lastBody !== JSON.stringify([DOMAIN, 'genesis', state.source, state.target, state.migration, state.anchor, state.base, state.baseTag, expectedHead])) fail('genesis differs');
    } else {
      let fields: unknown;
      try { fields = JSON.parse(state.lastBody); } catch { return fail('current event invalid'); }
      if (!Array.isArray(fields) || fields.length !== 11 || JSON.stringify(fields) !== state.lastBody || fields[0] !== DOMAIN || fields[1] !== state.source ||
          fields[2] !== state.target || fields[3] !== state.migration || fields[4] !== state.anchor || fields[5] !== state.base || fields[6] !== state.baseTag ||
          fields[7] !== state.revision || typeof fields[8] !== 'string' || !tagPattern.test(fields[8]) || typeof fields[9] !== 'string' || fields[10] !== state.head) fail('current event differs');
      validateSchedulerDelta(fields[9] as string, state.revision);
      if (!await verifyMac(this.config.historyKey, fields.slice(0, 10), state.head)) fail('current event invalid');
    }
    if (!await this.readExact(this.key(sequence), state.lastBody)) fail('current archive unavailable or differs');
    this.same(state);
  }

  private async stable(state: State): Promise<void> {
    if (state.pending !== null) fail('archive rollback or pending operation');
    await this.verifyCurrent(state);
    if (await this.archive.head(this.key(state.revision - state.base + 1))) fail('archive rollback or pending operation');
    this.same(state);
  }

  // A v3 append is permitted only on a fully authenticated v3-from-genesis
  // chain. Looking only at the latest event would miss a legacy mixed prefix.
  private async scanAuditChain(state:State,candidate?:string):Promise<Array<{id:string;event:string}>> {
    const count=state.revision-state.base;
    if(!Number.isSafeInteger(count) || count<0 || count>32 || state.base>16 || state.revision+5>40 || (candidate!==undefined && (count>=32 || state.revision+6>40))) fail('audit history exceeds restorable bound');
    let previous=await mac(this.config.historyKey,[DOMAIN,'genesis',state.source,state.target,state.migration,state.anchor,state.base,state.baseTag,state.anchorEvidence,state.receiptEvidence]);
    const genesis=JSON.stringify([DOMAIN,'genesis',state.source,state.target,state.migration,state.anchor,state.base,state.baseTag,previous]);
    if(!await this.readExact(this.key(0),genesis)) fail('audit genesis unavailable or differs');
    const identities=new Map<string,string>();let totalBytes=0;
    for(let sequence=1;sequence<=count;sequence++) {
      const item=await this.archive.get(this.key(sequence));
      if(!item || !Number.isSafeInteger(item.size) || item.size<1 || item.size>MAX_DELTA+4096) fail('audit history unavailable');
      const body=await item.text();if(bytes(body)!==item.size) fail('audit history differs');
      let event:unknown;try{event=JSON.parse(body);}catch{return fail('audit history differs');}
      const revision=state.base+sequence;
      if(!Array.isArray(event) || event.length!==11 || JSON.stringify(event)!==body || event[0]!==DOMAIN || event[1]!==state.source || event[2]!==state.target || event[3]!==state.migration || event[4]!==state.anchor || event[5]!==state.base || event[6]!==state.baseTag || event[7]!==revision || event[8]!==previous || typeof event[9]!=='string' || typeof event[10]!=='string') fail('audit history differs');
      validateSchedulerDelta(event[9],revision);
      if((JSON.parse(event[9]) as {format:string}).format!=='cygnus-scheduler-delta-v3' || !await verifyMac(this.config.historyKey,event.slice(0,10),event[10])) fail('legacy or unauthenticated audit history');
      const changes=(JSON.parse(event[9]) as {changes:Array<{table:string;key:string;row:{event:string}|null}>}).changes,identity=changes.find(change=>change.table==='audit_identities');
      if(!identity || !identity.row || typeof identity.row.event!=='string' || identities.has(identity.key)) fail('audit identity reused');
      if((totalBytes+=bytes(identity.key)+bytes(identity.row.event))>MAX_DELTA) fail('audit history exceeds bound');
      identities.set(identity.key,identity.row.event);
      previous=event[10];
    }
    if(candidate!==undefined) {
      const proposed=(JSON.parse(candidate) as {changes:Array<{table:string;key:string}>}).changes.find(change=>change.table==='audit_identities');
      if(!proposed || identities.has(proposed.key)) fail('audit identity reused');
    }
    if(previous!==state.head) fail('audit history differs');
    this.same(state);
    return [...identities].map(([id,event])=>({id,event})).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
  }

  /** Compare both complete local audit tables with independently archived v3 history. */
  async verifyAuditSnapshot(input:{admission:Admission;outbox:Array<{id:string;event:string}>;identities:Array<{id:string;event:string}>}):Promise<void> {
    if(!input || !input.admission || input.admission.kind!=='scheduler-v2-read' || !Array.isArray(input.outbox) || !Array.isArray(input.identities) || input.outbox.length>32 || input.identities.length>32) fail('invalid audit observation');
    const check=(rows:Array<{id:string;event:string}>)=>{
      let size=0,previous='';
      for(const row of rows) {
        if(!row || Object.keys(row).sort().join(',')!=='event,id' || typeof row.id!=='string' || !row.id || row.id.length>512 || typeof row.event!=='string' || row.event.length>MAX_DELTA || (previous && row.id<=previous) || (size+=bytes(row.id)+bytes(row.event))>MAX_DELTA) fail('invalid audit observation');
        previous=row.id;
      }
    };
    check(input.outbox);check(input.identities);
    await this.control.assertAuditRead(input.admission);
    const state=this.state();if(!state || state.pending!==null) fail('audit history unavailable');
    await this.stable(state);
    const expected=await this.scanAuditChain(state);
    if(JSON.stringify(input.outbox)!==JSON.stringify(expected) || JSON.stringify(input.identities)!==JSON.stringify(expected)) fail('audit state differs');
    await this.control.assertAuditRead(input.admission);await this.stable(state);this.same(state);
  }

  /** Private audit-writer proof for one exact pending v3 event and held epoch. */
  async assertPendingAudit(input:{admission:Admission;id:string;event:string;expectedRevision:number;expectedDigest:string}):Promise<void> {
    if(!input || input.admission?.kind!=='scheduler-v2-audit-drain' || typeof input.id!=='string' || !input.id || input.id.length>512 || typeof input.event!=='string' || !input.event || input.event.length>MAX_DELTA || bytes(input.event)>MAX_DELTA || !Number.isSafeInteger(input.expectedRevision) || input.expectedRevision<1 || typeof input.expectedDigest!=='string' || !tagPattern.test(input.expectedDigest)) fail('invalid pending audit proof');
    await this.control.assertAuditDelivery(input.admission);
    const state=this.state();if(!state || state.pending!==null || state.revision!==input.expectedRevision || state.head!==input.expectedDigest) fail('audit head differs');
    await this.stable(state);
    const expected=await this.scanAuditChain(state);
    if(!expected.some(row=>row.id===input.id && row.event===input.event)) fail('pending audit event differs');
    await this.control.assertAuditDelivery(input.admission);await this.stable(state);this.same(state);
  }

  /** Bootstrap from externally pinned, separately authenticated evidence. */
  async bootstrap(input: { anchor: string; receipt: string }): Promise<{ revision: number; digest: string }> {
    if (!input || typeof input.anchor !== 'string' || typeof input.receipt !== 'string') fail('invalid bootstrap');
    const evidence = await verifyMigrationEvidence(input.anchor, input.receipt, this.config);
    if (evidence.end >= Number.MAX_SAFE_INTEGER) fail('baseline exhausted');
    const genesisHead = await mac(this.config.historyKey, [DOMAIN, 'genesis', evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, evidence.end, evidence.finalCommitment, input.anchor, input.receipt]);
    let state = this.state();
    if (state) {
      if (state.base !== evidence.end || state.baseTag !== evidence.finalCommitment || state.anchorEvidence !== input.anchor || state.receiptEvidence !== input.receipt) fail('bootstrap differs');
      if (state.pending === null) { await this.stable(state); return { revision: state.revision, digest: state.head }; }
      if (state.pendingRevision !== state.base + 1 || state.pending !== 'bootstrap') fail('bootstrap unavailable');
    } else {
      // A prior genesis is proof this database was rolled back before init.
      const listed = await this.archive.list({ prefix: this.prefix(), limit: 1 });
      if (!listed || !Array.isArray(listed.objects) || listed.objects.length !== 0 || listed.truncated !== false) fail('archive already initialized');
      const initial: State = { source: evidence.sourceNamespace, target: evidence.targetNamespace, migration: evidence.migrationId, anchor: evidence.anchorId,
        anchorEvidence: input.anchor, receiptEvidence: input.receipt, base: evidence.end, baseTag: evidence.finalCommitment, revision: evidence.end, head: genesisHead,
        lastBody: JSON.stringify([DOMAIN, 'genesis', evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, evidence.end, evidence.finalCommitment, genesisHead]),
        pending: 'bootstrap', pendingRevision: evidence.end + 1, pendingAdmission: null };
      this.storage.transactionSync(() => {
        if (this.state()) fail('bootstrap changed');
        this.storage.sql.exec('INSERT INTO v2_history_authority VALUES (1, ?)', JSON.stringify(initial));
      });
      state = initial;
    }
    const genesis = JSON.stringify([DOMAIN, 'genesis', state.source, state.target, state.migration, state.anchor, state.base, state.baseTag, genesisHead]);
    if (state.lastBody !== genesis) fail('genesis differs');
    const existing = await this.archive.list({ prefix: this.prefix(), limit: 2 });
    if (!existing || !Array.isArray(existing.objects) || existing.truncated !== false || existing.objects.length > 1 ||
        (existing.objects.length === 1 && existing.objects[0]?.key !== this.key(0)) || state.head !== genesisHead) fail('bootstrap rollback detected');
    this.same(state);
    await this.createExact(this.key(0), genesis);
    if (await this.archive.head(this.key(1))) fail('bootstrap rollback detected');
    this.storage.transactionSync(() => { this.same(state!); this.storage.sql.exec('UPDATE v2_history_authority SET state=? WHERE id=1', JSON.stringify({ ...state!, pending: null, pendingRevision: null })); });
    return { revision: state.revision, digest: state.head };
  }

  async recordSchedulerDelta(input: { revision: number; delta: string; admission: Admission }): Promise<{ revision: number; digest: string }> {
    if (!input || !input.admission || typeof input.admission.id !== 'string' || !input.admission.id || input.admission.id.length > 256 ||
        !Number.isSafeInteger(input.admission.epoch) || input.admission.epoch < 1 || input.admission.kind !== 'scheduler-v2-history-drain' ||
        typeof input.admission.capability !== 'string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.admission.capability)) fail('invalid admission');
    validateSchedulerDelta(input.delta, input.revision);
    await this.control.assertHistory(input.admission);
    const admissionFields = ['cygnus.v2-authority.pending-admission.v1', this.config.targetNamespace, this.config.migrationId,
      input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability];
    let state = this.state();
    if (!state) fail('not bootstrapped');
    if (state.pending === 'bootstrap') fail('bootstrap pending');
    if (state.pending === null && input.revision === state.revision) {
      await this.stable(state);
      if (state.revision === state.base) fail('cannot replay baseline as delta');
      const object = await this.archive.get(this.key(state.revision - state.base));
      if (!object || object.size > MAX_DELTA + 4096) fail('archive unavailable');
      const raw = await object.text();
      let fields: unknown;
      try { fields = JSON.parse(raw); } catch { return fail('archive differs'); }
      if (!Array.isArray(fields) || fields.length !== 11 || fields[9] !== input.delta || fields[10] !== state.head || JSON.stringify(fields) !== raw) fail('divergent replay');
      if (!await verifyMac(this.config.historyKey, fields.slice(0, 10), state.head)) fail('archive differs');
      const prior = state.lastAdmission;
      const completionFields = ['cygnus.v2-authority.completed-admission.v1', this.config.targetNamespace, this.config.migrationId, input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability, input.revision, fields[8], input.delta];
      if (!prior || prior.id !== input.admission.id || prior.kind !== input.admission.kind || prior.epoch !== input.admission.epoch || !await verifyMac(this.config.historyKey,completionFields,prior.verifier)) fail('divergent replay admission');
      await this.control.assertHistory(input.admission);
      this.same(state);
      return { revision: state.revision, digest: state.head };
    }
    // Historical v2 events remain verifiable/reconcilable, but appending a
    // new unauthenticated-audit delta would make v3 restoration ambiguous.
    if ((JSON.parse(input.delta) as {format:string}).format!=='cygnus-scheduler-delta-v3') fail('legacy audit delta cannot be appended');
    if (input.revision !== state.revision + 1 || !Number.isSafeInteger(input.revision)) fail('revision is not consecutive');
    await this.scanAuditChain(state,input.delta);
    if (state.pending === null) {
      await this.stable(state);
      const before = state;
      const verifier = await mac(this.config.historyKey, admissionFields);
      const pending: State = { ...state, pending: input.delta, pendingRevision: input.revision,
        pendingAdmission: { id: input.admission.id, epoch: input.admission.epoch, kind: input.admission.kind, verifier } };
      this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE v2_history_authority SET state=? WHERE id=1', JSON.stringify(pending)); });
      state = pending;
    } else if (state.pendingRevision !== input.revision || state.pending !== input.delta || state.pendingAdmission?.id !== input.admission.id ||
        state.pendingAdmission.epoch !== input.admission.epoch || state.pendingAdmission.kind !== input.admission.kind ||
        !await verifyMac(this.config.historyKey, admissionFields, state.pendingAdmission.verifier)) fail('pending delta differs');
    const sequence = input.revision - state.base;
    await this.verifyCurrent(state);
    if (await this.archive.head(this.key(sequence + 1))) fail('archive rollback detected');
    this.same(state);
    await this.control.assertHistory(input.admission);
    const event = await this.event(state, input.revision, input.delta);
    await this.createExact(this.key(sequence), event.body);
    if (await this.archive.head(this.key(sequence + 1))) fail('archive rollback detected');
    await this.control.assertHistory(input.admission);
    const completionFields = ['cygnus.v2-authority.completed-admission.v1', this.config.targetNamespace, this.config.migrationId, input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability, input.revision, state.head, input.delta];
    const lastAdmission = { ...state.pendingAdmission!, verifier: await mac(this.config.historyKey, completionFields) };
    await this.control.assertHistory(input.admission);
    this.storage.transactionSync(() => { this.same(state!); this.storage.sql.exec('UPDATE v2_history_authority SET state=? WHERE id=1', JSON.stringify({ ...state!, revision: input.revision, head: event.digest, lastBody: event.body, pending: null, pendingRevision: null, lastAdmission, pendingAdmission: null })); });
    return { revision: input.revision, digest: event.digest };
  }

  /** Maintenance-only, read-existing recovery; never issues an R2 write.
   * A missing event remains uncertain even when no write is visible.
   */
  async reconcileSchedulerDelta(input: { revision: number; delta: string; previousDigest: string; admission: Admission }): Promise<{revision:number;digest:string}> {
    if (!input || !input.admission || input.admission.kind !== 'scheduler-v2-history-drain' || !tagPattern.test(input.previousDigest)) fail('invalid recovery request');
    validateSchedulerDelta(input.delta, input.revision);
    await this.control.assertHistoryReconcile(input.admission);
    const state = this.state(); if (!state || state.pending === 'bootstrap') fail('recovery unavailable');
    const admissionFields = ['cygnus.v2-authority.pending-admission.v1', this.config.targetNamespace, this.config.migrationId, input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability];
    const verifier = state.pending === null ? state.lastAdmission : state.pendingAdmission;
    const verifierFields = state.pending === null ? ['cygnus.v2-authority.completed-admission.v1', this.config.targetNamespace, this.config.migrationId, input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability, input.revision, input.previousDigest, input.delta] : admissionFields;
    if (!verifier || verifier.id !== input.admission.id || verifier.epoch !== input.admission.epoch || verifier.kind !== input.admission.kind || !await verifyMac(this.config.historyKey, verifierFields, verifier.verifier)) fail('recovery admission differs');
    if (state.pending === null) {
      if (state.revision !== input.revision || state.revision <= state.base) fail('recovery is not committed');
      await this.stable(state);
      let fields: unknown; try { fields = JSON.parse(state.lastBody); } catch { return fail('recovery event invalid'); }
      if (!Array.isArray(fields) || fields.length !== 11 || fields[8] !== input.previousDigest || fields[9] !== input.delta || fields[10] !== state.head || !await verifyMac(this.config.historyKey, fields.slice(0,10), state.head)) fail('recovery event differs');
      await this.control.assertHistoryReconcile(input.admission); this.same(state);
      return {revision:state.revision,digest:state.head};
    }
    if (state.pendingRevision !== input.revision || state.revision + 1 !== input.revision || state.head !== input.previousDigest || state.pending !== input.delta) fail('recovery pending differs');
    await this.verifyCurrent(state);
    const event = await this.event(state,input.revision,input.delta), sequence=input.revision-state.base;
    // Positive, exact readback only. Absence is never interpreted as quiescence.
    if (!await this.readExact(this.key(sequence),event.body) || await this.archive.head(this.key(sequence+1))) fail('recovery archive unavailable or differs');
    const completionFields = ['cygnus.v2-authority.completed-admission.v1', this.config.targetNamespace, this.config.migrationId, input.admission.id, input.admission.kind, input.admission.epoch, input.admission.capability, input.revision, input.previousDigest, input.delta];
    const lastAdmission = {...state.pendingAdmission!, verifier:await mac(this.config.historyKey,completionFields)};
    await this.control.assertHistoryReconcile(input.admission);
    this.storage.transactionSync(() => { this.same(state); this.storage.sql.exec('UPDATE v2_history_authority SET state=? WHERE id=1', JSON.stringify({...state,revision:input.revision,head:event.digest,lastBody:event.body,pending:null,pendingRevision:null,lastAdmission,pendingAdmission:null})); });
    return {revision:input.revision,digest:event.digest};
  }

  private async retirementBody(state: State, input: {id:string;epoch:number;capability:string;contextDigest:string}): Promise<{body:string;seal:string}> {
    if (!input || typeof input.id !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.id) ||
        !Number.isSafeInteger(input.epoch) || input.epoch < 1 || typeof input.capability !== 'string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.capability) ||
        typeof input.contextDigest !== 'string' || !tagPattern.test(input.contextDigest)) fail('invalid retirement seal');
    const capability = await mac(this.config.historyKey, [DOMAIN, 'retired-capability', state.target, state.migration, input.id, input.epoch, input.capability, input.contextDigest]);
    const fields = [DOMAIN, 'retired-seal', state.source, state.target, state.migration, state.anchor, state.base, state.baseTag, state.revision, state.head, input.id, input.epoch, input.contextDigest, capability];
    const seal = await mac(this.config.historyKey, fields);
    return { body: JSON.stringify([...fields, seal]), seal };
  }

  /** Exact marker observation only. Does not attest that the lease is current. */
  async observeRetiredHead(input: {id:string;epoch:number;capability:string;contextDigest:string}): Promise<{revision:number;digest:string;seal:string;slotKey:string;scope:'scheduler-history-next-slot';leaseCurrent:false;quiescenceVerified:false;restoreAuthorized:false;activationAuthorized:false}|null> {
    input = structuredClone(input);
    const state = this.state(); if (!state || state.pending !== null) fail('retirement head unavailable');
    await this.verifyCurrent(state);
    const sequence = state.revision - state.base + 1, expected = await this.retirementBody(state,input);
    if (await this.archive.head(this.key(sequence+1))) fail('retirement archive differs');
    const item = await this.archive.get(this.key(sequence));
    if (!item) { this.same(state); return null; }
    if (item.size !== bytes(expected.body) || await item.text() !== expected.body) fail('retirement archive differs');
    this.same(state);
    return { revision:state.revision,digest:state.head,seal:expected.seal,slotKey:this.key(sequence),scope:'scheduler-history-next-slot',leaseCurrent:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false };
  }

  /** Private caller prechecks gate and pins head. Only a journal-slot fence. */
  async sealRetiredHead(input: {id:string;epoch:number;capability:string;contextDigest:string}, expectedHead:{revision:number;digest:string;anchorId:string}): Promise<{revision:number;digest:string;seal:string;slotKey:string;scope:'scheduler-history-next-slot';leaseCurrent:false;quiescenceVerified:false;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);expectedHead=structuredClone(expectedHead);
    const state=this.state();if(!state || state.pending!==null || !expectedHead || state.revision!==expectedHead.revision || state.head!==expectedHead.digest || state.anchor!==expectedHead.anchorId) fail('retirement head changed');
    await this.verifyCurrent(state);
    const sequence=state.revision-state.base+1, expected=await this.retirementBody(state,input);
    if(await this.archive.head(this.key(sequence+1)))fail('retirement archive differs');
    this.same(state);
    // Old append and marker contend at the same key, even after SQL restore.
    await this.createExact(this.key(sequence),expected.body);
    if(await this.archive.head(this.key(sequence+1)))fail('retirement archive differs');
    await this.verifyCurrent(state);this.same(state);
    return {revision:state.revision,digest:state.head,seal:expected.seal,slotKey:this.key(sequence),scope:'scheduler-history-next-slot',leaseCurrent:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
  }

  async current(): Promise<{ revision: number; digest: string; anchorId: string; restoreAuthorized: false }> {
    const state = this.state();
    if (!state) fail('not bootstrapped');
    await this.stable(state);
    return { revision: state.revision, digest: state.head, anchorId: state.anchor, restoreAuthorized: false };
  }
}
