import { createSchedulerHistorySegment, verifySchedulerHistorySegment, type SchedulerHistorySegmentIdentity } from './scheduler-history-v2';
import { verifyMigrationEvidence, type VerifiedMigrationEvidence } from './scheduler-history-receipt';

// Experimental import/read-through building block. It is not a Scheduler, a
// restore protocol, or an authorization to activate a migrated namespace.
// Paged lookups verify one segment per invocation, with a bounded total range.
const MAX_REVISIONS = 4096;
const MAX_LEGACY_LOOKUP_REVISIONS = 16;
const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_JOBS = 2048;
const MAX_BATCH = 50;
const MAX_ARCHIVE_BYTES = 8 * 1024 * 1024;
const encoder = new TextEncoder();
const uuid = /^[0-9a-zA-Z][0-9a-zA-Z._:-]{0,127}$/;
const tag = /^hmac-sha256:v2:[0-9a-f]{64}$/;

interface Storage {
  sql: { exec(query: string, ...bindings: (string | number | null)[]): { toArray(): unknown[] } };
  transactionSync<T>(operation: () => T): T;
}
interface Archive { get(key: string): Promise<{ size: number; text(): Promise<string> } | null> }
interface TargetConfig { sourceNamespace: string; targetNamespace: string; migrationId: string; keyId: string; epoch: number; anchorId: string; anchorKeyId: string; anchorPublicKey: string; receiptKeyId: string; receiptPublicKey: string; anchor: string; receipt: string; key: string }
type StoredConfig = VerifiedMigrationEvidence;
type State = { config: StoredConfig; phase: 'segments' | 'indexing' | 'indexed'; revision: number; previous: string | null; pending: string | null; jobCount: number; cursor: number };
type JobRow = { id: string; path: string; state: string; job: string };
export type Snapshot = { schedules: unknown[]; pendingSchedules: unknown[]; jobs: JobRow[]; adoption: unknown[] };
type IndexRow = { job_id: string; revision: number; ordinal: number; identity_tag: string; payload_tag: string; segment_commitment: string; previous_commitment: string | null };
type Candidate = { row:JobRow; revision:number; ordinal:number; commitment:string; previous:string|null; identity:string; payload:string };
type Lookup = { config:StoredConfig; id:string; jobId:string; revision:number; previous:string|null; candidate:Candidate|null; phase:'walking'|'complete' };

function fail(message: string): never { throw new Error(`scheduler history target: ${message}`); }
function byteLength(value: string): number { return encoder.encode(value).byteLength; }

// The legacy snapshot is JSON produced by the Scheduler, with inner job JSON
// stored as a string. Bound structural amplification before JSON.parse.
export function parseSnapshot(value: string): Snapshot {
  if (typeof value !== 'string' || value.length > MAX_SNAPSHOT_BYTES || byteLength(value) > MAX_SNAPSHOT_BYTES) fail('snapshot oversized');
  let quoted = false, escaped = false, depth = 0, structural = 0;
  for (const char of value) {
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === '{' || char === '[') { if (++depth > 16 || ++structural > 30000) fail('snapshot structure oversized'); }
    else if (char === '}' || char === ']') { if (--depth < 0 || ++structural > 30000) fail('invalid snapshot structure'); }
    else if (char === ',' && ++structural > 30000) fail('snapshot structure oversized');
  }
  if (quoted || depth !== 0) fail('invalid snapshot structure');
  let parsed: unknown;
  try { parsed = JSON.parse(value); } catch { return fail('invalid snapshot'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || JSON.stringify(parsed) !== value) fail('noncanonical snapshot');
  const snapshot = parsed as Snapshot;
  if (Object.keys(snapshot).sort().join(',') !== 'adoption,jobs,pendingSchedules,schedules' ||
      !Array.isArray(snapshot.jobs) || snapshot.jobs.length > MAX_JOBS || !Array.isArray(snapshot.schedules) || snapshot.schedules.length > MAX_JOBS ||
      !Array.isArray(snapshot.pendingSchedules) || snapshot.pendingSchedules.length > MAX_JOBS || !Array.isArray(snapshot.adoption) || snapshot.adoption.length > MAX_JOBS) fail('invalid snapshot schema');
  let last = '';
  for (const row of snapshot.jobs) {
    if (!row || typeof row !== 'object' || Object.keys(row).sort().join(',') !== 'id,job,path,state' || !uuid.test(row.id) ||
        row.id <= last || typeof row.path !== 'string' || !row.path || row.path.length > 512 ||
        typeof row.state !== 'string' || !['reserved', 'issuing', 'needs_recovery', 'recovering', 'quarantining', 'complete', 'superseded'].includes(row.state) ||
        typeof row.job !== 'string' || row.job.length > 16384) fail('invalid job record');
    let job: unknown;
    try { job = JSON.parse(row.job); } catch { return fail('invalid job payload'); }
    if (!job || typeof job !== 'object' || Array.isArray(job) || JSON.stringify(job) !== row.job) fail('invalid job payload');
    const details = job as Record<string, unknown>;
    if (details.jobId !== row.id || details.path !== row.path || details.state !== row.state ||
        typeof details.accountId !== 'string' || !details.accountId || details.accountId.length > 128 ||
        typeof details.serviceTokenId !== 'string' || !details.serviceTokenId || details.serviceTokenId.length > 128) fail('job identity differs');
    last = row.id;
  }
  return snapshot;
}

// Reject unexpected persisted fields before any migration copies or indexes
// them. Missing legacy fields are tolerated for explicit recovery workflows;
// this boundary does not detect sensitive values inside known string fields.
export function validateImportedFields(snapshot: Snapshot): void {
  const configFields = new Set(['path', 'accountId', 'serviceTokenId', 'probeUrl', 'intervalSeconds', 'graceSeconds', 'refreshSeconds', 'consumers']);
  const jobFields = new Set([...configFields, 'jobId', 'state', 'createdAt', 'previousExpiresAt', 'issuerEpoch']);
  const strings = new Set(['path', 'accountId', 'serviceTokenId', 'probeUrl', 'jobId', 'state']);
  const numbers = new Set(['intervalSeconds', 'graceSeconds', 'refreshSeconds', 'createdAt', 'previousExpiresAt', 'issuerEpoch']);
  const consumer = (c: unknown) => object(c) && Object.keys(c).sort().join(',') === 'role,subject' && typeof c.role === 'string' && typeof c.subject === 'string';
  const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
  const fields = (value: unknown, allowed: Set<string>) => {
    if (!object(value) || Object.keys(value).some(key => !allowed.has(key))) fail('legacy fields require reconciliation');
    if (Object.entries(value).some(([key, entry]) => (strings.has(key) && typeof entry !== 'string') || (numbers.has(key) && typeof entry !== 'number'))) fail('legacy fields require reconciliation');
    if ('consumers' in value && (!Array.isArray(value.consumers) || value.consumers.some(c => !consumer(c)))) fail('legacy fields require reconciliation');
  };
  const json = (value: unknown): unknown => {
    if (typeof value !== 'string') return fail('legacy fields require reconciliation');
    try { return JSON.parse(value); } catch { return fail('legacy fields require reconciliation'); }
  };
  for (const row of [...snapshot.schedules, ...snapshot.pendingSchedules]) {
    if (!object(row)) fail('legacy fields require reconciliation');
    fields(json(row.config), configFields);
  }
  for (const row of snapshot.jobs) fields(json(row.job), jobFields);
  for (const row of snapshot.adoption) {
    if (!object(row)) fail('legacy fields require reconciliation');
    for (const key of ['consumers', 'acknowledgements']) {
      const roster = json(row[key]);
      if (!Array.isArray(roster) || roster.some(c => !consumer(c))) fail('legacy fields require reconciliation');
    }
  }
}

async function signingKey(secret: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) fail('invalid key');
  let decoded: string;
  try { decoded = atob(secret); } catch { return fail('invalid key'); }
  if (decoded.length !== 32 || btoa(decoded) !== secret) fail('invalid key');
  return crypto.subtle.importKey('raw', Uint8Array.from(decoded, c => c.charCodeAt(0)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
}
async function digest(key: CryptoKey, domain: string, parts: unknown[]): Promise<string> {
  const mac = await crypto.subtle.sign('HMAC', key, encoder.encode(JSON.stringify([domain, ...parts])));
  return Array.from(new Uint8Array(mac), byte => byte.toString(16).padStart(2, '0')).join('');
}
async function jobTags(key: CryptoKey, row: JobRow): Promise<{ identity: string; payload: string }> {
  const job = JSON.parse(row.job) as { accountId: string; serviceTokenId: string };
  return { identity: await digest(key, 'cygnus.scheduler-target.job-identity.v1', [row.id, row.path, job.accountId.toLowerCase(), job.serviceTokenId.toLowerCase()]),
    payload: await digest(key, 'cygnus.scheduler-target.job-payload.v1', [row.id, row.path, row.state, row.job]) };
}

export class SchedulerHistoryTarget {
  constructor(private storage: Storage, private archive: Archive, private config: TargetConfig, initialize=true) {
    if(initialize) this.initializeSchema();
  }
  initializeSchema(check?:()=>void):void {
    this.storage.transactionSync(()=>{
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)');
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)');
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)');
      check?.();
    });
  }
  private state(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM scheduler_target_import WHERE id = 1').toArray()[0] as { state: string } | undefined;
    return row ? JSON.parse(row.state) as State : null;
  }
  private async trusted(): Promise<StoredConfig> {
    const { sourceNamespace, targetNamespace, migrationId, keyId, epoch, anchorId, anchorKeyId, anchorPublicKey, receiptKeyId, receiptPublicKey, key } = this.config;
    const config = await verifyMigrationEvidence(this.config.anchor, this.config.receipt,
      { sourceNamespace, targetNamespace, migrationId, keyId, epoch, anchorId, anchorKeyId, anchorPublicKey, receiptKeyId, receiptPublicKey, historyKey: key });
    if (config.end > MAX_REVISIONS) fail('invalid target configuration');
    return config;
  }
  private current(config: StoredConfig): State {
    const state = this.state();
    if (!state || JSON.stringify(state.config) !== JSON.stringify(config) ||
        !Number.isSafeInteger(state.revision) || state.revision < 1 || state.revision > state.config.end ||
        (state.revision === 1 ? state.previous !== null : typeof state.previous !== 'string' || !tag.test(state.previous)) ||
        !Number.isSafeInteger(state.jobCount) || state.jobCount < 0 || state.jobCount > MAX_JOBS ||
        !Number.isSafeInteger(state.cursor) || state.cursor < 0 || state.cursor > state.jobCount ||
        (state.phase === 'segments' ? state.pending !== null || state.cursor !== 0 || state.jobCount !== 0 :
          state.phase === 'indexing' ? typeof state.pending !== 'string' || !tag.test(state.pending) :
          state.phase === 'indexed' ? state.revision !== state.config.end || state.pending !== state.config.finalCommitment || state.cursor !== 0 || state.jobCount !== 0 : true)) fail('target state unavailable');
    return state;
  }
  private identity(state: State): SchedulerHistorySegmentIdentity {
    const { sourceNamespace, targetNamespace, migrationId, keyId, epoch } = state.config;
    return { sourceNamespace, targetNamespace, migrationId, keyId, epoch, firstRevision: state.revision, previousCommitment: state.previous };
  }
  private async segment(state: State): Promise<{ commitment: string; snapshot: Snapshot }> {
    const object = await this.archive.get(`scheduler-history-v2/${state.config.targetNamespace}/${state.config.migrationId}/${state.revision}.json`);
    if (!object || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > MAX_ARCHIVE_BYTES) fail('archive unavailable or oversized');
    const serialized = await object.text();
    if (byteLength(serialized) !== object.size) fail('archive size differs');
    const verified = await verifySchedulerHistorySegment(serialized, this.identity(state), this.config.key);
    if (verified.records.length !== 1 || verified.records[0].revision !== state.revision) fail('archive revision differs');
    const snapshot = parseSnapshot(verified.records[0].snapshot);
    validateImportedFields(snapshot);
    return { commitment: verified.commitment, snapshot };
  }
  private cas(before: State, after: State, check?:()=>void, precheck?:()=>void): void {
    this.storage.transactionSync(() => {
      precheck?.();
      if (JSON.stringify(this.state()) !== JSON.stringify(before)) fail('import cursor changed');
      this.storage.sql.exec('UPDATE scheduler_target_import SET state = ? WHERE id = 1', JSON.stringify(after));
      check?.();
    });
  }
  async preflightBegin():Promise<boolean> {
    const config=await this.trusted(), existing=this.state();
    if(existing) {this.current(config); return false;}
    if(this.storage.sql.exec('SELECT job_id FROM scheduler_target_jobs LIMIT 1').toArray().length) fail('target index is not empty');
    return true;
  }
  async begin(check?:()=>void): Promise<void> {
    const config = await this.trusted();
    // Validate key and all codec identity fields before persisting anything.
    await createSchedulerHistorySegment({ sourceNamespace: config.sourceNamespace, targetNamespace: config.targetNamespace, migrationId: config.migrationId,
      keyId: config.keyId, epoch: config.epoch, firstRevision: 1, previousCommitment: null }, [{ revision: 1, snapshot: '{}' }], this.config.key);
    this.storage.transactionSync(() => {
      const previous = this.state();
      if (previous) { if (JSON.stringify(previous.config) !== JSON.stringify(config)) fail('target already initialized'); return; }
      if (this.storage.sql.exec('SELECT job_id FROM scheduler_target_jobs LIMIT 1').toArray().length) fail('target index is not empty');
      const state: State = { config, phase: 'segments', revision: 1, previous: null, pending: null, jobCount: 0, cursor: 0 };
      this.storage.sql.exec('INSERT INTO scheduler_target_import (id, state) VALUES (1, ?)', JSON.stringify(state));
      check?.();
    });
  }
  /** Create the historical schema and initial cursor as one guarded transaction. */
  async beginWithSchema(precheck:()=>void,check:()=>void):Promise<void> {
    const config=await this.trusted();
    await createSchedulerHistorySegment({sourceNamespace:config.sourceNamespace,targetNamespace:config.targetNamespace,migrationId:config.migrationId,keyId:config.keyId,epoch:config.epoch,firstRevision:1,previousCommitment:null},[{revision:1,snapshot:'{}'}],this.config.key);
    this.storage.transactionSync(()=>{
      precheck();
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)');
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)');
      this.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)');
      if(this.state() || this.storage.sql.exec('SELECT job_id FROM scheduler_target_jobs LIMIT 1').toArray().length) fail('target not empty');
      const state:State={config,phase:'segments',revision:1,previous:null,pending:null,jobCount:0,cursor:0};
      this.storage.sql.exec('INSERT INTO scheduler_target_import (id,state) VALUES (1,?)',JSON.stringify(state));check();
    });
  }
  async importRevision(expectedRevision: number, check?:()=>void,precheck?:()=>void): Promise<void> {
    const state = this.current(await this.trusted());
    if (state.phase !== 'segments' || state.revision !== expectedRevision) fail('import revision unavailable');
    const segment = await this.segment(state);
    if (state.revision === state.config.end && segment.commitment !== state.config.finalCommitment) fail('final commitment differs');
    this.cas(state, { ...state, phase: 'indexing', pending: segment.commitment, jobCount: segment.snapshot.jobs.length, cursor: 0 },check,precheck);
  }
  async indexBatch(expectedRevision: number, limit = MAX_BATCH, bound?:{rows:number;bytes:number}, check?:()=>void,precheck?:()=>void): Promise<void> {
    if(bound && (!Number.isSafeInteger(bound.rows) || bound.rows<1 || bound.rows>2048 || !Number.isSafeInteger(bound.bytes) || bound.bytes<1 || bound.bytes>MAX_SNAPSHOT_BYTES)) fail('index bound invalid');
    const state = this.current(await this.trusted());
    if (state.phase !== 'indexing' || state.revision !== expectedRevision || !Number.isSafeInteger(limit) || limit < 1 || limit > MAX_BATCH) fail('index batch unavailable');
    const segment = await this.segment(state);
    if (segment.commitment !== state.pending || segment.snapshot.jobs.length !== state.jobCount) fail('indexed segment differs');
    const end = Math.min(state.cursor + limit, state.jobCount), signing = await signingKey(this.config.key);
    const entries = await Promise.all(segment.snapshot.jobs.slice(state.cursor, end).map(async (row, i) => ({ row, ordinal: state.cursor + i, ...await jobTags(signing, row) })));
    this.storage.transactionSync(() => {
      precheck?.();
      if (JSON.stringify(this.state()) !== JSON.stringify(state)) fail('import cursor changed');
      for (const entry of entries) {
        const old = this.storage.sql.exec('SELECT identity_tag FROM scheduler_target_jobs WHERE job_id = ?', entry.row.id).toArray()[0] as { identity_tag: string } | undefined;
        if (old && old.identity_tag !== entry.identity) fail('job identity conflict');
        this.storage.sql.exec(`INSERT INTO scheduler_target_jobs VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(job_id) DO UPDATE SET revision=excluded.revision, ordinal=excluded.ordinal, payload_tag=excluded.payload_tag, segment_commitment=excluded.segment_commitment, previous_commitment=excluded.previous_commitment`,
          entry.row.id, state.revision, entry.ordinal, entry.identity, entry.payload, segment.commitment, state.previous);
      }
      if(bound) {
        const size=this.storage.sql.exec(`SELECT count(*) AS count,COALESCE(sum(length(CAST(job_id AS BLOB))+length(CAST(revision AS BLOB))+length(CAST(ordinal AS BLOB))+length(CAST(identity_tag AS BLOB))+length(CAST(payload_tag AS BLOB))+length(CAST(segment_commitment AS BLOB))+COALESCE(length(CAST(previous_commitment AS BLOB)),0)),0) AS bytes FROM (SELECT * FROM scheduler_target_jobs LIMIT ?)`,bound.rows+1).toArray()[0] as {count:number;bytes:number}|undefined;
        if(!size || !Number.isSafeInteger(size.count) || size.count>bound.rows || !Number.isSafeInteger(size.bytes) || size.bytes>bound.bytes) fail('index observation capacity exceeded');
      }
      const done = end === state.jobCount, last = state.revision === state.config.end;
      const after: State = done ? { ...state, phase: last ? 'indexed' : 'segments', revision: last ? state.revision : state.revision + 1,
        previous: last ? state.previous : segment.commitment, pending: last ? segment.commitment : null, jobCount: 0, cursor: 0 } : { ...state, cursor: end };
      this.storage.sql.exec('UPDATE scheduler_target_import SET state = ? WHERE id = 1', JSON.stringify(after));
      check?.();
    });
  }
  async status(): Promise<{ phase: State['phase']; revision: number; cursor: number; evidenceScope: 'historical'; currentArchiveVerified: false; currentSourceVerified: false; activationAuthorized: false; restoreAuthorized: false }> {
    const state = this.current(await this.trusted());
    return { phase: state.phase, revision: state.revision, cursor: state.cursor, evidenceScope: 'historical', currentArchiveVerified: false, currentSourceVerified: false, activationAuthorized: false, restoreAuthorized: false };
  }
  private lookupRow(): {state:string;mac:string} | null {
    const row=this.storage.sql.exec('SELECT state,mac FROM scheduler_target_lookup WHERE id=1').toArray()[0] as {state:string;mac:string}|undefined;
    return row ?? null;
  }
  private async lookupState(config:StoredConfig):Promise<Lookup> {
    const row=this.lookupRow();
    if(!row || typeof row.state!=='string' || row.state.length>32_768 || typeof row.mac!=='string' || !/^[0-9a-f]{64}$/.test(row.mac)) fail('lookup cursor unavailable');
    let value:Lookup; try {value=JSON.parse(row.state) as Lookup;} catch {return fail('lookup cursor invalid');}
    const key=await signingKey(this.config.key);
    if(JSON.stringify(value)!==row.state || await digest(key,'cygnus.scheduler-target.lookup-cursor.v1',[value])!==row.mac ||
       !value || JSON.stringify(value.config)!==JSON.stringify(config) || typeof value.id!=='string' || !uuid.test(value.id) || typeof value.jobId!=='string' || !uuid.test(value.jobId) ||
       !Number.isSafeInteger(value.revision) || value.revision<1 || value.revision>config.end+1 ||
       (value.revision===1 ? value.previous!==null : typeof value.previous!=='string' || !tag.test(value.previous)) ||
       (value.phase==='walking' ? value.revision>config.end : value.phase==='complete' ? value.revision!==config.end+1 || value.previous!==config.finalCommitment : true) ||
       (value.candidate!==null && (!value.candidate || !Number.isSafeInteger(value.candidate.revision) || value.candidate.revision<1 || value.candidate.revision>=value.revision))) fail('lookup cursor invalid');
    return value;
  }
  private async putLookup(before:{state:string;mac:string}|null, value:Lookup,check?:()=>void,precheck?:()=>void):Promise<void> {
    const encoded=JSON.stringify(value); if(byteLength(encoded)>32_768) fail('lookup cursor oversized');
    const mac=await digest(await signingKey(this.config.key),'cygnus.scheduler-target.lookup-cursor.v1',[value]);
    this.storage.transactionSync(()=>{
      precheck?.();
      if(JSON.stringify(this.lookupRow())!==JSON.stringify(before)) fail('lookup cursor changed');
      this.storage.sql.exec('INSERT INTO scheduler_target_lookup VALUES (1,?,?) ON CONFLICT(id) DO UPDATE SET state=excluded.state,mac=excluded.mac',encoded,mac);
      check?.();
    });
  }
  async preflightBeginLookup(input:{id:string;jobId:string}):Promise<boolean> {
    const config=await this.trusted(), state=this.current(config);
    if(state.phase!=='indexed' || !input || typeof input.id!=='string' || !uuid.test(input.id) || typeof input.jobId!=='string' || !uuid.test(input.jobId)) fail('historical lookup unavailable');
    const before=this.lookupRow();
    if(before) {
      const old=await this.lookupState(config);
      if(old.id===input.id) {if(old.jobId!==input.jobId) fail('lookup id differs'); return false;}
      if(old.phase!=='complete') fail('lookup already in progress');
    }
    return true;
  }
  async beginLookup(input:{id:string;jobId:string},check?:()=>void,precheck?:()=>void):Promise<void> {
    if(!await this.preflightBeginLookup(input)) { if(precheck) fail('guarded lookup no longer requires mutation'); return; }
    const config=await this.trusted(), before=this.lookupRow();
    await this.putLookup(before,{config,id:input.id,jobId:input.jobId,revision:1,previous:null,candidate:null,phase:'walking'},check,precheck);
  }
  async preflightLookupNext(input:{id:string;jobId:string;expectedRevision:number}):Promise<void> {
    const config=await this.trusted(), state=this.current(config), lookup=await this.lookupState(config);
    if(state.phase!=='indexed' || !input || typeof input.id!=='string' || typeof input.jobId!=='string' || !Number.isSafeInteger(input.expectedRevision) || input.id!==lookup.id || input.jobId!==lookup.jobId || lookup.phase!=='walking' || input.expectedRevision!==lookup.revision) fail('lookup cursor differs');
  }
  async lookupNext(input:{id:string;jobId:string;expectedRevision:number},check?:()=>void,precheck?:()=>void):Promise<void> {
    const config=await this.trusted(), state=this.current(config), before=this.lookupRow(), lookup=await this.lookupState(config);
    if(state.phase!=='indexed' || !input || input.id!==lookup.id || input.jobId!==lookup.jobId || lookup.phase!=='walking' || input.expectedRevision!==lookup.revision) fail('lookup cursor differs');
    const revision=lookup.revision, previous=lookup.previous;
    const segment=await this.segment({...state,revision,previous});
    const ordinal=segment.snapshot.jobs.findIndex(row=>row.id===lookup.jobId);
    let candidate=lookup.candidate;
    if(ordinal!==-1) {
      const row=segment.snapshot.jobs[ordinal], tags=await jobTags(await signingKey(this.config.key),row);
      if(candidate && candidate.identity!==tags.identity) fail('job identity conflict');
      candidate={row,revision,ordinal,commitment:segment.commitment,previous,...tags};
    }
    const last=revision===config.end;
    if(last && segment.commitment!==config.finalCommitment) fail('final commitment differs');
    if(JSON.stringify(this.current(await this.trusted()))!==JSON.stringify(state)) fail('history chain changed');
    await this.putLookup(before,{...lookup,revision:revision+1,previous:segment.commitment,candidate,phase:last?'complete':'walking'},check,precheck);
  }
  async lookupStatus(input:{id:string;jobId:string}):Promise<{id:string;jobId:string;phase:'walking'|'complete';nextRevision:number|null;job?:unknown|null;coverage:'anchored-revision-range';throughRevision:number;currentArchiveVerified:false;currentSourceVerified:false;absenceAuthoritative:false;activationAuthorized:false;restoreAuthorized:false}> {
    const config=await this.trusted(), state=this.current(config), row=this.lookupRow(), lookup=await this.lookupState(config);
    if(state.phase!=='indexed' || !input || input.id!==lookup.id || input.jobId!==lookup.jobId) fail('lookup cursor differs');
    let job:unknown|null=null;
    if(lookup.phase==='complete') {
      const candidate=lookup.candidate;
      const index=this.storage.sql.exec('SELECT job_id,revision,ordinal,identity_tag,payload_tag,segment_commitment,previous_commitment FROM scheduler_target_jobs WHERE job_id=?',lookup.jobId).toArray()[0] as IndexRow|undefined;
      if((!candidate && index) || (candidate && (!index || index.revision!==candidate.revision || index.ordinal!==candidate.ordinal || index.identity_tag!==candidate.identity || index.payload_tag!==candidate.payload || index.segment_commitment!==candidate.commitment || index.previous_commitment!==candidate.previous))) fail('historical index differs');
      job=candidate ? JSON.parse(candidate.row.job) : null;
    }
    if(JSON.stringify(this.lookupRow())!==JSON.stringify(row) || JSON.stringify(this.current(await this.trusted()))!==JSON.stringify(state)) fail('lookup cursor changed');
    return {id:lookup.id,jobId:lookup.jobId,phase:lookup.phase,nextRevision:lookup.phase==='walking'?lookup.revision:null,...(lookup.phase==='complete'?{job}:{}),coverage:'anchored-revision-range',throughRevision:lookup.phase==='complete'?config.end:lookup.revision-1,currentArchiveVerified:false,currentSourceVerified:false,absenceAuthoritative:false,activationAuthorized:false,restoreAuthorized:false};
  }

  /** Recheck the entire bounded chain on every lookup; absence is never inferred from the local index alone. */
  async readJob(jobId: string): Promise<{ job: unknown | null; coverage: 'anchored-revision-range'; throughRevision: number; currentSourceVerified: false; absenceAuthoritative: false; activationAuthorized: false; restoreAuthorized: false }> {
    const state = this.current(await this.trusted());
    if (state.phase !== 'indexed' || typeof jobId !== 'string' || !uuid.test(jobId) || state.config.end > MAX_LEGACY_LOOKUP_REVISIONS) fail('historical lookup unavailable; use paged lookup');
    let previous: string | null = null;
    let candidate: { row: JobRow; revision: number; ordinal: number; commitment: string; previous: string | null; identity: string; payload: string } | null = null;
    const signing = await signingKey(this.config.key);
    for (let revision = 1; revision <= state.config.end; revision++) {
      const segment = await this.segment({ ...state, revision, previous });
      const ordinal = segment.snapshot.jobs.findIndex(row => row.id === jobId);
      if (ordinal !== -1) {
        const row = segment.snapshot.jobs[ordinal], tags = await jobTags(signing, row);
        if (candidate && candidate.identity !== tags.identity) fail('job identity conflict');
        candidate = { row, revision, ordinal, commitment: segment.commitment, previous, ...tags };
      }
      previous = segment.commitment;
    }
    if (previous !== state.config.finalCommitment || JSON.stringify(this.current(await this.trusted())) !== JSON.stringify(state)) fail('history chain changed');
    const index = this.storage.sql.exec('SELECT job_id, revision, ordinal, identity_tag, payload_tag, segment_commitment, previous_commitment FROM scheduler_target_jobs WHERE job_id = ?', jobId).toArray()[0] as IndexRow | undefined;
    if ((!candidate && index) || (candidate && (!index || index.revision !== candidate.revision || index.ordinal !== candidate.ordinal ||
        index.identity_tag !== candidate.identity || index.payload_tag !== candidate.payload || index.segment_commitment !== candidate.commitment || index.previous_commitment !== candidate.previous))) fail('historical index differs');
    return { job: candidate ? JSON.parse(candidate.row.job) : null, coverage: 'anchored-revision-range', throughRevision: state.config.end,
      currentSourceVerified: false, absenceAuthoritative: false, activationAuthorized: false, restoreAuthorized: false };
  }
}
