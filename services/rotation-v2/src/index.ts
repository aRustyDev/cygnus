type LocalStopProof = {controlId:string; targetNamespace:string; schedulerObjectId:string; epoch:number; signature:string};
const id = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const objectId = /^[0-9a-f]{64}$/;
const namespace = /^sha256:[0-9a-f]{64}$/;
const sig = /^ecdsa-p256-sha256:[0-9a-f]{128}$/;
const stopEncoder=new TextEncoder();
const stopDomain='cygnus.v2-scheduler.local-stop.v1';
const triggerStopDomain='cygnus.v2-scheduler.local-stop.v2-triggers';
const fields = (p: Omit<LocalStopProof,'signature'>,domain:string) => [domain,p.controlId,p.targetNamespace,p.schedulerObjectId,p.epoch];
function valid(p: Omit<LocalStopProof,'signature'>): boolean {return !!p && id.test(p.controlId) && namespace.test(p.targetNamespace) && objectId.test(p.schedulerObjectId) && Number.isSafeInteger(p.epoch) && p.epoch>0;}
function decode(s:string):Uint8Array<ArrayBuffer> {if(typeof s!=='string'||s.length>2048||!s)throw new Error('invalid Scheduler stop key');const v=atob(s);if(btoa(v)!==s)throw new Error('invalid Scheduler stop key');return Uint8Array.from(v,c=>c.charCodeAt(0));}
async function signLocalStop(p:Omit<LocalStopProof,'signature'>,key:CryptoKey,domain:string):Promise<LocalStopProof> {
 if(!valid(p))throw new Error('invalid Scheduler stop identity');
 const bytes=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,stopEncoder.encode(JSON.stringify(fields(p,domain))));
 return {...p,signature:'ecdsa-p256-sha256:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('')};
}

import { WorkerEntrypoint } from 'cloudflare:workers';
import { RotationScheduler, isSchedulerRejection } from '../../rotation/src/index';
import type { Issuance } from '../../issuer/src/index';
import { verifyMigrationEvidence, type ExpectedMigrationEvidence, type VerifiedMigrationEvidence } from '../../shared/scheduler-history-receipt';
import { verifyReplayReceipt, type ReplayCapture } from '../../shared/v2-replay-receipt';
import { verifySchedulerHistorySegment, validateSchedulerDelta } from '../../shared/scheduler-history-v2';
import { parseSnapshot, validateImportedFields, SchedulerHistoryTarget } from '../../shared/scheduler-history-target';
import type { MigrationFence } from '../../shared/scheduler-history-migration';
import type { SignedMigrationBundle } from '../../ledger-v2/src/migration-signer';
import { verifyIndexPostProof } from '../../shared/scheduler-index-proof';

// This is a separate DO class, never bind it to a v1 Scheduler namespace.
// Activation and the signed checkpoint importer are intentionally absent.
type BaseEnv = ConstructorParameters<typeof RotationScheduler>[1];
type SchedulerAdmission = { id: string; kind: string; epoch: number; capability: string };
type ArchiveReader = { get(key:string):Promise<{size:number;body:string}|null>; list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}> };
function readOnlyArchive(reader:ArchiveReader) {
  return { async get(key:string) { const item=await reader.get(key); return item ? {size:item.size,text:async()=>item.body} : null; },
    list(input:{prefix:string;limit:number}) {return reader.list(input);} };
}
type V2Env = BaseEnv & {
  SCHEDULER_STOP_PRIVATE_KEY:string; SCHEDULER_TRIGGER_STOP_PRIVATE_KEY:string; SCHEDULER_STOP_CONTROL_ID:string; SCHEDULER_STOP_TARGET_NAMESPACE:string;
  INDEX_APPLY_ENABLED:string; INDEX_COMPLETION_ENABLED:string; INDEX_CLOSURE_ENABLED:string; INDEX_POST_PUBLIC_KEY:string;
  RETIRED_CHECKPOINT_ENABLED:string; RETIRED_CHECKPOINT_PUBLIC_KEY:string; RETIRED_CHECKPOINT_PREPARED:{assert(input:{lease:Lease;proof:string}):Promise<{prepared:true;seq:number;head:string;proof:string;activationAuthorized:false;restoreAuthorized:false}>};
  RETIRED_IMPORT_ENABLED:string; RETIRED_IMPORT_KEY:string; RETIRED_TARGET_OBJECT_ID:string; RETIRED_SOURCE_NAMESPACE:string; RETIRED_CONTROL_TARGET:string; RETIRED_IMPORT_JOURNAL:R2Bucket; RETIRED_EXPORT:Source; RETIRED_GATE:Gate; RETIRED_MULTI_IMPORT_ENABLED:string; RETIRED_MULTI_GATE:MultiGate;
  INDEX_SUCCESSOR_CLAIM:{claim(input:{id:string;objectId:string;operation:string;action:IndexAction;preCommitment:string;guardTag:string;anchor:string;receipt:string;bundle:SignedMigrationBundle;lease:{id:string;epoch:number;capability:string};priorIndexClaimId?:string;priorIndexPostDigest?:string}):Promise<{claimed:true;activationAuthorized:false}>;complete(input:{id:string;objectId:string;operation:string;action:IndexAction;preCommitment:string;guardTag:string;anchor:string;receipt:string;bundle:SignedMigrationBundle;lease:{id:string;epoch:number;capability:string}}):Promise<{completed:true;postDigest:string;postProof:string;activationAuthorized:false}>};
  V2_CLAIM_ENABLED: string;
  V2_ISSUE_ENABLED: string;
  V2_SUCCESSOR_OBSERVATION_ENABLED:string;
  V2_RESTORE_REPLAY_ENABLED:string; REPLAY_PUBLIC_KEY:string;
  RESTORE_REPLAY_CONTROL:{assert(input:{id:string;capture:ReplayCapture}):Promise<void>};
  REPLAY_GUARD:{reserve(input:{receipt:string}):Promise<{digest:string;restoreAuthorized:false;activationAuthorized:false}>};
  V2_ISSUER_DISPATCH: { issue(input:Issuance):Promise<{itemId:string;digest:string}> };
  REPLACEMENT_EVIDENCE_JOB_ID: string;
  V2_ISSUER_PROOF: { assertEpoch(input: SchedulerAdmission): Promise<void> };
  SUCCESSOR_HISTORY: {verify(input:{admission:SchedulerAdmission;local:unknown}):Promise<{revision:number;digest:string;anchorId:string;historyVerified:true;successorAuthorized:false}>};
  ISSUER_RESERVATION_PROOF: { assertReservation(input: { admission: SchedulerAdmission; path: string; operationId: string; version: number }): Promise<void> };
  V2_OPERATIONS: {
    runningEpoch():Promise<{epoch:number}>;
    fencedAbsent(input:{id:string;kind:string;capability:string;expectedEpoch:number}):Promise<{state:'fenced_absent';epoch:number}>;
    begin(input: { id: string; kind: string; capability: string; expectedEpoch:number }): Promise<SchedulerAdmission>;
    assertEpoch(input: SchedulerAdmission): Promise<void>;
    finish(input: SchedulerAdmission): Promise<void>;
    reconcile(input: { id: string; kind: string; capability: string; restoreId?: string; restoreEpoch?: number }): Promise<{ state: 'absent' } | { state: 'active' | 'completed' | 'cancelled'; epoch: number }>;
    cancel(input: { id: string; kind: string; capability: string }): Promise<{ state: 'cancelled'; epoch: number }>;
    cancelUnderRestore(input: { id: string; kind: string; capability: string; restoreId: string; restoreEpoch: number }): Promise<{ state: 'cancelled'; epoch: number }>;
  };
  SCHEDULER_V2: DurableObjectNamespace<RotationSchedulerV2>;
  DELTA_AUTHORITY: {
    recordSchedulerDelta(input: { revision: number; delta: string; admission: SchedulerAdmission }): Promise<{ revision: number; digest: string }>;
    reconcileSchedulerDelta(input: { revision:number; delta:string; previousDigest:string; admission:SchedulerAdmission }): Promise<{revision:number;digest:string}>;
    verifyAuditSnapshot(input:{admission:SchedulerAdmission;outbox:Array<{id:string;event:string}>;identities:Array<{id:string;event:string}>}):Promise<void>;
    current(): Promise<{ revision: number; digest: string; anchorId: string; restoreAuthorized: false }>;
  };
  MIGRATION_ARCHIVE: ArchiveReader;
  RESTORE_HISTORY_ARCHIVE: ArchiveReader;
  RESTORE_OBSERVATION_KEY: string;
  INDEX_OBSERVATION_KEY: string;
  MIGRATION_SOURCE_EVIDENCE: { observe():Promise<MigrationFence> };
  MIGRATION_SOURCE: string; MIGRATION_TARGET: string; MIGRATION_ID: string; MIGRATION_EPOCH: string; MIGRATION_KEY_ID: string;
  MIGRATION_ANCHOR_ID: string; MIGRATION_ANCHOR_KEY_ID: string; MIGRATION_ANCHOR_PUBLIC_KEY: string;
  MIGRATION_RECEIPT_KEY_ID: string; MIGRATION_RECEIPT_PUBLIC_KEY: string; MIGRATION_HISTORY_KEY: string;
  RESTORE_CONTROL: {
    consumeRestore(input: { id: string; schedulerObjectId: string }): Promise<{ bookmark: string }>;
    recordRestoreBaseline(input: { id: string; bookmark: string }): Promise<void>;
    recordRestoreUndo(input: { id: string; bookmark: string }): Promise<void>;
    consumeScheduling(input:{id:string;schedulerObjectId:string}):Promise<{bookmark:string;baseline:string}>;
    recordScheduledUndo(input:{id:string;bookmark:string}):Promise<void>;
    authorizeRestoreVerification(input: { id: string }): Promise<void>;
    recordRestoreVerified(input: { id: string; bookmark: string }): Promise<void>;
  };
};
type Change = { table: string; op: 'upsert' | 'delete'; key: string; row: Record<string, unknown> | null };
const MAX_CHANGES = 32;
const MAX_DELTA_BYTES = 512 * 1024;
const DIGEST = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const AUTHORITY_DOMAIN = 'cygnus.scheduler-history.authority-event.v1';
const RESTORE_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const ISSUER_JOB_ID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const MAX_BOOTSTRAP_REVISIONS = 4096;
const MAX_BOOTSTRAP_SNAPSHOT = 512 * 1024;
// A bounded synchronous verification path; larger histories remain fenced.
const MAX_RESTORE_DELTAS = 32;
const MAX_RESTORE_MIGRATION_REVISIONS = 16;
const MAX_RESTORE_HISTORICAL_ROWS = 512;
const MAX_RESTORE_ARCHIVE_READS = 40;
const MAX_INDEX_GUARDED_ROW = 7 * 1024 * 1024;
const MAX_INDEX_OBSERVATION = 2 * 1024 * 1024;
const INDEX_POST_GROWTH_RESERVE = 128 * 1024;
type IndexAction = {kind:'history-begin'} | {kind:'segment';revision:number} | {kind:'index';revision:number;cursor:number;limit:50} | {kind:'lookup-begin';id:string;jobId:string} | {kind:'lookup-next';id:string;jobId:string;expectedRevision:number};
type IndexGuard = {version:'cygnus.scheduler.index-guard.v2';id:string;operation:string;action:IndexAction;preProjection:string;preCommitment:string;tag:string};
type IndexClosure = {version:'cygnus.scheduler.index-closure.v1';id:string;predecessorId:string;postDigest:string;commitment:string;tag:string};
type Bootstrap = { anchor: string; receipt: string; evidence: VerifiedMigrationEvidence; authorityDigest: string; phase: 'verifying' | 'importing' | 'imported'; revision: number; previous: string | null; snapshot: string | null; cursor: number; historyGuard?: IndexGuard; indexPredecessor?:{id:string;postDigest:string}; indexClosure?:IndexClosure };
// Only thrown synchronously inside the mutation transaction after detecting
// an already retained audit ID; the transaction must roll back completely.
const auditCollisions = new WeakSet<object>();
function auditCollision(): Error { const error=new Error('conflict: scheduler audit event ID already used');auditCollisions.add(error);return error; }
function auditCapacity(): Error { const error=new Error('conflict: scheduler audit restore capacity reached');auditCollisions.add(error);return error; }

function createAdmissionCapability(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return 'cap:v1:' + Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

async function verifyAuthorityDigest(secret: string, digest: string, fields: unknown[]): Promise<boolean> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret) || typeof digest !== 'string' || !DIGEST.test(digest)) return false;
  try {
    const decoded = atob(secret);
    if (decoded.length !== 32 || btoa(decoded) !== secret) return false;
    const key = await crypto.subtle.importKey('raw', Uint8Array.from(decoded, value => value.charCodeAt(0)), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const mac = Uint8Array.from(digest.slice('hmac-sha256:v2:'.length).match(/../g)!, byte => parseInt(byte, 16));
    return await crypto.subtle.verify('HMAC', key, mac, new TextEncoder().encode(JSON.stringify(fields)));
  } catch { return false; }
}

async function dispatchCommitment(secret: string, fields: unknown[]): Promise<string> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) throw new Error('conflict: v2 history key invalid');
  const raw = atob(secret);
  if (raw.length !== 32 || btoa(raw) !== secret) throw new Error('conflict: v2 history key invalid');
  const key = await crypto.subtle.importKey('raw', Uint8Array.from(raw, value => value.charCodeAt(0)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const bytes = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(JSON.stringify(fields)));
  return 'hmac-sha256:v2:' + Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}

function genesisFields(evidence: VerifiedMigrationEvidence, anchor: string, receipt: string): unknown[] {
  return [AUTHORITY_DOMAIN, 'genesis', evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, evidence.end, evidence.finalCommitment, anchor, receipt];
}

function bootstrapRows(serialized: string): Array<{ table: string; values: (string | number)[] }> {
  const snapshot = parseSnapshot(serialized);
  validateImportedFields(snapshot);
  const rows: Array<{ table: string; values: (string | number)[] }> = [];
  const path = (value: unknown): value is string => typeof value === 'string' && value.length > 0 && value.length <= 512 && /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(value);
  const safe = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
  const object = (value: unknown): value is Record<string, unknown> => !!value && typeof value === 'object' && !Array.isArray(value);
  const json = (value: unknown): unknown => { if (typeof value !== 'string' || value.length > MAX_BOOTSTRAP_SNAPSHOT) throw new Error('invalid v2 bootstrap row'); try { return JSON.parse(value); } catch { throw new Error('invalid v2 bootstrap row'); } };
  const seen = new Set<string>();
  const unique = (table: string, key: string) => { const id = `${table}:${key}`; if (seen.has(id)) throw new Error('invalid v2 bootstrap duplicate'); seen.add(id); };
  const roster = (raw: unknown, allowEmpty: boolean): string[] => {
    if (!Array.isArray(raw) || raw.length > 100 || (!allowEmpty && raw.length === 0)) throw new Error('invalid v2 bootstrap roster');
    const result = raw.map(item => {
      if (!object(item) || Object.keys(item).sort().join(',') !== 'role,subject' || typeof item.role !== 'string' || !item.role || item.role.length > 512 || typeof item.subject !== 'string' || !item.subject || item.subject.length > 512) throw new Error('invalid v2 bootstrap roster');
      return JSON.stringify([item.role, item.subject]);
    });
    if (new Set(result).size !== result.length) throw new Error('invalid v2 bootstrap roster');
    return result;
  };
  const schedules = new Map<string, string>();
  for (const raw of snapshot.schedules) {
    if (!object(raw) || Object.keys(raw).sort().join(',') !== 'config,next_due,path' || !path(raw.path) || typeof raw.config !== 'string' || !safe(raw.next_due)) throw new Error('invalid v2 bootstrap schedule');
    const config = json(raw.config); if (!object(config) || config.path !== raw.path) throw new Error('invalid v2 bootstrap schedule');
    unique('schedules', raw.path); schedules.set(raw.path, raw.config);
    rows.push({ table: 'schedules', values: [raw.path, raw.config, raw.next_due] });
  }
  for (const raw of snapshot.pendingSchedules) {
    if (!object(raw) || Object.keys(raw).sort().join(',') !== 'config,path' || !path(raw.path) || typeof raw.config !== 'string' || schedules.get(raw.path) !== raw.config) throw new Error('invalid v2 bootstrap pending schedule');
    unique('pending_schedules', raw.path); rows.push({ table: 'pending_schedules', values: [raw.path, raw.config] });
  }
  const jobs = new Map<string, { path: string; state: string; consumers: unknown }>();
  for (const raw of snapshot.jobs) {
    if (!path(raw.path)) throw new Error('invalid v2 bootstrap job');
    const job = json(raw.job); if (!object(job)) throw new Error('invalid v2 bootstrap job');
    unique('jobs', raw.id); rows.push({ table: 'jobs', values: [raw.id, raw.path, raw.state, raw.job] });
    jobs.set(raw.id, { path: raw.path, state: raw.state, consumers: job.consumers });
  }
  for (const raw of snapshot.adoption) {
    if (!object(raw) || Object.keys(raw).sort().join(',') !== 'acknowledgements,consumers,deadline,job_id,path,version' || !path(raw.path) ||
        !safe(raw.version) || raw.version < 1 || !safe(raw.deadline) || typeof raw.job_id !== 'string' || !raw.job_id || raw.job_id.length > 128 ||
        typeof raw.consumers !== 'string' || typeof raw.acknowledgements !== 'string' || !Array.isArray(json(raw.consumers)) || !Array.isArray(json(raw.acknowledgements))) throw new Error('invalid v2 bootstrap adoption');
    const job = jobs.get(raw.job_id), consumers = roster(json(raw.consumers), false), acknowledgements = roster(json(raw.acknowledgements), true);
    if (!job || job.path !== raw.path || job.state !== 'complete' || !Array.isArray(job.consumers)) throw new Error('invalid v2 bootstrap adoption');
    const expected = roster(job.consumers, false);
    if (consumers.length !== expected.length || consumers.some(value => !expected.includes(value)) || acknowledgements.some(value => !consumers.includes(value))) throw new Error('invalid v2 bootstrap adoption');
    unique('adoption', raw.path); rows.push({ table: 'adoption', values: [raw.path, raw.version, raw.job_id, raw.deadline, raw.consumers, raw.acknowledgements] });
  }
  return rows;
}

const tables: Array<{ name: string; key: string; columns: string[] }> = [
  { name: 'schedules', key: 'path', columns: ['path', 'config', 'next_due'] },
  { name: 'pending_schedules', key: 'path', columns: ['path', 'config'] },
  { name: 'jobs', key: 'id', columns: ['id', 'path', 'state', 'job'] },
  { name: 'adoption', key: 'path', columns: ['path', 'version', 'job_id', 'deadline', 'consumers', 'acknowledgements'] },
];
// The retained identity row is never deleted by this version. A future
// delivery protocol must authenticate both acknowledgement and retention.
const auditTables: Array<{ name:string; key:string; columns:string[] }> = [
  { name:'audit_identities',key:'id',columns:['id','event'] },
  { name:'audit_outbox',key:'id',columns:['id','event'] },
];

function triggerDefinitions(): Record<string, string> {
  const definitions: Record<string, string> = {};
  for (const table of [...tables,...auditTables]) {
    const row = `json_object(${table.columns.map(column => `'${column}', NEW.${column}`).join(', ')})`;
    definitions[`v2_${table.name}_insert`] = `CREATE TRIGGER v2_${table.name}_insert AFTER INSERT ON ${table.name} WHEN (SELECT ready FROM v2_scheduler_control WHERE id = 1) = 1 BEGIN INSERT INTO v2_scheduler_dirty (table_name, op, item_key, row_json) VALUES ('${table.name}', 'upsert', NEW.${table.key}, ${row}); END`;
    definitions[`v2_${table.name}_update`] = `CREATE TRIGGER v2_${table.name}_update AFTER UPDATE ON ${table.name} WHEN (SELECT ready FROM v2_scheduler_control WHERE id = 1) = 1 BEGIN INSERT INTO v2_scheduler_dirty (table_name, op, item_key, row_json) SELECT '${table.name}', 'delete', OLD.${table.key}, NULL WHERE OLD.${table.key} != NEW.${table.key}; INSERT INTO v2_scheduler_dirty (table_name, op, item_key, row_json) VALUES ('${table.name}', 'upsert', NEW.${table.key}, ${row}); END`;
    definitions[`v2_${table.name}_delete`] = `CREATE TRIGGER v2_${table.name}_delete AFTER DELETE ON ${table.name} WHEN (SELECT ready FROM v2_scheduler_control WHERE id = 1) = 1 BEGIN INSERT INTO v2_scheduler_dirty (table_name, op, item_key, row_json) VALUES ('${table.name}', 'delete', OLD.${table.key}, NULL); END`;
  }
  return definitions;
}

// Protect supported SQL tables present at stop time. PITR, DDL, KV, alarms
// and already-dispatched RPCs still require an independent fence.
const SCHEDULER_STOP_MARKER='CREATE TABLE v2_scheduler_local_stop (id INTEGER PRIMARY KEY CHECK(id=1))';
const SCHEDULER_STOP_TABLES:Record<string,string[]>={
  schedules:['CREATE TABLE schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)'],
  pending_schedules:['CREATE TABLE pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)'],
  jobs:['CREATE TABLE jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)'],
  audit_outbox:['CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)'],
  audit_identities:['CREATE TABLE audit_identities (id TEXT PRIMARY KEY, event TEXT NOT NULL)'],
  adoption:['CREATE TABLE adoption (path TEXT PRIMARY KEY, version INTEGER NOT NULL, job_id TEXT NOT NULL, deadline INTEGER NOT NULL, consumers TEXT NOT NULL, acknowledgements TEXT NOT NULL)'],
  history_revision:['CREATE TABLE history_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, rebased INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 0)'],
  history_outbox:['CREATE TABLE history_outbox (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)'],
  v2_scheduler_control:['CREATE TABLE v2_scheduler_control (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL, acknowledged_revision INTEGER NOT NULL, acknowledged_digest TEXT)','CREATE TABLE v2_scheduler_control (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL, acknowledged_revision INTEGER NOT NULL, acknowledged_digest TEXT, provisional_format INTEGER NOT NULL DEFAULT 1 CHECK (provisional_format=1))'],
  v2_scheduler_dirty:['CREATE TABLE v2_scheduler_dirty (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, op TEXT NOT NULL, item_key TEXT NOT NULL, row_json TEXT)'],
  v2_scheduler_outbox:['CREATE TABLE v2_scheduler_outbox (revision INTEGER PRIMARY KEY, delta TEXT NOT NULL)'],
  v2_scheduler_bootstrap:['CREATE TABLE v2_scheduler_bootstrap (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)'],
  v2_scheduler_admission:['CREATE TABLE v2_scheduler_admission (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), id TEXT NOT NULL, kind TEXT NOT NULL, capability TEXT NOT NULL, epoch INTEGER, phase TEXT NOT NULL)'],
  v2_scheduler_dispatch:['CREATE TABLE v2_scheduler_dispatch (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), admission_id TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, delta TEXT NOT NULL, commitment TEXT NOT NULL)'],
  scheduler_target_import:['CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)'],
  scheduler_target_jobs:['CREATE TABLE scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)'],
  scheduler_target_lookup:['CREATE TABLE scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)'],
  cygnus_v2_restore_markers:['CREATE TABLE cygnus_v2_restore_markers (id TEXT PRIMARY KEY)'],
  v2_retired_import:['CREATE TABLE v2_retired_import (id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL,pending TEXT)'],
  v2_retired_jobs:['CREATE TABLE v2_retired_jobs (id TEXT PRIMARY KEY,path TEXT NOT NULL,state TEXT NOT NULL,job TEXT NOT NULL,identity TEXT NOT NULL)'],
  v2_retired_seal:['CREATE TABLE v2_retired_seal (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)'],
};
const SCHEDULER_REQUIRED_STOP_TABLES=Object.keys(SCHEDULER_STOP_TABLES).slice(0,14);
function schedulerStopTriggers(tableNames:string[]):Record<string,string> {
  const triggers:Record<string,string>={};
  for(const table of tableNames)for(const op of ['INSERT','UPDATE','DELETE']) {
    const name=`v2_scheduler_stop_${table}_${op.toLowerCase()}`;
    triggers[name]=`CREATE TRIGGER ${name} BEFORE ${op} ON ${table} BEGIN SELECT RAISE(ABORT,'scheduler local stop held'); END`;
  }
  return triggers;
}
function assertSchedulerStopSchema(sql:SqlStorage,stopped:boolean):string[] {
  const objects=sql.exec<{name:string;type:string;sql:string|null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND name NOT IN ('__cf_kv','_cf_KV','_cf_METADATA','__miniflare_do_name') ORDER BY name").toArray();
  const tableNames=objects.filter(o=>o.type==='table' && o.name!=='v2_scheduler_local_stop').map(o=>o.name);
  if(SCHEDULER_REQUIRED_STOP_TABLES.some(n=>!tableNames.includes(n)))throw new Error('conflict: Scheduler stop schema differs');
  for(const name of tableNames){const actual=objects.find(o=>o.name===name);if(!SCHEDULER_STOP_TABLES[name] || !actual || !SCHEDULER_STOP_TABLES[name].includes(actual.sql??''))throw new Error('conflict: Scheduler stop schema differs');}
  const marker=objects.find(o=>o.name==='v2_scheduler_local_stop');
  if(stopped ? !marker || marker.type!=='table' || marker.sql!==SCHEDULER_STOP_MARKER : !!marker)throw new Error('conflict: Scheduler stop schema differs');
  const expected:Record<string,string>={...triggerDefinitions(),one_active_job:"CREATE UNIQUE INDEX one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')",...(stopped?schedulerStopTriggers([...tableNames,'v2_scheduler_local_stop']):{})};
  for(const o of objects){if(o.type==='table')continue;if(!expected[o.name] || o.sql!==expected[o.name] || (o.name==='one_active_job'?o.type!=='index':o.type!=='trigger'))throw new Error('conflict: Scheduler stop schema differs');}
  if(Object.keys(expected).some(n=>!objects.some(o=>o.name===n)))throw new Error('conflict: Scheduler stop schema differs');
  return tableNames;
}

// Check the actual storage before invoking the v1 constructor: its DDL and
// migration code must never touch a legacy or partly initialized namespace.
async function preflightSchema(storage: DurableObjectStorage): Promise<void> {
  const sql = storage.sql, definitions = triggerDefinitions();
  const objects = sql.exec<{ name: string; type: string; sql: string }>("SELECT name, type, sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND name != '__cf_kv'").toArray();
  const control = objects.find(row => row.name === 'v2_scheduler_control' && row.type === 'table');
  if (!control) {
    if (objects.length || (await storage.list({ limit: 1 })).size || await storage.getAlarm() !== null) throw new Error('conflict: v2 requires a new empty namespace');
    // Initialize every v1 and v2 object in one storage transaction, before the
    // superclass can issue its idempotent DDL. An interrupted transaction is
    // either wholly absent or wholly present on the next incarnation.
    storage.transactionSync(() => {
      sql.exec('CREATE TABLE schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)');
      sql.exec('CREATE TABLE pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)');
      sql.exec('CREATE TABLE jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)');
      sql.exec('CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
      sql.exec('CREATE TABLE audit_identities (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
      sql.exec('CREATE TABLE adoption (path TEXT PRIMARY KEY, version INTEGER NOT NULL, job_id TEXT NOT NULL, deadline INTEGER NOT NULL, consumers TEXT NOT NULL, acknowledgements TEXT NOT NULL)');
      sql.exec('CREATE TABLE history_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, rebased INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 0)');
      sql.exec('INSERT INTO history_revision (id, revision) VALUES (1, 0)');
      sql.exec('CREATE TABLE history_outbox (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)');
      sql.exec("CREATE UNIQUE INDEX one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')");
      sql.exec('CREATE TABLE v2_scheduler_control (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL, acknowledged_revision INTEGER NOT NULL, acknowledged_digest TEXT)');
      sql.exec('INSERT INTO v2_scheduler_control VALUES (1, 0, 0, NULL)');
      sql.exec('CREATE TABLE v2_scheduler_dirty (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, op TEXT NOT NULL, item_key TEXT NOT NULL, row_json TEXT)');
      sql.exec('CREATE TABLE v2_scheduler_outbox (revision INTEGER PRIMARY KEY, delta TEXT NOT NULL)');
      sql.exec('CREATE TABLE v2_scheduler_bootstrap (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)');
      sql.exec('CREATE TABLE v2_scheduler_admission (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), id TEXT NOT NULL, kind TEXT NOT NULL, capability TEXT NOT NULL, epoch INTEGER, phase TEXT NOT NULL)');
      sql.exec('CREATE TABLE v2_scheduler_dispatch (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), admission_id TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, delta TEXT NOT NULL, commitment TEXT NOT NULL)');
      for (const definition of Object.values(definitions)) sql.exec(definition);
    });
    return;
  }
  for (const name of ['schedules', 'pending_schedules', 'jobs', 'adoption', 'audit_outbox', 'audit_identities', 'history_revision', 'history_outbox', 'v2_scheduler_control', 'v2_scheduler_dirty', 'v2_scheduler_outbox', 'v2_scheduler_bootstrap', 'v2_scheduler_admission', 'v2_scheduler_dispatch']) {
    if (!objects.some(row => row.name === name && row.type === 'table')) throw new Error('conflict: v2 scheduler schema incomplete');
  }
  if (!objects.some(row => row.name === 'one_active_job' && row.type === 'index' && row.sql === "CREATE UNIQUE INDEX one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')") ||
      Object.entries(definitions).some(([name, definition]) => !objects.some(row => row.name === name && row.type === 'trigger' && row.sql === definition))) throw new Error('conflict: v2 scheduler schema incomplete');
  const expected: Record<string, string> = {
    schedules: 'path:TEXT:0:1,config:TEXT:1:0,next_due:INTEGER:1:0',
    pending_schedules: 'path:TEXT:0:1,config:TEXT:1:0',
    jobs: 'id:TEXT:0:1,path:TEXT:1:0,state:TEXT:1:0,job:TEXT:1:0',
    adoption: 'path:TEXT:0:1,version:INTEGER:1:0,job_id:TEXT:1:0,deadline:INTEGER:1:0,consumers:TEXT:1:0,acknowledgements:TEXT:1:0',
    history_revision: 'id:INTEGER:0:1,revision:INTEGER:1:0,rebased:INTEGER:1:0,base_revision:INTEGER:1:0',
    history_outbox: 'revision:INTEGER:0:1,snapshot:TEXT:1:0',
    audit_outbox: 'id:TEXT:0:1,event:TEXT:1:0',
    audit_identities: 'id:TEXT:0:1,event:TEXT:1:0',
    v2_scheduler_control: 'id:INTEGER:0:1,ready:INTEGER:1:0,acknowledged_revision:INTEGER:1:0,acknowledged_digest:TEXT:0:0',
    v2_scheduler_dirty: 'seq:INTEGER:0:1,table_name:TEXT:1:0,op:TEXT:1:0,item_key:TEXT:1:0,row_json:TEXT:0:0',
    v2_scheduler_outbox: 'revision:INTEGER:0:1,delta:TEXT:1:0',
    v2_scheduler_bootstrap: 'id:INTEGER:0:1,state:TEXT:1:0',
    v2_scheduler_admission: 'singleton:INTEGER:0:1,id:TEXT:1:0,kind:TEXT:1:0,capability:TEXT:1:0,epoch:INTEGER:0:0,phase:TEXT:1:0',
    v2_scheduler_dispatch: 'singleton:INTEGER:0:1,admission_id:TEXT:1:0,epoch:INTEGER:1:0,revision:INTEGER:1:0,previous_digest:TEXT:1:0,delta:TEXT:1:0,commitment:TEXT:1:0',
  };
  for (const [table, shape] of Object.entries(expected)) {
    const columns = sql.exec<{ name: string; type: string; notnull: number; pk: number }>(`PRAGMA table_info(${table})`).toArray();
    const actual=columns.map(column => `${column.name}:${column.type}:${column.notnull}:${column.pk}`).join(',');
    if (actual!==shape && !(table==='v2_scheduler_control' && actual===shape+',provisional_format:INTEGER:1:0' && objects.some(row=>row.name==='v2_retired_import'&&row.type==='table') && objects.some(row=>row.name==='v2_retired_jobs'&&row.type==='table') && sql.exec<{provisional_format:number}>('SELECT provisional_format FROM v2_scheduler_control WHERE id=1').toArray()[0]?.provisional_format===1)) throw new Error('conflict: v2 scheduler schema incomplete');
  }
  const columns = sql.exec<{ name: string }>('PRAGMA table_info(history_revision)').toArray();
  if (!['revision', 'rebased', 'base_revision'].every(name => columns.some(column => column.name === name)) ||
      sql.exec('SELECT revision, rebased, base_revision FROM history_revision WHERE id = 1').toArray().length !== 1) throw new Error('conflict: v2 scheduler schema incomplete');
  if (objects.some(row=>row.name==='v2_scheduler_local_stop')) assertSchedulerStopSchema(sql,true);
}

export class RotationSchedulerV2 extends RotationScheduler {
  constructor(ctx: DurableObjectState, env: V2Env) {
    super(ctx, env, true);
    ctx.blockConcurrencyWhile(() => preflightSchema(ctx.storage));
    // V1 constructor is idempotent against the preflighted complete schema.
    // The v2 target remains closed and has no activation RPC.
  }

  #retiredImport():RetiredSchedulerImport {
    const env=this.env as V2Env, id=this.ctx.id.toString();
    if(env.RETIRED_IMPORT_ENABLED!=='true') throw new Error('conflict: retired import disabled');
    if(env.RETIRED_MULTI_IMPORT_ENABLED==='true' && (!env.RETIRED_MULTI_GATE || typeof env.RETIRED_MULTI_GATE.assertCombinedImported!=='function')) throw new Error('conflict: multi-source import gate unavailable');
    if(!/^[0-9a-f]{64}$/.test(env.RETIRED_TARGET_OBJECT_ID)||id!==env.RETIRED_TARGET_OBJECT_ID) throw new Error('conflict: retired import target differs');
    if ([env.MIGRATION_HISTORY_KEY,env.INDEX_OBSERVATION_KEY,env.RESTORE_OBSERVATION_KEY].some(key=>key && key===env.RETIRED_IMPORT_KEY)) throw new Error('conflict: retired import key must be separate');
    if(env.RETIRED_CHECKPOINT_ENABLED==='true' && [env.MIGRATION_ANCHOR_PUBLIC_KEY,env.MIGRATION_RECEIPT_PUBLIC_KEY].some(key=>key && key===env.RETIRED_CHECKPOINT_PUBLIC_KEY)) throw new Error('conflict: checkpoint public key must be separate');
    return new RetiredSchedulerImport(this.ctx.storage,env.RETIRED_IMPORT_JOURNAL,env.RETIRED_EXPORT,env.RETIRED_GATE,env.RETIRED_IMPORT_KEY,id,env.RETIRED_IMPORT_ENABLED,env.RETIRED_SOURCE_NAMESPACE,env.RETIRED_CONTROL_TARGET,{enabled:env.RETIRED_CHECKPOINT_ENABLED,publicKey:env.RETIRED_CHECKPOINT_PUBLIC_KEY,prepared:env.RETIRED_CHECKPOINT_PREPARED},env.RETIRED_MULTI_IMPORT_ENABLED==='true'?env.RETIRED_MULTI_GATE:undefined);
  }
  #retiredMutation<T>(run:(importer:RetiredSchedulerImport)=>Promise<T>):Promise<T> {
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#historyPageInFlight||this.#admissionInFlight||this.#restoreReplayInFlight||this.#restoreControlInFlight)throw new Error('conflict: Scheduler invocation in flight');
    this.#historyPageInFlight=true;
    try {return run(this.#retiredImport()).finally(()=>{this.#historyPageInFlight=false;});}
    catch(error){this.#historyPageInFlight=false;throw error;}
  }
  retiredBegin(input:{exportId:string;lease:Lease}) {return this.#retiredMutation(importer=>importer.begin(input));}
  retiredNext(input:{lease:Lease}) {return this.#retiredMutation(importer=>importer.next(input));}
  retiredCommit(input:{lease:Lease}) {return this.#retiredMutation(importer=>importer.commit(input));}
  retiredStatus(input:{lease:Lease}) {return this.#retiredImport().status(input);}
  retiredInspection(input:{lease:Lease}) {return this.#retiredMutation(importer=>importer.inspect(input));}
  retiredProjection(input:{lease:Lease}) {return this.#retiredImport().observeProjection(input);}
  retiredSeal(input:{lease:Lease;proof:string}) {return this.#retiredMutation(importer=>importer.seal(input));}
  retiredSealObservation(input:{exportId:string}) {return this.#retiredImport().observeSeal(input);}
  retiredMultiProjection(input:{lease:Lease}) {return this.#retiredImport().observeProjection(input,true);}
  retiredMultiSeal(input:{lease:Lease;proof:string}) {return this.#retiredMutation(importer=>importer.seal(input,true));}
  retiredMultiSealObservation(input:{exportId:string}) {return this.#retiredImport().observeSeal(input,true);}
  retiredHistoricalJob(input:{lease:Lease;jobId:string}) {return this.#retiredImport().historicalJob(input);}

  #requireReady(): void {
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    const state = this.ctx.storage.sql.exec<{ ready: number }>('SELECT ready FROM v2_scheduler_control WHERE id = 1').toArray();
    if (state.length !== 1 || state[0].ready !== 1) throw new Error('conflict: v2 scheduler is not bootstrapped');
    const bootstrap=this.#bootstrapState();
    if (bootstrap?.historyGuard || bootstrap?.indexClosure) throw new Error('conflict: v2 history page requires reconciliation');
  }

  #evidenceConfig(): ExpectedMigrationEvidence {
    const env = this.env as V2Env;
    if (!/^[1-9][0-9]{0,15}$/.test(env.MIGRATION_EPOCH) || !Number.isSafeInteger(Number(env.MIGRATION_EPOCH))) throw new Error('invalid v2 migration configuration');
    return { sourceNamespace: env.MIGRATION_SOURCE, targetNamespace: env.MIGRATION_TARGET, migrationId: env.MIGRATION_ID,
      epoch: Number(env.MIGRATION_EPOCH), keyId: env.MIGRATION_KEY_ID, anchorId: env.MIGRATION_ANCHOR_ID,
      anchorKeyId: env.MIGRATION_ANCHOR_KEY_ID, anchorPublicKey: env.MIGRATION_ANCHOR_PUBLIC_KEY,
      receiptKeyId: env.MIGRATION_RECEIPT_KEY_ID, receiptPublicKey: env.MIGRATION_RECEIPT_PUBLIC_KEY, historyKey: env.MIGRATION_HISTORY_KEY };
  }

  #bootstrapState(): Bootstrap | null {
    const row = this.ctx.storage.sql.exec<{ state: string }>('SELECT state FROM v2_scheduler_bootstrap WHERE id = 1').toArray()[0];
    if (!row) return null;
    if(typeof row.state!=='string' || row.state.length>MAX_INDEX_GUARDED_ROW || new TextEncoder().encode(row.state).byteLength>MAX_INDEX_GUARDED_ROW) throw new Error('conflict: v2 bootstrap state exceeds bound');
    try { return JSON.parse(row.state) as Bootstrap; } catch { throw new Error('conflict: v2 bootstrap state invalid'); }
  }

  async #assertSourceFence(evidence:VerifiedMigrationEvidence):Promise<void> {
    const source=await (this.env as V2Env).MIGRATION_SOURCE_EVIDENCE.observe();
    if(!source || source.sourceOperationsIdentity!==evidence.sourceOperationsIdentity || source.sourceNamespace!==evidence.sourceNamespace || source.targetNamespace!==evidence.targetNamespace || source.admissionId!==evidence.admissionId || source.epoch!==evidence.epoch || source.operationsBookmark!==evidence.operationsBookmark || source.schedulerBookmark!==evidence.schedulerBookmark || source.end!==evidence.end || source.maintenance!==true || source.outstanding!==1 || source.schedulerPending!==0 || source.schedulerAuditPending!==0 || source.schedulerRebased!==false || source.schedulerMatchesLedger!==true) throw new Error('conflict: v2 migration source fence changed');
  }

  async #checkBootstrap(state: Bootstrap, permittedGuard?:string, permittedClosure?:string): Promise<void> {
    if(state.indexClosure && (!permittedClosure || state.indexClosure.id!==permittedClosure)) throw new Error('conflict: v2 index closure held');
    if(state.indexPredecessor && (!RESTORE_ID.test(state.indexPredecessor.id)||!DIGEST.test(state.indexPredecessor.postDigest)||Object.keys(state.indexPredecessor).sort().join(',')!=='id,postDigest')) throw new Error('conflict: invalid index predecessor');
    if (state.historyGuard) {
      const guard=state.historyGuard;
      if(guard.id!==permittedGuard) throw new Error('conflict: v2 history page requires reconciliation');
      const action=guard.action as IndexAction | undefined,objectId=this.ctx.id?.toString();
      if(Object.keys(guard).join(',')!=='version,id,operation,action,preProjection,preCommitment,tag' || guard.version!=='cygnus.scheduler.index-guard.v2' || !RESTORE_ID.test(guard.id) || typeof objectId!=='string' || !/^[0-9a-f]{64}$/.test(objectId) || !action || !DIGEST.test(guard.preCommitment) || !DIGEST.test(guard.tag)) throw new Error('conflict: v2 legacy or invalid history guard');
      if(typeof guard.preProjection!=='string' || guard.preProjection.length>2*1024*1024 || new TextEncoder().encode(guard.preProjection).byteLength>2*1024*1024) throw new Error('conflict: v2 invalid history guard');
      let prior:unknown;try{prior=JSON.parse(guard.preProjection);}catch{throw new Error('conflict: v2 invalid history guard');}
      const unguarded={...state};delete unguarded.historyGuard;
      if(!Array.isArray(prior) || prior.length!==8 || JSON.stringify(prior)!==guard.preProjection || prior[0]!=='cygnus.scheduler.index-observation.v1' || prior[1]!==objectId || prior[2]!==guard.id || JSON.stringify(prior[3])!==JSON.stringify(unguarded) || !await verifyAuthorityDigest(this.#indexObservationKeys(),guard.preCommitment,['cygnus.scheduler.index-guard.pre-state.v2',guard.preProjection])) throw new Error('conflict: v2 invalid history guard');
      const fields=Object.keys(action).join(',');
      const ident=(x:unknown)=>typeof x==='string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(x);
      const valid=(guard.operation==='history-begin' && fields==='kind' && action.kind==='history-begin') ||
        (guard.operation==='history-next' && fields==='kind,revision' && action.kind==='segment' && Number.isSafeInteger(action.revision) && action.revision>0) ||
        (guard.operation==='history-next' && fields==='kind,revision,cursor,limit' && action.kind==='index' && Number.isSafeInteger(action.revision) && action.revision>0 && Number.isSafeInteger(action.cursor) && action.cursor>=0 && action.limit===50) ||
        (guard.operation==='lookup-begin' && fields==='kind,id,jobId' && action.kind==='lookup-begin' && ident(action.id) && ident(action.jobId)) ||
        (guard.operation==='lookup-next' && fields==='kind,id,jobId,expectedRevision' && action.kind==='lookup-next' && ident(action.id) && ident(action.jobId) && Number.isSafeInteger(action.expectedRevision) && action.expectedRevision>0);
      if(!valid || !await verifyAuthorityDigest(this.#indexObservationKeys(),guard.tag,['cygnus.scheduler.index-guard.v2',objectId,guard.id,guard.operation,action,guard.preCommitment])) throw new Error('conflict: v2 invalid history guard');
    }
    const ready=this.ctx.storage.sql.exec<{ready:number}>('SELECT ready FROM v2_scheduler_control WHERE id=1').toArray()[0];
    if (!ready || ready.ready!==0) throw new Error('conflict: v2 migration target is not closed');
    const verified = await verifyMigrationEvidence(state.anchor, state.receipt, this.#evidenceConfig());
    if (JSON.stringify(verified) !== JSON.stringify(state.evidence) || verified.end > MAX_BOOTSTRAP_REVISIONS ||
        !DIGEST.test(state.authorityDigest) || !Number.isSafeInteger(state.revision) || state.revision < 1 || state.revision > verified.end ||
        !Number.isSafeInteger(state.cursor) || state.cursor < 0 || !['verifying', 'importing', 'imported'].includes(state.phase)) throw new Error('conflict: v2 bootstrap evidence invalid');
    if (state.phase === 'verifying') {
      if (state.snapshot !== null || state.cursor !== 0 || (state.revision === 1 ? state.previous !== null : typeof state.previous !== 'string' || !DIGEST.test(state.previous))) throw new Error('conflict: v2 bootstrap cursor invalid');
    } else {
      if (state.revision !== verified.end || state.previous !== verified.finalCommitment || typeof state.snapshot !== 'string') throw new Error('conflict: v2 bootstrap cursor invalid');
      const length = bootstrapRows(state.snapshot).length;
      if (state.cursor > length || (state.phase === 'imported' && state.cursor !== length)) throw new Error('conflict: v2 bootstrap cursor invalid');
    }
    await this.#assertSourceFence(verified);
    const current = await (this.env as V2Env).DELTA_AUTHORITY.current();
    if (!current || current.anchorId !== verified.anchorId || current.revision !== verified.end || current.digest !== state.authorityDigest || current.restoreAuthorized !== false) throw new Error('conflict: v2 bootstrap authority changed');
    if (!await verifyAuthorityDigest((this.env as V2Env).MIGRATION_HISTORY_KEY, state.authorityDigest, genesisFields(verified, state.anchor, state.receipt))) throw new Error('conflict: v2 bootstrap genesis invalid');
    await this.#assertSourceFence(verified);
    if (JSON.stringify(this.#bootstrapState()) !== JSON.stringify(state)) throw new Error('conflict: v2 bootstrap cursor changed');
  }

  /** Prepare a bounded verified import; this never opens the Scheduler. */
  async #runBootstrapMutation<T>(run:()=>Promise<T>):Promise<T> {
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#historyPageInFlight||this.#admissionInFlight||this.#restoreReplayInFlight||this.#restoreControlInFlight)throw new Error('conflict: Scheduler invocation in flight');
    this.#historyPageInFlight=true;
    try{return await run();}finally{this.#historyPageInFlight=false;}
  }

  async bootstrapBegin(input: { anchor: string; receipt: string }): Promise<void> {
    return this.#runBootstrapMutation(async()=>{
    if (input) input = structuredClone(input);
    if (!input || typeof input.anchor !== 'string' || typeof input.receipt !== 'string') throw new Error('invalid v2 bootstrap');
    const evidence = await verifyMigrationEvidence(input.anchor, input.receipt, this.#evidenceConfig());
    if (evidence.end > MAX_BOOTSTRAP_REVISIONS) throw new Error('conflict: v2 bootstrap history exceeds bound');
    await this.#assertSourceFence(evidence);
    const current = await (this.env as V2Env).DELTA_AUTHORITY.current();
    if (!current || current.anchorId !== evidence.anchorId || current.revision !== evidence.end || !DIGEST.test(current.digest) || current.restoreAuthorized !== false) throw new Error('conflict: v2 bootstrap authority unavailable');
    if (!await verifyAuthorityDigest((this.env as V2Env).MIGRATION_HISTORY_KEY, current.digest, genesisFields(evidence, input.anchor, input.receipt))) throw new Error('conflict: v2 bootstrap genesis invalid');
    await this.#assertSourceFence(evidence);
    const state: Bootstrap = { anchor: input.anchor, receipt: input.receipt, evidence, authorityDigest: current.digest, phase: 'verifying', revision: 1, previous: null, snapshot: null, cursor: 0 };
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      const sql = this.ctx.storage.sql;
      const old = this.#bootstrapState();
      if (old) { if (old.anchor !== input.anchor || old.receipt !== input.receipt || old.authorityDigest !== current.digest) throw new Error('conflict: v2 bootstrap differs'); return; }
      const control = sql.exec<{ ready: number; acknowledged_revision: number }>('SELECT ready, acknowledged_revision FROM v2_scheduler_control WHERE id = 1').toArray()[0];
      if (!control || control.ready !== 0 || control.acknowledged_revision !== 0 || sql.exec('SELECT 1 FROM v2_scheduler_dirty LIMIT 1').toArray().length || sql.exec('SELECT 1 FROM v2_scheduler_outbox LIMIT 1').toArray().length ||
          [...tables,...auditTables].some(table => sql.exec(`SELECT 1 FROM ${table.name} LIMIT 1`).toArray().length)) throw new Error('conflict: v2 bootstrap target is not empty');
      sql.exec('INSERT INTO v2_scheduler_bootstrap (id, state) VALUES (1, ?)', JSON.stringify(state));
    });
    });
  }

  /** Verify one ordered archive segment and retain only the final snapshot. */
  async bootstrapVerifyNext(): Promise<void> {
    return this.#runBootstrapMutation(async()=>{
    const state = this.#bootstrapState();
    if (!state || state.phase !== 'verifying') throw new Error('conflict: v2 bootstrap verification unavailable');
    await this.#checkBootstrap(state);
    const env = this.env as V2Env;
    const archive = await readOnlyArchive(env.MIGRATION_ARCHIVE).get(`scheduler-history-v2/${state.evidence.targetNamespace}/${state.evidence.migrationId}/${state.revision}.json`);
    if (!archive || !Number.isSafeInteger(archive.size) || archive.size < 1 || archive.size > 8 * 1024 * 1024) throw new Error('conflict: v2 bootstrap archive unavailable');
    const serialized = await archive.text();
    if (new TextEncoder().encode(serialized).byteLength !== archive.size) throw new Error('conflict: v2 bootstrap archive size differs');
    const segment = await verifySchedulerHistorySegment(serialized, { sourceNamespace: state.evidence.sourceNamespace, targetNamespace: state.evidence.targetNamespace,
      migrationId: state.evidence.migrationId, epoch: state.evidence.epoch, keyId: state.evidence.keyId, firstRevision: state.revision, previousCommitment: state.previous }, env.MIGRATION_HISTORY_KEY);
    if (segment.records.length !== 1 || segment.records[0].revision !== state.revision) throw new Error('conflict: v2 bootstrap revision differs');
    const last = state.revision === state.evidence.end;
    if (last) {
      if (segment.commitment !== state.evidence.finalCommitment) throw new Error('conflict: v2 bootstrap commitment differs');
      bootstrapRows(segment.records[0].snapshot);
    }
    await this.#checkBootstrap(state);
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      if (JSON.stringify(this.#bootstrapState()) !== JSON.stringify(state)) throw new Error('conflict: v2 bootstrap cursor changed');
      const after: Bootstrap = { ...state, phase: last ? 'importing' : 'verifying', revision: last ? state.revision : state.revision + 1,
        previous: segment.commitment, snapshot: last ? segment.records[0].snapshot : null, cursor: 0 };
      this.ctx.storage.sql.exec('UPDATE v2_scheduler_bootstrap SET state = ? WHERE id = 1', JSON.stringify(after));
    });
    });
  }

  /** Import at most 16 rows transactionally; a completed import stays fenced. */
  async bootstrapImportBatch(): Promise<void> {
    return this.#runBootstrapMutation(async()=>{
    const state = this.#bootstrapState();
    if (!state || state.phase !== 'importing' || typeof state.snapshot !== 'string') throw new Error('conflict: v2 bootstrap import unavailable');
    await this.#checkBootstrap(state);
    const rows = bootstrapRows(state.snapshot);
    if (state.cursor > rows.length) throw new Error('conflict: v2 bootstrap cursor invalid');
    const end = Math.min(state.cursor + 16, rows.length);
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      const sql = this.ctx.storage.sql;
      if (JSON.stringify(this.#bootstrapState()) !== JSON.stringify(state)) throw new Error('conflict: v2 bootstrap cursor changed');
      const control = sql.exec<{ ready: number; acknowledged_revision: number }>('SELECT ready, acknowledged_revision FROM v2_scheduler_control WHERE id = 1').toArray()[0];
      const revision = sql.exec<{ revision: number; rebased: number; base_revision: number }>('SELECT revision, rebased, base_revision FROM history_revision WHERE id = 1').toArray()[0];
      if (!control || control.ready !== 0 || control.acknowledged_revision !== 0 || !revision || revision.revision !== 0 || revision.rebased !== 0 || revision.base_revision !== 0 ||
          sql.exec('SELECT 1 FROM history_outbox LIMIT 1').toArray().length || sql.exec('SELECT 1 FROM audit_outbox LIMIT 1').toArray().length || sql.exec('SELECT 1 FROM audit_identities LIMIT 1').toArray().length) throw new Error('conflict: v2 bootstrap target changed');
      for (const row of rows.slice(state.cursor, end)) {
        const table = tables.find(item => item.name === row.table);
        if (!table || table.columns.length !== row.values.length) throw new Error('conflict: v2 bootstrap row invalid');
        sql.exec(`INSERT INTO ${table.name} (${table.columns.join(', ')}) VALUES (${table.columns.map(() => '?').join(', ')})`, ...row.values);
      }
      const done = end === rows.length;
      if (done) {
        if (super.historyState().snapshot !== state.snapshot || sql.exec('SELECT 1 FROM v2_scheduler_dirty LIMIT 1').toArray().length || sql.exec('SELECT 1 FROM v2_scheduler_outbox LIMIT 1').toArray().length) throw new Error('conflict: v2 bootstrap state differs');
        sql.exec('UPDATE history_revision SET revision = ? WHERE id = 1', state.evidence.end);
        sql.exec('UPDATE v2_scheduler_control SET acknowledged_revision = ?, acknowledged_digest = ? WHERE id = 1', state.evidence.end, state.authorityDigest);
      }
      sql.exec('UPDATE v2_scheduler_bootstrap SET state = ? WHERE id = 1', JSON.stringify({ ...state, phase: done ? 'imported' : 'importing', cursor: end }));
    });
    });
  }

  async bootstrapStatus(): Promise<{ phase: Bootstrap['phase']; revision: number; cursor: number; activationAuthorized: false }> {
    const state = this.#bootstrapState();
    if (!state) throw new Error('conflict: v2 bootstrap unavailable');
    await this.#checkBootstrap(state);
    return { phase: state.phase, revision: state.revision, cursor: state.cursor, activationAuthorized: false };
  }

  #historicalTarget(state: Bootstrap): SchedulerHistoryTarget {
    const env = this.env as V2Env, expected = this.#evidenceConfig();
    return new SchedulerHistoryTarget(this.ctx.storage, readOnlyArchive(env.MIGRATION_ARCHIVE), {
      sourceNamespace: expected.sourceNamespace, targetNamespace: expected.targetNamespace, migrationId: expected.migrationId, epoch: expected.epoch,
      keyId: expected.keyId, anchorId: expected.anchorId, anchorKeyId: expected.anchorKeyId, anchorPublicKey: expected.anchorPublicKey,
      receiptKeyId: expected.receiptKeyId, receiptPublicKey: expected.receiptPublicKey, anchor: state.anchor, receipt: state.receipt, key: expected.historyKey,
    }, false);
  }

  #historyPageInFlight=false;
  #restoreReplayInFlight=false;
  #restoreControlInFlight=false;
  // No independent final index-completion checkpoint exists yet.
  #replayIndexClosureVerified():boolean{return false;}

  // A durable guard is written before any index/lookup mutation. If the
  // invocation fails or loses its post-check, no caller can use the advanced
  // cursor and no automatic retry can silently accept it. No clearing API is
  // provided: an interrupted page needs an independently reviewed recovery.
  #indexObservationKeys():string {
    const env=this.env as V2Env,keys=[env.INDEX_OBSERVATION_KEY,env.MIGRATION_HISTORY_KEY,env.RESTORE_OBSERVATION_KEY];
    for(const key of keys) if(typeof key!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length!==32 || btoa(atob(key))!==key) throw new Error('conflict: index observation key unavailable');
    if(new Set(keys).size!==keys.length) throw new Error('conflict: index observation key not separated');
    return keys[0];
  }
  async #guardHistoryPage(state:Bootstrap, operation:string, action:IndexAction, run:(check:()=>void)=>Promise<void>,execute:boolean):Promise<string> {
    if(execute) await this.#checkBootstrap(state);
    const key=this.#indexObservationKeys(),id=crypto.randomUUID(),objectId=this.ctx.id.toString();
    if(!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('conflict: index guard identity invalid');
    const before=this.#indexProjection(state,objectId,id,operation==='history-begin');
    if(new TextEncoder().encode(before).byteLength>2*1024*1024) throw new Error('conflict: index guard pre-state exceeds bound');
    const preCommitment=await dispatchCommitment(key,['cygnus.scheduler.index-guard.pre-state.v2',before]);
    const fields=['cygnus.scheduler.index-guard.v2',objectId,id,operation,action,preCommitment];
    const guard:IndexGuard={version:'cygnus.scheduler.index-guard.v2',id,operation,action,preProjection:before,preCommitment,tag:await dispatchCommitment(key,fields)},guarded:Bootstrap={...state,historyGuard:guard};
    const guardedJson=JSON.stringify(guarded);
    if(new TextEncoder().encode(guardedJson).byteLength>MAX_INDEX_GUARDED_ROW) throw new Error('conflict: v2 guarded row exceeds bound');
    // Ensure even the pre-mutation guarded state can be observed before any target write.
    const guardedObservation=this.#indexProjection(guarded,objectId,id,operation==='history-begin');
    if(new TextEncoder().encode(guardedObservation).byteLength>MAX_INDEX_OBSERVATION-INDEX_POST_GROWTH_RESERVE) throw new Error('conflict: index observation lacks mutation headroom');
    this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(state) || this.#indexProjection(state,objectId,id,operation==='history-begin')!==before || this.ctx.id.toString()!==objectId) throw new Error('conflict: v2 index pre-state changed');
      this.ctx.storage.sql.exec('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1',guardedJson);
    });
    if(!execute){await this.#checkBootstrap(guarded,guard.id);return id;}
    await run(()=>{if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(guarded)) throw new Error('conflict: v2 index guard changed');this.#indexProjection(guarded,objectId,id,operation==='history-begin');});
    await this.#checkBootstrap(guarded,guard.id);
    // A post-state outside observation limits stays fenced; do not silently clear it.
    this.#indexProjection(guarded,objectId,id,operation==='history-begin');
    this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(guarded)) throw new Error('conflict: v2 bootstrap cursor changed');
      this.ctx.storage.sql.exec('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1',JSON.stringify(state));
    });
    return id;
  }

  async #prepareHistoryPage(operation:string, prepare:(target:SchedulerHistoryTarget)=>Promise<{action:IndexAction;run:(check:()=>void)=>Promise<void>}|null>,execute:boolean):Promise<string|null> {
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#historyPageInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 history page in flight');
    this.#historyPageInFlight=true;
    try {
      const state=this.#bootstrapState(); if(!state || state.phase!=='imported') throw new Error('conflict: v2 snapshot import incomplete');
      await this.#checkBootstrap(state);
      const target=this.#historicalTarget(state), prepared=await prepare(target);
      if(!prepared) { await this.#checkBootstrap(state); return null; }
      return await this.#guardHistoryPage(state,operation,prepared.action,prepared.run,execute);
    } finally {this.#historyPageInFlight=false;}
  }
  async #historyBegin(execute:boolean):Promise<string|null> {
    return await this.#prepareHistoryPage('history-begin',async target=>{
      const tables=this.ctx.storage.sql.exec<{name:string}>("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup')").toArray();
      if(tables.length===0) return {action:{kind:'history-begin'},run:async check=>{target.initializeSchema(check);await target.begin(check);}};
      if(tables.length!==3) throw new Error('conflict: v2 historical index schema incomplete');
      return (await target.preflightBegin()) ? {action:{kind:'history-begin'},run:check=>target.begin(check)} : null;
    },execute);
  }
  async #historyNext(execute:boolean):Promise<string|null> {
    return await this.#prepareHistoryPage('history-next',async target=>{
      const status=await target.status();
      if(status.phase==='indexed') return null;
      if(status.phase==='segments') return {action:{kind:'segment',revision:status.revision},run:check=>target.importRevision(status.revision,check)};
      if(status.phase==='indexing') return {action:{kind:'index',revision:status.revision,cursor:status.cursor,limit:50},run:check=>target.indexBatch(status.revision,50,{rows:MAX_RESTORE_HISTORICAL_ROWS,bytes:MAX_BOOTSTRAP_SNAPSHOT},check)};
      throw new Error('conflict: v2 historical index unavailable');
    },execute);
  }
  async bootstrapHistoryStatus() {
    const state = this.#bootstrapState();
    if (!state || state.phase !== 'imported') throw new Error('conflict: v2 snapshot import incomplete');
    await this.#checkBootstrap(state);
    const result = await this.#historicalTarget(state).status();
    await this.#checkBootstrap(state);
    return result;
  }
  async bootstrapHistoricalJob(input: { jobId: string }) {
    if (input) input = structuredClone(input);
    const state = this.#bootstrapState();
    if (!state || state.phase !== 'imported' || !input || typeof input.jobId !== 'string') throw new Error('conflict: v2 historical index unavailable');
    await this.#checkBootstrap(state);
    const result = await this.#historicalTarget(state).readJob(input.jobId);
    await this.#checkBootstrap(state);
    return result;
  }
  async #lookupBegin(input:{id:string;jobId:string},execute:boolean):Promise<string|null> {
    try { if(input) input=structuredClone(input); } catch { throw new Error('conflict: historical lookup unavailable'); }
    return await this.#prepareHistoryPage('lookup-begin',async target=>(await target.preflightBeginLookup(input)) ? {action:{kind:'lookup-begin',id:input.id,jobId:input.jobId},run:check=>target.beginLookup(input,check)} : null,execute);
  }
  async #lookupNext(input:{id:string;jobId:string;expectedRevision:number},execute:boolean):Promise<string|null> {
    try { if(input) input=structuredClone(input); } catch { throw new Error('conflict: historical lookup unavailable'); }
    return await this.#prepareHistoryPage('lookup-next',async target=>{await target.preflightLookupNext(input);return {action:{kind:'lookup-next',id:input.id,jobId:input.jobId,expectedRevision:input.expectedRevision},run:check=>target.lookupNext(input,check)};},execute);
  }
  #legacyIndexMutationAllowed():boolean {return false;}
  async bootstrapHistoryBegin():Promise<void>{if(!this.#legacyIndexMutationAllowed()) throw new Error('conflict: independent index guard required');await this.#historyBegin(true);}
  async bootstrapHistoryNext():Promise<void>{if(!this.#legacyIndexMutationAllowed()) throw new Error('conflict: independent index guard required');await this.#historyNext(true);}
  async bootstrapHistoricalLookupBegin(input:{id:string;jobId:string}):Promise<void>{if(!this.#legacyIndexMutationAllowed()) throw new Error('conflict: independent index guard required');await this.#lookupBegin(input,true);}
  async bootstrapHistoricalLookupNext(input:{id:string;jobId:string;expectedRevision:number}):Promise<void>{if(!this.#legacyIndexMutationAllowed()) throw new Error('conflict: independent index guard required');await this.#lookupNext(input,true);}
  async prepareIndexGuard(input:{operation:string;id?:string;jobId?:string;expectedRevision?:number}):Promise<{id:string|null;activationAuthorized:false}> {
    if (input) input = structuredClone(input);
    if(!input || typeof input.operation!=='string') throw new Error('invalid index guard request');
    const keys=Object.keys(input).sort().join(',');let id:string|null;
    if(input.operation==='history-begin' && keys==='operation') id=await this.#historyBegin(false);
    else if(input.operation==='history-next' && keys==='operation') id=await this.#historyNext(false);
    else if(input.operation==='lookup-begin' && keys==='id,jobId,operation') id=await this.#lookupBegin({id:input.id!,jobId:input.jobId!},false);
    else if(input.operation==='lookup-next' && keys==='expectedRevision,id,jobId,operation') id=await this.#lookupNext({id:input.id!,jobId:input.jobId!,expectedRevision:input.expectedRevision!},false);
    else throw new Error('invalid index guard request');
    return {id,activationAuthorized:false};
  }
  /** Execute one independently claimed history action, retaining the guard for reconciliation. */
  async applyPreparedIndex(source:{id:string;lease:{id:string;epoch:number;capability:string};bundle:SignedMigrationBundle}):Promise<{applied:true;activationAuthorized:false}> {
    let input:typeof source;try{input=structuredClone(source);}catch{throw new Error('conflict: index apply unavailable');}
    const env=this.env as V2Env;
    if(env.INDEX_APPLY_ENABLED!=='true'||!input||!RESTORE_ID.test(input.id)||!input.lease||!input.bundle||new TextEncoder().encode(JSON.stringify(input)).length>65536)throw new Error('conflict: index apply unavailable');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#historyPageInFlight||this.#restoreControlInFlight)throw new Error('conflict: v2 history page in flight');this.#historyPageInFlight=true;
    try{
      const state=this.#bootstrapState(),guard=state?.historyGuard,objectId=this.ctx.id.toString();
      if(!state||!guard||guard.id!==input.id)throw new Error('conflict: index guard unavailable');
      await this.#checkBootstrap(state,guard.id);
      const checkBefore=()=>{
        if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(state))throw new Error('conflict: index guard changed');
        const projection=JSON.parse(this.#indexProjection(state,objectId,guard.id,guard.operation==='history-begin'));
        delete projection[3].historyGuard;
        if(JSON.stringify(projection)!==guard.preProjection)throw new Error('conflict: index prestate changed');
      };
      checkBefore();
      const claim=await env.INDEX_SUCCESSOR_CLAIM.claim({id:guard.id,objectId,operation:guard.operation,action:guard.action,preCommitment:guard.preCommitment,guardTag:guard.tag,anchor:state.anchor,receipt:state.receipt,bundle:input.bundle,lease:input.lease,...(state.indexPredecessor?{priorIndexClaimId:state.indexPredecessor.id,priorIndexPostDigest:state.indexPredecessor.postDigest}:{})});
      if(!claim||claim.claimed!==true||claim.activationAuthorized!==false)throw new Error('conflict: index claim unavailable');
      const target=this.#historicalTarget(state),after=()=>{if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(state))throw new Error('conflict: index guard changed');},a=guard.action;
      if(a.kind==='history-begin')await target.beginWithSchema(checkBefore,after);
      else if(a.kind==='segment')await target.importRevision(a.revision,after,checkBefore);
      else if(a.kind==='index')await target.indexBatch(a.revision,a.limit,{rows:MAX_RESTORE_HISTORICAL_ROWS,bytes:MAX_BOOTSTRAP_SNAPSHOT},after,checkBefore);
      else if(a.kind==='lookup-begin')await target.beginLookup({id:a.id,jobId:a.jobId},after,checkBefore);
      else if(a.kind==='lookup-next')await target.lookupNext({id:a.id,jobId:a.jobId,expectedRevision:a.expectedRevision},after,checkBefore);
      else throw new Error('conflict: index action invalid');
      await this.#checkBootstrap(state,guard.id);
      this.#indexProjection(state,objectId,guard.id,guard.operation==='history-begin');
      return {applied:true,activationAuthorized:false};
    } finally {this.#historyPageInFlight=false;}
  }
  /** Complete one claim after checking the independently signed exact poststate. */
  async completePreparedIndex(source:{id:string;lease:{id:string;epoch:number;capability:string};bundle:SignedMigrationBundle}):Promise<{completed:true;activationAuthorized:false}> {
    let input:typeof source;try{input=structuredClone(source);}catch{throw new Error('conflict: index completion unavailable');}
    const env=this.env as V2Env;
    if(env.INDEX_COMPLETION_ENABLED!=='true'||!input||!RESTORE_ID.test(input.id)||!input.lease||!input.bundle||new TextEncoder().encode(JSON.stringify(input)).length>65536)throw new Error('conflict: index completion unavailable');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#historyPageInFlight||this.#restoreControlInFlight)throw new Error('conflict: v2 history page in flight');this.#historyPageInFlight=true;
    try{
      const state=this.#bootstrapState(),guard=state?.historyGuard,objectId=this.ctx.id.toString();
      if(!state||!guard||guard.id!==input.id)throw new Error('conflict: index guard unavailable');
      await this.#checkBootstrap(state,guard.id);
      const result=await env.INDEX_SUCCESSOR_CLAIM.complete({id:guard.id,objectId,operation:guard.operation,action:guard.action,preCommitment:guard.preCommitment,guardTag:guard.tag,anchor:state.anchor,receipt:state.receipt,bundle:input.bundle,lease:input.lease});
      if(!result||result.completed!==true||result.activationAuthorized!==false||!DIGEST.test(result.postDigest)||typeof result.postProof!=='string'||!env.INDEX_POST_PUBLIC_KEY||[env.MIGRATION_ANCHOR_PUBLIC_KEY,env.MIGRATION_RECEIPT_PUBLIC_KEY].includes(env.INDEX_POST_PUBLIC_KEY))throw new Error('conflict: index completion proof unavailable');
      const proof=await verifyIndexPostProof(result.postProof,env.INDEX_POST_PUBLIC_KEY,objectId,guard.id);
      if(!proof)throw new Error('conflict: index completion proof invalid');
      await this.#checkBootstrap(state,guard.id);
      const actual=this.#indexProjection(state,objectId,guard.id,guard.operation==='history-begin');
      if(!await verifyAuthorityDigest(this.#indexObservationKeys(),proof.postCommitment,['cygnus.scheduler.index-observation.commitment.v1',actual]))throw new Error('conflict: index poststate changed');
      this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        if(JSON.stringify(this.#bootstrapState())!==JSON.stringify(state)||this.#indexProjection(state,objectId,guard.id,guard.operation==='history-begin')!==actual)throw new Error('conflict: index poststate changed');
        const after={...state,indexPredecessor:{id:guard.id,postDigest:result.postDigest}};delete after.historyGuard;
        this.ctx.storage.sql.exec('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1',JSON.stringify(after));
      });
      return {completed:true,activationAuthorized:false};
    }finally{this.#historyPageInFlight=false;}
  }
  async bootstrapHistoricalLookupStatus(input:{id:string;jobId:string}) {
    if (input) input = structuredClone(input);
    const state=this.#bootstrapState(); if(!state || state.phase!=='imported') throw new Error('conflict: v2 snapshot import incomplete');
    await this.#checkBootstrap(state); const result=await this.#historicalTarget(state).lookupStatus(input); await this.#checkBootstrap(state); return result;
  }

  #admissionInFlight = false;
  #mutationAdmission: SchedulerAdmission | null = null;
  // This executes in the same SQLite transaction as each inherited mutation.
  protected override assertMutationCommit = (): void => {
    this.#requireReady();
    const a=this.#mutationAdmission;
    const row=this.ctx.storage.sql.exec<{id:string;kind:string;capability:string;epoch:number;phase:string}>('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission WHERE singleton=1').toArray();
    if(!a || row.length!==1 || row[0].id!==a.id || row[0].kind!==a.kind || row[0].capability!==a.capability || row[0].epoch!==a.epoch || row[0].phase!=='active') throw new Error('conflict: v2 Scheduler commit admission fenced');
  };

  // Separate marker preserves capture triggers when a stale binary writes.
  async stopLocalWrites(input:{epoch:number}):Promise<LocalStopProof> {
    return this.#stopLocalWrites(input,false);
  }
  async stopLocalWritesGuarded(input:{epoch:number}):Promise<LocalStopProof> {
    return this.#stopLocalWrites(input,true);
  }
  async #stopLocalWrites(input:{epoch:number},guarded:boolean):Promise<LocalStopProof> {
    input=structuredClone(input);
    const env=this.env as V2Env, controlId=env.SCHEDULER_STOP_CONTROL_ID,targetNamespace=env.SCHEDULER_STOP_TARGET_NAMESPACE,objectId=this.ctx.id.toString(),keyText=guarded?env.SCHEDULER_TRIGGER_STOP_PRIVATE_KEY:env.SCHEDULER_STOP_PRIVATE_KEY;
    const identity={controlId,targetNamespace,schedulerObjectId:objectId,epoch:input?.epoch};
    if(!input||Object.keys(input).sort().join(',')!=='epoch'||!valid(identity))throw new Error('invalid Scheduler stop identity');
    let key:CryptoKey;try{key=await crypto.subtle.importKey('pkcs8',decode(keyText),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);}catch{throw new Error('conflict: Scheduler stop signing key unavailable');}
    if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: Scheduler stop unsupported KV or alarm');
    this.ctx.storage.transactionSync(()=>{
      // This only coordinates work tracked by this live instance. It cannot
      // fence old binaries, another incarnation, PITR or dispatched effects.
      if(this.#admissionInFlight||this.#historyPageInFlight||this.#restoreReplayInFlight||this.#restoreControlInFlight)throw new Error('conflict: Scheduler invocation in flight');
      const sql=this.ctx.storage.sql,stopped=this.#localStopped();
      const tables=assertSchedulerStopSchema(sql,stopped);
      if(!stopped){sql.exec(SCHEDULER_STOP_MARKER);sql.exec('INSERT INTO v2_scheduler_local_stop VALUES(1)');for(const ddl of Object.values(schedulerStopTriggers([...tables,'v2_scheduler_local_stop'])))sql.exec(ddl);}
      assertSchedulerStopSchema(sql,true);
    });
    const proof=await signLocalStop(identity,key,guarded?triggerStopDomain:stopDomain);
    if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: Scheduler stop unsupported KV or alarm');
    assertSchedulerStopSchema(this.ctx.storage.sql,true);
    if(!this.#localStopped()||env.SCHEDULER_STOP_CONTROL_ID!==controlId||env.SCHEDULER_STOP_TARGET_NAMESPACE!==targetNamespace||(guarded?env.SCHEDULER_TRIGGER_STOP_PRIVATE_KEY:env.SCHEDULER_STOP_PRIVATE_KEY)!==keyText||this.ctx.id.toString()!==objectId)throw new Error('conflict: Scheduler local stop changed');
    return proof;
  }
  #localStopped():boolean {
    const sql=this.ctx.storage.sql;
    // Even an empty or malformed marker is fenced; only a never-created
    // marker permits execution. PITR/external removal still requires fencing.
    return sql.exec("SELECT name FROM sqlite_master WHERE name='v2_scheduler_local_stop'").toArray().length!==0;
  }
  // Audit delivery is disabled in v2, so it must not schedule an alarm that can
  // land after the local stop. Audit events remain in SQLite for recovery.
  protected override scheduleAudit = async (_delay:number):Promise<void> => {};
  protected override issuerClaimEpoch = (): number => {
    const admission=this.#mutationAdmission;
    if(!admission || admission.kind!=='scheduler-claimIssuer' || !Number.isSafeInteger(admission.epoch) || admission.epoch<1) throw new Error('conflict: v2 issuer claim admission unavailable');
    return admission.epoch;
  };

  async #beginAdmission(id: string, kind: string): Promise<SchedulerAdmission> {
    const capability = createAdmissionCapability(), sql = this.ctx.storage.sql;
    const observed=await (this.env as V2Env).V2_OPERATIONS.runningEpoch();
    if(!observed||!Number.isSafeInteger(observed.epoch)||observed.epoch<1) throw new Error('conflict: v2 running epoch unavailable');
    const expectedEpoch=observed.epoch;
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      if (sql.exec('SELECT singleton FROM v2_scheduler_admission').toArray().length) throw new Error('conflict: v2 scheduler admission requires reconciliation');
      sql.exec("INSERT INTO v2_scheduler_admission VALUES (1, ?, ?, ?, ?, 'beginning')", id, kind, capability, expectedEpoch);
    });
    let admission: SchedulerAdmission;
    try { admission = await (this.env as V2Env).V2_OPERATIONS.begin({ id, kind, capability, expectedEpoch }); }
    catch (cause) {
      // Never infer rejection from the error. Only a capability-authenticated
      // control outcome or immutable cancellation may clear this intent.
      try { await this.#reconcileAdmission(); } catch { /* Preserve intent for recovery. */ }
      throw cause;
    }
    if (!admission || admission.id !== id || admission.kind !== kind || admission.capability !== capability ||
        !Number.isSafeInteger(admission.epoch) || admission.epoch !== expectedEpoch) throw new Error('conflict: v2 scheduler admission differs');
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      const rows=sql.exec<{id:string;kind:string;capability:string;epoch:number|null;phase:string}>('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission WHERE singleton=1').toArray();
      if(rows.length!==1 || rows[0].id!==id || rows[0].kind!==kind || rows[0].capability!==capability || rows[0].epoch!==expectedEpoch || rows[0].phase!=='beginning') throw new Error('conflict: v2 scheduler beginning intent changed');
      sql.exec("UPDATE v2_scheduler_admission SET epoch = ?, phase = 'active' WHERE singleton = 1", admission.epoch);
    });
    return admission;
  }

  async #finishAdmission(admission: SchedulerAdmission): Promise<void> {
    const sql = this.ctx.storage.sql;
    const exact = (phase: string) => {
      const rows = sql.exec<{ id: string; kind: string; capability: string; epoch: number; phase: string }>('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission WHERE singleton = 1').toArray();
      if (rows.length !== 1 || rows[0].id !== admission.id || rows[0].kind !== admission.kind || rows[0].capability !== admission.capability || rows[0].epoch !== admission.epoch || rows[0].phase !== phase) throw new Error('conflict: v2 scheduler admission differs');
    };
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
      const phase=sql.exec<{phase:string}>('SELECT phase FROM v2_scheduler_admission WHERE singleton=1').toArray()[0]?.phase;
      if(phase!=='active' && phase!=='finishing') throw new Error('conflict: v2 scheduler admission differs');
      exact(phase);sql.exec("UPDATE v2_scheduler_admission SET phase = 'finishing' WHERE singleton = 1");
    });
    await (this.env as V2Env).V2_OPERATIONS.finish(admission);
    this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held'); exact('finishing');sql.exec('DELETE FROM v2_scheduler_admission WHERE singleton = 1'); });
  }

  // Called only after a failed invocation. No operation is replayed. A history
  // recorder in the active phase may still have a remote write in flight and
  // stays fenced until an independent quiescence proof exists.
  async reconcileAdmission(restore?: { restoreId: string; restoreEpoch: number }): Promise<void> {
    if (restore) restore = structuredClone(restore);
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if (this.#admissionInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 scheduler admission in flight');
    this.#admissionInFlight = true;
    try { await this.#reconcileAdmission(restore); }
    finally { this.#admissionInFlight = false; }
  }

  async #reconcileAdmission(restore?: { restoreId: string; restoreEpoch: number }): Promise<void> {
      const sql = this.ctx.storage.sql, operations = (this.env as V2Env).V2_OPERATIONS;
      const rows = sql.exec<{ id: string; kind: string; capability: string; epoch: number | null; phase: string }>('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission WHERE singleton = 1').toArray();
      if (!rows.length) return;
      if (rows.length !== 1) throw new Error('conflict: v2 scheduler admission invalid');
      const row = rows[0];
      if (!/^cap:v1:[0-9a-f]{64}$/.test(row.capability) || typeof row.id !== 'string' || typeof row.kind !== 'string' || !['beginning','active','finishing'].includes(row.phase)) throw new Error('conflict: v2 scheduler admission invalid');
      const identity = { id: row.id, kind: row.kind, capability: row.capability };
      const clearBeginning=()=>this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        const actual=sql.exec<{id:string;kind:string;capability:string;epoch:number|null;phase:string}>('SELECT id,kind,capability,epoch,phase FROM v2_scheduler_admission WHERE singleton=1').toArray();
        if(actual.length!==1 || JSON.stringify(actual[0])!==JSON.stringify(row) || row.phase!=='beginning') throw new Error('conflict: v2 scheduler beginning intent changed');
        sql.exec('DELETE FROM v2_scheduler_admission WHERE singleton=1');
      });
      const status = await operations.reconcile({ ...identity, ...(restore ?? {}) });
      if (!status || !['absent','active','completed','cancelled'].includes(status.state)) throw new Error('conflict: v2 scheduler admission status invalid');
      if (status.state === 'absent') {
        if (row.phase !== 'beginning') throw new Error('conflict: v2 scheduler admission disappeared');
        if(Number.isSafeInteger(row.epoch) && row.epoch! > 0) {
          let fenced=false;
          try {const proof=await operations.fencedAbsent({...identity,expectedEpoch:row.epoch!});fenced=proof.state==='fenced_absent' && proof.epoch>row.epoch!;} catch { /* a running or unresolved epoch cannot prove absence */ }
          if(fenced){clearBeginning();return;}
        }
        // A lookup of absence does not fence a delayed begin. Cancellation is
        // is safe only when Operations commits an immutable tombstone.
        const cancelled = restore ? await operations.cancelUnderRestore({ ...identity, ...restore }) : await operations.cancel(identity);
        if (!cancelled || cancelled.state !== 'cancelled' || !Number.isSafeInteger(cancelled.epoch) || cancelled.epoch < 1) throw new Error('conflict: v2 scheduler cancellation invalid');
        clearBeginning();
        return;
      }
      if (!Number.isSafeInteger(status.epoch) || status.epoch < 1 || (row.epoch !== null && row.epoch !== status.epoch)) throw new Error('conflict: v2 scheduler admission epoch differs');
      // An authenticated cancellation can clear only an exact beginning
      // intent: its tombstone prevented an admission from being created.
      // A local active or finishing phase contradicts that observation.
      if (status.state === 'cancelled' && row.phase === 'beginning') {
        clearBeginning();
        return;
      }
      // Neither a restorable local phase nor a remote active/completed row
      // proves that an older invocation or its downstream effects stopped.
      // Keep the intent fenced until independent terminal evidence exists.
      throw new Error('conflict: v2 scheduler admission requires independent quiescence');
  }

  // Every live mutation must observe the independent high-water under the
  // exclusive Operations admission. A restored ready bit alone is not proof.
  async #assertCurrent(admission: SchedulerAdmission, assertEpoch: (input: SchedulerAdmission) => Promise<void>): Promise<void> {
    const env = this.env as V2Env;
    const readHead = () => {
      const sql = this.ctx.storage.sql;
      const rows = sql.exec<{ revision: number; acknowledged_revision: number; acknowledged_digest: string | null; pending: number; dirty: number }>(
        `SELECT h.revision, c.acknowledged_revision, c.acknowledged_digest,
          (SELECT COUNT(*) FROM v2_scheduler_outbox) AS pending,
          (SELECT COUNT(*) FROM v2_scheduler_dirty) + (SELECT COUNT(*) FROM v2_scheduler_dispatch) AS dirty
          FROM history_revision h JOIN v2_scheduler_control c ON h.id = c.id WHERE h.id = 1`).toArray();
      if (rows.length !== 1) throw new Error('conflict: v2 scheduler head unavailable');
      return rows[0];
    };
    const state = this.#bootstrapState();
    if (!state || state.phase !== 'imported') throw new Error('conflict: v2 scheduler bootstrap unavailable');
    const before = readHead();
    if (before.revision !== before.acknowledged_revision || before.pending || before.dirty || !before.acknowledged_digest) throw new Error('conflict: v2 scheduler head requires reconciliation');
    await assertEpoch(admission);
    const authority = await env.DELTA_AUTHORITY.current();
    await assertEpoch(admission);
    const after = readHead();
    if (JSON.stringify(before) !== JSON.stringify(after) || !authority || authority.restoreAuthorized !== false ||
        authority.anchorId !== state.evidence.anchorId || authority.revision !== before.revision || authority.digest !== before.acknowledged_digest)
      throw new Error('conflict: v2 scheduler authority diverged');
    // Stop may have committed while an authority or admission RPC was in
    // flight. Never return a current-head proof based on the pre-await check.
    this.#requireReady();
  }

  protected override admitMutation = async <T>(kind: string, operation: () => Promise<T>): Promise<T> => {
    this.#requireReady();
    if (this.#admissionInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 scheduler admission in flight');
    this.#admissionInFlight = true;
    try {
      if (this.#historyPending()) await this.#drainHistoryOnce();
      if (this.#historyPending()) throw new Error('conflict: v2 scheduler history backlog requires drain');
      const id = crypto.randomUUID();
      const admission = await this.#beginAdmission(id, kind);
      await this.#assertCurrent(admission, input => (this.env as V2Env).V2_OPERATIONS.assertEpoch(input));
      let result: T;
      try { this.#mutationAdmission=admission; result = await operation(); }
      catch (cause) {
        // Only explicit in-process checks inside a rolled-back SQLite
        // transaction are known to have no mutation or provider side effect.
        if (isSchedulerRejection(cause) || (typeof cause==='object' && cause!==null && auditCollisions.has(cause))) await this.#finishAdmission(admission);
        throw cause;
      } finally { this.#mutationAdmission=null; }
      await this.#finishAdmission(admission);
      if (this.#historyPending()) await this.#drainHistoryOnce();
      return result;
    } finally { this.#admissionInFlight = false; }
  };

  // Proof-only entrypoint for the separately owned issuer admission. The
  // issuer must retain that admission through provider completion; this method
  // neither claims a job nor activates a gate.
  async assertIssuerHead(admission: SchedulerAdmission): Promise<void> {
    if (admission) admission = structuredClone(admission);
    this.#requireReady();
    if (!admission || admission.kind !== 'issuer-v2-dispatch' || typeof admission.id !== 'string' ||
        !Number.isSafeInteger(admission.epoch) || admission.epoch < 1 || !/^cap:v1:[0-9a-f]{64}$/.test(admission.capability)) throw new Error('invalid v2 issuer admission');
    if (this.#admissionInFlight || this.ctx.storage.sql.exec('SELECT singleton FROM v2_scheduler_admission LIMIT 1').toArray().length) throw new Error('conflict: v2 scheduler admission requires reconciliation');
    await this.#assertCurrent(admission, input => (this.env as V2Env).V2_ISSUER_PROOF.assertEpoch(input));
    if (this.#admissionInFlight || this.ctx.storage.sql.exec('SELECT singleton FROM v2_scheduler_admission LIMIT 1').toArray().length) throw new Error('conflict: v2 scheduler admission requires reconciliation');
  }

  // A successful proof is conditional on ISSUER_RESERVATION_PROOF actually
  // fencing every reservation mutation under this same issuer admission.
  // No production binding exists until the v1 Vault is coordinated.
  async assertIssuance(input: { admission: SchedulerAdmission; issuance: Issuance }): Promise<void> {
    if (input) input = structuredClone(input);
    if (!input || !input.issuance || typeof input.issuance !== 'object') throw new Error('invalid v2 issuer request');
    const { admission, issuance } = input;
    const fields = ['jobId','path','accountId','serviceTokenId','probeUrl','previousExpiresAt','refreshSeconds'] as const;
    if (typeof issuance.jobId !== 'string' || !ISSUER_JOB_ID.test(issuance.jobId) || admission?.id!==`issuer:${issuance.jobId}` || typeof issuance.path !== 'string' || !issuance.path || !Number.isSafeInteger(issuance.version) || issuance.version < 1) throw new Error('invalid v2 issuer request');
    const job = () => {
      const rows = this.ctx.storage.sql.exec<{ path: string; state: string; job: string }>('SELECT path,state,job FROM jobs WHERE id = ?', issuance.jobId).toArray();
      if (rows.length !== 1 || rows[0].state !== 'issuing' || rows[0].path !== issuance.path) throw new Error('conflict: v2 issuer job unavailable');
      let parsed: Record<string, unknown>;
      try { parsed = JSON.parse(rows[0].job) as Record<string, unknown>; } catch { throw new Error('conflict: v2 issuer job invalid'); }
      if (!parsed || parsed.state !== 'issuing' || parsed.issuerEpoch!==admission.epoch || fields.some(field => parsed[field] !== issuance[field])) throw new Error('conflict: v2 issuer job differs');
      return rows[0].job;
    };
    await this.assertIssuerHead(admission);
    const before = job();
    await (this.env as V2Env).ISSUER_RESERVATION_PROOF.assertReservation({ admission, path: issuance.path, operationId: issuance.jobId, version: issuance.version });
    await this.assertIssuerHead(admission);
    if (job() !== before) throw new Error('conflict: v2 issuer job changed');
  }

  // The v1 alarm uses unfenced finish-by-id. Remain closed until an
  // independently reviewed v2 alarm and audit drain are installed.
  override async alarm(): Promise<void> { throw new Error('conflict: v2 scheduler alarm unavailable'); }

  // These v1 methods release their admission before a Workflow/provider call.
  // Keep them disabled until the dispatch path can hold an exclusive admission
  // and independently verify the authority through completion.
  // The inherited methods defer their work until admission completes. Freeze
  // caller-owned arguments before crossing that first asynchronous boundary.
  override async configure(...args: Parameters<RotationScheduler['configure']>): ReturnType<RotationScheduler['configure']> { args[0]=structuredClone(args[0]); return super.configure(...args); }
  override async activate(...args: Parameters<RotationScheduler['activate']>): ReturnType<RotationScheduler['activate']> { args[0]=structuredClone(args[0]); return super.activate(...args); }
  override async acknowledge(...args: Parameters<RotationScheduler['acknowledge']>): ReturnType<RotationScheduler['acknowledge']> { args[0]=structuredClone(args[0]); return super.acknowledge(...args); }
  override async disable(...args: Parameters<RotationScheduler['disable']>): ReturnType<RotationScheduler['disable']> { if(args[1]) args[1]=structuredClone(args[1]); return super.disable(...args); }
  override async enrollLegacy(...args: Parameters<RotationScheduler['enrollLegacy']>): ReturnType<RotationScheduler['enrollLegacy']> { args[0]=structuredClone(args[0]); return super.enrollLegacy(...args); }

  override async start(_path: string, _expected?: { accountId: string; serviceTokenId: string }, _requestId?: string): ReturnType<RotationScheduler['start']> { throw new Error('conflict: v2 issuer dispatch unavailable'); }
  override async startDue(_path: string): ReturnType<RotationScheduler['startDue']> { throw new Error('conflict: v2 issuer dispatch unavailable'); }
  override async claimIssuer(_jobId: string): ReturnType<RotationScheduler['claimIssuer']> { throw new Error('conflict: v2 issuer dispatch unavailable'); }

  /** Private v2 claim, still disabled until the independently fenced workflow is configured. */
  async claimIssuerV2(jobId:string): ReturnType<RotationScheduler['claimIssuer']> {
    if ((this.env as V2Env).V2_CLAIM_ENABLED!=='true') throw new Error('conflict: v2 issuer claim disabled');
    if (typeof jobId!=='string' || !ISSUER_JOB_ID.test(jobId)) throw new Error('invalid v2 issuer job');
    return super.claimIssuer(jobId);
  }

  async #readCurrent<T>(read: (admission:SchedulerAdmission) => T | Promise<T>): Promise<T> {
    this.#requireReady();
    if (this.#admissionInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 scheduler admission in flight');
    this.#admissionInFlight = true;
    let admission: SchedulerAdmission | undefined;
    try {
      admission = await this.#beginAdmission(crypto.randomUUID(), 'scheduler-v2-read');
      try {
        await this.#assertCurrent(admission, input => (this.env as V2Env).V2_OPERATIONS.assertEpoch(input));
        const value = await read(admission);
        await this.#assertCurrent(admission, input => (this.env as V2Env).V2_OPERATIONS.assertEpoch(input));
        await this.#finishAdmission(admission);
        return value;
      } catch (cause) {
        // Read RPCs and local SQLite reads cannot dispatch provider writes. A
        // failure before finishing is safe to release; an ambiguous finish is
        // retained in durable state for authenticated reconciliation.
        const phase = this.ctx.storage.sql.exec<{phase:string}>('SELECT phase FROM v2_scheduler_admission WHERE singleton = 1').toArray()[0]?.phase;
        if (phase === 'active') await this.#finishAdmission(admission);
        throw cause;
      }
    } finally { this.#admissionInFlight = false; }
  }

  // These inherited sync RPCs cannot perform an independent async head check.
  override adoption(_path: string): ReturnType<RotationScheduler['adoption']> { this.#requireReady(); throw new Error('conflict: v2 synchronous adoption unavailable'); }
  override historyCapacity(): ReturnType<RotationScheduler['historyCapacity']> { this.#requireReady(); throw new Error('conflict: v2 synchronous capacity unavailable'); }
  override async ackAudit(_ids: string[]): Promise<void> { throw new Error('conflict: v2 audit drain unavailable'); }
  override async ensureAuditDrain(): Promise<void> { throw new Error('conflict: v2 audit drain unavailable'); }

  override async auditEvents() {
    return this.#readCurrent(async admission=>{
      const read=()=>{
        const sql=this.ctx.storage.sql;
        const compare=(a:{id:string},b:{id:string})=>a.id<b.id?-1:a.id>b.id?1:0;
        const outbox=sql.exec<{id:string;event:string}>('SELECT id,event FROM audit_outbox LIMIT 33').toArray().sort(compare);
        const identities=sql.exec<{id:string;event:string}>('SELECT id,event FROM audit_identities LIMIT 33').toArray().sort(compare);
        if(outbox.length>32 || identities.length>32) throw new Error('conflict: v2 audit state exceeds bound');
        return {outbox,identities};
      };
      const before=read();
      await (this.env as V2Env).DELTA_AUTHORITY.verifyAuditSnapshot({admission,...before});
      if(JSON.stringify(read())!==JSON.stringify(before)) throw new Error('conflict: v2 audit state changed');
      return before.outbox;
    });
  }
  override async getSchedule(path: string) {
    return this.#readCurrent(() => {
      const row = this.ctx.storage.sql.exec<{config:string;next_due:number}>('SELECT config,next_due FROM schedules WHERE path = ?',path).toArray()[0];
      if (!row) return null;
      const item = this.ctx.storage.sql.exec<{version:number;job_id:string;deadline:number;consumers:string;acknowledgements:string}>('SELECT version,job_id,deadline,consumers,acknowledgements FROM adoption WHERE path = ?',path).toArray()[0];
      const adoption = item ? {version:item.version,jobId:item.job_id,deadline:item.deadline,consumers:JSON.parse(item.consumers),acknowledgements:JSON.parse(item.acknowledgements)} : null;
      return {config:JSON.parse(row.config),nextDue:row.next_due,adoption};
    });
  }
  override async due() { return this.#readCurrent(() => this.ctx.storage.sql.exec<{path:string}>('SELECT path FROM schedules WHERE next_due <= ? AND path NOT IN (SELECT path FROM pending_schedules)', Date.now()).toArray().map(row => row.path)); }
  override async active() { return this.#readCurrent(() => this.ctx.storage.sql.exec<{job:string}>("SELECT job FROM jobs WHERE state NOT IN ('complete', 'superseded')").toArray().map(row => JSON.parse(row.job))); }
  override async adoptionDeadlines() { return this.#readCurrent(() => this.ctx.storage.sql.exec<{path:string}>(`SELECT path FROM adoption WHERE deadline <= ? AND json_array_length(acknowledgements) < json_array_length(consumers)`, Date.now()).toArray().map(row => row.path)); }
  override async get(jobId: string) {
    return this.#readCurrent(() => {
      const row = this.ctx.storage.sql.exec<{job:string}>('SELECT job FROM jobs WHERE id = ?',jobId).toArray()[0];
      if (!row) throw new Error('conflict: v2 historical job requires reconciliation');
      return JSON.parse(row.job);
    });
  }

  /** Narrow read-only replacement facts, bound to the current independent head. */
  async replacementEvidence(input: { jobId: string }) {
    if (input) input = structuredClone(input);
    if (!input || !RESTORE_ID.test(input.jobId)) throw new Error('invalid replacement job');
    return this.#readCurrent(() => {
      const sql=this.ctx.storage.sql;
      const row=sql.exec<{job:string}>('SELECT job FROM jobs WHERE id=?',input.jobId).toArray()[0];
      if (!row) throw new Error('conflict: replacement job unavailable');
      const job=JSON.parse(row.job) as {jobId:string;path:string};
      if (job.jobId!==input.jobId || typeof job.path!=='string' || !job.path) throw new Error('conflict: replacement job differs');
      const a=sql.exec<{version:number;job_id:string;deadline:number;consumers:string;acknowledgements:string}>('SELECT version,job_id,deadline,consumers,acknowledgements FROM adoption WHERE path=?',job.path).toArray()[0];
      const h=sql.exec<{revision:number;acknowledged_revision:number;acknowledged_digest:string}>('SELECT h.revision,c.acknowledged_revision,c.acknowledged_digest FROM history_revision h JOIN v2_scheduler_control c ON h.id=c.id WHERE h.id=1').toArray()[0];
      if (!h || h.revision!==h.acknowledged_revision || !h.acknowledged_digest) throw new Error('conflict: replacement history unavailable');
      return {job,adoption:a ? {version:a.version,jobId:a.job_id,deadline:a.deadline,consumers:JSON.parse(a.consumers),acknowledgements:JSON.parse(a.acknowledgements)} : null,revision:h.revision,digest:h.acknowledged_digest};
    });
  }

  /** History-backed adoption observation under the next issuer's held admission.
   * It never reserves a target, proves remote drain or authorizes a successor. */
  async observeSuccessor(input:{admission:SchedulerAdmission;issuance:Issuance;previousJobId:string;previousVersion:number}):Promise<{revision:number;digest:string;previousJobId:string;previousVersion:number;consumerCount:number;historyVerified:true;quiescenceProven:false;successorAuthorized:false}> {
    const x=structuredClone(input),a=x?.admission,next=x?.issuance,env=this.env as V2Env;
    if(env.V2_SUCCESSOR_OBSERVATION_ENABLED!=='true')throw new Error('conflict: successor observation disabled');
    if(!a || a.kind!=='issuer-v2-dispatch' || !next || !ISSUER_JOB_ID.test(next.jobId) || a.id!==`issuer:${next.jobId}` || !ISSUER_JOB_ID.test(x.previousJobId) || x.previousJobId===next.jobId || !Number.isSafeInteger(x.previousVersion) || x.previousVersion<1 || !Number.isSafeInteger(next.version) || next.version!==x.previousVersion+1 || typeof next.path!=='string' || !next.path || typeof next.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(next.accountId) || typeof next.serviceTokenId!=='string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(next.serviceTokenId))throw new Error('invalid successor observation');
    this.#requireReady();if(this.#admissionInFlight || this.#historyPageInFlight)throw new Error('conflict: Scheduler invocation in flight');
    const auxiliary=async()=>{if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: Scheduler auxiliary state requires reconciliation');};
    await env.V2_ISSUER_PROOF.assertEpoch(a);await auxiliary();await preflightSchema(this.ctx.storage);
    const local={...this.#readRestoreLocal(false),auxiliary:{userKvEmpty:true,alarmAbsent:true}},before=JSON.stringify(local);
    const proof=await env.SUCCESSOR_HISTORY.verify({admission:a,local});
    if(!proof || proof.historyVerified!==true || proof.successorAuthorized!==false || proof.revision!==local.head.revision || proof.digest!==local.head.acknowledged_digest)throw new Error('conflict: successor history differs');
    const snapshot=parseSnapshot(local.snapshot),previous=snapshot.jobs.filter(row=>row.id===x.previousJobId),upcoming=snapshot.jobs.filter(row=>row.id===next.jobId),adoptions=(snapshot.adoption as Array<{path:string;job_id:string;version:number;consumers:string;acknowledgements:string}>).filter(row=>row.path===next.path);
    if(previous.length!==1 || upcoming.length!==1 || adoptions.length!==1 || previous[0].state!=='complete' || previous[0].path!==next.path || upcoming[0].state!=='issuing' || upcoming[0].path!==next.path)throw new Error('conflict: successor jobs differ');
    let old:Record<string,unknown>,current:Record<string,unknown>,consumers:unknown,acknowledgements:unknown;
    try{old=JSON.parse(previous[0].job);current=JSON.parse(upcoming[0].job);consumers=JSON.parse(adoptions[0].consumers);acknowledgements=JSON.parse(adoptions[0].acknowledgements);}catch{throw new Error('conflict: successor adoption invalid');}
    const sameTarget=(j:Record<string,unknown>)=>j.path===next.path && typeof j.accountId==='string' && j.accountId.toLowerCase()===next.accountId.toLowerCase() && typeof j.serviceTokenId==='string' && j.serviceTokenId.toLowerCase()===next.serviceTokenId.toLowerCase();
    const fields=['jobId','path','accountId','serviceTokenId','probeUrl','previousExpiresAt','refreshSeconds'] as const;
    if(!old || !current || old.jobId!==x.previousJobId || old.state!=='complete' || current.state!=='issuing' || current.issuerEpoch!==a.epoch || !sameTarget(old) || !sameTarget(current) || fields.some(field=>current[field]!==next[field]) || adoptions[0].job_id!==x.previousJobId || adoptions[0].version!==x.previousVersion)throw new Error('conflict: successor target differs');
    const roster=(value:unknown):string[]=>{if(!Array.isArray(value) || !value.length || value.length>100)throw new Error('conflict: successor consumers invalid');const result=value.map(row=>{if(!row || typeof row!=='object' || Object.keys(row).sort().join(',')!=='role,subject' || typeof row.role!=='string' || !row.role || row.role.length>512 || typeof row.subject!=='string' || !row.subject || row.subject.length>512)throw new Error('conflict: successor consumers invalid');return JSON.stringify([row.role,row.subject]);});if(new Set(result).size!==result.length)throw new Error('conflict: successor consumers invalid');return result.sort();};
    const expected=roster(old.consumers),registered=roster(consumers),acked=roster(acknowledgements);
    if(JSON.stringify(expected)!==JSON.stringify(registered) || JSON.stringify(registered)!==JSON.stringify(acked))throw new Error('conflict: successor adoption incomplete');
    await auxiliary();await preflightSchema(this.ctx.storage);await env.V2_ISSUER_PROOF.assertEpoch(a);
    if(this.#admissionInFlight || this.#historyPageInFlight || JSON.stringify({...this.#readRestoreLocal(false),auxiliary:{userKvEmpty:true,alarmAbsent:true}})!==before)throw new Error('conflict: successor observation changed');
    return {revision:proof.revision,digest:proof.digest,previousJobId:x.previousJobId,previousVersion:x.previousVersion,consumerCount:expected.length,historyVerified:true,quiescenceProven:false,successorAuthorized:false};
  }

  protected override audit = (requestId: string, path: string, phase: string, jobId?: string, historyChanged = true): void => {
    const sql = this.ctx.storage.sql;
    // This assertion examines business changes before adding audit rows.
    if (!historyChanged && sql.exec('SELECT seq FROM v2_scheduler_dirty LIMIT 1').toArray().length) throw new Error('conflict: v2 scheduler unrecorded changes');
    const event = { requestId, path, phase, ...(jobId ? { jobId } : {}) };
    const eventId=`${requestId}:${phase}`;
    if(typeof requestId!=='string' || !requestId || typeof path!=='string' || !path || typeof phase!=='string' || !phase || eventId.length>512) throw new Error('conflict: invalid v2 audit event');
    // Permanent identity rows make a reused ID fail even after eventual export.
    if(sql.exec('SELECT id FROM audit_identities WHERE id=?',eventId).toArray().length || sql.exec('SELECT id FROM audit_outbox WHERE id=?',eventId).toArray().length) throw auditCollision();
    const payload=JSON.stringify(event);
    sql.exec('INSERT INTO audit_identities(id,event) VALUES (?,?)',eventId,payload);
    sql.exec('INSERT INTO audit_outbox(id,event) VALUES (?,?)',eventId,payload);
    const size = sql.exec<{ count: number; bytes: number }>(`SELECT COUNT(*) AS count, COALESCE(SUM(length(CAST(item_key AS BLOB)) + COALESCE(length(CAST(row_json AS BLOB)), 0)), 0) AS bytes
      FROM (SELECT item_key, row_json FROM v2_scheduler_dirty ORDER BY seq LIMIT 33)`).toArray()[0];
    if (!size || !Number.isSafeInteger(size.count) || size.count > MAX_CHANGES || !Number.isSafeInteger(size.bytes) || size.bytes > MAX_DELTA_BYTES) throw new Error('conflict: v2 scheduler change limit exceeded');
    const dirty = sql.exec<{ seq: number; table_name: string; op: 'upsert' | 'delete'; item_key: string; row_json: string | null }>(
      'SELECT seq, table_name, op, item_key, row_json FROM v2_scheduler_dirty ORDER BY seq LIMIT 33').toArray();
    if (dirty.length > MAX_CHANGES) throw new Error('conflict: v2 scheduler change limit exceeded');
    const previous = sql.exec<{ revision: number }>('SELECT revision FROM history_revision WHERE id = 1').toArray()[0];
    if (!previous || !Number.isSafeInteger(previous.revision) || previous.revision < 0 || !Number.isSafeInteger(previous.revision + 1)) throw new Error('conflict: invalid v2 revision');
    const revision = previous.revision + 1;
    const baseline=this.#bootstrapState()?.evidence?.end;
    if(typeof baseline!=='number' || !Number.isSafeInteger(baseline) || baseline<1 || baseline>MAX_RESTORE_MIGRATION_REVISIONS || revision-baseline>MAX_RESTORE_DELTAS || revision+5>MAX_RESTORE_ARCHIVE_READS) throw auditCapacity();
    let rowCount=0,rawBytes=0;
    for(const table of [...tables,...auditTables]) {
      const bytes=table.columns.map(column=>`COALESCE(length(CAST(${column} AS BLOB)),0)`).join('+');
      const row=sql.exec<{count:number;bytes:number}>(`SELECT count(*) count,COALESCE(sum(${bytes}),0) bytes FROM (SELECT ${table.columns.join(',')} FROM ${table.name} LIMIT 2049)`).toArray()[0];
      if(!row || !Number.isSafeInteger(row.count) || !Number.isSafeInteger(row.bytes) || row.count<0 || row.bytes<0 || (rowCount+=row.count)>2048 || (rawBytes+=row.bytes)>MAX_BOOTSTRAP_SNAPSHOT) throw auditCapacity();
    }
    const business=super.historyState().snapshot;
    const audit=Object.fromEntries(auditTables.map(table=>[table.name,sql.exec<{id:string;event:string}>(`SELECT id,event FROM ${table.name} ORDER BY id LIMIT 2049`).toArray()]));
    if(new TextEncoder().encode(business).byteLength>MAX_BOOTSTRAP_SNAPSHOT || new TextEncoder().encode(JSON.stringify(audit)).byteLength>MAX_BOOTSTRAP_SNAPSHOT) throw auditCapacity();
    const changes: Change[] = dirty.map(item => ({ table: item.table_name, op: item.op, key: item.item_key,
      row: item.row_json === null ? null : JSON.parse(item.row_json) as Record<string, unknown> }));
    const delta = JSON.stringify({ format: 'cygnus-scheduler-delta-v3', revision, changes });
    if (delta.length > MAX_DELTA_BYTES || new TextEncoder().encode(delta).byteLength > MAX_DELTA_BYTES) throw new Error('conflict: v2 scheduler delta oversized');
    sql.exec('UPDATE history_revision SET revision = ? WHERE id = 1', revision);
    sql.exec('INSERT INTO v2_scheduler_outbox (revision, delta) VALUES (?, ?)', revision, delta);
    sql.exec('DELETE FROM v2_scheduler_dirty');
  };

  override historyState(): ReturnType<RotationScheduler['historyState']> { this.#requireReady(); throw new Error('conflict: v2 synchronous history unavailable'); }

  #historyPending(): boolean { return this.ctx.storage.sql.exec('SELECT revision FROM v2_scheduler_outbox LIMIT 1').toArray().length > 0; }

  override async drainHistory(): Promise<void> {
    this.#requireReady();
    if (!this.#historyPending()) return;
    if (this.#admissionInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 scheduler admission in flight');
    this.#admissionInFlight = true;
    try { await this.#drainHistoryOnce(); }
    finally { this.#admissionInFlight = false; }
  }

  async #drainHistoryOnce(): Promise<void> {
    const id = crypto.randomUUID();
    const admission = await this.#beginAdmission(id, 'scheduler-v2-history-drain');
    // On any failure the admission remains outstanding: a failed or timed-out
    // authority call may still have dispatched, and must block a restore.
    {
      const bootstrap = this.#bootstrapState();
      if (!bootstrap || bootstrap.phase !== 'imported') throw new Error('conflict: v2 scheduler bootstrap unavailable');
      const evidence = await verifyMigrationEvidence(bootstrap.anchor, bootstrap.receipt, this.#evidenceConfig());
      if (JSON.stringify(evidence) !== JSON.stringify(bootstrap.evidence)) throw new Error('conflict: v2 scheduler bootstrap differs');
      const rows = this.ctx.storage.sql.exec<{ revision: number; delta: string }>('SELECT revision, delta FROM v2_scheduler_outbox ORDER BY revision LIMIT 8').toArray();
      for (const row of rows) {
        const before = this.ctx.storage.sql.exec<{ acknowledged_revision: number; acknowledged_digest: string | null }>('SELECT acknowledged_revision, acknowledged_digest FROM v2_scheduler_control WHERE id = 1').toArray()[0];
        if (!before || before.acknowledged_revision !== row.revision - 1 || typeof before.acknowledged_digest !== 'string' || !DIGEST.test(before.acknowledged_digest)) throw new Error('conflict: v2 scheduler previous acknowledgement unavailable');
        await (this.env as V2Env).V2_OPERATIONS.assertEpoch(admission);
        const intentFields = ['cygnus.scheduler-history.dispatch-intent.v1', evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, admission.id, admission.epoch, row.revision, before.acknowledged_digest, row.delta];
        const intentCommitment = await dispatchCommitment((this.env as V2Env).MIGRATION_HISTORY_KEY, intentFields);
        await (this.env as V2Env).V2_OPERATIONS.assertEpoch(admission);
        this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
          this.#requireReady();
          const sql = this.ctx.storage.sql;
          if (sql.exec('SELECT singleton FROM v2_scheduler_dispatch').toArray().length) throw new Error('conflict: v2 history dispatch requires reconciliation');
          const current = sql.exec<{ acknowledged_revision: number; acknowledged_digest: string | null }>('SELECT acknowledged_revision, acknowledged_digest FROM v2_scheduler_control WHERE id = 1').toArray()[0];
          const queued = sql.exec<{ delta: string }>('SELECT delta FROM v2_scheduler_outbox WHERE revision = ?', row.revision).toArray()[0];
          if (!current || !queued || queued.delta !== row.delta || current.acknowledged_revision !== before.acknowledged_revision || current.acknowledged_digest !== before.acknowledged_digest) throw new Error('conflict: v2 scheduler acknowledgement changed');
          sql.exec('INSERT INTO v2_scheduler_dispatch VALUES (1,?,?,?,?,?,?)', admission.id, admission.epoch, row.revision, before.acknowledged_digest, row.delta, intentCommitment);
        });
        const receipt = await (this.env as V2Env).DELTA_AUTHORITY.recordSchedulerDelta({ ...row, admission });
        const fields = [AUTHORITY_DOMAIN, evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, evidence.end, evidence.finalCommitment, row.revision, before.acknowledged_digest, row.delta];
        if (!receipt || receipt.revision !== row.revision || !await verifyAuthorityDigest((this.env as V2Env).MIGRATION_HISTORY_KEY, receipt.digest, fields)) throw new Error('conflict: v2 scheduler receipt invalid');
        await (this.env as V2Env).V2_OPERATIONS.assertEpoch(admission);
        this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
          this.#requireReady();
          const sql = this.ctx.storage.sql;
          const current = sql.exec<{ acknowledged_revision: number; acknowledged_digest: string | null }>('SELECT acknowledged_revision, acknowledged_digest FROM v2_scheduler_control WHERE id = 1').toArray()[0];
          const queued = sql.exec<{ delta: string }>('SELECT delta FROM v2_scheduler_outbox WHERE revision = ?', row.revision).toArray()[0];
          if (!current || !queued || queued.delta !== row.delta || current.acknowledged_revision !== before.acknowledged_revision || current.acknowledged_digest !== before.acknowledged_digest) throw new Error('conflict: v2 scheduler acknowledgement changed');
          const dispatch = sql.exec<{admission_id:string;epoch:number;revision:number;previous_digest:string;delta:string;commitment:string}>('SELECT admission_id,epoch,revision,previous_digest,delta,commitment FROM v2_scheduler_dispatch WHERE singleton=1').toArray()[0];
          if (!dispatch || dispatch.admission_id !== admission.id || dispatch.epoch !== admission.epoch || dispatch.revision !== row.revision || dispatch.previous_digest !== before.acknowledged_digest || dispatch.delta !== row.delta || dispatch.commitment !== intentCommitment) throw new Error('conflict: v2 history dispatch changed');
          sql.exec('UPDATE v2_scheduler_control SET acknowledged_revision = ?, acknowledged_digest = ? WHERE id = 1', row.revision, receipt.digest);
          sql.exec('DELETE FROM v2_scheduler_outbox WHERE revision = ? AND delta = ?', row.revision, row.delta);
          sql.exec('DELETE FROM v2_scheduler_dispatch WHERE singleton=1');
        });
      }
      if (rows.length === 8) await this.scheduleAudit(1000);
    }
    await this.#finishAdmission(admission);
  }

  // Inspection only. The commitment is stored in restorable Scheduler state
  // and keyed by a secret available to this service. It is not independent
  // evidence of dispatch, remote quiescence, or permission to release.
  async historyRecoveryStatus(): Promise<{ state: 'none' | 'ambiguous'; dispatchRecorded: boolean; revision?: number; commitment?: string; recoveryAuthorized: false }> {
    if (this.#admissionInFlight) throw new Error('conflict: v2 history dispatch in flight');
    const sql = this.ctx.storage.sql;
    const admission = sql.exec<{id:string;kind:string;epoch:number|null;phase:string}>('SELECT id,kind,epoch,phase FROM v2_scheduler_admission WHERE singleton=1').toArray()[0];
    const intent = sql.exec<{admission_id:string;epoch:number;revision:number;previous_digest:string;delta:string;commitment:string}>('SELECT admission_id,epoch,revision,previous_digest,delta,commitment FROM v2_scheduler_dispatch WHERE singleton=1').toArray()[0];
    if (!admission && !intent) return {state:'none',dispatchRecorded:false,recoveryAuthorized:false};
    if (!admission || admission.kind !== 'scheduler-v2-history-drain' || admission.phase !== 'active' || !Number.isSafeInteger(admission.epoch) || (admission.epoch as number) < 1) throw new Error('conflict: v2 history recovery state invalid');
    if (!intent) return {state:'ambiguous',dispatchRecorded:false,recoveryAuthorized:false};
    const queued = sql.exec<{delta:string}>('SELECT delta FROM v2_scheduler_outbox WHERE revision=?',intent.revision).toArray()[0];
    const head = sql.exec<{acknowledged_revision:number;acknowledged_digest:string}>('SELECT acknowledged_revision,acknowledged_digest FROM v2_scheduler_control WHERE id=1').toArray()[0];
    if (!queued || !head || intent.admission_id !== admission.id || intent.epoch !== admission.epoch || intent.revision !== head.acknowledged_revision + 1 || intent.previous_digest !== head.acknowledged_digest || intent.delta !== queued.delta || !DIGEST.test(intent.previous_digest)) throw new Error('conflict: v2 history recovery state invalid');
    const bootstrap = this.#bootstrapState();
    if (!bootstrap || bootstrap.phase !== 'imported') throw new Error('conflict: v2 scheduler bootstrap unavailable');
    const env = this.env as V2Env, evidence = await verifyMigrationEvidence(bootstrap.anchor, bootstrap.receipt, this.#evidenceConfig());
    if (JSON.stringify(evidence) !== JSON.stringify(bootstrap.evidence)) throw new Error('conflict: v2 scheduler bootstrap differs');
    const fields = ['cygnus.scheduler-history.dispatch-intent.v1', evidence.sourceNamespace, evidence.targetNamespace, evidence.migrationId, evidence.anchorId, admission.id, admission.epoch, intent.revision, intent.previous_digest, intent.delta];
    if (!await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY, intent.commitment, fields)) throw new Error('conflict: v2 history dispatch commitment invalid');
    // Re-read after cryptography; a status snapshot cannot race an active call.
    const again = sql.exec<{admission_id:string;epoch:number;revision:number;previous_digest:string;delta:string;commitment:string}>('SELECT admission_id,epoch,revision,previous_digest,delta,commitment FROM v2_scheduler_dispatch WHERE singleton=1').toArray()[0];
    if (this.#admissionInFlight || JSON.stringify(intent) !== JSON.stringify(again)) throw new Error('conflict: v2 history dispatch changed');
    return {state:'ambiguous',dispatchRecorded:true,revision:intent.revision,commitment:intent.commitment,recoveryAuthorized:false};
  }

  #independentHistoryReleaseAvailable(): boolean { return false; }

  /** Maintenance-only exact recovery. The authority must positively verify an
   * already-existing exact immutable event; this never reissues an R2 write. */
  async reconcileHistoryDispatch(): Promise<void> {
    // A valid event receipt does not prove a previously dispatched writer has
    // stopped. Keep this maintenance release closed pending independent proof.
    if (!this.#independentHistoryReleaseAvailable()) throw new Error('conflict: v2 history release requires independent quiescence');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if (this.#admissionInFlight||this.#restoreControlInFlight) throw new Error('conflict: v2 scheduler admission in flight');
    this.#admissionInFlight = true;
    try {
      const sql=this.ctx.storage.sql, env=this.env as V2Env;
      const admission=sql.exec<{id:string;kind:string;epoch:number;capability:string;phase:string}>('SELECT id,kind,epoch,capability,phase FROM v2_scheduler_admission WHERE singleton=1').toArray()[0];
      const intent=sql.exec<{admission_id:string;epoch:number;revision:number;previous_digest:string;delta:string;commitment:string}>('SELECT admission_id,epoch,revision,previous_digest,delta,commitment FROM v2_scheduler_dispatch WHERE singleton=1').toArray()[0];
      const queued=intent && sql.exec<{delta:string}>('SELECT delta FROM v2_scheduler_outbox WHERE revision=?',intent.revision).toArray()[0];
      const head=sql.exec<{acknowledged_revision:number;acknowledged_digest:string}>('SELECT acknowledged_revision,acknowledged_digest FROM v2_scheduler_control WHERE id=1').toArray()[0];
      if (!admission || admission.kind !== 'scheduler-v2-history-drain' || admission.phase !== 'active' || !intent || !queued || !head || admission.id !== intent.admission_id || admission.epoch !== intent.epoch || queued.delta !== intent.delta || head.acknowledged_revision + 1 !== intent.revision || head.acknowledged_digest !== intent.previous_digest) throw new Error('conflict: v2 history recovery state invalid');
      const bootstrap=this.#bootstrapState(); if (!bootstrap || bootstrap.phase !== 'imported') throw new Error('conflict: v2 scheduler bootstrap unavailable');
      const evidence=await verifyMigrationEvidence(bootstrap.anchor,bootstrap.receipt,this.#evidenceConfig());
      if (JSON.stringify(evidence)!==JSON.stringify(bootstrap.evidence)) throw new Error('conflict: v2 scheduler bootstrap differs');
      const intentFields=['cygnus.scheduler-history.dispatch-intent.v1',evidence.sourceNamespace,evidence.targetNamespace,evidence.migrationId,evidence.anchorId,admission.id,admission.epoch,intent.revision,intent.previous_digest,intent.delta];
      if (!await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY,intent.commitment,intentFields)) throw new Error('conflict: v2 history dispatch commitment invalid');
      const proof={id:admission.id,kind:admission.kind,epoch:admission.epoch,capability:admission.capability};
      const receipt=await env.DELTA_AUTHORITY.reconcileSchedulerDelta({revision:intent.revision,delta:intent.delta,previousDigest:intent.previous_digest,admission:proof});
      const fields=[AUTHORITY_DOMAIN,evidence.sourceNamespace,evidence.targetNamespace,evidence.migrationId,evidence.anchorId,evidence.end,evidence.finalCommitment,intent.revision,intent.previous_digest,intent.delta];
      if (!receipt || receipt.revision!==intent.revision || !await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY,receipt.digest,fields)) throw new Error('conflict: v2 scheduler receipt invalid');
      this.ctx.storage.transactionSync(() => {
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        const now=sql.exec<{admission_id:string;epoch:number;revision:number;previous_digest:string;delta:string;commitment:string}>('SELECT admission_id,epoch,revision,previous_digest,delta,commitment FROM v2_scheduler_dispatch WHERE singleton=1').toArray()[0];
        const active=sql.exec<{id:string;kind:string;epoch:number;capability:string;phase:string}>('SELECT id,kind,epoch,capability,phase FROM v2_scheduler_admission WHERE singleton=1').toArray()[0];
        const current=sql.exec<{acknowledged_revision:number;acknowledged_digest:string}>('SELECT acknowledged_revision,acknowledged_digest FROM v2_scheduler_control WHERE id=1').toArray()[0];
        const item=sql.exec<{delta:string}>('SELECT delta FROM v2_scheduler_outbox WHERE revision=?',intent.revision).toArray()[0];
        if (JSON.stringify(now)!==JSON.stringify(intent) || JSON.stringify(active)!==JSON.stringify(admission) || !current || current.acknowledged_revision!==head.acknowledged_revision || current.acknowledged_digest!==head.acknowledged_digest || !item || item.delta!==intent.delta) throw new Error('conflict: v2 history recovery changed');
        sql.exec('UPDATE v2_scheduler_control SET acknowledged_revision=?,acknowledged_digest=? WHERE id=1',intent.revision,receipt.digest);
        sql.exec('DELETE FROM v2_scheduler_outbox WHERE revision=? AND delta=?',intent.revision,intent.delta);
        sql.exec('DELETE FROM v2_scheduler_dispatch WHERE singleton=1');
        sql.exec("UPDATE v2_scheduler_admission SET phase='finishing' WHERE singleton=1");
      });
      await this.#finishAdmission(proof);
    } finally { this.#admissionInFlight=false; }
  }

  // Legacy restore entrypoints do not hold the independent v2 restore fence.
  override async applyRestore(_input: { id: string }): Promise<void> { throw new Error('conflict: v2 requires fenced restore'); }
  override async verifyRestore(_input: { id: string; operator: string; requestId: string }): Promise<void> { throw new Error('conflict: v2 requires fenced restore'); }
  override async reapplyQuarantine(_input: { path: string; jobId: string; requestId: string; admissionId: string; epoch: number }): Promise<void> { throw new Error('conflict: v2 requires independent quarantine recovery'); }
  override async drainHistoryRecovery(_input: { id: string; epoch: number }): Promise<{ pending: number }> { throw new Error('conflict: v2 requires independent history recovery'); }
  override async resolveHistoryRebase(_input: { id: string; epoch: number; requestId: string }): Promise<{ resolved: boolean; reason?: string }> { throw new Error('conflict: v2 requires independent history recovery'); }

  // The legacy nested call is kept closed; separate requests carry each stage.
  #legacyNestedRestoreAllowed():boolean{return false;}
  async #runRestoreControl<T>(run:()=>Promise<T>):Promise<T> {
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(this.#restoreControlInFlight||this.#restoreReplayInFlight||this.#historyPageInFlight||this.#admissionInFlight)throw new Error('conflict: Scheduler invocation in flight');
    this.#restoreControlInFlight=true;
    try{return await run();}finally{this.#restoreControlInFlight=false;}
  }
  async applyFencedRestore(input: { id: string }): Promise<void> {
    if (input) input = structuredClone(input);
    if (!input || !RESTORE_ID.test(input.id)) throw new Error('invalid v2 restore id');
    if(!this.#legacyNestedRestoreAllowed()) throw new Error('conflict: staged restore dispatch required');
    const control = (this.env as V2Env).RESTORE_CONTROL;
    const permit = await control.consumeRestore({ id: input.id, schedulerObjectId:this.ctx.id.toString() });
    this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS cygnus_v2_restore_markers (id TEXT PRIMARY KEY)');
    this.ctx.storage.sql.exec('INSERT INTO cygnus_v2_restore_markers (id) VALUES (?)', input.id);
    await this.ctx.storage.sync();
    const baseline = await this.ctx.storage.getCurrentBookmark();
    if (!permit || typeof permit.bookmark !== 'string' || !permit.bookmark || permit.bookmark >= baseline ||
        !this.ctx.storage.sql.exec('SELECT id FROM cygnus_v2_restore_markers WHERE id = ?', input.id).toArray().length) throw new Error('conflict: invalid v2 restore bookmark');
    await control.recordRestoreBaseline({ id: input.id, bookmark: baseline });
    const undo = await this.ctx.storage.onNextSessionRestoreBookmark(permit.bookmark);
    try { await control.recordRestoreUndo({ id: input.id, bookmark: undo }); }
    finally { this.ctx.abort('V2 Scheduler restore scheduled; independent fence remains held'); }
  }

  /** Prepare marker and baseline in a request separate from PITR scheduling. */
  async prepareFencedRestore(input:{id:string}):Promise<{prepared:true;activationAuthorized:false}> {
    return this.#runRestoreControl(async()=>{
    input=structuredClone(input);if(!input||!RESTORE_ID.test(input.id))throw new Error('invalid v2 restore id');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    const schedulerObjectId=this.ctx.id.toString(),control=(this.env as V2Env).RESTORE_CONTROL,permit=await control.consumeRestore({id:input.id,schedulerObjectId});
    if(this.ctx.id.toString()!==schedulerObjectId)throw new Error('conflict: restore scheduler identity changed');
    this.ctx.storage.transactionSync(()=>{if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS cygnus_v2_restore_markers (id TEXT PRIMARY KEY)');this.ctx.storage.sql.exec('INSERT INTO cygnus_v2_restore_markers (id) VALUES (?)',input.id);});await this.ctx.storage.sync();
    const baseline=await this.ctx.storage.getCurrentBookmark();
    if(!permit||typeof permit.bookmark!=='string'||!permit.bookmark||permit.bookmark>=baseline||!this.ctx.storage.sql.exec('SELECT id FROM cygnus_v2_restore_markers WHERE id=?',input.id).toArray().length)throw new Error('conflict: invalid v2 restore bookmark');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    await control.recordRestoreBaseline({id:input.id,bookmark:baseline});
    return {prepared:true as const,activationAuthorized:false as const};
    });
  }
  /** Consume the independent scheduling permit once, then always abort after a PITR attempt. */
  async scheduleFencedRestore(input:{id:string}):Promise<void> {
    return this.#runRestoreControl(async()=>{
    input=structuredClone(input);if(!input||!RESTORE_ID.test(input.id))throw new Error('invalid v2 restore id');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    const schedulerObjectId=this.ctx.id.toString(),control=(this.env as V2Env).RESTORE_CONTROL,permit=await control.consumeScheduling({id:input.id,schedulerObjectId});
    const marker=()=>this.ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='cygnus_v2_restore_markers'").toArray().length && this.ctx.storage.sql.exec('SELECT id FROM cygnus_v2_restore_markers WHERE id=?',input.id).toArray().length;
    if(!permit||typeof permit.bookmark!=='string'||!permit.bookmark||typeof permit.baseline!=='string'||!permit.baseline||permit.bookmark>=permit.baseline||this.ctx.id.toString()!==schedulerObjectId||!marker()||await this.ctx.storage.getCurrentBookmark()!==permit.baseline||this.ctx.id.toString()!==schedulerObjectId||!marker())throw new Error('conflict: restore scheduling prestate changed');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    try {const undo=await this.ctx.storage.onNextSessionRestoreBookmark(permit.bookmark);await control.recordScheduledUndo({id:input.id,bookmark:undo});}
    finally {this.ctx.abort('V2 Scheduler restore scheduled or uncertain; independent fence remains held');}
    });
  }

  #readRestoreLocal(includeMarkers:boolean) {
      const sql=this.ctx.storage.sql;
      const schema=sql.exec<{name:string;type:string;sql:string|null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY name").toArray();
      const names=new Set(['schedules','pending_schedules','jobs','adoption','audit_outbox','audit_identities','history_revision','history_outbox','v2_scheduler_control','v2_scheduler_dirty','v2_scheduler_outbox','v2_scheduler_bootstrap','v2_scheduler_admission','v2_scheduler_dispatch','one_active_job','cygnus_v2_restore_markers','scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup','__cf_kv','_cf_METADATA',...Object.keys(triggerDefinitions())]);
      if(schema.some(item=>!names.has(item.name))) throw new Error('conflict: restore unsupported schema');
      const ddl:Record<string,string>={
        schedules:'CREATE TABLE schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)',
        pending_schedules:'CREATE TABLE pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)',
        jobs:'CREATE TABLE jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)',
        audit_outbox:'CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)',
        audit_identities:'CREATE TABLE audit_identities (id TEXT PRIMARY KEY, event TEXT NOT NULL)',
        adoption:'CREATE TABLE adoption (path TEXT PRIMARY KEY, version INTEGER NOT NULL, job_id TEXT NOT NULL, deadline INTEGER NOT NULL, consumers TEXT NOT NULL, acknowledgements TEXT NOT NULL)',
        history_revision:'CREATE TABLE history_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, rebased INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 0)',
        history_outbox:'CREATE TABLE history_outbox (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)',
        v2_scheduler_control:'CREATE TABLE v2_scheduler_control (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL, acknowledged_revision INTEGER NOT NULL, acknowledged_digest TEXT)',
        v2_scheduler_dirty:'CREATE TABLE v2_scheduler_dirty (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, op TEXT NOT NULL, item_key TEXT NOT NULL, row_json TEXT)',
        v2_scheduler_outbox:'CREATE TABLE v2_scheduler_outbox (revision INTEGER PRIMARY KEY, delta TEXT NOT NULL)',
        v2_scheduler_bootstrap:'CREATE TABLE v2_scheduler_bootstrap (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',
        v2_scheduler_admission:'CREATE TABLE v2_scheduler_admission (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), id TEXT NOT NULL, kind TEXT NOT NULL, capability TEXT NOT NULL, epoch INTEGER, phase TEXT NOT NULL)',
        v2_scheduler_dispatch:'CREATE TABLE v2_scheduler_dispatch (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), admission_id TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, delta TEXT NOT NULL, commitment TEXT NOT NULL)',
        scheduler_target_import:'CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',
        scheduler_target_jobs:'CREATE TABLE scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)',
        scheduler_target_lookup:'CREATE TABLE scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)',
        cygnus_v2_restore_markers:'CREATE TABLE cygnus_v2_restore_markers (id TEXT PRIMARY KEY)',
    }
      for(const item of schema) if(Object.hasOwn(ddl,item.name) && (item.type!=='table' || item.sql!==ddl[item.name])) throw new Error('conflict: restore schema differs');
      for(const table of ['scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup']) if(!schema.some(item=>item.name===table)) throw new Error('conflict: restore historical index unavailable');
      if(sql.exec('SELECT 1 FROM scheduler_target_lookup LIMIT 1').toArray().length) throw new Error('conflict: restore historical lookup requires reconciliation');
      const markers=schema.some(item=>item.name==='cygnus_v2_restore_markers') ? sql.exec<{id:string}>('SELECT id FROM cygnus_v2_restore_markers ORDER BY id LIMIT 33').toArray() : [];
      if(markers.length>32 || markers.some(row=>!RESTORE_ID.test(row.id)) || (!includeMarkers && markers.length)) throw new Error('conflict: restore marker state requires reconciliation');
      const singletons=Object.fromEntries(['history_revision','v2_scheduler_control','v2_scheduler_bootstrap','scheduler_target_import'].map(table=>[table,sql.exec(`SELECT 1 FROM ${table} LIMIT 2`).toArray().length]));
      if(Object.values(singletons).some(count=>count!==1)) throw new Error('conflict: restore singleton state differs');
      const indexSize=sql.exec<{count:number;bytes:number}>(`SELECT count(*) count,COALESCE(sum(length(CAST(job_id AS BLOB))+length(CAST(revision AS BLOB))+length(CAST(ordinal AS BLOB))+length(CAST(identity_tag AS BLOB))+length(CAST(payload_tag AS BLOB))+length(CAST(segment_commitment AS BLOB))+COALESCE(length(CAST(previous_commitment AS BLOB)),0)),0) bytes FROM (SELECT * FROM scheduler_target_jobs LIMIT ${MAX_RESTORE_HISTORICAL_ROWS+1})`).toArray()[0];
      const indexStateSize=sql.exec<{bytes:number}>('SELECT length(CAST(state AS BLOB)) bytes FROM scheduler_target_import WHERE id=1').toArray()[0];
      if(!indexSize || !Number.isSafeInteger(indexSize.count) || indexSize.count>MAX_RESTORE_HISTORICAL_ROWS || !Number.isSafeInteger(indexSize.bytes) || indexSize.bytes>MAX_BOOTSTRAP_SNAPSHOT || !indexStateSize || !Number.isSafeInteger(indexStateSize.bytes) || indexStateSize.bytes>32_768) throw new Error('conflict: restore historical index exceeds bound');
      const index=sql.exec<{job_id:string;revision:number;ordinal:number;identity_tag:string;payload_tag:string;segment_commitment:string;previous_commitment:string|null}>('SELECT job_id,revision,ordinal,identity_tag,payload_tag,segment_commitment,previous_commitment FROM scheduler_target_jobs ORDER BY job_id LIMIT ?',MAX_RESTORE_HISTORICAL_ROWS+1).toArray();
      if(index.length>MAX_RESTORE_HISTORICAL_ROWS || new TextEncoder().encode(JSON.stringify(index)).byteLength>MAX_BOOTSTRAP_SNAPSHOT) throw new Error('conflict: restore historical index exceeds bound');
      const indexState=sql.exec<{state:string}>('SELECT state FROM scheduler_target_import WHERE id=1').toArray()[0]?.state;
      const rows=sql.exec<{revision:number;rebased:number;base_revision:number;ready:number;acknowledged_revision:number;acknowledged_digest:string|null}>(
        'SELECT h.revision,h.rebased,h.base_revision,c.ready,c.acknowledged_revision,c.acknowledged_digest FROM history_revision h JOIN v2_scheduler_control c ON h.id=c.id WHERE h.id=1').toArray();
      const pending=Object.fromEntries(['history_outbox','v2_scheduler_dirty','v2_scheduler_outbox','v2_scheduler_admission','v2_scheduler_dispatch','scheduler_target_lookup'].map(table=>[table,sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length]));
      if(Object.values(pending).some(count=>count!==0)) throw new Error('conflict: restore pending state requires reconciliation');
      const head=rows[0];if(rows.length!==1 || !head || head.ready!==1 || head.rebased!==0 || head.base_revision!==0 || !Number.isSafeInteger(head.revision) || head.revision<1 || head.revision!==head.acknowledged_revision || !head.acknowledged_digest || !DIGEST.test(head.acknowledged_digest)) throw new Error('conflict: restore Scheduler head invalid');
      let count=0,bytes=0;
      for(const table of [...tables,...auditTables]) {
        const size=table.columns.map(column=>`COALESCE(length(CAST(${column} AS BLOB)),0)`).join('+');
        const row=sql.exec<{count:number;bytes:number}>(`SELECT count(*) AS count,COALESCE(sum(${size}),0) AS bytes FROM (SELECT ${table.columns.join(',')} FROM ${table.name} LIMIT 2049)`).toArray()[0];
        if(!row || !Number.isSafeInteger(row.count) || !Number.isSafeInteger(row.bytes) || row.count<0 || row.bytes<0 || (count+=row.count)>2048 || (bytes+=row.bytes)>MAX_BOOTSTRAP_SNAPSHOT) throw new Error('conflict: restore snapshot exceeds bound');
      }
      const snapshot=super.historyState().snapshot;
      if(new TextEncoder().encode(snapshot).byteLength>MAX_BOOTSTRAP_SNAPSHOT) throw new Error('conflict: restore snapshot exceeds bound');
      bootstrapRows(snapshot);
      const audit=Object.fromEntries(auditTables.map(table=>[table.name,sql.exec<{id:string;event:string}>(`SELECT id,event FROM ${table.name} ORDER BY id LIMIT 2049`).toArray()]));
      if(new TextEncoder().encode(JSON.stringify(audit)).byteLength>MAX_BOOTSTRAP_SNAPSHOT) throw new Error('conflict: restore audit state exceeds bound');
      return {head,snapshot,audit,schema,index,indexState,bootstrap:JSON.stringify(this.#bootstrapState()),markers,controls:{singletons,pending}};
  }

  /** Compare the restored business rows to an authenticated historical revision.
   * This neither reconciles external provider state nor authorizes release. */
  async #verifyRestoredHistory(input:{id:string}):Promise<void> {
    const env=this.env as V2Env,sql=this.ctx.storage.sql,control=env.RESTORE_CONTROL;
    if(this.#admissionInFlight || this.#historyPageInFlight) throw new Error('conflict: restore Scheduler invocation in flight');
    const state=this.#bootstrapState();
    if(!state || Object.keys(state).sort().join(',')!=='anchor,authorityDigest,cursor,evidence,phase,previous,receipt,revision,snapshot' || state.phase!=='imported' || state.historyGuard || typeof state.snapshot!=='string') throw new Error('conflict: restore bootstrap unavailable');
    const auxiliary=async()=>{if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: restore KV or alarm state requires reconciliation');};
    await auxiliary();await preflightSchema(this.ctx.storage);
    const readLocal=()=>this.#readRestoreLocal(false);
    const local=readLocal(),expected=this.#evidenceConfig(),verified=await verifyMigrationEvidence(state.anchor,state.receipt,expected);
    if(JSON.stringify(verified)!==JSON.stringify(state.evidence) || verified.end>MAX_RESTORE_MIGRATION_REVISIONS || state.revision!==verified.end || state.previous!==verified.finalCommitment || state.cursor!==bootstrapRows(state.snapshot).length || verified.end>local.head.revision || !await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY,state.authorityDigest,genesisFields(verified,state.anchor,state.receipt))) throw new Error('conflict: restore migration evidence differs or exceeds bound');
    await control.authorizeRestoreVerification(input);
    const high=await env.DELTA_AUTHORITY.current();
    // The budget includes all sequential GETs and the four prefix LISTs below.
    if(!high || high.restoreAuthorized!==false || high.anchorId!==verified.anchorId || !Number.isSafeInteger(high.revision) || high.revision<local.head.revision || high.revision-verified.end>MAX_RESTORE_DELTAS || high.revision+5>MAX_RESTORE_ARCHIVE_READS || !DIGEST.test(high.digest)) throw new Error('conflict: restore authority unavailable or exceeds bound');
    if(high.revision!==local.head.revision) throw new Error('conflict: restored audit tail requires reconciliation');
    const read=async(bucket:ArchiveReader,key:string,max:number):Promise<string>=>{
      const object=await readOnlyArchive(bucket).get(key);if(!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>max) throw new Error('conflict: restore history archive unavailable');
      const body=await object.text();if(new TextEncoder().encode(body).byteLength!==object.size) throw new Error('conflict: restore history archive size differs');return body;
    };
    const complete=async(bucket:ArchiveReader,prefix:string,keys:string[]):Promise<void>=>{
      const expected=new Set(keys),result=await bucket.list({prefix,limit:keys.length+1});
      if(!result || result.truncated!==false || !Array.isArray(result.objects) || result.objects.length!==keys.length || new Set(result.objects.map(x=>x.key)).size!==keys.length || result.objects.some(x=>!expected.has(x.key))) throw new Error('conflict: restore archive inventory differs');
    };
    type IndexRow={job_id:string;revision:number;ordinal:number;identity_tag:string;payload_tag:string;segment_commitment:string;previous_commitment:string|null};
    const index=new Map<string,IndexRow>();let migrationPrevious:string|null=null,finalSnapshot:string|null=null,observedJobs=0,lastPrevious:string|null=null;
    for(let revision=1;revision<=verified.end;revision++) {
      const body=await read(env.MIGRATION_ARCHIVE,`scheduler-history-v2/${verified.targetNamespace}/${verified.migrationId}/${revision}.json`,8*1024*1024);
      const segment=await verifySchedulerHistorySegment(body,{sourceNamespace:verified.sourceNamespace,targetNamespace:verified.targetNamespace,migrationId:verified.migrationId,epoch:verified.epoch,keyId:verified.keyId,firstRevision:revision,previousCommitment:migrationPrevious},env.MIGRATION_HISTORY_KEY);
      if(segment.records.length!==1 || segment.records[0].revision!==revision) throw new Error('conflict: restore migration history differs');
      const snapshot=parseSnapshot(segment.records[0].snapshot);
      if((observedJobs+=snapshot.jobs.length)>MAX_RESTORE_HISTORICAL_ROWS) throw new Error('conflict: restore historical verification exceeds bound');
      for(let ordinal=0;ordinal<snapshot.jobs.length;ordinal++) {
        const row=snapshot.jobs[ordinal],job=JSON.parse(row.job) as {accountId:string;serviceTokenId:string};
        const identity=(await dispatchCommitment(env.MIGRATION_HISTORY_KEY,['cygnus.scheduler-target.job-identity.v1',row.id,row.path,job.accountId.toLowerCase(),job.serviceTokenId.toLowerCase()])).slice('hmac-sha256:v2:'.length);
        const payload=(await dispatchCommitment(env.MIGRATION_HISTORY_KEY,['cygnus.scheduler-target.job-payload.v1',row.id,row.path,row.state,row.job])).slice('hmac-sha256:v2:'.length);
        if(index.has(row.id) && index.get(row.id)!.identity_tag!==identity) throw new Error('conflict: restore historical job identity differs');
        index.set(row.id,{job_id:row.id,revision,ordinal,identity_tag:identity,payload_tag:payload,segment_commitment:segment.commitment,previous_commitment:migrationPrevious});
      }
      lastPrevious=migrationPrevious;migrationPrevious=segment.commitment;
      if(revision===verified.end) finalSnapshot=segment.records[0].snapshot;
    }
    if(migrationPrevious!==verified.finalCommitment || finalSnapshot!==state.snapshot) throw new Error('conflict: restore baseline differs');
    const migrationPrefix=`scheduler-history-v2/${verified.targetNamespace}/${verified.migrationId}/`,migrationKeys=Array.from({length:verified.end},(_,i)=>`${migrationPrefix}${i+1}.json`);
    await complete(env.MIGRATION_ARCHIVE,migrationPrefix,migrationKeys);
    const expectedIndexState=JSON.stringify({config:verified,phase:'indexed',revision:verified.end,previous:lastPrevious,pending:verified.finalCommitment,jobCount:0,cursor:0});
    if(local.indexState!==expectedIndexState || local.index.length!==index.size) throw new Error('conflict: restore historical index differs');
    for(const row of local.index) if(JSON.stringify(index.get(row.job_id))!==JSON.stringify(row)) throw new Error('conflict: restore historical index differs');
    const expectedRows=new Map<string,Map<string,unknown[]>>();
    for(const table of [...tables,...auditTables]) expectedRows.set(table.name,new Map());
    for(const row of bootstrapRows(finalSnapshot!)) {const table=tables.find(x=>x.name===row.table)!;expectedRows.get(row.table)!.set(String(row.values[table.columns.indexOf(table.key)]),row.values);}
    const prefix=`v2-history-authority/${verified.targetNamespace}/${verified.migrationId}/`;
    const genesis=await read(env.RESTORE_HISTORY_ARCHIVE,`${prefix}0000000000000000.json`,MAX_DELTA_BYTES+4096);
    const expectedGenesis=JSON.stringify([AUTHORITY_DOMAIN,'genesis',verified.sourceNamespace,verified.targetNamespace,verified.migrationId,verified.anchorId,verified.end,verified.finalCommitment,state.authorityDigest]);
    if(genesis!==expectedGenesis) throw new Error('conflict: restore genesis archive differs');
    let previous=state.authorityDigest, localDigest=local.head.revision===verified.end?previous:null;
    for(let revision=verified.end+1;revision<=high.revision;revision++) {
      const body=await read(env.RESTORE_HISTORY_ARCHIVE,`${prefix}${String(revision-verified.end).padStart(16,'0')}.json`,MAX_DELTA_BYTES+4096);
      let event:unknown;try{event=JSON.parse(body);}catch{throw new Error('conflict: restore history event invalid');}
      if(!Array.isArray(event) || event.length!==11 || JSON.stringify(event)!==body || event[0]!==AUTHORITY_DOMAIN || event[1]!==verified.sourceNamespace || event[2]!==verified.targetNamespace || event[3]!==verified.migrationId || event[4]!==verified.anchorId || event[5]!==verified.end || event[6]!==verified.finalCommitment || event[7]!==revision || event[8]!==previous || typeof event[9]!=='string' || typeof event[10]!=='string' || !DIGEST.test(event[10])) throw new Error('conflict: restore history chain differs');
      validateSchedulerDelta(event[9],revision);
      if((JSON.parse(event[9]) as {format:string}).format!=='cygnus-scheduler-delta-v3') throw new Error('conflict: legacy scheduler audit history unavailable');
      if(!await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY,event[10],event.slice(0,10))) throw new Error('conflict: restore history authentication failed');
      if(revision<=local.head.revision) for(const change of (JSON.parse(event[9]) as {changes:Change[]}).changes) {
        const table=[...tables,...auditTables].find(x=>x.name===change.table);if(!table) throw new Error('conflict: restore delta table invalid');
        const rows=expectedRows.get(table.name)!;
        if(change.op==='delete') {if(!rows.delete(change.key)) throw new Error('conflict: restore delta deletion differs');}
        else {if(auditTables.some(item=>item.name===table.name) && rows.has(change.key)) throw new Error('conflict: restore audit identity reused');rows.set(change.key,table.columns.map(column=>change.row![column]));}
      }
      previous=event[10];if(revision===local.head.revision)localDigest=previous;
    }
    if(previous!==high.digest || localDigest!==local.head.acknowledged_digest) throw new Error('conflict: restore history high-water differs');
    const historyKeys=Array.from({length:high.revision-verified.end+1},(_,i)=>`${prefix}${String(i).padStart(16,'0')}.json`);
    await complete(env.RESTORE_HISTORY_ARCHIVE,prefix,historyKeys);
    const actual=new Map<string,Map<string,unknown[]>>();for(const table of [...tables,...auditTables])actual.set(table.name,new Map());
    for(const row of bootstrapRows(local.snapshot)){const table=tables.find(x=>x.name===row.table)!;actual.get(row.table)!.set(String(row.values[table.columns.indexOf(table.key)]),row.values);}
    for(const table of auditTables) for(const row of local.audit[table.name]) actual.get(table.name)!.set(row.id,[row.id,row.event]);
    for(const table of [...tables,...auditTables]) {
      const left=expectedRows.get(table.name)!,right=actual.get(table.name)!;
      if(left.size!==right.size) throw new Error('conflict: restored Scheduler rows differ');
      for(const [key,row] of left) if(!right.has(key) || JSON.stringify(right.get(key))!==JSON.stringify(row)) throw new Error('conflict: restored Scheduler rows differ');
    }
    await control.authorizeRestoreVerification(input);
    const after=await env.DELTA_AUTHORITY.current();
    await control.authorizeRestoreVerification(input);
    await complete(env.MIGRATION_ARCHIVE,migrationPrefix,migrationKeys);
    await complete(env.RESTORE_HISTORY_ARCHIVE,prefix,historyKeys);
    await control.authorizeRestoreVerification(input);
    await auxiliary();await preflightSchema(this.ctx.storage);
    if(this.#admissionInFlight || this.#historyPageInFlight || JSON.stringify(after)!==JSON.stringify(high) || JSON.stringify(readLocal())!==JSON.stringify(local)) throw new Error('conflict: restore verification changed');
  }

  /** One authorized retained delta. Permit is consumed before mutation; unknown results never retry. */
  async replayRestoreReceipt(input:{id:string;receipt:string}):Promise<{revision:number;digest:string;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);const env=this.env as V2Env;
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(env.V2_RESTORE_REPLAY_ENABLED!=='true') throw new Error('conflict: restore replay disabled');
    if(!this.#replayIndexClosureVerified()) throw new Error('conflict: independent index closure unavailable');
    if(!input || !RESTORE_ID.test(input.id) || typeof input.receipt!=='string') throw new Error('invalid restore replay request');
    if(this.#restoreReplayInFlight||this.#restoreControlInFlight) throw new Error('conflict: restore replay in flight');
    this.#restoreReplayInFlight=true;
    try {
      const receipt=await verifyReplayReceipt(input.receipt,env.REPLAY_PUBLIC_KEY);
      if(receipt.capture.operationId!==input.id || receipt.capture.schedulerObjectId!==this.ctx.id.toString()) throw new Error('conflict: restore replay target differs');
      if(JSON.stringify(await env.DELTA_AUTHORITY.current())!==JSON.stringify(receipt.head)) throw new Error('conflict: restore replay authority changed');
      const auxiliary=async()=>{if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: restore KV or alarm state requires reconciliation');};
      await auxiliary();await preflightSchema(this.ctx.storage);
      if(this.#admissionInFlight || this.#historyPageInFlight) throw new Error('conflict: restore replay Scheduler invocation in flight');
      const before=this.#readRestoreLocal(true);
      const body=JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,this.ctx.id.toString(),{...before,auxiliary:{userKvEmpty:true,alarmAbsent:true}}]);
      if(before.head.revision!==receipt.expectedRevision || before.head.acknowledged_digest!==receipt.previousDigest || await dispatchCommitment(env.RESTORE_OBSERVATION_KEY,['cygnus.scheduler.restore-observation.commitment.v1',body])!==receipt.commitment) throw new Error('conflict: restore replay prestate differs');
      const consumed=await env.REPLAY_GUARD.reserve({receipt:input.receipt});
      if(!consumed || consumed.digest!==receipt.digest || consumed.restoreAuthorized!==false || consumed.activationAuthorized!==false) throw new Error('conflict: restore replay permit unavailable');
      if(JSON.stringify(await env.DELTA_AUTHORITY.current())!==JSON.stringify(receipt.head)) throw new Error('conflict: restore replay authority changed');
      await auxiliary();await preflightSchema(this.ctx.storage);
      await env.RESTORE_REPLAY_CONTROL.assert({id:input.id,capture:receipt.capture});
      const next=receipt.next,changes=(JSON.parse(next.delta) as {changes:Change[]}).changes;
      this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        if(this.#admissionInFlight || this.#historyPageInFlight || JSON.stringify(this.#readRestoreLocal(true))!==JSON.stringify(before)) throw new Error('conflict: restore replay state changed');
        const sql=this.ctx.storage.sql;
        sql.exec('UPDATE v2_scheduler_control SET ready=0 WHERE id=1');
        for(const change of changes) {
          const table=[...tables,...auditTables].find(x=>x.name===change.table);
          if(!table) throw new Error('conflict: restore replay table invalid');
          if(change.op==='delete') {
            if(sql.exec(`DELETE FROM ${table.name} WHERE ${table.key}=? RETURNING ${table.key}`,change.key).toArray().length!==1) throw new Error('conflict: restore replay deletion differs');
          } else {
            const row=change.row!;const values=table.columns.map(column=>row[column]);
            if(auditTables.some(item=>item.name===table.name)) sql.exec(`INSERT INTO ${table.name} (${table.columns.join(',')}) VALUES (${table.columns.map(()=>'?').join(',')})`,...values);
            else sql.exec(`INSERT INTO ${table.name} (${table.columns.join(',')}) VALUES (${table.columns.map(()=>'?').join(',')}) ON CONFLICT (${table.key}) DO UPDATE SET ${table.columns.filter(column=>column!==table.key).map(column=>`${column}=excluded.${column}`).join(',')}`,...values);
          }
        }
        sql.exec('UPDATE history_revision SET revision=? WHERE id=1',next.revision);
        sql.exec('UPDATE v2_scheduler_control SET ready=1,acknowledged_revision=?,acknowledged_digest=? WHERE id=1',next.revision,next.digest);
        this.#readRestoreLocal(true);
      });
      return {revision:next.revision,digest:next.digest,restoreAuthorized:false,activationAuthorized:false};
    } finally {this.#restoreReplayInFlight=false;}
  }

  /** Bounded, operation-fenced observation; never a restore or release receipt. */
  async observeRestorePage(input:{id:string;offset:number;commitment:string|null}):Promise<{id:string;objectId:string;revision:number;commitment:string;total:number;offset:number;next:number|null;data:string;restoreAuthorized:false}> {
    if (input) input = structuredClone(input);
    if(!input || !RESTORE_ID.test(input.id) || !Number.isSafeInteger(input.offset) || input.offset<0 || (input.offset===0 ? input.commitment!==null : typeof input.commitment!=='string' || !DIGEST.test(input.commitment))) throw new Error('invalid restore observation request');
    const control=(this.env as V2Env).RESTORE_CONTROL;
    await control.authorizeRestoreVerification({id:input.id});
    if(this.#admissionInFlight || this.#historyPageInFlight) throw new Error('conflict: restore Scheduler invocation in flight');
    const auxiliary=async()=>{if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: restore KV or alarm state requires reconciliation');};
    await auxiliary();await preflightSchema(this.ctx.storage);
    const local=this.#readRestoreLocal(true);
    const objectId=this.ctx.id.toString();
    const observation=()=>({...this.#readRestoreLocal(true),auxiliary:{userKvEmpty:true,alarmAbsent:true}});
    const body=JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,objectId,{...local,auxiliary:{userKvEmpty:true,alarmAbsent:true}}]);
    const bytes=new TextEncoder().encode(body);
    if(bytes.length<1 || bytes.length>2*1024*1024 || input.offset>=bytes.length || input.offset%8192!==0) throw new Error('conflict: restore observation bounds invalid');
    const digest=await dispatchCommitment((this.env as V2Env).RESTORE_OBSERVATION_KEY,['cygnus.scheduler.restore-observation.commitment.v1',body]);
    if(input.commitment!==null && input.commitment!==digest) throw new Error('conflict: restore observation changed');
    await auxiliary();await preflightSchema(this.ctx.storage);
    if(this.#admissionInFlight || this.#historyPageInFlight || JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,this.ctx.id.toString(),observation()])!==body) throw new Error('conflict: restore observation changed');
    await control.authorizeRestoreVerification({id:input.id});
    if(this.#admissionInFlight || this.#historyPageInFlight || JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,this.ctx.id.toString(),observation()])!==body) throw new Error('conflict: restore observation changed');
    const end=Math.min(input.offset+8192,bytes.length);
    return {id:input.id,objectId,revision:local.head.revision,commitment:digest,total:bytes.length,offset:input.offset,next:end<bytes.length?end:null,data:btoa(String.fromCharCode(...bytes.subarray(input.offset,end))),restoreAuthorized:false};
  }

  #indexProjection(state:Bootstrap,objectId:string,operationId:string,allowMissing:boolean):string {
      const sql=this.ctx.storage.sql;
      const schemaSizes=sql.exec<{count:number;bytes:number}>(`SELECT count(*) count,COALESCE(sum(length(CAST(type AS BLOB))+length(CAST(name AS BLOB))+length(CAST(tbl_name AS BLOB))+COALESCE(length(CAST(sql AS BLOB)),0)),0) bytes FROM (SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 129)`).toArray()[0];
      if(!schemaSizes || !Number.isSafeInteger(schemaSizes.count) || schemaSizes.count>128 || !Number.isSafeInteger(schemaSizes.bytes) || schemaSizes.bytes>131072) throw new Error('conflict: index observation schema exceeds bound');
      const schema=sql.exec<{type:string;name:string;tbl_name:string;sql:string|null}>("SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name LIMIT 129").toArray();
      const present=schema.filter(row=>row.type==='table' && ['scheduler_target_import','scheduler_target_jobs','scheduler_target_lookup'].includes(row.name)).length;
      if(present===0) {
        if(!allowMissing) throw new Error('conflict: index observation schema differs');
        const body=JSON.stringify(['cygnus.scheduler.index-observation.v1',objectId,operationId,state,schema,[],[],[]]);
        if(new TextEncoder().encode(body).byteLength>MAX_INDEX_OBSERVATION) throw new Error('conflict: index observation exceeds bound');
        return body;
      }
      if(present!==3) throw new Error('conflict: index observation schema differs');
      const ddl:Record<string,string>={scheduler_target_import:'CREATE TABLE scheduler_target_import (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',scheduler_target_jobs:'CREATE TABLE scheduler_target_jobs (job_id TEXT PRIMARY KEY, revision INTEGER NOT NULL, ordinal INTEGER NOT NULL, identity_tag TEXT NOT NULL, payload_tag TEXT NOT NULL, segment_commitment TEXT NOT NULL, previous_commitment TEXT)',scheduler_target_lookup:'CREATE TABLE scheduler_target_lookup (id INTEGER PRIMARY KEY CHECK (id=1), state TEXT NOT NULL, mac TEXT NOT NULL)'};
      for(const [name,expected] of Object.entries(ddl)) if(!schema.some(row=>row.type==='table' && row.name===name && row.tbl_name===name && row.sql===expected)) throw new Error('conflict: index observation schema differs');
      const sizes=sql.exec<{count:number;bytes:number}>(`SELECT count(*) count,COALESCE(sum(length(CAST(job_id AS BLOB))+length(CAST(revision AS BLOB))+length(CAST(ordinal AS BLOB))+length(CAST(identity_tag AS BLOB))+length(CAST(payload_tag AS BLOB))+length(CAST(segment_commitment AS BLOB))+COALESCE(length(CAST(previous_commitment AS BLOB)),0)),0) bytes FROM (SELECT * FROM scheduler_target_jobs LIMIT ${MAX_RESTORE_HISTORICAL_ROWS+1})`).toArray()[0];
      const importsSize=sql.exec<{bytes:number}>('SELECT length(CAST(state AS BLOB)) bytes FROM scheduler_target_import LIMIT 2').toArray();
      const lookupSize=sql.exec<{bytes:number}>("SELECT length(CAST(state AS BLOB))+length(CAST(mac AS BLOB)) bytes FROM scheduler_target_lookup LIMIT 2").toArray();
      if(!sizes || !Number.isSafeInteger(sizes.count) || sizes.count>MAX_RESTORE_HISTORICAL_ROWS || !Number.isSafeInteger(sizes.bytes) || sizes.bytes>MAX_BOOTSTRAP_SNAPSHOT || importsSize.length>1 || lookupSize.length>1 || importsSize.some(x=>!Number.isSafeInteger(x.bytes) || x.bytes>32768) || lookupSize.some(x=>!Number.isSafeInteger(x.bytes) || x.bytes>32896)) throw new Error('conflict: index observation exceeds bound');
      const imports=sql.exec<{id:number;state:string}>('SELECT id,state FROM scheduler_target_import LIMIT 2').toArray();
      const lookup=sql.exec<{id:number;state:string;mac:string}>('SELECT id,state,mac FROM scheduler_target_lookup LIMIT 2').toArray();
      const jobs=sql.exec<{job_id:string;revision:number;ordinal:number;identity_tag:string;payload_tag:string;segment_commitment:string;previous_commitment:string|null}>('SELECT job_id,revision,ordinal,identity_tag,payload_tag,segment_commitment,previous_commitment FROM scheduler_target_jobs ORDER BY job_id LIMIT ?',MAX_RESTORE_HISTORICAL_ROWS+1).toArray();
      if(imports.length>1 || lookup.length>1 || jobs.length>MAX_RESTORE_HISTORICAL_ROWS || imports.some(x=>x.id!==1 || typeof x.state!=='string' || x.state.length>32768) || lookup.some(x=>x.id!==1 || typeof x.state!=='string' || x.state.length>32768 || typeof x.mac!=='string' || x.mac.length>128)) throw new Error('conflict: index observation exceeds bound');
      const body=JSON.stringify(['cygnus.scheduler.index-observation.v1',objectId,operationId,state,schema,imports,jobs,lookup]);
      if(new TextEncoder().encode(body).byteLength>MAX_INDEX_OBSERVATION) throw new Error('conflict: index observation exceeds bound');
      return body;
    }

  /** Read-only replay observation under an exact held restore capture. */
  async observeReplayPage(input:{id:string;offset:number;commitment:string|null;capture:ReplayCapture}):Promise<{id:string;objectId:string;revision:number;commitment:string;total:number;offset:number;next:number|null;data:string;restoreAuthorized:false}> {
    if (input) input = structuredClone(input);
    if(!input || !RESTORE_ID.test(input.id) || !Number.isSafeInteger(input.offset) || input.offset<0 || (input.offset===0 ? input.commitment!==null : typeof input.commitment!=='string' || !DIGEST.test(input.commitment))) throw new Error('invalid restore observation request');
    const control=(this.env as V2Env).RESTORE_REPLAY_CONTROL;
    if(this.#admissionInFlight || this.#historyPageInFlight || this.#restoreReplayInFlight) throw new Error('conflict: restore Scheduler invocation in flight');
    const auxiliary=async()=>{if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)throw new Error('conflict: restore KV or alarm state requires reconciliation');};
    await auxiliary();await preflightSchema(this.ctx.storage);
    const local=this.#readRestoreLocal(true);
    const objectId=this.ctx.id.toString();
    const observation=()=>({...this.#readRestoreLocal(true),auxiliary:{userKvEmpty:true,alarmAbsent:true}});
    const body=JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,objectId,{...local,auxiliary:{userKvEmpty:true,alarmAbsent:true}}]);
    const bytes=new TextEncoder().encode(body);
    if(bytes.length<1 || bytes.length>2*1024*1024 || input.offset>=bytes.length || input.offset%8192!==0) throw new Error('conflict: restore observation bounds invalid');
    const digest=await dispatchCommitment((this.env as V2Env).RESTORE_OBSERVATION_KEY,['cygnus.scheduler.restore-observation.commitment.v1',body]);
    if(input.commitment!==null && input.commitment!==digest) throw new Error('conflict: restore observation changed');
    await auxiliary();await preflightSchema(this.ctx.storage);
    if(this.#admissionInFlight || this.#historyPageInFlight || this.#restoreReplayInFlight || JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,this.ctx.id.toString(),observation()])!==body) throw new Error('conflict: restore observation changed');
    await control.assert({id:input.id,capture:input.capture});
    if(this.#admissionInFlight || this.#historyPageInFlight || this.#restoreReplayInFlight || JSON.stringify(['cygnus.scheduler.restore-observation.v1',input.id,this.ctx.id.toString(),observation()])!==body) throw new Error('conflict: restore observation changed');
    const end=Math.min(input.offset+8192,bytes.length);
    return {id:input.id,objectId,revision:local.head.revision,commitment:digest,total:bytes.length,offset:input.offset,next:end<bytes.length?end:null,data:btoa(String.fromCharCode(...bytes.subarray(input.offset,end))),restoreAuthorized:false};
  }

  /** Local closing guard only; no control release or source-drain claim. */
  async prepareIndexClosure(input:{id:string}):Promise<{id:string;predecessor:{id:string;postDigest:string};commitment:string;activationAuthorized:false;restoreAuthorized:false}> {
    input=structuredClone(input);const env=this.env as V2Env;
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    if(env.INDEX_CLOSURE_ENABLED!=='true'||!input||!RESTORE_ID.test(input.id)||this.#historyPageInFlight||this.#admissionInFlight||this.#restoreReplayInFlight||this.#restoreControlInFlight)throw new Error('conflict: index closure unavailable');
    this.#historyPageInFlight=true;
    try{
      const state=this.#bootstrapState(),objectId=this.ctx.id.toString();
      if(!state||state.phase!=='imported'||state.historyGuard||!state.indexPredecessor||!/^[0-9a-f]{64}$/.test(objectId))throw new Error('conflict: index closure unavailable');
      const old=state.indexClosure;if(old&&old.id!==input.id)throw new Error('conflict: index closure differs');
      await this.#checkBootstrap(state,undefined,old?.id);
      const status=await this.#historicalTarget(state).status();
      if(status.phase!=='indexed'||status.revision!==state.evidence.end||status.cursor!==0)throw new Error('conflict: index closure incomplete');
      const lookup=this.ctx.storage.sql.exec<{state:string}>('SELECT state FROM scheduler_target_lookup WHERE id=1').toArray();
      if(lookup.length>1)throw new Error('conflict: index closure incomplete');
      if(lookup.length){let value:unknown;try{value=JSON.parse(lookup[0].state);}catch{throw new Error('conflict: index closure incomplete');}if(!value||typeof value!=='object'||(value as {phase?:string}).phase!=='complete')throw new Error('conflict: index closure incomplete');}
      const plain={...state};delete plain.indexClosure;
      const snapshot=()=>this.#indexProjection(plain,objectId,state.indexPredecessor!.id,false);
      const body=snapshot(),key=this.#indexObservationKeys(),commitment=await dispatchCommitment(key,['cygnus.scheduler.index-observation.commitment.v1',body]);
      const fields=['cygnus.scheduler.index-closure.v1',objectId,input.id,state.indexPredecessor.id,state.indexPredecessor.postDigest,commitment];
      const tag=await dispatchCommitment(key,fields),closure:IndexClosure={version:'cygnus.scheduler.index-closure.v1',id:input.id,predecessorId:state.indexPredecessor.id,postDigest:state.indexPredecessor.postDigest,commitment,tag};
      if(old&&JSON.stringify(old)!==JSON.stringify(closure))throw new Error('conflict: index closure changed');
      await this.#checkBootstrap(state,undefined,old?.id);
      this.ctx.storage.transactionSync(()=>{
      if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
        if(this.#admissionInFlight||this.#restoreReplayInFlight||JSON.stringify(this.#bootstrapState())!==JSON.stringify(state)||this.ctx.id.toString()!==objectId||snapshot()!==body)throw new Error('conflict: index closure changed');
        if(!old)this.ctx.storage.sql.exec('UPDATE v2_scheduler_bootstrap SET state=? WHERE id=1',JSON.stringify({...state,indexClosure:closure}));
      });
      return {id:input.id,predecessor:state.indexPredecessor,commitment,activationAuthorized:false,restoreAuthorized:false};
    }finally{this.#historyPageInFlight=false;}
  }

  /** Historical projection from the held local guard; not a release proof. */
  async observeIndexClosurePage(input:{id:string;offset:number;commitment:string|null}):Promise<{id:string;objectId:string;commitment:string;total:number;offset:number;next:number|null;data:string;activationAuthorized:false;restoreAuthorized:false}> {
    input=structuredClone(input);const env=this.env as V2Env;
    if(env.INDEX_CLOSURE_ENABLED!=='true'||!input||!RESTORE_ID.test(input.id)||!Number.isSafeInteger(input.offset)||input.offset<0||input.offset%8192!==0||(input.offset===0?input.commitment!==null:typeof input.commitment!=='string'||!DIGEST.test(input.commitment))||this.#historyPageInFlight||this.#admissionInFlight||this.#restoreReplayInFlight)throw new Error('conflict: index closure unavailable');
    const state=this.#bootstrapState(),closure=state?.indexClosure,objectId=this.ctx.id.toString();
    if(!state||!closure||Object.keys(closure).sort().join(',')!=='commitment,id,postDigest,predecessorId,tag,version'||closure.id!==input.id||closure.version!=='cygnus.scheduler.index-closure.v1'||!state.indexPredecessor||closure.predecessorId!==state.indexPredecessor.id||closure.postDigest!==state.indexPredecessor.postDigest||state.historyGuard||!/^[0-9a-f]{64}$/.test(objectId))throw new Error('conflict: index closure unavailable');
    const plain={...state};delete plain.indexClosure;const snapshot=()=>this.#indexProjection(plain,objectId,closure.predecessorId,false),body=snapshot(),bytes=new TextEncoder().encode(body),key=this.#indexObservationKeys();
    if(input.offset>=bytes.length||(input.commitment!==null&&input.commitment!==closure.commitment)||!await verifyAuthorityDigest(key,closure.commitment,['cygnus.scheduler.index-observation.commitment.v1',body])||!await verifyAuthorityDigest(key,closure.tag,['cygnus.scheduler.index-closure.v1',objectId,closure.id,closure.predecessorId,closure.postDigest,closure.commitment]))throw new Error('conflict: index closure changed');
    await this.#checkBootstrap(state,undefined,closure.id);
    if(this.#historyPageInFlight||this.#admissionInFlight||this.#restoreReplayInFlight||JSON.stringify(this.#bootstrapState())!==JSON.stringify(state)||this.ctx.id.toString()!==objectId||snapshot()!==body)throw new Error('conflict: index closure changed');
    const end=Math.min(input.offset+8192,bytes.length);
    return {id:closure.id,objectId,commitment:closure.commitment,total:bytes.length,offset:input.offset,next:end<bytes.length?end:null,data:btoa(String.fromCharCode(...bytes.subarray(input.offset,end))),activationAuthorized:false,restoreAuthorized:false};
  }

  async observeIndexGuard():Promise<{id:string;objectId:string;operation:string;action:IndexAction;preCommitment:string;tag:string;revision:number;authorityDigest:string;anchorId:string;activationAuthorized:false}> {
    if(this.#historyPageInFlight || this.#admissionInFlight) throw new Error('conflict: index observation invocation in flight');
    const state=this.#bootstrapState(),guard=state?.historyGuard;
    if(!state || state.phase!=='imported' || !guard || !RESTORE_ID.test(guard.id) || !['history-begin','history-next','lookup-begin','lookup-next'].includes(guard.operation)) throw new Error('conflict: index observation guard unavailable');
    const objectId=this.ctx.id.toString();if(!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('conflict: index observation identity invalid');
    await this.#checkBootstrap(state,guard.id);
    if(this.#historyPageInFlight || this.#admissionInFlight || this.ctx.id.toString()!==objectId) throw new Error('conflict: index observation changed');
    return {id:guard.id,objectId,operation:guard.operation,action:guard.action,preCommitment:guard.preCommitment,tag:guard.tag,revision:state.evidence.end,authorityDigest:state.authorityDigest,anchorId:state.evidence.anchorId,activationAuthorized:false};
  }

  /** Operation-bound owner observation; an independent verifier must reconstruct the index. */
  async observeIndexPage(input:{id:string;offset:number;commitment:string|null}):Promise<{id:string;objectId:string;operation:string;commitment:string;total:number;offset:number;next:number|null;data:string;activationAuthorized:false}> {
    if(input) input=structuredClone(input);
    if(!input || !RESTORE_ID.test(input.id) || !Number.isSafeInteger(input.offset) || input.offset<0 || input.offset%8192!==0 || (input.offset===0 ? input.commitment!==null : typeof input.commitment!=='string' || !DIGEST.test(input.commitment))) throw new Error('invalid index observation request');
    const env=this.env as V2Env;this.#indexObservationKeys();
    if(this.#historyPageInFlight || this.#admissionInFlight) throw new Error('conflict: index observation invocation in flight');
    const state=this.#bootstrapState(),guard=state?.historyGuard;
    if(!state || state.phase!=='imported' || !guard || guard.id!==input.id || !['history-begin','history-next','lookup-begin','lookup-next'].includes(guard.operation)) throw new Error('conflict: index observation guard unavailable');
    const objectId=this.ctx.id.toString();if(!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('conflict: index observation identity invalid');
    const snapshot=()=>this.#indexProjection(state,objectId,input.id,guard.operation==='history-begin');
    await this.#checkBootstrap(state,input.id);
    const body=snapshot(),bytes=new TextEncoder().encode(body);
    if(!bytes.length || input.offset>=bytes.length) throw new Error('conflict: index observation offset invalid');
    const commitment=await dispatchCommitment(env.INDEX_OBSERVATION_KEY,['cygnus.scheduler.index-observation.commitment.v1',body]);
    if(input.commitment!==null && input.commitment!==commitment) throw new Error('conflict: index observation changed');
    await this.#checkBootstrap(state,input.id);
    if(this.#historyPageInFlight || this.#admissionInFlight || snapshot()!==body || this.ctx.id.toString()!==objectId) throw new Error('conflict: index observation changed');
    const end=Math.min(input.offset+8192,bytes.length);
    return {id:input.id,objectId,operation:guard.operation,commitment,total:bytes.length,offset:input.offset,next:end<bytes.length?end:null,data:btoa(String.fromCharCode(...bytes.subarray(input.offset,end))),activationAuthorized:false};
  }

  // Identity only: neither an independent state proof nor release authority.
  async observeRestoreIdentity(input: { id: string }): Promise<string> {
    if (input) input = structuredClone(input);
    if (!input || !RESTORE_ID.test(input.id)) throw new Error('invalid v2 restore id');
    const control = (this.env as V2Env).RESTORE_CONTROL;
    await control.authorizeRestoreVerification(input);
    const id = this.ctx.id.toString();
    await control.authorizeRestoreVerification(input);
    return id;
  }

  async verifyFencedRestore(input: { id: string }): Promise<void> {
    return this.#runRestoreControl(async()=>{
    if (input) input = structuredClone(input);
    if (!input || !RESTORE_ID.test(input.id)) throw new Error('invalid v2 restore id');
    const control = (this.env as V2Env).RESTORE_CONTROL;
    await control.authorizeRestoreVerification({ id: input.id });
    const marker = () => this.ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'cygnus_v2_restore_markers'").toArray().length &&
      this.ctx.storage.sql.exec('SELECT id FROM cygnus_v2_restore_markers WHERE id = ?', input.id).toArray().length;
    if (marker()) throw new Error('conflict: v2 restore marker remains');
    const bookmark = await this.ctx.storage.getCurrentBookmark();
    const after = await this.ctx.storage.getCurrentBookmark();
    if (!bookmark || after !== bookmark || marker()) throw new Error('conflict: v2 restore state changed');
    await this.#verifyRestoredHistory(input);
    if(marker()) throw new Error('conflict: v2 restore marker remains');
    if(this.#localStopped())throw new Error('conflict: v2 Scheduler local stop held');
    await control.recordRestoreVerified({ id: input.id, bookmark });
    });
  }
}

/** Read-only replay observation scoped to the exact held restore capture. */
export class SchedulerV2ReplaySource extends WorkerEntrypoint<V2Env> {
  observePage(input:{id:string;offset:number;commitment:string|null;capture:ReplayCapture}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeReplayPage(input);}
}

/** Scoped restore-only replay; does not authorize issuance or gate release. */
export class SchedulerV2RestoreReplay extends WorkerEntrypoint<V2Env> {
  apply(input:{id:string;receipt:string}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').replayRestoreReceipt(input);}
}

/** Separate private requests: preparation and PITR scheduling cannot share a dispatch call graph. */
export class SchedulerV2RestorePreparation extends WorkerEntrypoint<V2Env> {prepare(input:{id:string}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').prepareFencedRestore(input);}}
export class SchedulerV2RestoreScheduling extends WorkerEntrypoint<V2Env> {schedule(input:{id:string}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').scheduleFencedRestore(input);}}

/** The caller must already hold the separately scoped issuer admission. */
export class SchedulerV2IssuerProof extends WorkerEntrypoint<V2Env> {
  assertHead(admission: SchedulerAdmission) { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').assertIssuerHead(admission); }
  assertIssuance(input: { admission: SchedulerAdmission; issuance: Issuance }) { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').assertIssuance(input); }
}
/** Read-only, history-verified adoption evidence under a held issuer admission. */
export class SchedulerV2SuccessorObservation extends WorkerEntrypoint<V2Env> {
  observe(input:Parameters<RotationSchedulerV2['observeSuccessor']>[0]) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeSuccessor(input);}
}

/** Bind only to the v2 dispatch coordinator; the legacy claim stays disabled. */
export class SchedulerV2IssuerClaim extends WorkerEntrypoint<V2Env> {
  claim(input:{jobId:string}) { if(!input) throw new Error('invalid v2 issuer job');return this.env.SCHEDULER_V2.getByName('rotation-scheduler').claimIssuerV2(input.jobId); }
}

/** One claim followed by the durable issuer dispatcher; no implicit retry. */
export class SchedulerV2Issue extends WorkerEntrypoint<V2Env> {
  async issue(input:{jobId:string;version:number}):Promise<{itemId:string;digest:string}> {
    if (input) input = structuredClone(input);
    if(this.env.V2_ISSUE_ENABLED!=='true' || this.env.V2_CLAIM_ENABLED!=='true') throw new Error('conflict: v2 issuer workflow disabled');
    if(!input || typeof input.jobId!=='string' || !ISSUER_JOB_ID.test(input.jobId) || !Number.isSafeInteger(input.version) || input.version<1) throw new Error('invalid v2 issuer request');
    const job=await this.env.SCHEDULER_V2.getByName('rotation-scheduler').claimIssuerV2(input.jobId);
    if(!job || job.jobId!==input.jobId || job.state!=='issuing' || !Number.isSafeInteger(job.issuerEpoch) || (job.issuerEpoch ?? 0)<1) throw new Error('conflict: v2 issuer claim unavailable');
    const issuance:Issuance={jobId:job.jobId,path:job.path,version:input.version,accountId:job.accountId,serviceTokenId:job.serviceTokenId,probeUrl:job.probeUrl,previousExpiresAt:job.previousExpiresAt,refreshSeconds:job.refreshSeconds};
    return this.env.V2_ISSUER_DISPATCH.issue(issuance);
  }
}

/** Narrow one-way local fence, used by Operations before v9 pause. */
export class SchedulerV2LocalFence extends WorkerEntrypoint<V2Env> {
  stop(input:{epoch:number}) { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').stopLocalWrites(input); }
}
/** Separate key and domain for the trigger-guarded control format. */
export class SchedulerV2TriggerFence extends WorkerEntrypoint<V2Env> {
  stop(input:{epoch:number}) { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').stopLocalWritesGuarded(input); }
}

/** Private recovery binding; it cannot resume the gate or authorize issuance. */
export class SchedulerV2Recovery extends WorkerEntrypoint<V2Env> {
  #scheduler() { return this.env.SCHEDULER_V2.getByName('rotation-scheduler'); }
  reconcileAdmission(restore?: { restoreId: string; restoreEpoch: number }) { return this.#scheduler().reconcileAdmission(restore); }
  historyRecoveryStatus() { return this.#scheduler().historyRecoveryStatus(); }
  reconcileHistoryDispatch() { return this.#scheduler().reconcileHistoryDispatch(); }
  currentBookmark() { return this.#scheduler().currentBookmark(); }
  bookmarkForTime(input: { timestamp: number }) { return this.#scheduler().bookmarkForTime(input.timestamp); }
  applyRestore(input: { id: string }) { return this.#scheduler().applyFencedRestore(input); }
  observeRestoreIdentity(input: { id: string }) { return this.#scheduler().observeRestoreIdentity(input); }
  verifyRestore(input: { id: string }) { return this.#scheduler().verifyFencedRestore(input); }
}

/** Read-only observation entrypoint for a separately scoped verifier. */
export class SchedulerV2RestoreSource extends WorkerEntrypoint<V2Env> {
  observePage(input:{id:string;offset:number;commitment:string|null}) { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeRestorePage(input); }
}

/** Preparation only: no index mutation or guard release. */
/** Private apply endpoint; never bound to consumers or the public gateway. */
export class SchedulerV2IndexApply extends WorkerEntrypoint<V2Env>{apply(input:{id:string;lease:{id:string;epoch:number;capability:string};bundle:SignedMigrationBundle}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').applyPreparedIndex(input);}complete(input:{id:string;lease:{id:string;epoch:number;capability:string};bundle:SignedMigrationBundle}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').completePreparedIndex(input);}}
/** Dedicated, default-disabled local closure observation. Never releases a lease. */
export class SchedulerV2IndexClosure extends WorkerEntrypoint<V2Env>{prepare(input:{id:string}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').prepareIndexClosure(input);}page(input:{id:string;offset:number;commitment:string|null}){return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeIndexClosurePage(input);}}
export class SchedulerV2IndexGuardPrepare extends WorkerEntrypoint<V2Env> {
 prepare(input:{operation:string;id?:string;jobId?:string;expectedRevision?:number}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').prepareIndexGuard(input);}
}

/** Read-only, separately bound guarded index observation. */
export class SchedulerV2IndexObservation extends WorkerEntrypoint<V2Env> {
  guard() {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeIndexGuard();}
  page(input:{id:string;offset:number;commitment:string|null}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').observeIndexPage(input);}
}

/** Private provisional import; historical lookup never opens the Scheduler. */
export class SchedulerV2RetiredImport extends WorkerEntrypoint<V2Env> {
  #target(){return this.env.SCHEDULER_V2.getByName('rotation-scheduler');}
  begin(input:{exportId:string;lease:Lease}){return this.#target().retiredBegin(input);}
  next(input:{lease:Lease}){return this.#target().retiredNext(input);}
  commit(input:{lease:Lease}){return this.#target().retiredCommit(input);}
  status(input:{lease:Lease}){return this.#target().retiredStatus(input);}
  historicalJob(input:{lease:Lease;jobId:string}){return this.#target().retiredHistoricalJob(input);}
}

/** Read-only diagnosis of interrupted retired imports, never a retry grant. */
export class SchedulerV2RetiredInspection extends WorkerEntrypoint<V2Env> {
  inspect(input:{lease:Lease}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredInspection(input);}
}

/** Private projection for the independent retired-history verifier. */
export class SchedulerV2RetiredProjection extends WorkerEntrypoint<V2Env> {
  observe(input:{lease:Lease}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredProjection(input);}
}

/** Checkpoint publication and read-only control evidence are separate bindings. */
export class SchedulerV2RetiredSeal extends WorkerEntrypoint<V2Env> {
  seal(input:{lease:Lease;proof:string}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredSeal(input);}
}
export class SchedulerV2RetiredSealObservation extends WorkerEntrypoint<V2Env> {
  observe(input:{exportId:string}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredSealObservation(input);}
}
/** Multi-source checkpoint bindings use a distinct signed format. */
export class SchedulerV2RetiredMultiProjection extends WorkerEntrypoint<V2Env> {
  observe(input:{lease:Lease}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredMultiProjection(input);}
}
export class SchedulerV2RetiredMultiSeal extends WorkerEntrypoint<V2Env> {
  seal(input:{lease:Lease;proof:string}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredMultiSeal(input);}
}
export class SchedulerV2RetiredMultiSealObservation extends WorkerEntrypoint<V2Env> {
  observe(input:{exportId:string}) {return this.env.SCHEDULER_V2.getByName('rotation-scheduler').retiredMultiSealObservation(input);}
}

/** Private migration binding; completed import never authorizes activation. */
export class SchedulerV2Bootstrap extends WorkerEntrypoint<V2Env> {
  #scheduler() { return this.env.SCHEDULER_V2.getByName('rotation-scheduler'); }
  begin(input: { anchor: string; receipt: string }) { return this.#scheduler().bootstrapBegin(input); }
  verifyNext() { return this.#scheduler().bootstrapVerifyNext(); }
  importBatch() { return this.#scheduler().bootstrapImportBatch(); }
  status() { return this.#scheduler().bootstrapStatus(); }
  historyBegin() { return this.#scheduler().bootstrapHistoryBegin(); }
  historyNext() { return this.#scheduler().bootstrapHistoryNext(); }
  historyStatus() { return this.#scheduler().bootstrapHistoryStatus(); }
  historicalJob(input: { jobId: string }) { return this.#scheduler().bootstrapHistoricalJob(input); }
  historicalLookupBegin(input:{id:string;jobId:string}) { return this.#scheduler().bootstrapHistoricalLookupBegin(input); }
  historicalLookupNext(input:{id:string;jobId:string;expectedRevision:number}) { return this.#scheduler().bootstrapHistoricalLookupNext(input); }
  historicalLookupStatus(input:{id:string;jobId:string}) { return this.#scheduler().bootstrapHistoricalLookupStatus(input); }
}

export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };

/** Read-only, separately bound replacement observer. */
export class SchedulerV2ReplacementEvidence extends WorkerEntrypoint<V2Env> {
  observe(input: {jobId:string}) { if(input) input=structuredClone(input); if (!input || !this.env.REPLACEMENT_EVIDENCE_JOB_ID || input.jobId!==this.env.REPLACEMENT_EVIDENCE_JOB_ID) throw new Error('forbidden: replacement job differs'); return this.env.SCHEDULER_V2.getByName('rotation-scheduler').replacementEvidence(input); }
}

/** Read-only bookmark observation; no restore RPCs. */
export class SchedulerV2Bookmark extends WorkerEntrypoint<V2Env> {
  currentBookmark() { return this.env.SCHEDULER_V2.getByName('rotation-scheduler').currentBookmark(); }
}


type Lease={id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string};
type Admission={id:string;kind:string;epoch:number};
type Start={cursor:string;end:number;sourceNamespace:string;retirementId:string;bookmark:string;epoch:number;quarantineCommitment:string;manifestTag:string;unresolvedAdmissions:Admission[];provisional:true;quiescenceVerified:false;currentSourceVerified:false;topologyVerified:false;archiveInventoryComplete:false;restoreAuthorized:false;activationAuthorized:false};
type Source={readStart(input:{exportId:string}):Promise<Start>;readNext(input:{exportId:string;cursor:string}):Promise<{cursor:string;record:{revision:number;snapshot:string;archive:string};provisional:true;quiescenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;activationAuthorized:false}>};
type Gate={assertImported(input:{lease:Lease;retirementId:string;sourceNamespace:string;targetNamespace:string;commitment:string;unresolvedAdmissions:Admission[]}):Promise<{matched:true;quiescenceVerified:false;activationAuthorized:false}>};
type MultiGate={assertCombinedImported(input:Parameters<Gate['assertImported']>[0]):Promise<{matched:true;seedDigest:string;legacyImported:true;sourceV2Imported:true;sourceCurrentVerified:false;indexEnforced:false;issuerInventoryVerified:false;quiescenceVerified:false;restoreAuthorized:false;activationAuthorized:false}>};
type Row={id:string;path:string;state:string;job:string;identity:string};
type State={version:'cygnus.retired-scheduler-import.v1'|'cygnus.retired-scheduler-import.multi.v1';multiSeedDigest?:string;objectId:string;exportId:string;binding:Start;lease:Omit<Lease,'capability'>;seq:number;cursor:string;revision:number;head:string|null;snapshot:string|null};
type Pending={before:State;after:State;rows:Row[];claim:string};
const enc=new TextEncoder(), uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/, tag=/^hmac-sha256:v2:[0-9a-f]{64}$/;
function fail():never{throw Error('conflict: retired Scheduler import unavailable');}
function equal(a:unknown,b:unknown){return JSON.stringify(a)===JSON.stringify(b);}
function bytes(s:string){return enc.encode(s).length;}

/** Provisional history only; no method activates a Scheduler or releases a lease. */
export class RetiredSchedulerImport {
 constructor(private storage:DurableObjectStorage,private journal:R2Bucket,private source:Source,private gate:Gate,private key:string,private objectId:string,private enabled:string,private sourceNamespace:string,private controlTarget:string,private checkpoint?:{enabled:string;publicKey:string;prepared:{assert(input:{lease:Lease;proof:string}):Promise<{prepared:true;seq:number;head:string;proof:string;activationAuthorized:false;restoreAuthorized:false}>}},private multiGate?:MultiGate){}
 private async mac(x:unknown):Promise<string>{
  if(this.enabled!=='true'||!this.journal||!this.source||!this.gate||!/^[0-9a-f]{64}$/.test(this.objectId)||typeof this.key!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(this.key))fail();
  let raw:string;try{raw=atob(this.key);}catch{return fail();}if(raw.length!==32||btoa(raw)!==this.key)fail();
  const k=await crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(x)))),b=>b.toString(16).padStart(2,'0')).join('');
 }
 private path(seq:number){return `retired-scheduler-import/${this.objectId}/${String(seq).padStart(8,'0')}.json`;}
 private async read(seq:number):Promise<string|null>{const o=await this.journal.get(this.path(seq));if(!o)return null;if(!Number.isSafeInteger(o.size)||o.size<1||o.size>8192)fail();const t=await o.text();if(bytes(t)!==o.size)fail();return t;}
 private async write(seq:number,body:string){try{await this.journal.put(this.path(seq),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Readback resolves an ambiguous write. */}if(await this.read(seq)!==body)fail();}
 private freshBase(imported:boolean,snapshot:string|null=null,sealed=false):void {
  const sql=this.storage.sql;
  const allowed=['schedules','pending_schedules','jobs','adoption','audit_outbox','audit_identities','history_revision','history_outbox','v2_scheduler_control','v2_scheduler_dirty','v2_scheduler_outbox','v2_scheduler_bootstrap','v2_scheduler_admission','v2_scheduler_dispatch','one_active_job',...Object.keys(triggerDefinitions()),...(imported?['v2_retired_import','v2_retired_jobs']:[]),...(sealed?['v2_retired_seal']:[])].sort();
  const objects=sql.exec<{name:string;type:string;sql:string}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND name NOT IN ('__cf_kv','__miniflare_do_name') ORDER BY name").toArray(),actual=objects.map(x=>x.name).sort();if(!equal(actual,allowed))fail();
  const ddl:Record<string,string>={
   schedules:'CREATE TABLE schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL, next_due INTEGER NOT NULL)',
   pending_schedules:'CREATE TABLE pending_schedules (path TEXT PRIMARY KEY, config TEXT NOT NULL)',
   jobs:'CREATE TABLE jobs (id TEXT PRIMARY KEY, path TEXT NOT NULL, state TEXT NOT NULL, job TEXT NOT NULL)',
   audit_outbox:'CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)',
   audit_identities:'CREATE TABLE audit_identities (id TEXT PRIMARY KEY, event TEXT NOT NULL)',
   adoption:'CREATE TABLE adoption (path TEXT PRIMARY KEY, version INTEGER NOT NULL, job_id TEXT NOT NULL, deadline INTEGER NOT NULL, consumers TEXT NOT NULL, acknowledgements TEXT NOT NULL)',
   history_revision:'CREATE TABLE history_revision (id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, rebased INTEGER NOT NULL DEFAULT 0, base_revision INTEGER NOT NULL DEFAULT 0)',
   history_outbox:'CREATE TABLE history_outbox (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)',
   v2_scheduler_control:'CREATE TABLE v2_scheduler_control (id INTEGER PRIMARY KEY CHECK (id = 1), ready INTEGER NOT NULL, acknowledged_revision INTEGER NOT NULL, acknowledged_digest TEXT'+(imported?', provisional_format INTEGER NOT NULL DEFAULT 1 CHECK (provisional_format=1)':'')+')',
   v2_scheduler_dirty:'CREATE TABLE v2_scheduler_dirty (seq INTEGER PRIMARY KEY AUTOINCREMENT, table_name TEXT NOT NULL, op TEXT NOT NULL, item_key TEXT NOT NULL, row_json TEXT)',
   v2_scheduler_outbox:'CREATE TABLE v2_scheduler_outbox (revision INTEGER PRIMARY KEY, delta TEXT NOT NULL)',
   v2_scheduler_bootstrap:'CREATE TABLE v2_scheduler_bootstrap (id INTEGER PRIMARY KEY CHECK (id = 1), state TEXT NOT NULL)',
   v2_scheduler_admission:'CREATE TABLE v2_scheduler_admission (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), id TEXT NOT NULL, kind TEXT NOT NULL, capability TEXT NOT NULL, epoch INTEGER, phase TEXT NOT NULL)',
   v2_scheduler_dispatch:'CREATE TABLE v2_scheduler_dispatch (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), admission_id TEXT NOT NULL, epoch INTEGER NOT NULL, revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, delta TEXT NOT NULL, commitment TEXT NOT NULL)',
   one_active_job:"CREATE UNIQUE INDEX one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')",
   ...(imported?{v2_retired_import:'CREATE TABLE v2_retired_import (id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL,pending TEXT)',v2_retired_jobs:'CREATE TABLE v2_retired_jobs (id TEXT PRIMARY KEY,path TEXT NOT NULL,state TEXT NOT NULL,job TEXT NOT NULL,identity TEXT NOT NULL)'}:{}),
   ...(sealed?{v2_retired_seal:'CREATE TABLE v2_retired_seal (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)'}:{}),...triggerDefinitions()};
  for(const object of objects){const expectedType=object.name==='one_active_job'?'index':object.name.startsWith('v2_')&&object.name.endsWith('_insert')||object.name.startsWith('v2_')&&object.name.endsWith('_update')||object.name.startsWith('v2_')&&object.name.endsWith('_delete')?'trigger':'table';if(object.type!==expectedType||object.sql!==ddl[object.name])fail();}
  const control=sql.exec<{id:number;ready:number;acknowledged_revision:number;acknowledged_digest:string|null}>("SELECT id,ready,acknowledged_revision,acknowledged_digest FROM v2_scheduler_control").toArray();
  const revision=sql.exec<{id:number;revision:number;rebased:number;base_revision:number}>("SELECT id,revision,rebased,base_revision FROM history_revision").toArray();
  if(control.length!==1||control[0].id!==1||control[0].ready!==0||control[0].acknowledged_revision!==0||control[0].acknowledged_digest!==null||revision.length!==1||revision[0].id!==1||revision[0].revision!==0||revision[0].rebased!==0||revision[0].base_revision!==0)fail();
  for(const table of ['history_outbox','audit_outbox','audit_identities','v2_scheduler_dirty','v2_scheduler_outbox','v2_scheduler_admission','v2_scheduler_dispatch'])if(sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length)fail();
  // SQLite can create a zero sequence when a disabled trigger is evaluated.
  // Any advanced or additional application/platform sequence is not fresh.
  const sequence=sql.exec<{name:string;seq:number}>('SELECT name,seq FROM sqlite_sequence LIMIT 2').toArray();
  if(sequence.length>1||(sequence.length===1&&(sequence[0].name!=='v2_scheduler_dirty'||sequence[0].seq!==0)))fail();
  if(snapshot===null){for(const table of ['jobs','schedules','pending_schedules','adoption'])if(sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length)fail();}
  else {
   if(!imported||typeof snapshot!=='string')fail();bootstrapRows(snapshot);
   const actualSnapshot=JSON.stringify({schedules:sql.exec('SELECT path,config,next_due FROM schedules ORDER BY path').toArray(),pendingSchedules:sql.exec('SELECT path,config FROM pending_schedules ORDER BY path').toArray(),jobs:sql.exec('SELECT id,path,state,job FROM jobs ORDER BY id').toArray(),adoption:sql.exec('SELECT path,version,job_id,deadline,consumers,acknowledgements FROM adoption ORDER BY path').toArray()});
   if(actualSnapshot!==snapshot)fail();
  }
  const boot=sql.exec<{state:string}>("SELECT state FROM v2_scheduler_bootstrap").toArray();
  if(imported ? boot.length!==1||boot[0].state!==JSON.stringify({version:this.multiGate?'cygnus.retired-scheduler-import.multi.v1':'cygnus.retired-scheduler-import.v1',activationAuthorized:false}) : boot.length!==0)fail();
 }
 private async freshStorage():Promise<void>{if((await this.storage.list({limit:1})).size||await this.storage.getAlarm()!==null)fail();}
 private rows():Row[]{const rows=this.storage.sql.exec<Row>('SELECT id,path,state,job,identity FROM v2_retired_jobs ORDER BY id COLLATE BINARY LIMIT 10001').toArray();if(rows.length>10000||bytes(JSON.stringify(rows))>512*1024)fail();return rows;}
 private state():{state:State;pending:Pending|null}|null{const r=this.storage.sql.exec<{state:string;pending:string|null}>('SELECT state,pending FROM v2_retired_import WHERE id=1').toArray()[0];if(!r)return null;try{const state=JSON.parse(r.state) as State,pending=r.pending===null?null:JSON.parse(r.pending) as Pending;if(JSON.stringify(state)!==r.state || (pending && JSON.stringify(pending)!==r.pending))fail();return {state,pending};}catch{return fail();}}
 private async projection(state:State,rows:Row[]){return this.mac(['cygnus.retired-scheduler-import.projection.v1',state,rows]);}
 private async multiProof(start:Start,lease:Lease):Promise<string>{
  if(!this.multiGate)fail();const r=structuredClone(await this.multiGate.assertCombinedImported(structuredClone({lease,retirementId:start.retirementId,sourceNamespace:start.sourceNamespace,targetNamespace:this.controlTarget,commitment:start.quarantineCommitment,unresolvedAdmissions:start.unresolvedAdmissions})));
  if(!r||Object.keys(r).sort().join(',')!=='activationAuthorized,indexEnforced,issuerInventoryVerified,legacyImported,matched,quiescenceVerified,restoreAuthorized,seedDigest,sourceCurrentVerified,sourceV2Imported'||r.matched!==true||!tag.test(r.seedDigest)||r.legacyImported!==true||r.sourceV2Imported!==true||r.sourceCurrentVerified!==false||r.indexEnforced!==false||r.issuerInventoryVerified!==false||r.quiescenceVerified!==false||r.restoreAuthorized!==false||r.activationAuthorized!==false)fail();return r.seedDigest;
 }
 private async evidence(s:State,lease:Lease){
  if(!/^sha256:[0-9a-f]{64}$/.test(this.sourceNamespace)||!/^sha256:[0-9a-f]{64}$/.test(this.controlTarget)||s?.binding?.sourceNamespace!==this.sourceNamespace||!s||(this.multiGate?s.version!=='cygnus.retired-scheduler-import.multi.v1'||!tag.test(s.multiSeedDigest||''):s.version!=='cygnus.retired-scheduler-import.v1'||s.multiSeedDigest!==undefined)||s.objectId!==this.objectId||!uuid.test(s.exportId)||!lease||!equal(s.lease,{id:lease.id,epoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest})||!Number.isSafeInteger(s.seq)||s.seq<0||!Number.isSafeInteger(s.revision)||s.revision<0||s.revision>s.binding.end||(s.seq===0?s.head!==null:!tag.test(s.head||'')))fail();
  const start=structuredClone(await this.source.readStart({exportId:s.exportId}));if(!equal(start,s.binding)||start.provisional!==true||start.quiescenceVerified!==false||start.currentSourceVerified!==false||start.topologyVerified!==false||start.archiveInventoryComplete!==false||start.restoreAuthorized!==false||start.activationAuthorized!==false)fail();
  if(this.multiGate){if(await this.multiProof(start,lease)!==s.multiSeedDigest)fail();}else{const result=await this.gate.assertImported({lease,retirementId:start.retirementId,sourceNamespace:start.sourceNamespace,targetNamespace:this.controlTarget,commitment:start.quarantineCommitment,unresolvedAdmissions:start.unresolvedAdmissions});if(!result||result.matched!==true||result.quiescenceVerified!==false||result.activationAuthorized!==false)fail();}
 }
 private async current(lease:Lease,allowPending=false,allowNext=false){
  const x=this.state();if(!x||(!allowPending&&x.pending))fail();this.freshBase(true,x.state.snapshot);await this.freshStorage();await this.evidence(x.state,lease);
  const rows=this.rows(),p=await this.projection(x.state,rows);
  if(x.state.seq===0){
   const root=['cygnus.retired-scheduler-import.genesis.v1',this.objectId,p];
   if(x.state.head!==null||await this.read(0)!==JSON.stringify([...root,await this.mac(root)])||(!allowNext&&!x.pending&&await this.read(1)))fail();
  }
  else{const body=await this.read(x.state.seq);if(!body)fail();let a:unknown;try{a=JSON.parse(body);}catch{return fail();}if(!Array.isArray(a)||a.length!==8||a[0]!=='cygnus.retired-scheduler-import.event.v1'||a[1]!==this.objectId||a[2]!==x.state.seq||a[5]!==p||a[6]!==x.state.head||a[7]!==await this.mac(a.slice(0,7)))fail();if(!allowNext && await this.read(x.state.seq+1) && !x.pending)fail();}
  this.freshBase(true,x.state.snapshot);await this.freshStorage();if(!equal(this.state(),x)||!equal(this.rows(),rows))fail();return {x,rows,p};
 }
 async begin(input:{exportId:string;lease:Lease}){
  input=structuredClone(input);if(!input||!uuid.test(input.exportId))fail();
  const start=structuredClone(await this.source.readStart({exportId:input.exportId}));
  if(!start||!Number.isSafeInteger(start.end)||start.end<0||start.end>4096||typeof start.cursor!=='string'||!/^sha256:[0-9a-f]{64}$/.test(start.sourceNamespace)||!tag.test(start.quarantineCommitment)||!tag.test(start.manifestTag))fail();
  const multiSeedDigest=this.multiGate?await this.multiProof(start,input.lease):undefined;
  const state:State={version:this.multiGate?'cygnus.retired-scheduler-import.multi.v1':'cygnus.retired-scheduler-import.v1',...(multiSeedDigest?{multiSeedDigest}:{}),objectId:this.objectId,exportId:input.exportId,binding:start,lease:{id:input.lease.id,epoch:input.lease.epoch,contextDigest:input.lease.contextDigest,evidenceDigest:input.lease.evidenceDigest},seq:0,cursor:start.cursor,revision:0,head:null,snapshot:null};
  await this.evidence(state,input.lease);
  if(this.storage.sql.exec("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='v2_retired_import'").toArray().length){const previous=this.state();if(!previous||previous.pending||!equal(previous.state,state))fail();return this.status({lease:input.lease});}
  this.freshBase(false);await this.freshStorage();
  const genesis=['cygnus.retired-scheduler-import.genesis.v1',this.objectId,await this.projection(state,[])];
  await this.write(0,JSON.stringify([...genesis,await this.mac(genesis)]));
  await this.evidence(state,input.lease);if(await this.read(1))fail();
  this.freshBase(false);await this.freshStorage();
  this.storage.transactionSync(()=>{this.freshBase(false);const sql=this.storage.sql;
   if(sql.exec('SELECT 1 FROM v2_scheduler_bootstrap LIMIT 1').toArray().length||sql.exec('SELECT 1 FROM v2_scheduler_dirty LIMIT 1').toArray().length||sql.exec('SELECT 1 FROM v2_scheduler_outbox LIMIT 1').toArray().length||['jobs','schedules','pending_schedules','adoption','history_outbox','audit_outbox','audit_identities'].some(t=>sql.exec(`SELECT 1 FROM ${t} LIMIT 1`).toArray().length))fail();
   const control=sql.exec<{ready:number;acknowledged_revision:number}>('SELECT ready,acknowledged_revision FROM v2_scheduler_control WHERE id=1').toArray()[0];if(!control||control.ready!==0||control.acknowledged_revision!==0)fail();
   sql.exec('ALTER TABLE v2_scheduler_control ADD COLUMN provisional_format INTEGER NOT NULL DEFAULT 1 CHECK (provisional_format=1)');
   sql.exec('CREATE TABLE v2_retired_import (id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL,pending TEXT)');sql.exec('CREATE TABLE v2_retired_jobs (id TEXT PRIMARY KEY,path TEXT NOT NULL,state TEXT NOT NULL,job TEXT NOT NULL,identity TEXT NOT NULL)');
   sql.exec('INSERT INTO v2_retired_import VALUES (1,?,NULL)',JSON.stringify(state));sql.exec('INSERT INTO v2_scheduler_bootstrap VALUES (1,?)',JSON.stringify({version:state.version,activationAuthorized:false}));
  });
  return {phase:start.end?'importing':'no_history',revision:0,capturedSnapshotImported:false,activationAuthorized:false,restoreAuthorized:false,quiescenceVerified:false};
 }
 async next(input:{lease:Lease}){
  input=structuredClone(input);const {x,rows,p}=await this.current(input.lease,true);let pending=x.pending;
  if(!pending){if(x.state.revision>=x.state.binding.end||await this.read(x.state.seq+1))fail();
   const next=structuredClone(await this.source.readNext({exportId:x.state.exportId,cursor:x.state.cursor}));
   if(!next||next.provisional!==true||next.quiescenceVerified!==false||next.currentSourceVerified!==false||next.restoreAuthorized!==false||next.activationAuthorized!==false||next.record.revision!==x.state.revision+1||next.record.archive!==JSON.stringify({revision:next.record.revision,snapshot:next.record.snapshot}))fail();
   const snap=parseSnapshot(next.record.snapshot);validateImportedFields(snap);const merged=new Map(rows.map(r=>[r.id,r]));
   for(const job of snap.jobs){const details=JSON.parse(job.job) as {accountId:string;serviceTokenId:string};const identity=await this.mac(['cygnus.retired-scheduler-import.job.v1',job.id,job.path,details.accountId.toLowerCase(),details.serviceTokenId.toLowerCase()]);const old=merged.get(job.id);if(old&&old.identity!==identity)fail();merged.set(job.id,{...job,identity});}
   const newRows=[...merged.values()].sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);if(newRows.length>10000||bytes(JSON.stringify(newRows))>512*1024)fail();
   if(next.record.revision===x.state.binding.end)bootstrapRows(next.record.snapshot);
   const h=await this.mac(['cygnus.retired-scheduler-import.head.v1',x.state.head,x.state.seq+1,x.state.exportId,next.cursor]);const after={...x.state,seq:x.state.seq+1,revision:next.record.revision,cursor:next.cursor,head:h,snapshot:next.record.revision===x.state.binding.end?next.record.snapshot:null};
   const post=await this.projection(after,newRows),fields=['cygnus.retired-scheduler-import.event.v1',this.objectId,after.seq,x.state.head,p,post,h],claim=JSON.stringify([...fields,await this.mac(fields)]);
   pending={before:x.state,after,rows:newRows,claim};if(bytes(JSON.stringify(pending))>1024*1024)fail();
   await this.evidence(x.state,input.lease);
   this.storage.transactionSync(()=>{this.freshBase(true,x.state.snapshot);if(!equal(this.state(),x)||!equal(this.rows(),rows))fail();this.storage.sql.exec('UPDATE v2_retired_import SET pending=? WHERE id=1',JSON.stringify(pending));});
  }
  if(!equal(pending.before,x.state)||pending.after.seq!==x.state.seq+1||pending.after.revision!==x.state.revision+1||!equal({...pending.after,seq:x.state.seq,revision:x.state.revision,cursor:x.state.cursor,head:x.state.head,snapshot:x.state.snapshot},x.state))fail();
  const expectedHead=await this.mac(['cygnus.retired-scheduler-import.head.v1',x.state.head,pending.after.seq,x.state.exportId,pending.after.cursor]);
  const fields=['cygnus.retired-scheduler-import.event.v1',this.objectId,pending.after.seq,x.state.head,p,await this.projection(pending.after,pending.rows),expectedHead];
  if(pending.after.head!==expectedHead||pending.claim!==JSON.stringify([...fields,await this.mac(fields)]))fail();
  // Persist a unique authenticated claim before returning to the caller.
  if(await this.read(pending.after.seq+1))fail();await this.write(pending.after.seq,pending.claim);
  return {phase:'prepared',revision:pending.after.revision,activationAuthorized:false,restoreAuthorized:false,quiescenceVerified:false};
 }
 async commit(input:{lease:Lease}){
  input=structuredClone(input);const {x,rows,p}=await this.current(input.lease,true),pending=x.pending;
  if(!pending||!equal(pending.before,x.state)||pending.after.seq!==x.state.seq+1||pending.after.revision!==x.state.revision+1||!equal({...pending.after,seq:x.state.seq,revision:x.state.revision,cursor:x.state.cursor,head:x.state.head,snapshot:x.state.snapshot},x.state))fail();
  const expectedHead=await this.mac(['cygnus.retired-scheduler-import.head.v1',x.state.head,pending.after.seq,x.state.exportId,pending.after.cursor]);
  const fields=['cygnus.retired-scheduler-import.event.v1',this.objectId,pending.after.seq,x.state.head,p,await this.projection(pending.after,pending.rows),expectedHead];
  if(pending.after.head!==expectedHead||pending.claim!==JSON.stringify([...fields,await this.mac(fields)])||await this.read(pending.after.seq)!==pending.claim||await this.read(pending.after.seq+1))fail();
  await this.evidence(x.state,input.lease);await this.freshStorage();
  const current=this.state();if(!current||!equal(current.pending,pending)||!equal(current.state,x.state)||!equal(this.rows(),rows))fail();
  this.storage.transactionSync(()=>{this.freshBase(true,x.state.snapshot);if(!equal(this.state(),current)||!equal(this.rows(),rows))fail();const sql=this.storage.sql;sql.exec('DELETE FROM v2_retired_jobs');for(const r of pending.rows)sql.exec('INSERT INTO v2_retired_jobs VALUES (?,?,?,?,?)',r.id,r.path,r.state,r.job,r.identity);
   if(pending.after.snapshot!==null){if(x.state.snapshot!==null)fail();for(const row of bootstrapRows(pending.after.snapshot)){const table=tables.find(t=>t.name===row.table);if(!table||table.columns.length!==row.values.length)fail();sql.exec(`INSERT INTO ${table.name} (${table.columns.join(',')}) VALUES (${table.columns.map(()=>'?').join(',')})`,...row.values);}this.freshBase(true,pending.after.snapshot);}
   sql.exec('UPDATE v2_retired_import SET state=?,pending=NULL WHERE id=1',JSON.stringify(pending.after));});
  return {phase:pending.after.revision===pending.after.binding.end?'complete':'importing',revision:pending.after.revision,capturedSnapshotImported:pending.after.snapshot!==null,activationAuthorized:false,restoreAuthorized:false,quiescenceVerified:false};
 }
 private async checkpointProof(proof:string,state:State,projection:string,multi=false):Promise<unknown[]> {
  if(!this.checkpoint||this.checkpoint.enabled!=='true'||typeof proof!=='string'||bytes(proof)>16384)fail();let a:unknown;try{a=JSON.parse(proof);}catch{return fail();}
  if(!Array.isArray(a)||a.length!==9||JSON.stringify(a)!==proof||a[0]!==(multi?'cygnus.retired-scheduler.checkpoint.multi.v1':'cygnus.retired-scheduler.checkpoint.v1')||a[1]!==this.objectId||a[2]!==state.exportId||!a[3]||typeof a[3]!=='object'||Array.isArray(a[3])||a[4]!==projection||a[5]!==state.head||a[6]!==state.cursor||a[7]!==state.revision||typeof a[8]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(a[8]))fail();
  const c=a[3] as Record<string,unknown>,b=state.binding,l=state.lease;
  if(c.schedulerObjectId!==this.objectId||c.targetNamespace!==this.controlTarget||c.sourceNamespace!==this.sourceNamespace||c.exportId!==state.exportId||c.exportEnd!==state.revision||c.retirementId!==b.retirementId||c.sourceBookmark!==b.bookmark||c.sourceEpoch!==b.epoch||c.quarantineCommitment!==b.quarantineCommitment||c.manifestTag!==b.manifestTag||c.leaseId!==l.id||c.leaseEpoch!==l.epoch||c.contextDigest!==l.contextDigest||c.evidenceDigest!==l.evidenceDigest||!Number.isSafeInteger(c.seq)||(c.seq as number)<0||typeof c.head!=='string'||!tag.test(c.head)||c.quiescenceVerified!==false||c.activationAuthorized!==false)fail();
  if(multi && (state.version!=='cygnus.retired-scheduler-import.multi.v1'||c.multiSeedDigest!==state.multiSeedDigest||!c.multiSeedIdentity||typeof c.multiSeedIdentity!=='object'||Array.isArray(c.multiSeedIdentity)||c.sourceCurrentVerified!==false||c.indexEnforced!==false||c.issuerInventoryVerified!==false||c.restoreAuthorized!==false))fail();
  try{const raw=atob(this.checkpoint.publicKey);if(btoa(raw)!==this.checkpoint.publicKey||raw.length!==91)fail();const key=await crypto.subtle.importKey('spki',Uint8Array.from(raw,x=>x.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const signature=Uint8Array.from((a[8] as string).slice(18).match(/../g)!,x=>parseInt(x,16));if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,enc.encode(JSON.stringify(a.slice(0,8)))))fail();}catch{return fail();}return a;
 }
 async seal(input:{lease:Lease;proof:string},multi=false){
  input=structuredClone(input);if(Boolean(this.multiGate)!==multi||!this.checkpoint||this.checkpoint.enabled!=='true'||!input||typeof input.proof!=='string')fail();
  const prior=this.storage.sql.exec("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='v2_retired_seal'").toArray();
  if(prior.length){const observed=await this.observeSeal({exportId:this.state()?.state.exportId||''},multi);if(observed.proof!==input.proof)fail();const marker=this.storage.sql.exec<{body:string}>('SELECT body FROM v2_retired_seal WHERE id=1').toArray()[0];const fields=JSON.parse(marker.body) as unknown[];const prepared=await this.checkpoint.prepared.assert(input);if(!prepared||prepared.prepared!==true||prepared.proof!==input.proof||prepared.seq!==fields[6]||prepared.head!==fields[7]||prepared.activationAuthorized!==false||prepared.restoreAuthorized!==false)fail();return {sealed:true,activationAuthorized:false,restoreAuthorized:false};}
  const before=await this.checkpoint.prepared.assert(input);if(!before||before.prepared!==true||before.proof!==input.proof||before.activationAuthorized!==false||before.restoreAuthorized!==false||!Number.isSafeInteger(before.seq)||!tag.test(before.head))fail();
  const {x,rows,p}=await this.current(input.lease,false,true);if(x.state.binding.end<1||x.state.revision!==x.state.binding.end||x.state.snapshot===null||x.pending)fail();const proof=await this.checkpointProof(input.proof,x.state,p,multi),context=proof[3] as {seq:number};if(before.seq!==context.seq+1)fail();
  const fields=[multi?'cygnus.retired-scheduler-import.seal.multi.v1':'cygnus.retired-scheduler-import.seal.v1',this.objectId,x.state.seq,x.state.head,p,input.proof,before.seq,before.head],body=JSON.stringify([...fields,await this.mac(fields)]);if(bytes(body)>8192||await this.read(x.state.seq+2))fail();await this.write(x.state.seq+1,body);
  const after=await this.checkpoint.prepared.assert(input);if(!equal(after,before)||await this.read(x.state.seq+1)!==body||await this.read(x.state.seq+2))fail();await this.freshStorage();
  this.storage.transactionSync(()=>{this.freshBase(true,x.state.snapshot);if(!equal(this.state(),x)||!equal(this.rows(),rows))fail();this.storage.sql.exec('CREATE TABLE v2_retired_seal (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)');this.storage.sql.exec('INSERT INTO v2_retired_seal VALUES (1,?)',body);});
  return {sealed:true,activationAuthorized:false,restoreAuthorized:false};
 }
 async observeSeal(input:{exportId:string},multi=false){
  input=structuredClone(input);if(Boolean(this.multiGate)!==multi||!input||!uuid.test(input.exportId))fail();const x=this.state();if(!x||x.state.version!==(multi?'cygnus.retired-scheduler-import.multi.v1':'cygnus.retired-scheduler-import.v1')||x.pending||x.state.exportId!==input.exportId||x.state.binding.end<1||x.state.revision!==x.state.binding.end||x.state.snapshot===null)fail();
  this.freshBase(true,x.state.snapshot,true);await this.freshStorage();const ddl=this.storage.sql.exec<{sql:string}>("SELECT sql FROM sqlite_schema WHERE type='table' AND name='v2_retired_seal'").toArray();if(ddl.length!==1||ddl[0].sql!=='CREATE TABLE v2_retired_seal (id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)')fail();
  const seal=this.storage.sql.exec<{body:string}>('SELECT body FROM v2_retired_seal WHERE id=1').toArray();if(seal.length!==1)fail();let a:unknown;try{a=JSON.parse(seal[0].body);}catch{return fail();}const rows=this.rows(),p=await this.projection(x.state,rows);
  if(!Array.isArray(a)||a.length!==9||JSON.stringify(a)!==seal[0].body||a[0]!==(multi?'cygnus.retired-scheduler-import.seal.multi.v1':'cygnus.retired-scheduler-import.seal.v1')||a[1]!==this.objectId||a[2]!==x.state.seq||a[3]!==x.state.head||a[4]!==p||typeof a[5]!=='string'||!Number.isSafeInteger(a[6])||typeof a[7]!=='string'||!tag.test(a[7])||a[8]!==await this.mac(a.slice(0,8)))fail();
  const proof=await this.checkpointProof(a[5],x.state,p,multi);if(a[6]!==((proof[3] as {seq:number}).seq+1))fail();
  const last=await this.read(x.state.seq);if(!last)fail();let event:unknown;try{event=JSON.parse(last);}catch{return fail();}if(!Array.isArray(event)||event.length!==8||event[0]!=='cygnus.retired-scheduler-import.event.v1'||event[1]!==this.objectId||event[2]!==x.state.seq||event[5]!==p||event[6]!==x.state.head||event[7]!==await this.mac(event.slice(0,7))||await this.read(x.state.seq+1)!==seal[0].body||await this.read(x.state.seq+2))fail();
  await this.freshStorage();this.freshBase(true,x.state.snapshot,true);if(!equal(this.state(),x)||!equal(this.rows(),rows)||this.storage.sql.exec<{body:string}>('SELECT body FROM v2_retired_seal WHERE id=1').toArray()[0]?.body!==seal[0].body)fail();
  return {proof:a[5] as string,objectId:this.objectId,exportId:input.exportId,projection:p,importHead:x.state.head,preparedSeq:a[6] as number,preparedHead:a[7] as string,activationAuthorized:false,restoreAuthorized:false};
 }
 async observeProjection(input:{lease:Lease},multi=false){
  if(Boolean(this.multiGate)!==multi)fail();
  input=structuredClone(input);const {x,rows,p}=await this.current(input.lease);
  if(x.state.binding.end<1||x.state.revision!==x.state.binding.end||x.state.snapshot===null)fail();
  for(const row of rows){let job:unknown;try{job=JSON.parse(row.job);}catch{return fail();}if(!job||typeof job!=='object'||typeof (job as {accountId?:unknown}).accountId!=='string'||typeof (job as {serviceTokenId?:unknown}).serviceTokenId!=='string')fail();const item=job as {accountId:string;serviceTokenId:string};if(row.identity!==await this.mac(['cygnus.retired-scheduler-import.job.v1',row.id,row.path,item.accountId.toLowerCase(),item.serviceTokenId.toLowerCase()]))fail();}
  await this.freshStorage();this.freshBase(true,x.state.snapshot);if(!equal(this.state(),x)||!equal(this.rows(),rows))fail();
  return {state:x.state,rows,projection:p,activationAuthorized:false,restoreAuthorized:false};
 }
 async inspect(input:{lease:Lease}){
  input=structuredClone(input);
  const inspect=async()=>{
   const {x,rows,p}=await this.current(input.lease,true),pending=x.pending;
   if(!pending)return {x,rows,p,claim:null,phase:x.state.binding.end===0?'no_history':x.state.revision===x.state.binding.end?'complete':'importing'};
   if(!equal(pending.before,x.state)||pending.after.seq!==x.state.seq+1||pending.after.revision!==x.state.revision+1||!equal({...pending.after,seq:x.state.seq,revision:x.state.revision,cursor:x.state.cursor,head:x.state.head,snapshot:x.state.snapshot},x.state))fail();
   const expectedHead=await this.mac(['cygnus.retired-scheduler-import.head.v1',x.state.head,pending.after.seq,x.state.exportId,pending.after.cursor]);
   const fields=['cygnus.retired-scheduler-import.event.v1',this.objectId,pending.after.seq,x.state.head,p,await this.projection(pending.after,pending.rows),expectedHead];
   if(pending.after.head!==expectedHead||pending.claim!==JSON.stringify([...fields,await this.mac(fields)])||await this.read(pending.after.seq+1))fail();
   const claim=await this.read(pending.after.seq);if(claim!==null&&claim!==pending.claim)fail();
   return {x,rows,p,claim,phase:claim===null?'pending_local':'pending_retained'};
  };
  const before=await inspect(),after=await inspect();if(!equal(before,after))fail();
  return {phase:before.phase,revision:before.x.state.revision,pendingRevision:before.x.pending?.after.revision??null,jobs:before.rows.length,capturedSnapshotImported:before.x.state.snapshot!==null,safeToRetry:false,currentSourceVerified:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
 }
 async status(input:{lease:Lease}){input=structuredClone(input);const {x,rows}=await this.current(input.lease);return {phase:x.state.binding.end===0?'no_history':x.state.revision===x.state.binding.end?'complete':'importing',revision:x.state.revision,jobs:rows.length,capturedSnapshotImported:x.state.snapshot!==null,activationAuthorized:false,restoreAuthorized:false,quiescenceVerified:false};}
 async historicalJob(input:{lease:Lease;jobId:string}){input=structuredClone(input);if(!input||typeof input.jobId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.jobId))fail();const {x,rows}=await this.current(input.lease);if(x.state.binding.end===0||x.state.revision!==x.state.binding.end)fail();const found=rows.find(r=>r.id===input.jobId);return {job:found?{id:found.id,path:found.path,state:found.state,job:found.job}:null,activationAuthorized:false,restoreAuthorized:false,quiescenceVerified:false};}
}
