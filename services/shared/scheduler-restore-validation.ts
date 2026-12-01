import { verifyMigrationEvidence, type ExpectedMigrationEvidence, type VerifiedMigrationEvidence } from './scheduler-history-receipt';
import { verifySchedulerHistorySegment, validateSchedulerDelta } from './scheduler-history-v2';
import { parseSnapshot } from './scheduler-history-target';
const DIGEST = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const AUTHORITY_DOMAIN = 'cygnus.scheduler-history.authority-event.v1';
const MAX_BOOTSTRAP_SNAPSHOT = 512 * 1024;
const MAX_RESTORE_DELTAS = 32, MAX_RESTORE_MIGRATION_REVISIONS = 16, MAX_RESTORE_HISTORICAL_ROWS = 512, MAX_RESTORE_ARCHIVE_READS = 40;
const MAX_DELTA_BYTES = 512 * 1024;
type Change={table:string;op:'upsert'|'delete';key:string;row:Record<string,unknown>|null};
type Bootstrap={anchor:string;receipt:string;evidence:VerifiedMigrationEvidence;authorityDigest:string;phase:string;revision:number;previous:string|null;snapshot:string|null;cursor:number;historyGuard?:unknown};
export type Local={head:{revision:number;acknowledged_digest:string;acknowledged_revision:number;base_revision:number;ready:number;rebased:number};auxiliary:{userKvEmpty:boolean;alarmAbsent:boolean};controls:{pending:Record<string,number>;singletons:Record<string,number>};schema:Array<{name:string;type:string;sql:string|null}>;snapshot:string;audit:Record<string,Array<{id:string;event:string}>>;index:Array<{job_id:string;revision:number;ordinal:number;identity_tag:string;payload_tag:string;segment_commitment:string;previous_commitment:string|null}>;indexState:string;bootstrap:string;markers:Array<{id:string}>};
export type RestoreHistoryEnv={MIGRATION_HISTORY_KEY:string;MIGRATION_ARCHIVE:R2Bucket;RESTORE_HISTORY_ARCHIVE:R2Bucket;DELTA_AUTHORITY:{current():Promise<{revision:number;digest:string;anchorId:string;restoreAuthorized:false}>};checkFence():Promise<void>};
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

function validateLocal(local:Local):void {
  if(!local || typeof local!=='object' || Object.keys(local).sort().join(',')!=='audit,auxiliary,bootstrap,controls,head,index,indexState,markers,schema,snapshot' || !Array.isArray(local.schema) || local.schema.length>64 || !Array.isArray(local.index) || local.index.length>512 || !Array.isArray(local.markers) || local.markers.length!==0) throw new Error('conflict: restore observation invalid');
  if(JSON.stringify(local.auxiliary)!==JSON.stringify({userKvEmpty:true,alarmAbsent:true})) throw new Error('conflict: restore auxiliary state differs');
  const expectedSingletons=['history_revision','v2_scheduler_control','v2_scheduler_bootstrap','scheduler_target_import'];
  const expectedPending=['history_outbox','v2_scheduler_dirty','v2_scheduler_outbox','v2_scheduler_admission','v2_scheduler_dispatch','scheduler_target_lookup'];
  if(!local.controls || Object.keys(local.controls).sort().join(',')!=='pending,singletons' || !local.controls.singletons || !local.controls.pending || Object.keys(local.controls.singletons).sort().join(',')!==expectedSingletons.slice().sort().join(',') || Object.keys(local.controls.pending).sort().join(',')!==expectedPending.slice().sort().join(',') || expectedSingletons.some(k=>local.controls.singletons[k]!==1) || expectedPending.some(k=>local.controls.pending[k]!==0)) throw new Error('conflict: restore control state differs');
  if(!local.head || Object.keys(local.head).sort().join(',')!=='acknowledged_digest,acknowledged_revision,base_revision,ready,rebased,revision' || local.head.ready!==1 || local.head.rebased!==0 || local.head.base_revision!==0 || !Number.isSafeInteger(local.head.revision) || local.head.revision<1 || local.head.acknowledged_revision!==local.head.revision || !DIGEST.test(local.head.acknowledged_digest)) throw new Error('conflict: restore head differs');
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

  const defs=triggerDefinitions(); const expected=new Map<string,{type:string;sql:string}>();
  for(const [name,sql] of Object.entries(ddl)) if(name!=='cygnus_v2_restore_markers') expected.set(name,{type:'table',sql});
  expected.set('one_active_job',{type:'index',sql:"CREATE UNIQUE INDEX one_active_job ON jobs(path) WHERE state NOT IN ('complete', 'superseded')"});
  for(const [name,sql] of Object.entries(defs)) expected.set(name,{type:'trigger',sql});
  const seen=new Set<string>();
  for(const row of local.schema) {
    if(!row || Object.keys(row).sort().join(',')!=='name,sql,type' || typeof row.name!=='string' || seen.has(row.name)) throw new Error('conflict: restore schema differs');
    seen.add(row.name);
    if(row.name==='__cf_kv' || row.name==='_cf_METADATA') {if(row.type!=='table')throw new Error('conflict: restore schema differs');continue;}
    const definition=row.name==='cygnus_v2_restore_markers'?{type:'table',sql:ddl.cygnus_v2_restore_markers}:expected.get(row.name);
    if(!definition || row.type!==definition.type || row.sql!==definition.sql) throw new Error('conflict: restore schema differs');
  }
  if([...expected.keys()].some(name=>!seen.has(name))) throw new Error('conflict: restore schema incomplete');
  const indexIds=new Set<string>();
  for(const row of local.index){
    if(!row || Object.keys(row).sort().join(',')!=='identity_tag,job_id,ordinal,payload_tag,previous_commitment,revision,segment_commitment' || typeof row.job_id!=='string' || indexIds.has(row.job_id) || !Number.isSafeInteger(row.revision) || row.revision<1 || !Number.isSafeInteger(row.ordinal) || row.ordinal<0 || typeof row.identity_tag!=='string' || typeof row.payload_tag!=='string' || typeof row.segment_commitment!=='string' || (row.previous_commitment!==null && typeof row.previous_commitment!=='string')) throw new Error('conflict: restore index invalid');
    indexIds.add(row.job_id);
  }
  if(!local.audit || Object.keys(local.audit).sort().join(',')!=='audit_identities,audit_outbox') throw new Error('conflict: restore audit invalid');
  for(const table of auditTables) {
    const rows=local.audit[table.name];if(!Array.isArray(rows) || rows.length>2048)throw new Error('conflict: restore audit invalid');
    const ids=new Set<string>();for(const row of rows){if(!row || Object.keys(row).sort().join(',')!=='event,id' || typeof row.id!=='string' || typeof row.event!=='string' || ids.has(row.id)) throw new Error('conflict: restore audit invalid');ids.add(row.id);}
  }
  if(typeof local.snapshot!=='string' || typeof local.indexState!=='string' || typeof local.bootstrap!=='string') throw new Error('conflict: restore observation invalid');
  const size=(value:string)=>new TextEncoder().encode(value).length;
  if(size(JSON.stringify(local))>2*1024*1024 || size(local.snapshot)>MAX_BOOTSTRAP_SNAPSHOT || size(JSON.stringify(local.audit))>MAX_BOOTSTRAP_SNAPSHOT || size(JSON.stringify(local.index))>MAX_BOOTSTRAP_SNAPSHOT || size(local.indexState)>32_768) throw new Error('conflict: restore observation exceeds bound');
  const rows=bootstrapRows(local.snapshot),auditRows=[...local.audit.audit_identities,...local.audit.audit_outbox];
  if(rows.length+auditRows.length>2048 || rows.reduce((n,row)=>n+row.values.reduce<number>((sum,value)=>sum+size(String(value)),0),0)+auditRows.reduce((n,row)=>n+size(row.id)+size(row.event),0)>MAX_BOOTSTRAP_SNAPSHOT) throw new Error('conflict: restore observation exceeds bound');
}

/** Compare one authenticated source observation to independent immutable archives. This is a business-state comparison only and cannot authorize restore or release. */
async function compareRestoreHistory(local:Local, expected:ExpectedMigrationEvidence, env:RestoreHistoryEnv, allowTail:boolean) {
    validateLocal(local);
    let state:Bootstrap;try{state=JSON.parse(local.bootstrap) as Bootstrap;}catch{throw new Error('conflict: restore bootstrap unavailable');}
    if(!state || Object.keys(state).sort().join(',')!=='anchor,authorityDigest,cursor,evidence,phase,previous,receipt,revision,snapshot' || state.phase!=='imported' || state.historyGuard || typeof state.snapshot!=='string') throw new Error('conflict: restore bootstrap unavailable');
    const verified=await verifyMigrationEvidence(state.anchor,state.receipt,expected);
    if(JSON.stringify(verified)!==JSON.stringify(state.evidence) || verified.end>MAX_RESTORE_MIGRATION_REVISIONS || state.revision!==verified.end || state.previous!==verified.finalCommitment || state.cursor!==bootstrapRows(state.snapshot).length || verified.end>local.head.revision || !await verifyAuthorityDigest(env.MIGRATION_HISTORY_KEY,state.authorityDigest,genesisFields(verified,state.anchor,state.receipt))) throw new Error('conflict: restore migration evidence differs or exceeds bound');
    await env.checkFence();
    const high=await env.DELTA_AUTHORITY.current();
    // The budget includes all sequential GETs and the four prefix LISTs below.
    if(!high || high.restoreAuthorized!==false || high.anchorId!==verified.anchorId || !Number.isSafeInteger(high.revision) || high.revision<local.head.revision || high.revision-verified.end>MAX_RESTORE_DELTAS || high.revision+5>MAX_RESTORE_ARCHIVE_READS || !DIGEST.test(high.digest)) throw new Error('conflict: restore authority unavailable or exceeds bound');
    if(!allowTail && high.revision!==local.head.revision) throw new Error('conflict: restored audit tail requires reconciliation');
    const read=async(bucket:R2Bucket,key:string,max:number):Promise<string>=>{
      const object=await bucket.get(key);if(!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>max) throw new Error('conflict: restore history archive unavailable');
      const body=await object.text();if(new TextEncoder().encode(body).byteLength!==object.size) throw new Error('conflict: restore history archive size differs');return body;
    };
    const complete=async(bucket:R2Bucket,prefix:string,keys:string[]):Promise<void>=>{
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
    let next:{revision:number;delta:string;digest:string;previousDigest:string}|null=null;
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
      if(revision===local.head.revision+1)next={revision,delta:event[9] as string,digest:event[10] as string,previousDigest:event[8] as string};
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
    await env.checkFence();
    const after=await env.DELTA_AUTHORITY.current();
    await env.checkFence();
    await complete(env.MIGRATION_ARCHIVE,migrationPrefix,migrationKeys);
    await complete(env.RESTORE_HISTORY_ARCHIVE,prefix,historyKeys);
    await env.checkFence();
    if(JSON.stringify(after)!==JSON.stringify(high)) throw new Error('conflict: restore verification changed');
    return {head:{revision:high.revision,digest:high.digest,anchorId:high.anchorId,restoreAuthorized:false as const},next};
}

/** Strict business-state diagnostic; never authorizes replay or release. */
export async function verifyRestoreHistory(local:Local,expected:ExpectedMigrationEvidence,env:RestoreHistoryEnv) {return (await compareRestoreHistory(local,expected,env,false)).head;}

/** Authenticate an old prefix and its next event. This result alone grants no mutation authority. */
export async function verifyRestorePrefix(local:Local,expected:ExpectedMigrationEvidence,env:RestoreHistoryEnv) {return compareRestoreHistory(local,expected,env,true);}
