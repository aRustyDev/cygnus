// A migration segment is an immutable, authenticated copy of contiguous v1
// snapshots. This codec does not authorize activation, deletion or recovery.
const DOMAIN = 'cygnus.scheduler-history.migration-segment.v2';
const TAG_PREFIX = 'hmac-sha256:v2:';
const MAX_RECORDS = 32;
const MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024;
const MAX_SEGMENT_BYTES = 8 * 1024 * 1024;
const encoder = new TextEncoder();

export interface SchedulerHistorySegmentIdentity {
  sourceNamespace: string;
  targetNamespace: string;
  migrationId: string;
  epoch: number;
  keyId: string;
  firstRevision: number;
  previousCommitment: string | null;
}

export interface SchedulerHistoryRecord {
  revision: number;
  snapshot: string;
}

export interface SchedulerHistorySegment {
  identity: SchedulerHistorySegmentIdentity;
  records: SchedulerHistoryRecord[];
  commitment: string;
}

function invalid(): never { throw new Error('scheduler history segment: invalid or unverifiable'); }

function byteLength(value: string, limit: number): number {
  // A UTF-8 encoding cannot have fewer bytes than UTF-16 code units.
  // Reject grossly oversized inputs before allocating the encoded buffer.
  if (value.length > limit) invalid();
  const length = encoder.encode(value).byteLength;
  if (length > limit) invalid();
  return length;
}

function validateIdentity(identity: SchedulerHistorySegmentIdentity): void {
  if (!identity || typeof identity !== 'object') invalid();
  const keys = Object.keys(identity).sort();
  if (keys.join(',') !== 'epoch,firstRevision,keyId,migrationId,previousCommitment,sourceNamespace,targetNamespace') invalid();
  const identifier = (value: unknown) => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
  if (!identifier(identity.sourceNamespace) || !identifier(identity.targetNamespace) ||
      identity.sourceNamespace === identity.targetNamespace || !identifier(identity.migrationId) || !identifier(identity.keyId) ||
      !Number.isSafeInteger(identity.epoch) || identity.epoch < 1 ||
      !Number.isSafeInteger(identity.firstRevision) || identity.firstRevision < 1) invalid();
  if (identity.firstRevision === 1 ? identity.previousCommitment !== null :
      typeof identity.previousCommitment !== 'string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(identity.previousCommitment)) invalid();
}

function unsigned(identity: SchedulerHistorySegmentIdentity, records: SchedulerHistoryRecord[]): unknown[] {
  validateIdentity(identity);
  if (!Array.isArray(records) || records.length < 1 || records.length > MAX_RECORDS) invalid();
  let encodedSnapshots = 0;
  const pairs = records.map((record, index) => {
    if (!record || typeof record !== 'object' || !Number.isSafeInteger(record.revision) ||
        record.revision !== identity.firstRevision + index || typeof record.snapshot !== 'string') invalid();
    byteLength(record.snapshot, MAX_SNAPSHOT_BYTES);
    // Bound the combined escaped snapshots before materializing the segment.
    encodedSnapshots += byteLength(JSON.stringify(record.snapshot), MAX_SEGMENT_BYTES);
    if (encodedSnapshots > MAX_SEGMENT_BYTES - 4096) invalid();
    return [record.revision, record.snapshot];
  });
  const lastRevision = identity.firstRevision + records.length - 1;
  if (!Number.isSafeInteger(lastRevision)) invalid();
  return [DOMAIN, identity.sourceNamespace, identity.targetNamespace, identity.migrationId,
    identity.epoch, identity.keyId, identity.firstRevision, lastRevision, identity.previousCommitment, pairs];
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) invalid();
  let decoded: string;
  try { decoded = atob(secret); } catch { return invalid(); }
  if (decoded.length !== 32 || btoa(decoded) !== secret) invalid();
  return crypto.subtle.importKey('raw', Uint8Array.from(decoded, character => character.charCodeAt(0)),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

function bytesFromTag(tag: string): Uint8Array<ArrayBuffer> {
  if (typeof tag !== 'string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(tag)) invalid();
  return Uint8Array.from(tag.slice(TAG_PREFIX.length).match(/../g)!, pair => parseInt(pair, 16));
}

// Reject structural amplification before JSON.parse allocates the tree. The
// canonical wire format contains only the outer array, a record array, and at
// most MAX_RECORDS pair arrays; snapshot JSON is encoded inside strings.
function preflightStructure(serialized: string): void {
  let quoted = false, escaped = false, arrays = 0, depth = 0;
  const commas: number[] = [];
  for (const char of serialized) {
    if (quoted) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === '[') { if (++arrays > MAX_RECORDS + 2 || ++depth > 3) invalid(); commas.push(0); }
    else if (char === ']') { if (--depth < 0) invalid(); commas.pop(); }
    else if (char === ',') {
      if (depth === 0 || ++commas[depth - 1] > (depth === 1 ? 10 : depth === 2 ? MAX_RECORDS - 1 : 1)) invalid();
    }
    else if (char === '{' || char === '}') invalid();
  }
  if (quoted || depth !== 0) invalid();
}

/** Create a deterministic segment. Caller must independently verify v1 SQL and archive equality first. */
export async function createSchedulerHistorySegment(identity: SchedulerHistorySegmentIdentity, records: SchedulerHistoryRecord[], secret: string): Promise<string> {
  const fields = unsigned(identity, records);
  const body = JSON.stringify(fields);
  byteLength(body, MAX_SEGMENT_BYTES - 128);
  const mac = await crypto.subtle.sign('HMAC', await hmacKey(secret), encoder.encode(body));
  const tag = TAG_PREFIX + Array.from(new Uint8Array(mac), byte => byte.toString(16).padStart(2, '0')).join('');
  const result = JSON.stringify([...fields, tag]);
  byteLength(result, MAX_SEGMENT_BYTES);
  return result;
}

/** Verify against independently trusted identity and chain position; never infer those from the segment. */
export async function verifySchedulerHistorySegment(serialized: string, expected: SchedulerHistorySegmentIdentity, secret: string): Promise<SchedulerHistorySegment> {
  expected = { ...expected };
  validateIdentity(expected);
  if (typeof serialized !== 'string') invalid();
  byteLength(serialized, MAX_SEGMENT_BYTES);
  preflightStructure(serialized);
  let parsed: unknown;
  try { parsed = JSON.parse(serialized); } catch { return invalid(); }
  if (!Array.isArray(parsed) || parsed.length !== 11 || JSON.stringify(parsed) !== serialized || parsed[0] !== DOMAIN ||
      parsed[1] !== expected.sourceNamespace || parsed[2] !== expected.targetNamespace || parsed[3] !== expected.migrationId ||
      parsed[4] !== expected.epoch || parsed[5] !== expected.keyId || parsed[6] !== expected.firstRevision ||
      parsed[8] !== expected.previousCommitment || !Array.isArray(parsed[9]) || parsed[9].length < 1 || parsed[9].length > MAX_RECORDS) invalid();
  const records: SchedulerHistoryRecord[] = parsed[9].map((pair: unknown) => {
    if (!Array.isArray(pair) || pair.length !== 2) return invalid();
    return { revision: pair[0], snapshot: pair[1] };
  });
  const fields = unsigned(expected, records);
  if (parsed[7] !== fields[7]) invalid();
  const tag = parsed[10];
  const valid = await crypto.subtle.verify('HMAC', await hmacKey(secret), bytesFromTag(tag), encoder.encode(JSON.stringify(fields)));
  if (!valid) invalid();
  return { identity: { ...expected }, records, commitment: tag };
}

const MAX_AUTHORITY_DELTA = 512 * 1024;
function authorityDeltaBytes(value:string):number {return encoder.encode(value).byteLength;}
function authorityDeltaFail(message:string):never {throw new Error(`scheduler history authority: ${message}`);}
/** Parse a bounded canonical legacy-v2 or audit-authenticated v3 delta. */
export function validateSchedulerDelta(delta: string, revision: number): void {
  if (typeof delta !== 'string' || !delta || delta.length > MAX_AUTHORITY_DELTA || authorityDeltaBytes(delta) > MAX_AUTHORITY_DELTA || !Number.isSafeInteger(revision) || revision < 1) authorityDeltaFail('invalid delta');
  // Preflight allocation amplification before JSON.parse. Values nested in
  // SQL rows are scalar; embedded config/job JSON is stored as a string.
  let quoted = false, escape = false, depth = 0, structural = 0;
  for (const char of delta) {
    if (quoted) { if (escape) escape = false; else if (char === '\\') escape = true; else if (char === '"') quoted = false; }
    else if (char === '"') quoted = true;
    else if (char === '{' || char === '[') { if (++depth > 4 || ++structural > 1000) authorityDeltaFail('delta structure oversized'); }
    else if (char === '}' || char === ']') { if (--depth < 0 || ++structural > 1000) authorityDeltaFail('invalid delta structure'); }
    else if (char === ',' && ++structural > 1000) authorityDeltaFail('delta structure oversized');
  }
  if (quoted || depth !== 0) authorityDeltaFail('invalid delta structure');
  let value: unknown;
  try { value = JSON.parse(delta); } catch { return authorityDeltaFail('invalid delta'); }
  if (!value || typeof value !== 'object' || Array.isArray(value) || JSON.stringify(value) !== delta) authorityDeltaFail('noncanonical delta');
  const object = value as { format?: unknown; revision?: unknown; changes?: unknown };
  if (Object.keys(object).join(',') !== 'format,revision,changes' || !['cygnus-scheduler-delta-v2','cygnus-scheduler-delta-v3'].includes(object.format as string) || object.revision !== revision || !Array.isArray(object.changes) || object.changes.length > 32) authorityDeltaFail('invalid delta envelope');
  const schemas: Record<string, { primary: string; fields: string[]; numbers: string[] }> = {
    schedules: { primary: 'path', fields: ['path', 'config', 'next_due'], numbers: ['next_due'] },
    pending_schedules: { primary: 'path', fields: ['path', 'config'], numbers: [] },
    jobs: { primary: 'id', fields: ['id', 'path', 'state', 'job'], numbers: [] },
    adoption: { primary: 'path', fields: ['path', 'version', 'job_id', 'deadline', 'consumers', 'acknowledgements'], numbers: ['version', 'deadline'] },
  };
  if(object.format==='cygnus-scheduler-delta-v3') {
    schemas.audit_identities={primary:'id',fields:['id','event'],numbers:[]};
    schemas.audit_outbox={primary:'id',fields:['id','event'],numbers:[]};
  }
  const audit=new Map<string,{key:string;event:string}>();
  for (const change of object.changes) {
    if (!change || typeof change !== 'object' || Array.isArray(change) || Object.keys(change).join(',') !== 'table,op,key,row') authorityDeltaFail('invalid delta change');
    const { table, op, key, row } = change as Record<string, unknown>;
    if (typeof table !== 'string' || !Object.hasOwn(schemas, table) || !['upsert', 'delete'].includes(op as string) || typeof key !== 'string' || !key || key.length > 512) authorityDeltaFail('invalid delta change');
    if (op === 'delete') { if (row !== null || table==='audit_identities' || table==='audit_outbox') authorityDeltaFail('invalid delta deletion'); continue; }
    if (!row || typeof row !== 'object' || Array.isArray(row)) authorityDeltaFail('invalid delta row');
    const schema = schemas[table], fields = row as Record<string, unknown>;
    if (Object.keys(fields).join(',') !== schema.fields.join(',') || fields[schema.primary] !== key) authorityDeltaFail('invalid delta row');
    for (const name of schema.fields) {
      const v = fields[name];
      if (schema.numbers.includes(name) ? typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0 : typeof v !== 'string' || v.length > MAX_AUTHORITY_DELTA) authorityDeltaFail('invalid delta row');
    }
    if(table==='audit_identities' || table==='audit_outbox') {
      if(audit.has(table) || typeof fields.event!=='string') authorityDeltaFail('invalid audit delta');
      let event:unknown;try{event=JSON.parse(fields.event);}catch{return authorityDeltaFail('invalid audit delta');}
      if(!event || typeof event!=='object' || Array.isArray(event) || JSON.stringify(event)!==fields.event) authorityDeltaFail('invalid audit delta');
      const item=event as Record<string,unknown>,keys=Object.keys(item).join(',');
      if(!['requestId,path,phase','requestId,path,phase,jobId'].includes(keys) || typeof item.requestId!=='string' || !item.requestId || typeof item.path!=='string' || !item.path || typeof item.phase!=='string' || !item.phase || (item.jobId!==undefined && (typeof item.jobId!=='string' || !item.jobId)) || key!==`${item.requestId}:${item.phase}`) authorityDeltaFail('invalid audit delta');
      audit.set(table,{key,event:fields.event});
    }
  }
  if(object.format==='cygnus-scheduler-delta-v3' && (audit.size!==2 || JSON.stringify(audit.get('audit_identities'))!==JSON.stringify(audit.get('audit_outbox')))) authorityDeltaFail('invalid audit pair');
}
