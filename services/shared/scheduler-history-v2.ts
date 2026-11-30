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
