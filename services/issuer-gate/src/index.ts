import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import type { Issuance } from '../../issuer/src/index';

type Admission = { jobId: string; generation: number; epoch: number };
type GateProof = { gate: Admission; signature: string };
type IssuerAdmission = { id: string; kind: 'issuer-v2-dispatch'; epoch: number; capability: string };
type CompletedResult = { itemId: string; digest: string; receiptDigest:string };
type GateStatus = { generation: number; epoch: number; paused: boolean; outstanding: number; drained: boolean };
interface Env {
  GATE: DurableObjectNamespace<IssuanceGate>;
  // Must point to an isolated v2 issuer with a distinct credential. Old
  // versions and other Workers must not be permitted to call it directly.
  PROVIDER: {
    issue(input: Issuance): Promise<{ itemId: string; digest: string }>;
    verify(input: Issuance, itemId: string): Promise<{ digest: string }>;
    inspectToken(input: { accountId: string; serviceTokenId: string }): Promise<{ createdAt: string; expiresAt: string | null }>;
  };
  PROVIDER_V2: {
    issue(input: { issuance: Issuance; admission: IssuerAdmission; gateProof: GateProof }): Promise<CompletedResult>;
    verify(input: Issuance, itemId: string): Promise<{ digest: string }>;
    inspectToken(input: { accountId: string; serviceTokenId: string }): Promise<{ createdAt: string; expiresAt: string | null }>;
  };
  V2_ISSUER_PROOF: { assertEpoch(input: IssuerAdmission): Promise<void> };
  V2_ISSUER_RECONCILE_PROOF: { assertReconcile(input:IssuerAdmission):Promise<void> };
  V2_STAGE_RECOVERY: { observe(input:{admission:IssuerAdmission;operationId:string;path:string;version:number}):Promise<{itemId:string;itemDigest:string;receiptDigest:string;quiescenceProven:false;promotionAuthorized:false}> };
  ISSUER_COMPLETION_RECOVERY_ENABLED:string;
  ISSUER_GENERATION: string;
  ISSUER_GATE_PROOF_KEY: string;
  ISSUER_DISPATCH_JOURNAL: R2Bucket;
  ISSUER_TARGET_JOURNAL: R2Bucket;
  ISSUER_TARGET_FENCE_KEY: string;
  RESTORE_TARGET_NAMESPACE: string;
  RESTORE_HISTORY_KEY_ID: string;
  RESTORE_HISTORY_PUBLIC_KEY: string;
  RESTORE_CONSUMER_KEY_ID: string;
  RESTORE_CONSUMER_PUBLIC_KEY: string;
}

const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
const integer = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const safeLimit = 9007199254740991;
// These expressions are also used as partial-index predicates so checking for
// corrupt rows does not scan an ever-growing valid admission history.
const invalidUuid = (column: string) => `(typeof(${column}) != 'text' OR length(${column}) != 36 OR ${column} != lower(${column}) OR substr(${column}, 9, 1) != '-' OR substr(${column}, 14, 1) != '-' OR substr(${column}, 19, 1) != '-' OR substr(${column}, 24, 1) != '-' OR length(replace(${column}, '-', '')) != 32 OR replace(${column}, '-', '') GLOB '*[^0-9a-f]*')`;
const invalidAdmission = `(${invalidUuid('job_id')} OR typeof(generation) != 'integer' OR generation < 1 OR generation > ${safeLimit} OR typeof(epoch) != 'integer' OR epoch < 1 OR epoch > ${safeLimit} OR typeof(completed) != 'integer' OR completed NOT IN (0, 1, 2))`;
const invalidActivation = `(${invalidUuid('id')} OR typeof(expected_generation) != 'integer' OR expected_generation < 0 OR expected_generation >= ${safeLimit} OR typeof(expected_epoch) != 'integer' OR expected_epoch < 0 OR expected_epoch >= ${safeLimit} OR typeof(generation) != 'integer' OR generation != expected_generation + 1 OR generation > ${safeLimit})`;
const invalidRestore = `(${invalidUuid('id')} OR typeof(generation) != 'integer' OR generation < 0 OR generation > ${safeLimit} OR typeof(epoch) != 'integer' OR epoch < 0 OR epoch > ${safeLimit} OR typeof(target) != 'text' OR length(target) != 32 OR target GLOB '*[^0-9a-f]*' OR typeof(selected) != 'text' OR length(selected) < 1 OR length(selected) > 1024 OR typeof(before_bookmark) != 'text' OR length(before_bookmark) < 1 OR length(before_bookmark) > 1024 OR state NOT IN ('held', 'completed') OR (state = 'held' AND evidence_digest IS NOT NULL) OR (state = 'completed' AND (typeof(evidence_digest) != 'text' OR length(evidence_digest) != 64 OR evidence_digest GLOB '*[^0-9a-f]*')) OR (release_claim IS NULL) != (release_digest IS NULL) OR (release_claim IS NULL) != (release_id IS NULL) OR (release_digest IS NOT NULL AND (typeof(release_claim) != 'text' OR length(release_claim) > 8192 OR ${invalidUuid('release_id')} OR typeof(release_digest) != 'text' OR length(release_digest) != 71 OR substr(release_digest, 1, 7) != 'sha256:' OR substr(release_digest, 8) GLOB '*[^0-9a-f]*')) OR (state = 'completed' AND release_claim IS NULL)) `;
type RestoreLease = { id: string; generation: number; epoch: number; target: string; selected: string; before_bookmark: string; state: string; evidence_digest: string | null; release_claim: string | null; release_digest: string | null; release_id: string | null };
export type RestoreReleaseClaim = { rootId: string; claimId: string; operationId: string; target: string; generation: number; epoch: number; restored: string; undo: string; operationsEpoch: number; operationsRevision: number; operationsDigest: string; anchorId: string };
const restoreDomain = 'cygnus.issuer-gate.restore-release.v1';
const claimDomain = 'cygnus.issuer-gate.restore-release-claim.v1';
const evidenceTag = /^sha256:[0-9a-f]{64}$/;
const signatureTag = /^ecdsa-p256-sha256:[0-9a-f]{128}$/;
const identifier = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const bookmark = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9-]{1,1024}$/.test(value);
const encoder = new TextEncoder();

function canonicalReleaseClaim(input: RestoreReleaseClaim): string {
  if (!input || typeof input !== 'object' || Object.keys(input).sort().join(',') !== 'anchorId,claimId,epoch,generation,operationId,operationsDigest,operationsEpoch,operationsRevision,restored,rootId,target,undo' ||
      !uuid(input.rootId) || input.rootId !== input.rootId.toLowerCase() || !uuid(input.claimId) || input.claimId !== input.claimId.toLowerCase() ||
      !uuid(input.operationId) || input.operationId !== input.operationId.toLowerCase() || !/^[0-9a-f]{32}$/.test(input.target) ||
      !integer(input.generation) || !integer(input.epoch) || !bookmark(input.restored) || !bookmark(input.undo) ||
      !integer(input.operationsEpoch) || !integer(input.operationsRevision) ||
      typeof input.operationsDigest !== 'string' || !/^(?:sha256:[0-9a-f]{64}|hmac-sha256:v2:[0-9a-f]{64})$/.test(input.operationsDigest) || !identifier(input.anchorId)) throw new Error('invalid restore release claim');
  return JSON.stringify([claimDomain, input.rootId, input.claimId, input.operationId, input.target, input.generation, input.epoch,
    input.restored, input.undo, input.operationsEpoch, input.operationsRevision, input.operationsDigest, input.anchorId]);
}
function parseReleaseClaim(serialized: string): RestoreReleaseClaim {
  if (typeof serialized !== 'string' || serialized.length > 8192) throw new Error('invalid restore release claim');
  let values: unknown;
  try { values = JSON.parse(serialized); } catch { throw new Error('invalid restore release claim'); }
  if (!Array.isArray(values) || values.length !== 13 || values[0] !== claimDomain) throw new Error('invalid restore release claim');
  const [_, rootId, claimId, operationId, target, generation, epoch, restored, undo, operationsEpoch, operationsRevision, operationsDigest, anchorId] = values;
  const claim = { rootId, claimId, operationId, target, generation, epoch, restored, undo, operationsEpoch, operationsRevision, operationsDigest, anchorId } as RestoreReleaseClaim;
  if (canonicalReleaseClaim(claim) !== serialized) throw new Error('invalid restore release claim');
  return claim;
}

async function restoreKey(encoded: string): Promise<{ key: CryptoKey; x: string; y: string }> {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9+/]{122}==$/.test(encoded)) throw new Error('invalid restore verification key');
  let binary: string;
  try { binary = atob(encoded); } catch { throw new Error('invalid restore verification key'); }
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  const prefix = '3059301306072a8648ce3d020106082a8648ce3d03010703420004';
  if (bytes.length !== 91 || btoa(binary) !== encoded || Array.from(bytes.slice(0, 27), b => b.toString(16).padStart(2, '0')).join('') !== prefix) throw new Error('invalid restore verification key');
  const key = await crypto.subtle.importKey('spki', bytes, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const exported = new Uint8Array(await crypto.subtle.exportKey('spki', key));
  const jwk = await crypto.subtle.exportKey('jwk', key);
  if (exported.length !== bytes.length || !exported.every((b, i) => b === bytes[i]) || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') throw new Error('invalid restore verification key');
  return { key, x: jwk.x, y: jwk.y };
}

// Evidence must be signed by two independently controlled authorities. A
// signature attests their reconciled external evidence; it does not by itself
// inspect provider state or establish Cloudflare control-plane isolation.
async function verifyRestoreReceipt(receipt: string, env: Env, historical = false): Promise<{ values: unknown[]; digest: string }> {
  if (typeof receipt !== 'string' || receipt.length > 8192 || encoder.encode(receipt).byteLength > 8192) throw new Error('invalid restore receipt');
  let quoted = false, escaped = false, commas = 0;
  for (let i = 0; i < receipt.length; i++) {
    const char = receipt[i];
    if (quoted) { if (escaped) escaped = false; else if (char === '\\') escaped = true; else if (char === '"') quoted = false; }
    else if (char === '"') quoted = true;
    else if ((char === '[' && i !== 0) || (char === ']' && i !== receipt.length - 1) || char === '{' || char === '}') throw new Error('invalid restore receipt');
    else if (char === ',' && ++commas > 19) throw new Error('invalid restore receipt');
  }
  let values: unknown;
  try { values = JSON.parse(receipt); } catch { throw new Error('invalid restore receipt'); }
  if (!Array.isArray(values) || values.length !== 20 || JSON.stringify(values) !== receipt || values[0] !== restoreDomain ||
      !uuid(values[1]) || (values[1] as string) !== (values[1] as string).toLowerCase() || !uuid(values[2]) || (values[2] as string) !== (values[2] as string).toLowerCase() ||
      typeof values[3] !== 'string' || !/^[0-9a-f]{32}$/.test(values[3]) || !integer(values[4]) || !integer(values[5]) ||
      !bookmark(values[6]) || !bookmark(values[7]) || !bookmark(values[8]) || !bookmark(values[9]) || values[8] === values[7] ||
      typeof values[10] !== 'string' || !evidenceTag.test(values[10]) || typeof values[11] !== 'string' || !evidenceTag.test(values[11]) ||
      typeof values[12] !== 'string' || !evidenceTag.test(values[12]) || !integer(values[13]) || !integer(values[14]) ||
      !identifier(values[15]) || !identifier(values[16]) || values[15] !== env.RESTORE_HISTORY_KEY_ID || values[16] !== env.RESTORE_CONSUMER_KEY_ID || values[15] === values[16] ||
      typeof values[17] !== 'string' || !evidenceTag.test(values[17]) ||
      typeof values[18] !== 'string' || !signatureTag.test(values[18]) || typeof values[19] !== 'string' || !signatureTag.test(values[19])) throw new Error('invalid restore receipt');
  const now = Date.now(), issued = values[13] as number, expires = values[14] as number;
  if (issued > now || expires <= issued || expires - issued > 900000 || (!historical && (now - issued > 300000 || expires <= now))) throw new Error('restore receipt expired');
  const [history, consumers] = await Promise.all([restoreKey(env.RESTORE_HISTORY_PUBLIC_KEY), restoreKey(env.RESTORE_CONSUMER_PUBLIC_KEY)]);
  if (history.x === consumers.x && history.y === consumers.y) throw new Error('restore authorities must be independent');
  const signature = (value: unknown) => Uint8Array.from((value as string).slice('ecdsa-p256-sha256:'.length).match(/../g)!, pair => parseInt(pair, 16));
  const body = values.slice(0, 18);
  const [historyOk, consumerOk] = await Promise.all([
    crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, history.key, signature(values[18]), encoder.encode(JSON.stringify(['history', ...body]))),
    crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, consumers.key, signature(values[19]), encoder.encode(JSON.stringify(['consumers', ...body]))),
  ]);
  if (!historyOk || !consumerOk) throw new Error('invalid restore receipt');
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(receipt))), b => b.toString(16).padStart(2, '0')).join('');
  return { values, digest };
}

/** Independently retained control state. Never include this DO in Scheduler or Operations restores. */
export class IssuanceGate extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const tables = ['issuer_gate', 'issuer_gate_admissions', 'issuer_gate_activations', 'issuer_gate_restores'];
    const indexDefinitions: Record<string, string> = {
      issuer_gate_outstanding: 'CREATE INDEX issuer_gate_outstanding ON issuer_gate_admissions(job_id) WHERE completed IN (0, 2)',
      issuer_gate_invalid_admission: `CREATE INDEX issuer_gate_invalid_admission ON issuer_gate_admissions(job_id) WHERE ${invalidAdmission}`,
      issuer_gate_invalid_activation: `CREATE INDEX issuer_gate_invalid_activation ON issuer_gate_activations(id) WHERE ${invalidActivation}`,
      issuer_gate_admission_generation: 'CREATE INDEX issuer_gate_admission_generation ON issuer_gate_admissions(generation DESC)',
      issuer_gate_admission_epoch: 'CREATE INDEX issuer_gate_admission_epoch ON issuer_gate_admissions(epoch DESC)',
      issuer_gate_activation_generation: 'CREATE UNIQUE INDEX issuer_gate_activation_generation ON issuer_gate_activations(generation DESC)',
      issuer_gate_activation_epoch: 'CREATE INDEX issuer_gate_activation_epoch ON issuer_gate_activations(expected_epoch DESC)',
      issuer_gate_restore_held: "CREATE UNIQUE INDEX issuer_gate_restore_held ON issuer_gate_restores(state) WHERE state = 'held'",
      issuer_gate_invalid_restore: `CREATE INDEX issuer_gate_invalid_restore ON issuer_gate_restores(id) WHERE ${invalidRestore}`,
      issuer_gate_restore_generation: "CREATE INDEX issuer_gate_restore_generation ON issuer_gate_restores(generation DESC) WHERE state = 'completed'",
      issuer_gate_restore_epoch: "CREATE INDEX issuer_gate_restore_epoch ON issuer_gate_restores(epoch DESC) WHERE state = 'completed'",
      issuer_gate_restore_claim_id: 'CREATE UNIQUE INDEX issuer_gate_restore_claim_id ON issuer_gate_restores(release_id) WHERE release_id IS NOT NULL',
    };
    const triggerDefinitions: Record<string, string> = {
      issuer_gate_activation_insert: 'CREATE TRIGGER issuer_gate_activation_insert AFTER INSERT ON issuer_gate_activations BEGIN UPDATE issuer_gate SET activation_count = activation_count + 1 WHERE id = 1; END',
      issuer_gate_activation_delete: 'CREATE TRIGGER issuer_gate_activation_delete AFTER DELETE ON issuer_gate_activations BEGIN UPDATE issuer_gate SET activation_count = activation_count - 1 WHERE id = 1; END',
      issuer_gate_restore_immutable: "CREATE TRIGGER issuer_gate_restore_immutable BEFORE DELETE ON issuer_gate_restores BEGIN SELECT RAISE(ABORT, 'restore history is immutable'); END",
    };
    const indexes = Object.keys(indexDefinitions);
    const triggers = Object.keys(triggerDefinitions);
    const present = ctx.storage.sql.exec<{ name: string; type: string; sql: string }>("SELECT name, type, sql FROM sqlite_schema WHERE name IN ('issuer_gate', 'issuer_gate_admissions', 'issuer_gate_activations', 'issuer_gate_restores', 'issuer_gate_outstanding', 'issuer_gate_invalid_admission', 'issuer_gate_invalid_activation', 'issuer_gate_admission_generation', 'issuer_gate_admission_epoch', 'issuer_gate_activation_generation', 'issuer_gate_activation_epoch', 'issuer_gate_restore_held', 'issuer_gate_invalid_restore', 'issuer_gate_restore_generation', 'issuer_gate_restore_epoch', 'issuer_gate_restore_claim_id', 'issuer_gate_activation_insert', 'issuer_gate_activation_delete', 'issuer_gate_restore_immutable')").toArray();
    if (present.length === 0) {
      // Initialize the complete schema atomically. A partial schema must never
      // be repaired into an apparently drained control object.
      ctx.storage.transactionSync(() => {
        ctx.storage.sql.exec('CREATE TABLE issuer_gate (id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL, epoch INTEGER NOT NULL, paused INTEGER NOT NULL, activation_count INTEGER NOT NULL)');
        ctx.storage.sql.exec('INSERT INTO issuer_gate VALUES (1, 0, 0, 1, 0)');
        ctx.storage.sql.exec('CREATE TABLE issuer_gate_admissions (job_id TEXT PRIMARY KEY, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, completed INTEGER NOT NULL DEFAULT 0)');
        ctx.storage.sql.exec('CREATE TABLE issuer_gate_activations (id TEXT PRIMARY KEY, expected_generation INTEGER NOT NULL, expected_epoch INTEGER NOT NULL, generation INTEGER NOT NULL)');
        ctx.storage.sql.exec('CREATE TABLE issuer_gate_restores (id TEXT PRIMARY KEY, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, target TEXT NOT NULL, selected TEXT NOT NULL, before_bookmark TEXT NOT NULL, state TEXT NOT NULL, evidence_digest TEXT, release_claim TEXT, release_digest TEXT, release_id TEXT)');
        for (const definition of Object.values(indexDefinitions)) ctx.storage.sql.exec(definition);
        for (const definition of Object.values(triggerDefinitions)) ctx.storage.sql.exec(definition);
      });
    } else if (present.length !== tables.length + indexes.length + triggers.length || tables.some(name => !present.some(row => row.name === name && row.type === 'table')) ||
        indexes.some(name => !present.some(row => row.name === name && row.type === 'index' && row.sql === indexDefinitions[name])) ||
        triggers.some(name => !present.some(row => row.name === name && row.type === 'trigger' && row.sql === triggerDefinitions[name]))) throw new Error('issuer gate schema incomplete');
    const expected: Record<string, string> = {
      issuer_gate: 'id:INTEGER:0:1,generation:INTEGER:1:0,epoch:INTEGER:1:0,paused:INTEGER:1:0,activation_count:INTEGER:1:0',
      issuer_gate_admissions: 'job_id:TEXT:0:1,generation:INTEGER:1:0,epoch:INTEGER:1:0,completed:INTEGER:1:0',
      issuer_gate_activations: 'id:TEXT:0:1,expected_generation:INTEGER:1:0,expected_epoch:INTEGER:1:0,generation:INTEGER:1:0',
      issuer_gate_restores: 'id:TEXT:0:1,generation:INTEGER:1:0,epoch:INTEGER:1:0,target:TEXT:1:0,selected:TEXT:1:0,before_bookmark:TEXT:1:0,state:TEXT:1:0,evidence_digest:TEXT:0:0,release_claim:TEXT:0:0,release_digest:TEXT:0:0,release_id:TEXT:0:0',
    };
    for (const table of tables) {
      const columns = ctx.storage.sql.exec<{ name: string; type: string; notnull: number; pk: number }>(`PRAGMA table_info(${table})`).toArray();
      if (columns.map(column => `${column.name}:${column.type}:${column.notnull}:${column.pk}`).join(',') !== expected[table]) throw new Error('issuer gate schema incompatible');
    }
    this.status();
  }

  status(): GateStatus {
    const states = this.ctx.storage.sql.exec<{ id: number; generation: number; epoch: number; paused: number; activation_count: number }>('SELECT id, generation, epoch, paused, activation_count FROM issuer_gate').toArray();
    const state = states[0];
    if (states.length !== 1 || state.id !== 1 || !integer(state.generation) || !integer(state.epoch) || ![0, 1].includes(state.paused) ||
        !integer(state.activation_count) || state.activation_count !== state.generation || state.epoch < state.generation ||
        (state.generation === 0 && (state.epoch !== 0 || state.paused !== 1))) throw new Error('issuer gate control state invalid');
    if (this.ctx.storage.sql.exec(`SELECT job_id FROM issuer_gate_admissions INDEXED BY issuer_gate_invalid_admission WHERE ${invalidAdmission} LIMIT 1`).toArray().length ||
        this.ctx.storage.sql.exec(`SELECT id FROM issuer_gate_activations INDEXED BY issuer_gate_invalid_activation WHERE ${invalidActivation} LIMIT 1`).toArray().length ||
        this.ctx.storage.sql.exec(`SELECT id FROM issuer_gate_restores INDEXED BY issuer_gate_invalid_restore WHERE ${invalidRestore} LIMIT 1`).toArray().length) throw new Error('issuer gate history state invalid');
    const maxGeneration = this.ctx.storage.sql.exec<{ generation: number }>('SELECT generation FROM issuer_gate_admissions ORDER BY generation DESC LIMIT 1').toArray()[0]?.generation ?? 0;
    const maxEpoch = this.ctx.storage.sql.exec<{ epoch: number }>('SELECT epoch FROM issuer_gate_admissions ORDER BY epoch DESC LIMIT 1').toArray()[0]?.epoch ?? 0;
    const activationGeneration = this.ctx.storage.sql.exec<{ generation: number }>('SELECT generation FROM issuer_gate_activations ORDER BY generation DESC LIMIT 1').toArray()[0]?.generation ?? 0;
    const activationEpoch = this.ctx.storage.sql.exec<{ expected_epoch: number }>('SELECT expected_epoch FROM issuer_gate_activations ORDER BY expected_epoch DESC LIMIT 1').toArray()[0]?.expected_epoch ?? -1;
    if (maxGeneration > state.generation || maxEpoch > state.epoch || activationGeneration !== state.generation || activationEpoch >= state.epoch) throw new Error('issuer gate history state invalid');
    const outstanding = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM issuer_gate_admissions WHERE completed IN (0, 2)').toArray()[0].count;
    if (!integer(outstanding) || this.ctx.storage.sql.exec('SELECT job_id FROM issuer_gate_admissions WHERE completed IN (0, 2) AND (generation != ? OR (? = 0 AND epoch != ?) OR (? = 1 AND epoch >= ?)) LIMIT 1', state.generation, state.paused, state.epoch, state.paused, state.epoch).toArray().length) throw new Error('issuer gate admission state invalid');
    const held = this.ctx.storage.sql.exec<RestoreLease>("SELECT * FROM issuer_gate_restores WHERE state = 'held'").toArray();
    if (held.length > 1 || (held.length === 1 && (state.paused !== 1 || outstanding !== 0 || held[0].generation !== state.generation || held[0].epoch !== state.epoch))) throw new Error('issuer gate restore state invalid');
    if (held[0]?.release_claim) {
      const claim = parseReleaseClaim(held[0].release_claim);
      if (claim.rootId !== held[0].id || claim.claimId !== held[0].release_id || claim.target !== held[0].target || claim.generation !== held[0].generation || claim.epoch !== held[0].epoch) throw new Error('issuer gate restore state invalid');
    }
    const completedGeneration = this.ctx.storage.sql.exec<{ generation: number }>("SELECT generation FROM issuer_gate_restores WHERE state = 'completed' ORDER BY generation DESC LIMIT 1").toArray()[0]?.generation ?? -1;
    const completedEpoch = this.ctx.storage.sql.exec<{ epoch: number }>("SELECT epoch FROM issuer_gate_restores WHERE state = 'completed' ORDER BY epoch DESC LIMIT 1").toArray()[0]?.epoch ?? -1;
    if (completedGeneration >= state.generation || completedEpoch >= state.epoch) throw new Error('issuer gate restore state invalid');
    return { generation: state.generation, epoch: state.epoch, paused: state.paused === 1, outstanding, drained: state.paused === 1 && outstanding === 0 };
  }

  /** Stop new admissions and invalidate all pre-dispatch checks. Existing claims remain until completed. */
  pause(): GateStatus {
    return this.ctx.storage.transactionSync(() => {
      const state = this.status();
      if (!state.paused) {
        if (!Number.isSafeInteger(state.epoch + 1)) throw new Error('issuer gate epoch exhausted');
        this.ctx.storage.sql.exec('UPDATE issuer_gate SET paused = 1, epoch = epoch + 1 WHERE id = 1');
      }
      return this.status();
    });
  }

  /** Explicit administrative activation only; this does not verify deployment, provider, or restore evidence. */
  #activate(input: { id: string; expectedGeneration: number; expectedEpoch: number }): GateStatus {
    if (!input || !uuid(input.id) || !integer(input.expectedGeneration) || !integer(input.expectedEpoch)) throw new Error('invalid issuer gate activation');
    const id = input.id.toLowerCase();
    return this.ctx.storage.transactionSync(() => {
      if (this.ctx.storage.sql.exec("SELECT id FROM issuer_gate_restores WHERE state = 'held' LIMIT 1").toArray().length) throw new Error('conflict: issuer restore lease held');
      const old = this.ctx.storage.sql.exec<{ expected_generation: number; expected_epoch: number; generation: number }>('SELECT expected_generation, expected_epoch, generation FROM issuer_gate_activations WHERE id = ?', id).toArray()[0];
      if (old) {
        if (old.expected_generation !== input.expectedGeneration || old.expected_epoch !== input.expectedEpoch) throw new Error('conflict: issuer gate activation differs');
        const state = this.status();
        if (state.paused || state.generation !== old.generation || state.epoch !== old.expected_epoch + 1) throw new Error('conflict: issuer gate activation superseded');
        return state;
      }
      const state = this.status();
      if (!state.drained || state.generation !== input.expectedGeneration || state.epoch !== input.expectedEpoch) throw new Error('conflict: issuer gate not paused and drained');
      if (!Number.isSafeInteger(state.generation + 1) || !Number.isSafeInteger(state.epoch + 1)) throw new Error('issuer gate generation exhausted');
      this.ctx.storage.sql.exec('INSERT INTO issuer_gate_activations VALUES (?, ?, ?, ?)', id, state.generation, state.epoch, state.generation + 1);
      this.ctx.storage.sql.exec('UPDATE issuer_gate SET generation = generation + 1, epoch = epoch + 1, paused = 0 WHERE id = 1');
      return this.status();
    });
  }

  /** Acquire a single durable lease before any Scheduler PITR operation. */
  acquireRestore(input: { id: string; target: string; selected: string; before: string }): GateStatus {
    if (!input || !uuid(input.id) || typeof input.target !== 'string' || !/^[0-9a-f]{32}$/.test(input.target) ||
        input.target !== this.env.RESTORE_TARGET_NAMESPACE || !bookmark(input.selected) || !bookmark(input.before) || input.selected >= input.before) throw new Error('invalid issuer restore lease');
    const id = input.id.toLowerCase();
    return this.ctx.storage.transactionSync(() => {
      const status = this.status();
      const prior = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', id).toArray()[0];
      if (prior) {
        if (prior.state !== 'held' || prior.target !== input.target || prior.selected !== input.selected || prior.before_bookmark !== input.before ||
            prior.epoch !== status.epoch || prior.generation !== status.generation || !status.drained) throw new Error('conflict: issuer restore lease differs');
        return status;
      }
      if (!status.drained || this.ctx.storage.sql.exec("SELECT id FROM issuer_gate_restores WHERE state = 'held' LIMIT 1").toArray().length) throw new Error('conflict: issuer gate not available for restore');
      this.ctx.storage.sql.exec("INSERT INTO issuer_gate_restores VALUES (?, ?, ?, ?, ?, ?, 'held', NULL, NULL, NULL, NULL)", id, status.generation, status.epoch, input.target, input.selected, input.before);
      return this.status();
    });
  }

  restoreLease(input: { id: string }): { id: string; generation: number; epoch: number; target: string; selected: string; before: string; state: string } | null {
    if (!input || !uuid(input.id)) throw new Error('invalid issuer restore lease');
    this.status();
    const row = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', input.id.toLowerCase()).toArray()[0];
    return row ? { id: row.id, generation: row.generation, epoch: row.epoch, target: row.target, selected: row.selected, before: row.before_bookmark, state: row.state } : null;
  }

  /** Read-only observation of an already frozen claim; never creates one. */
  restoreClaim(input: { id: string }): { claim: RestoreReleaseClaim; claimDigest: string } | null {
    if (!input || !uuid(input.id)) throw new Error('invalid issuer restore lease');
    this.status();
    const row = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', input.id.toLowerCase()).toArray()[0];
    if (!row || row.state !== 'held' || !row.release_claim || !row.release_digest) return null;
    return { claim: parseReleaseClaim(row.release_claim), claimDigest: row.release_digest };
  }

  /** Persist exactly one coordinator-frozen release claim; it never releases the lease. */
  async claimRestoreRelease(input: RestoreReleaseClaim): Promise<{ claimDigest: string }> {
    const content = canonicalReleaseClaim(input);
    const digest = 'sha256:' + Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(content))), b => b.toString(16).padStart(2, '0')).join('');
    return this.ctx.storage.transactionSync(() => {
      const status = this.status();
      const lease = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', input.rootId).toArray()[0];
      if (!lease || lease.state !== 'held' || !status.drained || lease.target !== input.target || lease.generation !== input.generation || lease.epoch !== input.epoch ||
          status.generation !== input.generation || status.epoch !== input.epoch || input.restored === lease.before_bookmark) throw new Error('conflict: issuer restore fence changed');
      if (lease.release_claim !== null) {
        if (lease.release_id !== input.claimId || lease.release_claim !== content || lease.release_digest !== digest) throw new Error('conflict: restore release claim differs');
        return { claimDigest: digest };
      }
      this.ctx.storage.sql.exec('UPDATE issuer_gate_restores SET release_claim = ?, release_digest = ?, release_id = ? WHERE id = ?', content, digest, input.claimId, input.rootId);
      return { claimDigest: digest };
    });
  }

  /** Atomically consume a separately signed reconciliation receipt and activate one new generation. */
  async #completeRestore(input: { receipt: string }): Promise<GateStatus> {
    if (!input) throw new Error('invalid restore receipt');
    const proof = await verifyRestoreReceipt(input.receipt, this.env);
    const v = proof.values, restoreId = v[1] as string, activationId = v[2] as string;
    const captured = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', restoreId).toArray()[0];
    if (!captured?.release_claim || !captured.release_digest) throw new Error('conflict: issuer restore release claim unavailable');
    const digest = 'sha256:' + Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(captured.release_claim))), b => b.toString(16).padStart(2, '0')).join('');
    if (digest !== captured.release_digest || digest !== v[17]) throw new Error('conflict: issuer restore release claim differs');
    return this.ctx.storage.transactionSync(() => {
      const status = this.status();
      const lease = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', restoreId).toArray()[0];
      if (!lease || lease.target !== this.env.RESTORE_TARGET_NAMESPACE || lease.target !== v[3] || lease.generation !== v[4] || lease.epoch !== v[5] ||
          lease.selected !== v[6] || lease.before_bookmark !== v[7]) throw new Error('conflict: issuer restore evidence differs');
      const claim = lease.release_claim ? parseReleaseClaim(lease.release_claim) : null;
      if (!claim || lease.release_claim !== captured.release_claim || lease.release_digest !== digest || claim.rootId !== lease.id || claim.claimId !== lease.release_id || claim.target !== lease.target ||
          claim.generation !== lease.generation || claim.epoch !== lease.epoch || claim.restored !== v[8] || claim.undo !== v[9]) throw new Error('conflict: issuer restore release claim differs');
      if (lease.state === 'completed') {
        const activation = this.ctx.storage.sql.exec<{ expected_generation: number; expected_epoch: number; generation: number }>('SELECT expected_generation, expected_epoch, generation FROM issuer_gate_activations WHERE id = ?', activationId).toArray()[0];
        if (lease.evidence_digest !== proof.digest || !activation || activation.expected_generation !== lease.generation || activation.expected_epoch !== lease.epoch ||
            status.paused || status.generation !== lease.generation + 1 || status.epoch !== lease.epoch + 1) throw new Error('conflict: issuer restore completion superseded');
        return status;
      }
      if (lease.state !== 'held' || !status.drained || status.generation !== lease.generation || status.epoch !== lease.epoch ||
          (v[14] as number) <= Date.now() || !Number.isSafeInteger(status.generation + 1) || !Number.isSafeInteger(status.epoch + 1)) throw new Error('conflict: issuer restore fence changed');
      this.ctx.storage.sql.exec('INSERT INTO issuer_gate_activations VALUES (?, ?, ?, ?)', activationId, status.generation, status.epoch, status.generation + 1);
      this.ctx.storage.sql.exec("UPDATE issuer_gate_restores SET state = 'completed', evidence_digest = ? WHERE id = ?", proof.digest, restoreId);
      this.ctx.storage.sql.exec('UPDATE issuer_gate SET generation = generation + 1, epoch = epoch + 1, paused = 0 WHERE id = 1');
      return this.status();
    });
  }

  /** Read-only reconciliation after a lost reply; never mutates or authorizes activation. */
  async #reconcileRestoreCompletion(input: { receipt: string }): Promise<{ id: string; committed: true; evidenceScope: 'historical'; currentStateVerified: false; activationAuthorized: false }> {
    if (!input) throw new Error('invalid restore receipt');
    const proof = await verifyRestoreReceipt(input.receipt, this.env, true);
    const v = proof.values, restoreId = v[1] as string, activationId = v[2] as string;
    const lease = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', restoreId).toArray()[0];
    if (!lease?.release_claim || !lease.release_digest) throw new Error('restore completion not recorded');
    const digest = 'sha256:' + Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(lease.release_claim))), b => b.toString(16).padStart(2, '0')).join('');
    this.status();
    const after = this.ctx.storage.sql.exec<RestoreLease>('SELECT * FROM issuer_gate_restores WHERE id = ?', restoreId).toArray()[0];
    const activation = this.ctx.storage.sql.exec<{ expected_generation: number; expected_epoch: number; generation: number }>('SELECT expected_generation, expected_epoch, generation FROM issuer_gate_activations WHERE id = ?', activationId).toArray()[0];
    if (!after || JSON.stringify(after) !== JSON.stringify(lease) || digest !== lease.release_digest || lease.state !== 'completed' || lease.evidence_digest !== proof.digest || lease.target !== this.env.RESTORE_TARGET_NAMESPACE || lease.target !== v[3] ||
        lease.generation !== v[4] || lease.epoch !== v[5] || lease.selected !== v[6] || lease.before_bookmark !== v[7] || !activation ||
        activation.expected_generation !== lease.generation || activation.expected_epoch !== lease.epoch || activation.generation !== lease.generation + 1) throw new Error('restore completion not recorded');
    const claim = lease.release_claim ? parseReleaseClaim(lease.release_claim) : null;
    if (!claim || lease.release_digest !== v[17] || claim.rootId !== lease.id || claim.claimId !== lease.release_id || claim.restored !== v[8] || claim.undo !== v[9]) throw new Error('restore completion not recorded');
    return { id: restoreId, committed: true, evidenceScope: 'historical', currentStateVerified: false, activationAuthorized: false };
  }

  begin(input: { jobId: string; generation: number }): Admission {
    if (!input || !uuid(input.jobId) || !integer(input.generation) || input.generation < 1) throw new Error('invalid issuer gate admission');
    const jobId = input.jobId.toLowerCase();
    return this.ctx.storage.transactionSync(() => {
      const state = this.status();
      if (state.paused || state.generation !== input.generation) throw new Error('issuer gate fenced');
      if (this.ctx.storage.sql.exec('SELECT job_id FROM issuer_gate_admissions WHERE job_id = ?', jobId).toArray().length) throw new Error('conflict: issuer gate job already admitted');
      this.ctx.storage.sql.exec('INSERT INTO issuer_gate_admissions (job_id, generation, epoch) VALUES (?, ?, ?)', jobId, state.generation, state.epoch);
      return { jobId, generation: state.generation, epoch: state.epoch };
    });
  }

  assertAdmission(input: Admission): void {
    if (!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    const state = this.status();
    const admission = this.ctx.storage.sql.exec<{ generation: number; epoch: number; completed: number }>('SELECT generation, epoch, completed FROM issuer_gate_admissions WHERE job_id = ?', input.jobId.toLowerCase()).toArray()[0];
    if (state.paused || state.generation !== input.generation || state.epoch !== input.epoch || !admission || admission.completed !== 0 ||
        admission.generation !== input.generation || admission.epoch !== input.epoch) throw new Error('issuer gate fenced');
  }

  /** A consumed claim remains outstanding; it is not evidence of quiescence. */
  assertConsumed(input: Admission): void {
    if (!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    const state = this.status();
    const admission = this.ctx.storage.sql.exec<{ generation: number; epoch: number; completed: number }>('SELECT generation, epoch, completed FROM issuer_gate_admissions WHERE job_id = ?', input.jobId.toLowerCase()).toArray()[0];
    if (state.paused || state.generation !== input.generation || state.epoch !== input.epoch || !admission || admission.completed !== 2 ||
        admission.generation !== input.generation || admission.epoch !== input.epoch) throw new Error('issuer gate fenced');
  }
  /** A paused consumed admission identifies a claim, not remote quiescence. */
  assertConsumedReconcile(input:Admission):void {
    if (!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    const state=this.status();
    const row=this.ctx.storage.sql.exec<{generation:number;epoch:number;completed:number}>('SELECT generation,epoch,completed FROM issuer_gate_admissions WHERE job_id=?',input.jobId.toLowerCase()).toArray()[0];
    if(!state.paused || state.generation!==input.generation || state.epoch<=input.epoch || !row || row.generation!==input.generation || row.epoch!==input.epoch || row.completed!==2) throw new Error('issuer gate reconciliation unavailable');
  }
  /** Completed local row is only an observation; it is not a drain proof. */
  assertCompleted(input:Admission):void {
    if(!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch))throw new Error('invalid issuer gate admission');
    const state=this.status(),row=this.ctx.storage.sql.exec<{generation:number;epoch:number;completed:number}>('SELECT generation,epoch,completed FROM issuer_gate_admissions WHERE job_id=?',input.jobId.toLowerCase()).toArray()[0];
    if(state.paused || state.generation<input.generation || state.epoch<input.epoch || !row || row.generation!==input.generation || row.epoch!==input.epoch || row.completed!==1)throw new Error('issuer completed evidence unavailable');
  }

  /** Atomically consumes the gate permission before a provider POST. */
  consume(input:Admission):void {
    if(!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    this.ctx.storage.transactionSync(()=>{this.assertAdmission(input);const rows=this.ctx.storage.sql.exec('UPDATE issuer_gate_admissions SET completed=2 WHERE job_id=? AND generation=? AND epoch=? AND completed=0 RETURNING job_id',input.jobId.toLowerCase(),input.generation,input.epoch).toArray();if(rows.length!==1)throw new Error('issuer gate permission already consumed');this.status();});
  }
  /** Exact consumed admission, even if pause followed provider dispatch. */
  assertReturned(input:Admission):void {
    if(!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    const state=this.status(),row=this.ctx.storage.sql.exec<{generation:number;epoch:number;completed:number}>('SELECT generation,epoch,completed FROM issuer_gate_admissions WHERE job_id=?',input.jobId.toLowerCase()).toArray()[0];
    if(!row || row.completed!==2 || row.generation!==input.generation || row.epoch!==input.epoch || state.generation!==input.generation || state.epoch<input.epoch) throw new Error('conflict: issuer gate consumption unavailable');
  }
  /** Read the exact paused admission; this is not a global drain proof. */
  recoveryState(input:Admission):{state:'consumed'|'completed'} {
    if(!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    const state=this.status(),row=this.ctx.storage.sql.exec<{generation:number;epoch:number;completed:number}>('SELECT generation,epoch,completed FROM issuer_gate_admissions WHERE job_id=?',input.jobId.toLowerCase()).toArray()[0];
    if(!state.paused || state.generation!==input.generation || state.epoch<=input.epoch || !row || ![1,2].includes(row.completed) || row.generation!==input.generation || row.epoch!==input.epoch)throw new Error('issuer gate reconciliation unavailable');
    return {state:row.completed===2?'consumed':'completed'};
  }
  /** A completed gate row requires an independently retained exact result. */
  async completeV2(source:{gate:Admission;targetId:string;signature:string;result:CompletedResult}):Promise<void> {
    const input=structuredClone(source);this.assertReturned(input?.gate);
    await assertCompletionRecord(this.env,input.gate,input.targetId,input.signature,input.result);
    this.ctx.storage.transactionSync(()=>{this.assertReturned(input.gate);const rows=this.ctx.storage.sql.exec('UPDATE issuer_gate_admissions SET completed=1 WHERE job_id=? AND generation=? AND epoch=? AND completed=2 RETURNING job_id',input.gate.jobId.toLowerCase(),input.gate.generation,input.gate.epoch).toArray();if(rows.length!==1)throw new Error('conflict: issuer gate consumption unavailable');this.status();});
  }

  // Called only after the delegate returns success. An RPC failure before this
  // point leaves the admission outstanding; an ordinary retry cannot reissue.
  complete(input: Admission): void {
    if (!input || !uuid(input.jobId) || !integer(input.generation) || !integer(input.epoch)) throw new Error('invalid issuer gate admission');
    this.ctx.storage.transactionSync(() => {
      this.status();
      const rows = this.ctx.storage.sql.exec('UPDATE issuer_gate_admissions SET completed = 1 WHERE job_id = ? AND generation = ? AND epoch = ? AND completed = 0 RETURNING job_id', input.jobId.toLowerCase(), input.generation, input.epoch).toArray();
      if (!rows.length) throw new Error('conflict: issuer gate admission unavailable');
      this.status();
    });
  }
}

/** Private control-plane binding; access must be limited to trusted operators. */
export class IssuanceGateAdmin extends WorkerEntrypoint<Env> {
  #gate() { return this.env.GATE.getByName('issuance'); }
  status() { return this.#gate().status(); }
  pause() { return this.#gate().pause(); }
}

/** Separate private recovery binding; never expose to ordinary issuers. */
export class IssuanceGateRestore extends WorkerEntrypoint<Env> {
  #gate() { return this.env.GATE.getByName('issuance'); }
  acquire(input: { id: string; target: string; selected: string; before: string }) { return this.#gate().acquireRestore(input); }
  lease(input: { id: string }) { return this.#gate().restoreLease(input); }
  claim(input: { id: string }) { return this.#gate().restoreClaim(input); }
  claimRelease(input: RestoreReleaseClaim) { return this.#gate().claimRestoreRelease(input); }
}

/** Private v2 issuer facade. The underlying issuer must not be callable around this facade. */
export class GuardedIssuer extends WorkerEntrypoint<Env> {
  async issue(input: Issuance): Promise<{ itemId: string; digest: string }> {
    if (!input || !uuid(input.jobId) || !/^[1-9][0-9]{0,15}$/.test(this.env.ISSUER_GENERATION)) throw new Error('invalid issuer gate request');
    const generation = Number(this.env.ISSUER_GENERATION);
    if (!Number.isSafeInteger(generation)) throw new Error('invalid issuer gate generation');
    const gate = this.env.GATE.getByName('issuance');
    const admission = await gate.begin({ jobId: input.jobId, generation });
    await gate.assertAdmission(admission);
    // The claim remains outstanding across this entire RPC, including if an
    // error, timeout, or lost response leaves its provider outcome unknown.
    const result = await this.env.PROVIDER.issue(input);
    if (!result || typeof result.itemId !== 'string' || !result.itemId || result.itemId.length > 512 ||
        typeof result.digest !== 'string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(result.digest)) throw new Error('issuer gate delegate result invalid');
    await gate.complete(admission);
    return result;
  }
  verify(input: Issuance, itemId: string) { return this.env.PROVIDER.verify(input, itemId); }
  inspectToken(input: { accountId: string; serviceTokenId: string }) { return this.env.PROVIDER.inspectToken(input); }
}

const gateProofDomain='cygnus.issuer-gate.provider-proof.v1';
const proofTag=/^hmac-sha256:v2:[0-9a-f]{64}$/;
function proofFields(issuance:Issuance,admission:IssuerAdmission,gate:Admission):unknown[] {
  if(!issuance || typeof issuance!=='object' || Array.isArray(issuance) || !uuid(issuance.jobId) || !admission || Object.keys(admission).sort().join(',')!=='capability,epoch,id,kind' || admission.kind!=='issuer-v2-dispatch' || admission.id!==`issuer:${issuance.jobId}` || !integer(admission.epoch) || admission.epoch<1 || typeof admission.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(admission.capability) || !gate || Object.keys(gate).sort().join(',')!=='epoch,generation,jobId' || gate.jobId!==issuance.jobId.toLowerCase() || !integer(gate.generation) || gate.generation<1 || !integer(gate.epoch) || gate.epoch<1) throw new Error('invalid issuer gate proof');
  if(typeof issuance.path!=='string'||!issuance.path||issuance.path.length>512||!Number.isSafeInteger(issuance.version)||issuance.version<1||typeof issuance.accountId!=='string'||!/^[0-9a-f]{32}$/i.test(issuance.accountId)||!uuid(issuance.serviceTokenId)||typeof issuance.probeUrl!=='string'||issuance.probeUrl.length>2048||!Number.isSafeInteger(issuance.previousExpiresAt)||!Number.isSafeInteger(issuance.refreshSeconds)||issuance.refreshSeconds<1) throw new Error('invalid issuer gate proof');
  try {const url=new URL(issuance.probeUrl);if(url.protocol!=='https:'||url.username||url.password||url.port) throw new Error();}catch{throw new Error('invalid issuer gate proof');}
  if(!Number.isFinite(new Date(issuance.previousExpiresAt).getTime()))throw new Error('invalid issuer gate proof');
  const payload=JSON.stringify(issuance);if(typeof payload!=='string'||new TextEncoder().encode(payload).length>32768) throw new Error('invalid issuer gate proof');
  return [gateProofDomain,gate.jobId,gate.generation,gate.epoch,admission.id,admission.kind,admission.epoch,admission.capability,payload];
}
async function proofKey(secret:string,usage:KeyUsage[]):Promise<CryptoKey> {
  if(typeof secret!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(secret)) throw new Error('issuer gate proof key unavailable');const raw=atob(secret);if(raw.length!==32||btoa(raw)!==secret)throw new Error('issuer gate proof key unavailable');return crypto.subtle.importKey('raw',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,usage);
}
async function targetIdentifier(env:Env,issuance:Issuance):Promise<string>{
  if(env.ISSUER_TARGET_FENCE_KEY===env.ISSUER_GATE_PROOF_KEY)throw new Error('issuer target fence unavailable');
  const key=await proofKey(env.ISSUER_TARGET_FENCE_KEY,['sign']);
  const bytes=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(['cygnus.issuer-gate.target-key.v1',issuance.accountId.toLowerCase(),issuance.serviceTokenId.toLowerCase()])));
  return Array.from(new Uint8Array(bytes),v=>v.toString(16).padStart(2,'0')).join('');
}
async function completionMac(secret:string,fields:unknown[]):Promise<string>{
  const key=await proofKey(secret,['sign']),bytes=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(fields)));
  return 'hmac-sha256:v2:'+Array.from(new Uint8Array(bytes),v=>v.toString(16).padStart(2,'0')).join('');
}
async function verifyCompletionMac(secret:string,fields:unknown[],tag:string):Promise<boolean>{
  if(!proofTag.test(tag))return false;
  const key=await proofKey(secret,['verify']),bytes=Uint8Array.from(tag.slice('hmac-sha256:v2:'.length).match(/../g)!,v=>parseInt(v,16));
  return crypto.subtle.verify('HMAC',key,bytes,encoder.encode(JSON.stringify(fields)));
}
async function readCompletion(env:Env,jobId:string,targetId:string):Promise<{gate:Admission;signature:string;body:string}>{
  if(!uuid(jobId) || jobId!==jobId.toLowerCase() || !/^[0-9a-f]{64}$/.test(targetId) || env.ISSUER_TARGET_FENCE_KEY===env.ISSUER_GATE_PROOF_KEY)throw new Error('issuer completion unavailable');
  const item=await env.ISSUER_DISPATCH_JOURNAL.get(`v2-issuer-completion/${jobId}.json`);
  if(!item || !Number.isSafeInteger(item.size) || item.size<1 || item.size>4096)throw new Error('issuer completion unavailable');
  const body=await item.text();let f:unknown;try{f=JSON.parse(body);}catch{throw new Error('issuer completion unavailable');}
  if(!Array.isArray(f) || f.length!==8 || JSON.stringify(f)!==body || encoder.encode(body).length!==item.size || f[0]!=='cygnus.issuer-gate.completion.v1' || f[1]!==targetId || f[2]!==jobId || !integer(f[3]) || f[3]<1 || !integer(f[4]) || f[4]<1 || typeof f[5]!=='string' || !proofTag.test(f[5]) || typeof f[6]!=='string' || !proofTag.test(f[6]) || typeof f[7]!=='string' || !await verifyCompletionMac(env.ISSUER_TARGET_FENCE_KEY,f.slice(0,7),f[7]))throw new Error('issuer completion differs');
  return {gate:{jobId,generation:f[3],epoch:f[4]},signature:f[5],body};
}
async function completionBody(env:Env,gate:Admission,targetId:string,signature:string,result:CompletedResult):Promise<string>{
  if(env.ISSUER_TARGET_FENCE_KEY===env.ISSUER_GATE_PROOF_KEY || !gate || !uuid(gate.jobId) || gate.jobId!==gate.jobId.toLowerCase() || !integer(gate.generation) || gate.generation<1 || !integer(gate.epoch) || gate.epoch<1 || !/^[0-9a-f]{64}$/.test(targetId) || !proofTag.test(signature) || !result || typeof result.itemId!=='string' || !result.itemId || result.itemId.length>512 || !proofTag.test(result.digest) || !proofTag.test(result.receiptDigest))throw new Error('issuer completion unavailable');
  const resultTag=await completionMac(env.ISSUER_TARGET_FENCE_KEY,['cygnus.issuer-gate.result.v1',targetId,gate.jobId,gate.generation,gate.epoch,signature,result.itemId,result.digest,result.receiptDigest]);
  const fields=['cygnus.issuer-gate.completion.v1',targetId,gate.jobId,gate.generation,gate.epoch,signature,resultTag];
  return JSON.stringify([...fields,await completionMac(env.ISSUER_TARGET_FENCE_KEY,fields)]);
}
async function exactJournal(bucket:R2Bucket,path:string,body:string):Promise<void>{
  const item=await bucket.get(path);if(!item || item.size!==encoder.encode(body).length || item.size>4096 || await item.text()!==body)throw new Error('issuer completion evidence differs');
}
async function assertDispatchRecords(env:Env,gate:Admission,targetId:string,signature:string):Promise<void>{
  const target=JSON.stringify(['cygnus.issuer-gate.target-claim.v1',targetId,gate.jobId,gate.generation,gate.epoch,signature]);
  const job=JSON.stringify(['cygnus.issuer-gate.dispatch.v1',gate.jobId,gate.generation,gate.epoch,signature]);
  await Promise.all([exactJournal(env.ISSUER_TARGET_JOURNAL,`v2-issuer-target/${targetId}.json`,target),exactJournal(env.ISSUER_DISPATCH_JOURNAL,`v2-issuer-dispatch/${gate.jobId}.json`,job)]);
}
async function assertCompletionRecord(env:Env,gate:Admission,targetId:string,signature:string,result:CompletedResult):Promise<void>{
  const body=await completionBody(env,gate,targetId,signature,result);
  await assertDispatchRecords(env,gate,targetId,signature);
  await exactJournal(env.ISSUER_DISPATCH_JOURNAL,`v2-issuer-completion/${gate.jobId}.json`,body);
}
async function mintProof(secret:string,issuance:Issuance,admission:IssuerAdmission,gate:Admission):Promise<GateProof> {
  const key=await proofKey(secret,['sign']),bytes=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(proofFields(issuance,admission,gate))));return {gate,signature:'hmac-sha256:v2:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('')};
}
async function verifyGateSignature(secret:string,issuance:Issuance,admission:IssuerAdmission,gate:Admission,signature:string):Promise<boolean>{
  if(typeof signature!=='string'||!proofTag.test(signature))return false;
  const fields=proofFields(issuance,admission,gate),key=await proofKey(secret,['verify']);
  const bytes=Uint8Array.from(signature.slice('hmac-sha256:v2:'.length).match(/../g)!,v=>parseInt(v,16));
  return crypto.subtle.verify('HMAC',key,bytes,encoder.encode(JSON.stringify(fields)));
}
/** Proof and one-shot consumption are separate; only the issuer binds this entrypoint. */
export class IssuerGateProof extends WorkerEntrypoint<Env> {
  async #verify(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}):Promise<Admission> {
    const source=input?.gateProof;if(!source || Object.keys(source).sort().join(',')!=='gate,signature' || typeof source.signature!=='string'||!proofTag.test(source.signature)||!source.gate)throw new Error('invalid issuer gate proof');
    const proof={gate:{...source.gate},signature:source.signature};
    const fields=proofFields(input.issuance,input.admission,proof.gate),key=await proofKey(this.env.ISSUER_GATE_PROOF_KEY,['verify']),signature=Uint8Array.from(proof.signature.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));
    if(!await crypto.subtle.verify('HMAC',key,signature,new TextEncoder().encode(JSON.stringify(fields))))throw new Error('invalid issuer gate proof');return proof.gate;
  }
  async assert(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}):Promise<void>{const gate=await this.#verify(input);await this.env.GATE.getByName('issuance').assertAdmission(gate);}
  /** Prove the exact consumed gate and both independently retained records. */
  async #assertConsumed(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof},reconcile:boolean):Promise<void>{
    const captured=structuredClone(input),gate=await this.#verify(captured),owner=this.env.GATE.getByName('issuance');
    if(this.env.ISSUER_TARGET_FENCE_KEY===this.env.ISSUER_GATE_PROOF_KEY)throw new Error('issuer target fence unavailable');
    const targetKey=await proofKey(this.env.ISSUER_TARGET_FENCE_KEY,['sign']);
    const bytes=await crypto.subtle.sign('HMAC',targetKey,new TextEncoder().encode(JSON.stringify(['cygnus.issuer-gate.target-key.v1',captured.issuance.accountId.toLowerCase(),captured.issuance.serviceTokenId.toLowerCase()])));
    const targetId=Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
    const expectedTarget=JSON.stringify(['cygnus.issuer-gate.target-claim.v1',targetId,gate.jobId,gate.generation,gate.epoch,captured.gateProof.signature]);
    const expectedJob=JSON.stringify(['cygnus.issuer-gate.dispatch.v1',gate.jobId,gate.generation,gate.epoch,captured.gateProof.signature]);
    if(reconcile)await owner.assertConsumedReconcile(gate);else await owner.assertConsumed(gate);
    const [target,job]=await Promise.all([this.env.ISSUER_TARGET_JOURNAL.get(`v2-issuer-target/${targetId}.json`),this.env.ISSUER_DISPATCH_JOURNAL.get(`v2-issuer-dispatch/${gate.jobId}.json`)]);
    if(!target || !job || target.size!==new TextEncoder().encode(expectedTarget).length || job.size!==new TextEncoder().encode(expectedJob).length || await target.text()!==expectedTarget || await job.text()!==expectedJob)throw new Error('issuer consumed evidence differs');
    if(reconcile)await owner.assertConsumedReconcile(gate);else await owner.assertConsumed(gate);
  }
  assertConsumed(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}){return this.#assertConsumed(input,false);}
  assertConsumedReconcile(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}){return this.#assertConsumed(input,true);}
  async consume(input:{issuance:Issuance;admission:IssuerAdmission;gateProof:GateProof}):Promise<void>{
    // The caller may lose this RPC at any point. Never turn an existing record
    // into permission to dispatch; only the single successful create may proceed.
    const captured=structuredClone(input),gate=await this.#verify(captured),owner=this.env.GATE.getByName('issuance');
    if(this.env.ISSUER_TARGET_FENCE_KEY===this.env.ISSUER_GATE_PROOF_KEY)throw new Error('conflict: issuer target fence key must be distinct');
    const targetKey=await proofKey(this.env.ISSUER_TARGET_FENCE_KEY,['sign']);
    const targetBytes=await crypto.subtle.sign('HMAC',targetKey,new TextEncoder().encode(JSON.stringify(['cygnus.issuer-gate.target-key.v1',captured.issuance.accountId.toLowerCase(),captured.issuance.serviceTokenId.toLowerCase()])));
    const targetId=Array.from(new Uint8Array(targetBytes),x=>x.toString(16).padStart(2,'0')).join('');
    await owner.assertAdmission(gate);
    const targetBody=JSON.stringify(['cygnus.issuer-gate.target-claim.v1',targetId,gate.jobId,gate.generation,gate.epoch,captured.gateProof.signature]);
    let targetCreated:R2Object | null;
    try {targetCreated=await this.env.ISSUER_TARGET_JOURNAL.put(`v2-issuer-target/${targetId}.json`,targetBody,{onlyIf:new Headers({'If-None-Match':'*'})});}
    catch {throw new Error('conflict: issuer target journal outcome unknown');}
    if(!targetCreated)throw new Error('conflict: issuer target requires reconciliation');
    const body=JSON.stringify(['cygnus.issuer-gate.dispatch.v1',gate.jobId,gate.generation,gate.epoch,captured.gateProof.signature]);
    const key=`v2-issuer-dispatch/${gate.jobId}.json`;
    let created:R2Object | null;
    try {created=await this.env.ISSUER_DISPATCH_JOURNAL.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});}
    catch {throw new Error('conflict: issuer dispatch journal outcome unknown');}
    if(!created)throw new Error('conflict: issuer dispatch already recorded');
    // If pause, crash, rollback or a lost acknowledgement intervenes here,
    // the permanent record prevents issuing a second permit.
    await owner.consume(gate);
  }

}

/** Private observation of the original target claim; never releases it. */
export class IssuerTargetSuccessorObservation extends WorkerEntrypoint<Env> {
  async observe(source:{admission:IssuerAdmission;issuance:Issuance;previousJobId:string}):Promise<{targetId:string;claimTag:string;quiescenceProven:false;successorAuthorized:false}>{
    const x=structuredClone(source),i=x?.issuance,a=x?.admission;
    if(!i || !a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || !uuid(i.jobId) || !uuid(x.previousJobId) || x.previousJobId!==x.previousJobId.toLowerCase() || i.jobId===x.previousJobId || !/^[0-9a-f]{32}$/i.test(i.accountId) || !uuid(i.serviceTokenId))throw Error('invalid target observation');
    if(this.env.ISSUER_TARGET_FENCE_KEY===this.env.ISSUER_GATE_PROOF_KEY)throw Error('issuer target fence unavailable');
    await this.env.V2_ISSUER_PROOF.assertEpoch(a);
    const key=await proofKey(this.env.ISSUER_TARGET_FENCE_KEY,['sign']),targetBytes=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(['cygnus.issuer-gate.target-key.v1',i.accountId.toLowerCase(),i.serviceTokenId.toLowerCase()]))),targetId=Array.from(new Uint8Array(targetBytes),v=>v.toString(16).padStart(2,'0')).join('');
    const targetKey=`v2-issuer-target/${targetId}.json`,target=await this.env.ISSUER_TARGET_JOURNAL.get(targetKey);if(!target || target.size<1 || target.size>1024)throw Error('target observation unavailable');const body=await target.text();let fields:unknown;try{fields=JSON.parse(body);}catch{throw Error('target observation unavailable');}
    if(!Array.isArray(fields) || fields.length!==6 || JSON.stringify(fields)!==body || target.size!==encoder.encode(body).length || fields[0]!=='cygnus.issuer-gate.target-claim.v1' || fields[1]!==targetId || fields[2]!==x.previousJobId || !integer(fields[3]) || fields[3]<1 || !integer(fields[4]) || fields[4]<1 || typeof fields[5]!=='string' || !proofTag.test(fields[5]))throw Error('target observation differs');
    const prior={jobId:x.previousJobId,generation:fields[3] as number,epoch:fields[4] as number},jobBody=JSON.stringify(['cygnus.issuer-gate.dispatch.v1',prior.jobId,prior.generation,prior.epoch,fields[5]]),jobKey=`v2-issuer-dispatch/${prior.jobId}.json`,owner=this.env.GATE.getByName('issuance');
    await owner.assertCompleted(prior);const job=await this.env.ISSUER_DISPATCH_JOURNAL.get(jobKey);if(!job || job.size!==encoder.encode(jobBody).length || await job.text()!==jobBody)throw Error('target observation differs');
    const completed=await readCompletion(this.env,prior.jobId,targetId);
    if(JSON.stringify(completed.gate)!==JSON.stringify(prior) || completed.signature!==fields[5])throw Error('target completion differs');
    const tagBytes=await crypto.subtle.sign('HMAC',key,encoder.encode(JSON.stringify(['cygnus.issuer-gate.target-observation.v2',body,jobBody,completed.body]))),claimTag='hmac-sha256:v2:'+Array.from(new Uint8Array(tagBytes),v=>v.toString(16).padStart(2,'0')).join('');
    await this.env.V2_ISSUER_PROOF.assertEpoch(a);await owner.assertCompleted(prior);
    const again=await this.env.ISSUER_TARGET_JOURNAL.get(targetKey),jobAgain=await this.env.ISSUER_DISPATCH_JOURNAL.get(jobKey);if(!again || again.size!==target.size || await again.text()!==body || !jobAgain || jobAgain.size!==encoder.encode(jobBody).length || await jobAgain.text()!==jobBody)throw Error('target observation changed');
    await exactJournal(this.env.ISSUER_DISPATCH_JOURNAL,`v2-issuer-completion/${prior.jobId}.json`,completed.body);
    await this.env.V2_ISSUER_PROOF.assertEpoch(a);await owner.assertCompleted(prior);
    return {targetId,claimTag,quiescenceProven:false,successorAuthorized:false};
  }
  /** Bind the last returned issuer result to the observed Vault publication. */
  async assertPriorCompletion(source:{admission:IssuerAdmission;issuance:Issuance;previousJobId:string;itemId:string;itemDigest:string;receiptDigest:string}):Promise<{completionVerified:true;quiescenceProven:false;successorAuthorized:false}>{
    const x=structuredClone(source),i=x?.issuance,a=x?.admission;
    if(!i || !a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || !uuid(i.jobId) || !uuid(x.previousJobId) || x.previousJobId!==x.previousJobId.toLowerCase() || i.jobId===x.previousJobId || !/^[0-9a-f]{32}$/i.test(i.accountId) || !uuid(i.serviceTokenId))throw Error('invalid completion observation');
    await this.env.V2_ISSUER_PROOF.assertEpoch(a);
    const targetId=await targetIdentifier(this.env,i),record=await readCompletion(this.env,x.previousJobId,targetId),owner=this.env.GATE.getByName('issuance');
    await owner.assertCompleted(record.gate);
    const expected=await completionBody(this.env,record.gate,targetId,record.signature,{itemId:x.itemId,digest:x.itemDigest,receiptDigest:x.receiptDigest});
    if(expected!==record.body)throw Error('issuer completion result differs');
    await exactJournal(this.env.ISSUER_DISPATCH_JOURNAL,`v2-issuer-dispatch/${x.previousJobId}.json`,JSON.stringify(['cygnus.issuer-gate.dispatch.v1',x.previousJobId,record.gate.generation,record.gate.epoch,record.signature]));
    await this.env.V2_ISSUER_PROOF.assertEpoch(a);await owner.assertCompleted(record.gate);
    await exactJournal(this.env.ISSUER_DISPATCH_JOURNAL,`v2-issuer-completion/${x.previousJobId}.json`,expected);
    return {completionVerified:true,quiescenceProven:false,successorAuthorized:false};
  }
}

/** Maintenance-only reconciliation of an already returned and retained result. */
export class IssuerCompletionRecovery extends WorkerEntrypoint<Env> {
  async reconcile(source:{issuance:Issuance;admission:IssuerAdmission}):Promise<{itemId:string;digest:string;receiptDigest:string;quiescenceProven:false;promotionAuthorized:false}>{
    if(this.env.ISSUER_COMPLETION_RECOVERY_ENABLED!=='true')throw Error('issuer completion recovery disabled');
    const x=structuredClone(source),i=x?.issuance,a=x?.admission;
    if(!i || !a || !uuid(i.jobId) || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || typeof i.path!=='string' || !i.path || i.path.length>512 || !Number.isSafeInteger(i.version) || i.version<1 || typeof i.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(i.accountId) || !uuid(i.serviceTokenId))throw Error('invalid issuer completion recovery');
    const ops=()=>this.env.V2_ISSUER_RECONCILE_PROOF.assertReconcile(a),owner=this.env.GATE.getByName('issuance');
    await ops();const targetId=await targetIdentifier(this.env,i),record=await readCompletion(this.env,i.jobId,targetId);
    if(!await verifyGateSignature(this.env.ISSUER_GATE_PROOF_KEY,i,a,record.gate,record.signature))throw Error('issuer completion proof differs');
    await owner.recoveryState(record.gate);
    const observed=await this.env.V2_STAGE_RECOVERY.observe({admission:a,operationId:i.jobId,path:i.path,version:i.version});
    if(!observed || observed.quiescenceProven!==false || observed.promotionAuthorized!==false || typeof observed.itemId!=='string' || !observed.itemId || observed.itemId.length>512 || !proofTag.test(observed.itemDigest) || !proofTag.test(observed.receiptDigest))throw Error('issuer stage observation differs');
    const result={itemId:observed.itemId,digest:observed.itemDigest,receiptDigest:observed.receiptDigest};
    await assertCompletionRecord(this.env,record.gate,targetId,record.signature,result);
    await ops();const current=await owner.recoveryState(record.gate);
    if(current.state==='consumed')await owner.completeV2({gate:record.gate,targetId,signature:record.signature,result});
    await ops();const after=await owner.recoveryState(record.gate);if(after.state!=='completed')throw Error('issuer completion recovery changed');
    await assertCompletionRecord(this.env,record.gate,targetId,record.signature,result);await ops();
    return {...result,quiescenceProven:false,promotionAuthorized:false};
  }
}

/** Dedicated v2 facade: only the dispatch Worker receives this binding. */
export class GuardedIssuerV2 extends WorkerEntrypoint<Env> {
  async issue(input: { issuance: Issuance; admission: IssuerAdmission }): Promise<{ itemId: string; digest: string }> {
    if (!input || !input.issuance || !uuid(input.issuance.jobId) || !input.admission || input.admission.kind !== 'issuer-v2-dispatch' ||
        input.admission.id !== `issuer:${input.issuance.jobId}` || !/^[1-9][0-9]{0,15}$/.test(this.env.ISSUER_GENERATION)) throw new Error('invalid issuer gate request');
    input={issuance:structuredClone(input.issuance),admission:{...input.admission}};
    const generation = Number(this.env.ISSUER_GENERATION);
    if (!Number.isSafeInteger(generation)) throw new Error('invalid issuer gate generation');
    await proofKey(this.env.ISSUER_GATE_PROOF_KEY,['sign']);
    await proofKey(this.env.ISSUER_TARGET_FENCE_KEY,['sign']);
    if(this.env.ISSUER_TARGET_FENCE_KEY===this.env.ISSUER_GATE_PROOF_KEY)throw new Error('conflict: issuer target fence key must be distinct');
    proofFields(input.issuance,input.admission,{jobId:input.issuance.jobId.toLowerCase(),generation,epoch:1});
    const graceDeadline=Date.now()+(input.issuance.refreshSeconds+30)*1000;
    if(!Number.isSafeInteger(graceDeadline)||input.issuance.previousExpiresAt<=graceDeadline)throw new Error('invalid issuer gate proof');
    await this.env.V2_ISSUER_PROOF.assertEpoch(input.admission);
    const gate = this.env.GATE.getByName('issuance');
    const gateAdmission = await gate.begin({ jobId: input.issuance.jobId, generation });
    await gate.assertAdmission(gateAdmission);
    await this.env.V2_ISSUER_PROOF.assertEpoch(input.admission);
    const gateProof=await mintProof(this.env.ISSUER_GATE_PROOF_KEY,input.issuance,input.admission,gateAdmission);
    await gate.assertAdmission(gateAdmission);
    const result = await this.env.PROVIDER_V2.issue({...input,gateProof});
    if (!result || typeof result.itemId !== 'string' || !result.itemId || result.itemId.length > 512 ||
        typeof result.digest !== 'string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(result.digest) || typeof result.receiptDigest!=='string' || !proofTag.test(result.receiptDigest)) throw new Error('issuer gate delegate result invalid');
    // Never infer provider completion from a gate row.  Only the wrapper that
    // received a successful delegate result may retain this exact commitment.
    const capturedResult={itemId:result.itemId,digest:result.digest,receiptDigest:result.receiptDigest},targetId=await targetIdentifier(this.env,input.issuance);
    await gate.assertReturned(gateAdmission);
    await assertDispatchRecords(this.env,gateAdmission,targetId,gateProof.signature);
    const body=await completionBody(this.env,gateAdmission,targetId,gateProof.signature,capturedResult);
    let created:R2Object|null;
    try {created=await this.env.ISSUER_DISPATCH_JOURNAL.put(`v2-issuer-completion/${gateAdmission.jobId}.json`,body,{onlyIf:new Headers({'If-None-Match':'*'})});}
    catch {throw new Error('conflict: issuer completion journal outcome unknown');}
    if(!created)throw new Error('conflict: issuer completion already recorded');
    await gate.completeV2({gate:gateAdmission,targetId,signature:gateProof.signature,result:capturedResult});
    return {itemId:result.itemId,digest:result.digest};
  }
  verify(input: Issuance, itemId: string) { return this.env.PROVIDER_V2.verify(input, itemId); }
  inspectToken(input: { accountId: string; serviceTokenId: string }) { return this.env.PROVIDER_V2.inspectToken(input); }
}

export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };

/** Private read-only gate observations; cannot pause, acquire or claim. */
export class IssuanceGateObservation extends WorkerEntrypoint<Env> {
  #gate() { return this.env.GATE.getByName('issuance'); }
  status() { return this.#gate().status(); }
  lease(input: {id:string}) { return this.#gate().restoreLease(input); }
  claim(input: {id:string}) { return this.#gate().restoreClaim(input); }
}
