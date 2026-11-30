import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import type { Issuance } from '../../issuer/src/index';

type Admission = { jobId: string; generation: number; epoch: number };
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
  ISSUER_GENERATION: string;
}

const uuid = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
const integer = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
const safeLimit = 9007199254740991;
// These expressions are also used as partial-index predicates so checking for
// corrupt rows does not scan an ever-growing valid admission history.
const invalidUuid = (column: string) => `(typeof(${column}) != 'text' OR length(${column}) != 36 OR ${column} != lower(${column}) OR substr(${column}, 9, 1) != '-' OR substr(${column}, 14, 1) != '-' OR substr(${column}, 19, 1) != '-' OR substr(${column}, 24, 1) != '-' OR length(replace(${column}, '-', '')) != 32 OR replace(${column}, '-', '') GLOB '*[^0-9a-f]*')`;
const invalidAdmission = `(${invalidUuid('job_id')} OR typeof(generation) != 'integer' OR generation < 1 OR generation > ${safeLimit} OR typeof(epoch) != 'integer' OR epoch < 1 OR epoch > ${safeLimit} OR typeof(completed) != 'integer' OR completed NOT IN (0, 1))`;
const invalidActivation = `(${invalidUuid('id')} OR typeof(expected_generation) != 'integer' OR expected_generation < 0 OR expected_generation >= ${safeLimit} OR typeof(expected_epoch) != 'integer' OR expected_epoch < 0 OR expected_epoch >= ${safeLimit} OR typeof(generation) != 'integer' OR generation != expected_generation + 1 OR generation > ${safeLimit})`;

/** Independently retained control state. Never include this DO in Scheduler or Operations restores. */
export class IssuanceGate extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const tables = ['issuer_gate', 'issuer_gate_admissions', 'issuer_gate_activations'];
    const indexDefinitions: Record<string, string> = {
      issuer_gate_outstanding: 'CREATE INDEX issuer_gate_outstanding ON issuer_gate_admissions(job_id) WHERE completed = 0',
      issuer_gate_invalid_admission: `CREATE INDEX issuer_gate_invalid_admission ON issuer_gate_admissions(job_id) WHERE ${invalidAdmission}`,
      issuer_gate_invalid_activation: `CREATE INDEX issuer_gate_invalid_activation ON issuer_gate_activations(id) WHERE ${invalidActivation}`,
      issuer_gate_admission_generation: 'CREATE INDEX issuer_gate_admission_generation ON issuer_gate_admissions(generation DESC)',
      issuer_gate_admission_epoch: 'CREATE INDEX issuer_gate_admission_epoch ON issuer_gate_admissions(epoch DESC)',
      issuer_gate_activation_generation: 'CREATE UNIQUE INDEX issuer_gate_activation_generation ON issuer_gate_activations(generation DESC)',
      issuer_gate_activation_epoch: 'CREATE INDEX issuer_gate_activation_epoch ON issuer_gate_activations(expected_epoch DESC)',
    };
    const triggerDefinitions: Record<string, string> = {
      issuer_gate_activation_insert: 'CREATE TRIGGER issuer_gate_activation_insert AFTER INSERT ON issuer_gate_activations BEGIN UPDATE issuer_gate SET activation_count = activation_count + 1 WHERE id = 1; END',
      issuer_gate_activation_delete: 'CREATE TRIGGER issuer_gate_activation_delete AFTER DELETE ON issuer_gate_activations BEGIN UPDATE issuer_gate SET activation_count = activation_count - 1 WHERE id = 1; END',
    };
    const indexes = Object.keys(indexDefinitions);
    const triggers = Object.keys(triggerDefinitions);
    const present = ctx.storage.sql.exec<{ name: string; type: string; sql: string }>("SELECT name, type, sql FROM sqlite_schema WHERE name IN ('issuer_gate', 'issuer_gate_admissions', 'issuer_gate_activations', 'issuer_gate_outstanding', 'issuer_gate_invalid_admission', 'issuer_gate_invalid_activation', 'issuer_gate_admission_generation', 'issuer_gate_admission_epoch', 'issuer_gate_activation_generation', 'issuer_gate_activation_epoch', 'issuer_gate_activation_insert', 'issuer_gate_activation_delete')").toArray();
    if (present.length === 0) {
      // Initialize the complete schema atomically. A partial schema must never
      // be repaired into an apparently drained control object.
      ctx.storage.transactionSync(() => {
        ctx.storage.sql.exec('CREATE TABLE issuer_gate (id INTEGER PRIMARY KEY CHECK (id = 1), generation INTEGER NOT NULL, epoch INTEGER NOT NULL, paused INTEGER NOT NULL, activation_count INTEGER NOT NULL)');
        ctx.storage.sql.exec('INSERT INTO issuer_gate VALUES (1, 0, 0, 1, 0)');
        ctx.storage.sql.exec('CREATE TABLE issuer_gate_admissions (job_id TEXT PRIMARY KEY, generation INTEGER NOT NULL, epoch INTEGER NOT NULL, completed INTEGER NOT NULL DEFAULT 0)');
        ctx.storage.sql.exec('CREATE TABLE issuer_gate_activations (id TEXT PRIMARY KEY, expected_generation INTEGER NOT NULL, expected_epoch INTEGER NOT NULL, generation INTEGER NOT NULL)');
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
        this.ctx.storage.sql.exec(`SELECT id FROM issuer_gate_activations INDEXED BY issuer_gate_invalid_activation WHERE ${invalidActivation} LIMIT 1`).toArray().length) throw new Error('issuer gate history state invalid');
    const maxGeneration = this.ctx.storage.sql.exec<{ generation: number }>('SELECT generation FROM issuer_gate_admissions ORDER BY generation DESC LIMIT 1').toArray()[0]?.generation ?? 0;
    const maxEpoch = this.ctx.storage.sql.exec<{ epoch: number }>('SELECT epoch FROM issuer_gate_admissions ORDER BY epoch DESC LIMIT 1').toArray()[0]?.epoch ?? 0;
    const activationGeneration = this.ctx.storage.sql.exec<{ generation: number }>('SELECT generation FROM issuer_gate_activations ORDER BY generation DESC LIMIT 1').toArray()[0]?.generation ?? 0;
    const activationEpoch = this.ctx.storage.sql.exec<{ expected_epoch: number }>('SELECT expected_epoch FROM issuer_gate_activations ORDER BY expected_epoch DESC LIMIT 1').toArray()[0]?.expected_epoch ?? -1;
    if (maxGeneration > state.generation || maxEpoch > state.epoch || activationGeneration !== state.generation || activationEpoch >= state.epoch) throw new Error('issuer gate history state invalid');
    const outstanding = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM issuer_gate_admissions WHERE completed = 0').toArray()[0].count;
    if (!integer(outstanding) || this.ctx.storage.sql.exec('SELECT job_id FROM issuer_gate_admissions WHERE completed = 0 AND (generation != ? OR (? = 0 AND epoch != ?) OR (? = 1 AND epoch >= ?)) LIMIT 1', state.generation, state.paused, state.epoch, state.paused, state.epoch).toArray().length) throw new Error('issuer gate admission state invalid');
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
  activate(input: { id: string; expectedGeneration: number; expectedEpoch: number }): GateStatus {
    if (!input || !uuid(input.id) || !integer(input.expectedGeneration) || !integer(input.expectedEpoch)) throw new Error('invalid issuer gate activation');
    const id = input.id.toLowerCase();
    return this.ctx.storage.transactionSync(() => {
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
  private gate() { return this.env.GATE.getByName('issuance'); }
  status() { return this.gate().status(); }
  pause() { return this.gate().pause(); }
  activate(input: { id: string; expectedGeneration: number; expectedEpoch: number }) { return this.gate().activate(input); }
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

export default { fetch(): Response { return new Response('Not Found', { status: 404 }); } };
