// Experimental foundation only. Existing services do not yet admit operations
// through this object, so pause and resume cannot fence a live deployment.
import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type Admission = { id: string; epoch: number; kind: string };
type Issue = { jobId: string; path: string; accountId: string; serviceTokenId: string; epoch: number; admissionId: string };
interface Env { OPERATIONS: DurableObjectNamespace<OperationsState> }

/** State in this namespace must never be included in a vault or scheduler restore. */
export class OperationsState extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS control (id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL, maintenance INTEGER NOT NULL)');
      ctx.storage.sql.exec('INSERT OR IGNORE INTO control VALUES (1, 1, 0)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS admissions (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS issuer_attempts (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, account_id TEXT NOT NULL, token_id TEXT NOT NULL, admission_id TEXT NOT NULL, created_at TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS issuer_target_locked ON issuer_attempts(account_id, token_id)');
    });
  }

  status(): { epoch: number; maintenance: boolean; outstanding: number } {
    const state = this.ctx.storage.sql.exec<{ epoch: number; maintenance: number }>('SELECT epoch, maintenance FROM control WHERE id = 1').one();
    const outstanding = this.ctx.storage.sql.exec<{ count: number }>('SELECT count(*) AS count FROM admissions WHERE completed = 0').one().count;
    return { epoch: state.epoch, maintenance: !!state.maintenance, outstanding };
  }

  begin(input: { id: string; kind: string }): Admission {
    if (!input.id || !input.kind) throw new Error('invalid admission');
    return this.ctx.storage.transactionSync(() => {
      const state = this.status();
      if (state.maintenance) throw new Error('maintenance: service unavailable');
      const old = this.ctx.storage.sql.exec<Admission & { completed: number }>('SELECT id, epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (old) throw new Error('conflict: admission ID already used');
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, state.epoch, input.kind);
      return { id: input.id, epoch: state.epoch, kind: input.kind };
    });
  }

  assertEpoch(input: { id: string; epoch: number }): void {
    const state = this.status();
    const admission = this.ctx.storage.sql.exec<{ epoch: number; completed: number }>('SELECT epoch, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
    if (state.maintenance || state.epoch !== input.epoch || !admission || admission.completed || admission.epoch !== input.epoch) {
      throw new Error('maintenance: admission no longer valid');
    }
  }

  finish(input: { id: string }): void {
    this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', input.id);
  }

  pause(): { epoch: number; maintenance: boolean; outstanding: number } {
    return this.ctx.storage.transactionSync(() => {
      const state = this.status();
      if (!state.maintenance) this.ctx.storage.sql.exec('UPDATE control SET maintenance = 1, epoch = epoch + 1 WHERE id = 1');
      return this.status();
    });
  }

  resume(): { epoch: number; maintenance: boolean; outstanding: number } {
    return this.ctx.storage.transactionSync(() => {
      const state = this.status();
      if (!state.maintenance) throw new Error('conflict: maintenance is not active');
      if (state.outstanding) throw new Error('conflict: admitted operations have not drained');
      this.ctx.storage.sql.exec('UPDATE control SET maintenance = 0 WHERE id = 1');
      return this.status();
    });
  }

  // The target lock is permanent until a verified recovery protocol exists.
  claimIssue(input: Issue): boolean {
    if (!input.jobId || !input.path || !input.accountId || !input.serviceTokenId) throw new Error('invalid issuance claim');
    return this.ctx.storage.transactionSync(() => {
      this.assertEpoch({ id: input.admissionId, epoch: input.epoch });
      const old = this.ctx.storage.sql.exec('SELECT job_id FROM issuer_attempts WHERE job_id = ?', input.jobId).toArray()[0];
      if (old) return false;
      const target = this.ctx.storage.sql.exec('SELECT job_id FROM issuer_attempts WHERE account_id = ? AND token_id = ?', input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase()).toArray()[0];
      if (target) throw new Error('conflict: issuer target has a previous attempt');
      this.ctx.storage.sql.exec('INSERT INTO issuer_attempts VALUES (?, ?, ?, ?, ?, ?)', input.jobId, input.path, input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase(), input.admissionId, new Date().toISOString());
      return true;
    });
  }
}

export default class Operations extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }
  private state() { return this.env.OPERATIONS.getByName('control'); }
  status() { return this.state().status(); }
  begin(input: { id: string; kind: string }) { return this.state().begin(input); }
  assertEpoch(input: { id: string; epoch: number }) { return this.state().assertEpoch(input); }
  finish(input: { id: string }) { return this.state().finish(input); }
  claimIssue(input: Issue) { return this.state().claimIssue(input); }
}

/** Only an authenticated administrative entrypoint should be bound to this service. */
export class OperationsAdmin extends WorkerEntrypoint<Env> {
  private state() { return this.env.OPERATIONS.getByName('control'); }
  status() { return this.state().status(); }
  pause() { return this.state().pause(); }
  resume() { return this.state().resume(); }
}
