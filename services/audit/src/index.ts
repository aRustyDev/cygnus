import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";
import type { AuditKV } from "../../kv/src/index";

interface RequestAudit {
  requestId: string;
  role: string;
  subject: string;
  path: string;
  capability: string;
  phase: string;
  status?: number;
  jobId?: string;
}

interface Env {
  JOURNAL: DurableObjectNamespace<AuditJournal>;
  AUDIT_BUCKET: R2Bucket;
  KV: Service<AuditKV>;
  OPERATIONS: { begin(input: { id: string; kind: string }): Promise<unknown>; finish(input: { id: string }): Promise<void> };
}

export class AuditJournal extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, recorded_at TEXT NOT NULL, exported INTEGER NOT NULL DEFAULT 0
      )`);
      ctx.storage.sql.exec('CREATE INDEX IF NOT EXISTS audit_pending_recorded ON events(recorded_at) WHERE exported = 0');
    });
  }

  async append(input: { id: string; payload: string }): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'audit-append' });
    // R2 export is create-only and outside the restored journal. Any late KV
    // mutation from drain has its own admission, so this local invocation is
    // finished even when an RPC outcome is unknown.
    try { await this.#appendAdmitted(input); }
    finally { await this.env.OPERATIONS.finish({ id }); }
  }

  async bridgeCutoverState(): Promise<{ bookmark: string; pending: number }> {
    const pending = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM events WHERE exported = 0').toArray()[0].count;
    return { pending, bookmark: await this.ctx.storage.getCurrentBookmark() };
  }

  retentionMetrics(): { eventCountLowerBound: number; eventCountCapped: boolean; pendingCountLowerBound: number; pendingCountCapped: boolean; oldestPendingAt: string | null; databaseBytes: number } {
    const sql = this.ctx.storage.sql;
    // Query at most 1001 rows; capped values are lower bounds, not exact totals.
    const total = sql.exec('SELECT 1 FROM events LIMIT 1001').toArray().length;
    const pending = sql.exec('SELECT 1 FROM events WHERE exported = 0 LIMIT 1001').toArray().length;
    const oldest = sql.exec<{ recorded_at: string }>('SELECT recorded_at FROM events WHERE exported = 0 ORDER BY recorded_at LIMIT 1').toArray()[0];
    return { eventCountLowerBound: total, eventCountCapped: total === 1001, pendingCountLowerBound: pending,
      pendingCountCapped: pending === 1001, oldestPendingAt: oldest?.recorded_at ?? null, databaseBytes: sql.databaseSize };
  }

  async #appendAdmitted(input: { id: string; payload: string }): Promise<void> {
    // Arm before committing the local record so a failed export is retried.
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > Date.now() + 1000) await this.ctx.storage.setAlarm(Date.now() + 1000);
    const sql = this.ctx.storage.sql;
    const existing = sql.exec<{ payload: string }>("SELECT payload FROM events WHERE id = ?", input.id).toArray()[0];
    if (existing && existing.payload !== input.payload) throw new Error("audit event ID conflict");
    if (!existing) sql.exec("INSERT INTO events (id, payload, recorded_at) VALUES (?, ?, ?)", input.id, input.payload, new Date().toISOString());
    const row = sql.exec<{ id: string; payload: string; recorded_at: string }>(
      "SELECT id, payload, recorded_at FROM events WHERE id = ?", input.id,
    ).toArray()[0];
    await this.#exportEvent(row);
  }

  async #exportEvent(event: { id: string; payload: string; recorded_at: string }): Promise<void> {
    const key = `audit/${encodeURIComponent(event.id)}.json`;
    const payload = JSON.parse(event.payload) as Record<string, unknown>;
    const output = JSON.stringify({ ...payload, recorded_at: event.recorded_at });
    // A bucket lock can reject even a conditional duplicate write. Inspect an
    // existing object after a failed write, but fail if it cannot be confirmed.
    let created: R2Object | null = null;
    try {
      created = await this.env.AUDIT_BUCKET.put(key, output, {
        onlyIf: new Headers({ "If-None-Match": "*" }),
        httpMetadata: { contentType: "application/json" },
      });
    } catch (error) {
      if (!await this.env.AUDIT_BUCKET.head(key)) throw error;
    }
    if (!created) {
      const existing = await this.env.AUDIT_BUCKET.get(key);
      if (!existing) throw new Error("audit export could not be confirmed");
      const archived = await existing.json<Record<string, unknown>>();
      // A restored journal may assign a different recorded_at to the same event.
      delete archived.recorded_at;
      if (JSON.stringify(archived) !== JSON.stringify(payload)) throw new Error("audit archive event ID conflict");
    }
    this.ctx.storage.sql.exec("UPDATE events SET exported = 1 WHERE id = ? AND payload = ?", event.id, event.payload);
  }

  async drain(): Promise<void> {
    const started = Date.now();
    let outcome: 'drained' | 'error' = 'error';
    try {
      const id = crypto.randomUUID();
      await this.env.OPERATIONS.begin({ id, kind: 'audit-drain' });
      try { await this.#drainAdmitted(); }
      finally { await this.env.OPERATIONS.finish({ id }); }
      outcome = 'drained';
    } finally {
      try { console.log(JSON.stringify({ event: 'audit_drain', role: 'audit', operation: 'drain', outcome, duration_ms: Math.max(0, Date.now() - started) })); }
      catch { /* Observation must not change archival behavior. */ }
    }
  }

  async #drainAdmitted(): Promise<void> {
    const events = await this.env.KV.auditEvents();
    for (const event of events) {
      const payload = JSON.stringify({ type: "mutation", ...event });
      await this.#appendAdmitted({ id: `mutation:${event.id}`, payload });
    }
    if (events.length) await this.env.KV.ackAudit({ ids: events.map((event) => event.id) });
    const pending = this.ctx.storage.sql.exec<{ id: string; payload: string; recorded_at: string }>(
      "SELECT id, payload, recorded_at FROM events WHERE exported = 0 ORDER BY rowid LIMIT 100",
    ).toArray();
    for (const event of pending) await this.#exportEvent(event);
    if (events.length === 100 || pending.length === 100) await this.ctx.storage.setAlarm(Date.now() + 1000);
  }

  async alarm(): Promise<void> {
    try { await this.drain(); }
    catch (error) {
      console.error(JSON.stringify({ event: "audit_export_failed" }));
      throw error;
    }
  }
}

export default class Audit extends WorkerEntrypoint<Env> {
  async record(input: RequestAudit): Promise<void> {
    const event = {
      type: "request",
      requestId: input.requestId,
      role: input.role,
      subject: input.subject,
      path: input.path,
      capability: input.capability,
      phase: input.phase,
      ...(input.jobId === undefined ? {} : { jobId: input.jobId }),
      ...(input.status === undefined ? {} : { status: input.status }),
    };
    if (!event.requestId || !event.phase) throw new Error("invalid audit event");
    await this.env.JOURNAL.getByName("journal").append({
      id: `request:${event.requestId}:${event.phase}`,
      payload: JSON.stringify(event),
    });
  }

  async drain(): Promise<void> {
    await this.env.JOURNAL.getByName("journal").drain();
  }

  async scheduled(): Promise<void> {
    try {
      await this.drain();
      console.log(JSON.stringify({ event: "audit_drain_heartbeat" }));
    } catch (error) {
      console.error(JSON.stringify({ event: "audit_export_failed" }));
      throw error;
    }
  }
}

// Expose only aggregate retention observations to a private watchdog binding.
export class AuditMetrics extends WorkerEntrypoint<Env> {
  retentionMetrics() { return this.env.JOURNAL.getByName('journal').retentionMetrics(); }
}

// Operator audit remains available during maintenance without touching the
// journal object that may itself be subject to recovery.
export class AuditOperator extends WorkerEntrypoint<Env> {
  bridgeCutoverState() { return this.env.JOURNAL.getByName('journal').bridgeCutoverState(); }
  async record(input: { requestId: string; role: string; subject: string; path: string; phase: string; jobId?: string; status?: number }): Promise<void> {
    if (!input.requestId || !input.role || !input.subject || !input.path || !input.phase) throw new Error('invalid operator audit event');
    const event = JSON.stringify({ type: 'operator', requestId: input.requestId, role: input.role,
      subject: input.subject, path: input.path, phase: input.phase,
      ...(input.jobId === undefined ? {} : { jobId: input.jobId }),
      ...(input.status === undefined ? {} : { status: input.status }) });
    const key = `operator/${encodeURIComponent(input.requestId)}-${encodeURIComponent(input.phase)}.json`;
    let result: R2Object | null = null;
    try {
      result = await this.env.AUDIT_BUCKET.put(key, event, {
        onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' },
      });
    } catch (error) {
      if (!await this.env.AUDIT_BUCKET.head(key)) throw error;
    }
    if (!result) {
      const existing = await this.env.AUDIT_BUCKET.get(key);
      if (!existing || await existing.text() !== event) throw new Error('operator audit event conflict');
    }
  }
}
