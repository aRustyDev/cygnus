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
  // Opt-in is an operator attestation, not proof of the R2 bucket policy.
  AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED?: string;
  AUDIT_LOCAL_RETENTION_DAYS?: string;
  SCHEDULER_AUDIT_KEY?: string;
}

const DAY_MS = 86_400_000;
const MIN_RETENTION_DAYS = 30;
const COMPACTION_BATCH = 20;

function canonicalTimestamp(value: string): boolean {
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

export class AuditJournal extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, recorded_at TEXT NOT NULL, exported INTEGER NOT NULL DEFAULT 0
      )`);
      ctx.storage.sql.exec('CREATE INDEX IF NOT EXISTS audit_pending_recorded ON events(recorded_at) WHERE exported = 0');
      ctx.storage.sql.exec('CREATE INDEX IF NOT EXISTS audit_exported_recorded ON events(recorded_at) WHERE exported = 1');
      // A tombstone keeps a missing archive from becoming a new event after a
      // local payload is removed. It contains no request payload.
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS compacted_events (id TEXT PRIMARY KEY)');
    });
  }

  async append(input: { id: string; payload: string }): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'audit-append' });
    // R2 export is create-only and outside the restored journal. Any late KV
    // mutation from drain has its own admission, so this local invocation is
    // finished even when an RPC outcome is unknown.
    try { await this.appendAdmitted(input); }
    finally { await this.env.OPERATIONS.finish({ id }); }
  }

  async bridgeCutoverState(): Promise<{ bookmark: string; pending: number }> {
    const pending = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM events WHERE exported = 0').toArray()[0].count;
    return { pending, bookmark: await this.ctx.storage.getCurrentBookmark() };
  }

  retentionMetrics(): { eventCountLowerBound: number; eventCountCapped: boolean; compactedCountLowerBound: number; compactedCountCapped: boolean; pendingCountLowerBound: number; pendingCountCapped: boolean; oldestPendingAt: string | null; oldestExportedAt: string | null; databaseBytes: number } {
    const sql = this.ctx.storage.sql;
    // Query at most 1001 rows; capped values are lower bounds, not exact totals.
    const total = sql.exec('SELECT 1 FROM events LIMIT 1001').toArray().length;
    const compacted = sql.exec('SELECT 1 FROM compacted_events LIMIT 1001').toArray().length;
    const pending = sql.exec('SELECT 1 FROM events WHERE exported = 0 LIMIT 1001').toArray().length;
    const oldest = sql.exec<{ recorded_at: string }>('SELECT recorded_at FROM events WHERE exported = 0 ORDER BY recorded_at LIMIT 1').toArray()[0];
    const oldestExported = sql.exec<{ recorded_at: string }>('SELECT recorded_at FROM events WHERE exported = 1 ORDER BY recorded_at LIMIT 1').toArray()[0];
    return { eventCountLowerBound: total, eventCountCapped: total === 1001, compactedCountLowerBound: compacted,
      compactedCountCapped: compacted === 1001, pendingCountLowerBound: pending,
      pendingCountCapped: pending === 1001, oldestPendingAt: oldest?.recorded_at ?? null,
      oldestExportedAt: oldestExported?.recorded_at ?? null, databaseBytes: sql.databaseSize };
  }

  private async appendAdmitted(input: { id: string; payload: string }): Promise<void> {
    // Arm before committing the local record so a failed export is retried.
    const alarm = await this.ctx.storage.getAlarm();
    if (alarm === null || alarm > Date.now() + 1000) await this.ctx.storage.setAlarm(Date.now() + 1000);
    const sql = this.ctx.storage.sql;
    const state = this.ctx.storage.transactionSync(() => {
      if (sql.exec('SELECT id FROM compacted_events WHERE id = ?', input.id).toArray().length) return { compacted: true as const };
      const existing = sql.exec<{ payload: string }>("SELECT payload FROM events WHERE id = ?", input.id).toArray()[0];
      if (existing && existing.payload !== input.payload) throw new Error("audit event ID conflict");
      if (!existing) sql.exec("INSERT INTO events (id, payload, recorded_at) VALUES (?, ?, ?)", input.id, input.payload, new Date().toISOString());
      const row = sql.exec<{ id: string; payload: string; recorded_at: string }>(
        "SELECT id, payload, recorded_at FROM events WHERE id = ?", input.id,
      ).toArray()[0];
      return { compacted: false as const, row };
    });
    if (state.compacted) {
      await this.confirmArchived(input.id, input.payload);
      return;
    }
    const row = state.row;
    await this.exportEvent(row);
  }

  private async confirmArchived(id: string, payload: string): Promise<string> {
    const archived = await this.env.AUDIT_BUCKET.get(`audit/${encodeURIComponent(id)}.json`);
    if (!archived) throw new Error('audit archive missing');
    const value = await archived.json<Record<string, unknown>>();
    if (!value || typeof value !== 'object' || Array.isArray(value) || typeof value.recorded_at !== 'string' || !canonicalTimestamp(value.recorded_at)) throw new Error('invalid audit archive');
    const recordedAt = value.recorded_at;
    delete value.recorded_at;
    if (JSON.stringify(value) !== payload) throw new Error('audit archive event ID conflict');
    return recordedAt;
  }

  // Only exported payloads old enough in BOTH stores are eligible. A local
  // tombstone preserves replay detection after compaction and PITR restores.
  async compact(): Promise<number> {
    if (this.env.AUDIT_ARCHIVE_INDEFINITE_LOCK_CONFIRMED !== 'true') return 0;
    const rawDays = this.env.AUDIT_LOCAL_RETENTION_DAYS;
    if (!rawDays || !/^[1-9][0-9]{0,3}$/.test(rawDays) || Number(rawDays) < MIN_RETENTION_DAYS) throw new Error('invalid audit retention policy');
    const cutoff = Date.now() - Number(rawDays) * DAY_MS;
    // Empty runs are read-only and need no durable admission. Re-select after
    // acquiring the admission; another invocation may have changed the set.
    if (!this.ctx.storage.sql.exec('SELECT id FROM events WHERE exported = 1 AND recorded_at <= ? LIMIT 1', new Date(cutoff).toISOString()).toArray().length) return 0;
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'audit-compact' });
    try {
      const sql = this.ctx.storage.sql;
      const rows = sql.exec<{ id: string; payload: string; recorded_at: string }>(
        'SELECT id, payload, recorded_at FROM events WHERE exported = 1 AND recorded_at <= ? ORDER BY recorded_at, id LIMIT ?',
        new Date(cutoff).toISOString(), COMPACTION_BATCH,
      ).toArray();
      let count = 0;
      for (const row of rows) {
        if (!canonicalTimestamp(row.recorded_at)) throw new Error('invalid local audit timestamp');
        const archivedAt = Date.parse(await this.confirmArchived(row.id, row.payload));
        if (!Number.isFinite(archivedAt) || archivedAt > cutoff) throw new Error('audit archive outside retention window');
        count += this.ctx.storage.transactionSync(() => {
          const current = sql.exec<{ payload: string; recorded_at: string; exported: number }>(
            'SELECT payload, recorded_at, exported FROM events WHERE id = ?', row.id,
          ).toArray()[0];
          if (!current || current.exported !== 1 || current.payload !== row.payload || current.recorded_at !== row.recorded_at) return 0;
          sql.exec('INSERT INTO compacted_events (id) VALUES (?)', row.id);
          sql.exec('DELETE FROM events WHERE id = ? AND exported = 1', row.id);
          return 1;
        });
      }
      return count;
    } finally { await this.env.OPERATIONS.finish({ id }); }
  }

  private async exportEvent(event: { id: string; payload: string; recorded_at: string }): Promise<void> {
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
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'audit-drain' });
    try { await this.drainAdmitted(); }
    finally { await this.env.OPERATIONS.finish({ id }); }
  }

  private async drainAdmitted(): Promise<void> {
    const events = await this.env.KV.auditEvents();
    for (const event of events) {
      const payload = JSON.stringify({ type: "mutation", ...event });
      await this.appendAdmitted({ id: `mutation:${event.id}`, payload });
    }
    if (events.length) await this.env.KV.ackAudit({ ids: events.map((event) => event.id) });
    const pending = this.ctx.storage.sql.exec<{ id: string; payload: string; recorded_at: string }>(
      "SELECT id, payload, recorded_at FROM events WHERE exported = 0 ORDER BY rowid LIMIT 100",
    ).toArray();
    for (const event of pending) await this.exportEvent(event);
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
    if ('schedulerAuditV2' in input || 'intent' in input || 'keyId' in input || 'auth' in input) throw new Error('scheduler audit requires scoped delivery');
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

  /** Separate v2 scheduler-event namespace; legacy request events stay unchanged. */
  async recordScheduler(input: {requestId:string;path:string;phase:string;jobId?:string;intent:string;keyId:string;auth:string;schedulerAuditV2:true}):Promise<void> {
    const keys=Object.keys(input ?? {}).sort().join(',');
    if (!input || !['auth,intent,keyId,path,phase,requestId,schedulerAuditV2','auth,intent,jobId,keyId,path,phase,requestId,schedulerAuditV2'].includes(keys) || input.schedulerAuditV2!==true || typeof input.requestId!=='string' || !input.requestId || typeof input.path!=='string' || !input.path || typeof input.phase!=='string' || !input.phase || (input.jobId!==undefined && (typeof input.jobId!=='string' || !input.jobId)) || typeof input.intent!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.intent) || typeof input.keyId!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.keyId) || typeof input.auth!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.auth)) throw new Error('invalid scheduler audit event');
    const raw=this.env.SCHEDULER_AUDIT_KEY;
    if (typeof raw!=='string' || !/^[A-Za-z0-9+/]{43}=$/.test(raw) || atob(raw).length!==32 || btoa(atob(raw))!==raw) throw new Error('scheduler audit key unavailable');
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(raw),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign','verify']);
    const provided=Uint8Array.from(input.keyId.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));
    if(!await crypto.subtle.verify('HMAC',key,provided,new TextEncoder().encode('cygnus.scheduler-audit.key-id.v1'))) throw new Error('scheduler audit key differs');
    const auth=Uint8Array.from(input.auth.slice('hmac-sha256:v2:'.length).match(/../g)!,x=>parseInt(x,16));
    if(!await crypto.subtle.verify('HMAC',key,auth,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-audit.envelope.v1',input.requestId,input.path,input.phase,input.jobId ?? null,input.intent,input.keyId])))) throw new Error('scheduler audit authentication failed');
    const bytes=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.scheduler-audit.event.v1',input.requestId,input.path,input.phase,input.jobId ?? null,input.intent,input.keyId])));
    const event={type:'request',requestId:input.requestId,path:input.path,phase:input.phase,...(input.jobId===undefined?{}:{jobId:input.jobId}),mutationDigest:input.intent,keyId:input.keyId};
    const id='scheduler:v2:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
    await this.env.JOURNAL.getByName('journal').append({id,payload:JSON.stringify(event)});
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
    try { await this.env.JOURNAL.getByName('journal').compact(); }
    catch { console.error(JSON.stringify({ event: 'audit_compaction_failed' })); }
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
