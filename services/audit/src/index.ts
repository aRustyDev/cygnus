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
}

export class AuditJournal extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY, payload TEXT NOT NULL, recorded_at TEXT NOT NULL, exported INTEGER NOT NULL DEFAULT 0
      )`);
    });
  }

  async append(input: { id: string; payload: string }): Promise<void> {
    const sql = this.ctx.storage.sql;
    const existing = sql.exec<{ payload: string }>("SELECT payload FROM events WHERE id = ?", input.id).toArray()[0];
    if (existing && existing.payload !== input.payload) throw new Error("audit event ID conflict");
    if (!existing) sql.exec("INSERT INTO events (id, payload, recorded_at) VALUES (?, ?, ?)", input.id, input.payload, new Date().toISOString());
    await this.ctx.storage.setAlarm(Date.now() + 1000);
  }

  async drain(): Promise<void> {
    const events = await this.env.KV.auditEvents();
    for (const event of events) {
      const payload = JSON.stringify({ type: "mutation", ...event });
      await this.append({ id: `mutation:${event.id}`, payload });
    }
    if (events.length) await this.env.KV.ackAudit({ ids: events.map((event) => event.id) });
    const pending = this.ctx.storage.sql.exec<{ id: string; payload: string; recorded_at: string }>(
      "SELECT id, payload, recorded_at FROM events WHERE exported = 0 ORDER BY rowid LIMIT 100",
    ).toArray();
    for (const event of pending) {
      const output = JSON.stringify({ ...JSON.parse(event.payload), recorded_at: event.recorded_at });
      await this.env.AUDIT_BUCKET.put(`audit/${encodeURIComponent(event.id)}.json`, output, {
        httpMetadata: { contentType: "application/json" },
      });
      this.ctx.storage.sql.exec("UPDATE events SET exported = 1 WHERE id = ? AND payload = ?", event.id, event.payload);
    }
    if (events.length === 100 || pending.length === 100) await this.ctx.storage.setAlarm(Date.now() + 1000);
  }

  async alarm(): Promise<void> {
    await this.drain();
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
    await this.drain();
  }
}
