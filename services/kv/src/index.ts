import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { signSecret, verifySecret, verifyLegacy } from '../../shared/integrity';

type SecretData = Record<string, unknown>;
type VersionRow = { path: string; version: number; item_id: string; digest: string; created_at: string; deleted_at: string | null };
type PendingRow = { path: string; version: number; operation_id: string; digest: string | null; kind: string; created_at: string };
type VaultEnv = { INTEGRITY_KEY: string; VAULT: DurableObjectNamespace<Vault>; ADAPTER: Fetcher & {
  stageVersion(input: { operationId: string; path: string; version: number; data: SecretData }): Promise<{ itemId: string }>;
  findStagedVersion(input: { operationId: string }): Promise<{ itemId: string } | null>;
  readVersion(input: { itemId: string }): Promise<{ data: SecretData }>;
} };

function fail(message: string): never { throw new Error(message); }

/** One object owns the state and write ordering for a configured vault. */
export class Vault extends DurableObject<VaultEnv> {
  constructor(ctx: DurableObjectState, env: VaultEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS paths (path TEXT PRIMARY KEY, current_version INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0)`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS versions (path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL, deleted_at TEXT, PRIMARY KEY (path, version))`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS pending (path TEXT PRIMARY KEY, version INTEGER NOT NULL, operation_id TEXT UNIQUE NOT NULL, digest TEXT, kind TEXT NOT NULL, created_at TEXT NOT NULL)`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS audit_outbox (id TEXT PRIMARY KEY, action TEXT NOT NULL, path TEXT NOT NULL, version INTEGER, created_at TEXT NOT NULL)`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS operations (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL)`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS stage_attempts (operation_id TEXT PRIMARY KEY)`);
      ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS integrity_migration (id INTEGER PRIMARY KEY CHECK (id = 1), path TEXT NOT NULL, version INTEGER NOT NULL)`);
      const legacy = ctx.storage.sql.exec("SELECT path FROM versions WHERE length(digest) = 64 UNION ALL SELECT path FROM pending WHERE length(digest) = 64 LIMIT 1").toArray();
      if (legacy.length && await ctx.storage.getAlarm() === null) await ctx.storage.setAlarm(Date.now() + 1_000);
    });
  }

  async reserve(input: { path: string; cas?: number; operationId: string; digest: string | null; kind: 'write' | 'rotation' }): Promise<PendingRow> {
    const reservation = this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const finished = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0];
      if (finished) {
        if (finished.path !== input.path || (input.digest !== null && finished.digest !== input.digest)) fail('conflict: operation ID reused');
        const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', finished.path, finished.version).toArray()[0];
        return { path: row.path, version: row.version, operation_id: input.operationId, digest: input.digest, kind: input.kind, created_at: row.created_at };
      }
      const current = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
      const existing = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
      if (existing) {
        if (existing.operation_id !== input.operationId || existing.digest !== input.digest || existing.kind !== input.kind) fail('conflict: a write is pending');
        return existing;
      }
      if (input.kind === 'write' && current?.managed) fail('forbidden: managed credential');
      if (input.kind === 'rotation' && !current?.managed) fail('forbidden: credential is not managed');
      const version = current?.current_version ?? 0;
      if (input.cas !== undefined && (!Number.isSafeInteger(input.cas) || input.cas < 0 || input.cas !== version)) fail('conflict: check-and-set failed');
      const createdAt = new Date().toISOString();
      sql.exec('INSERT OR IGNORE INTO paths (path) VALUES (?)', input.path);
      sql.exec('INSERT INTO pending VALUES (?, ?, ?, ?, ?, ?)', input.path, version + 1, input.operationId, input.digest, input.kind, createdAt);
      return { path: input.path, version: version + 1, operation_id: input.operationId, digest: input.digest, kind: input.kind, created_at: createdAt };
    });
    if (input.kind === 'write' && await this.ctx.storage.getAlarm() === null) {
      await this.ctx.storage.setAlarm(Date.now() + 60_000);
    }
    return reservation;
  }

  async alarm(): Promise<void> {
    const cursor = this.ctx.storage.sql.exec<{ path: string; version: number }>('SELECT path, version FROM integrity_migration WHERE id = 1').toArray()[0];
    const versions = this.ctx.storage.sql.exec<VersionRow>(
      'SELECT * FROM versions WHERE length(digest) = 64 AND (path > ? OR (path = ? AND version > ?)) ORDER BY path, version LIMIT 100',
      cursor?.path ?? '', cursor?.path ?? '', cursor?.version ?? 0,
    ).toArray();
    for (const row of versions) {
      try {
        const actual = await this.env.ADAPTER.readVersion({ itemId: row.item_id });
        if (!await verifyLegacy(actual.data, row.digest)) continue;
        const tag = await signSecret(this.env.INTEGRITY_KEY, row.path, actual.data);
        this.migrateVersion({ row, tag });
      } catch {
        // Keep legacy records for retry when the vault becomes available.
      }
    }
    if (versions.length) {
      const last = versions[versions.length - 1];
      this.ctx.storage.sql.exec('INSERT INTO integrity_migration VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET path = excluded.path, version = excluded.version', last.path, last.version);
    } else {
      // A subsequent scan revisits failures without starving later records.
      this.ctx.storage.sql.exec('DELETE FROM integrity_migration WHERE id = 1');
    }
    const rows = this.ctx.storage.sql.exec<PendingRow>("SELECT * FROM pending WHERE kind = 'write'").toArray();
    for (const row of rows) {
      try {
        const staged = await this.env.ADAPTER.findStagedVersion({ operationId: row.operation_id });
        if (!staged || !row.digest) continue;
        const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
        const tag = await this.migratePending(row, actual.data);
        this.commit({ path: row.path, operationId: row.operation_id, itemId: staged.itemId, digest: tag });
      } catch {
        // Keep the reservation for the next reconciliation attempt.
      }
    }
    if (this.ctx.storage.sql.exec("SELECT path FROM pending WHERE kind = 'write' UNION ALL SELECT path FROM versions WHERE length(digest) = 64 LIMIT 1").toArray().length) {
      await this.ctx.storage.setAlarm(Date.now() + 300_000);
    }
  }

  migrateVersion(input: { row: VersionRow; tag: string }): void {
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const current = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', input.row.path, input.row.version).toArray()[0];
      if (!current || current.item_id !== input.row.item_id) fail('conflict: version changed');
      if (current.digest === input.tag) return;
      if (current.digest !== input.row.digest) fail('conflict: digest changed');
      sql.exec('UPDATE versions SET digest = ? WHERE path = ? AND version = ?', input.tag, input.row.path, input.row.version);
      sql.exec('UPDATE operations SET digest = ? WHERE path = ? AND version = ? AND digest = ?', input.tag, input.row.path, input.row.version, input.row.digest);
    });
  }

  async migratePending(row: PendingRow, data: SecretData): Promise<string> {
    if (!row.digest) fail('integrity: missing pending digest');
    if (row.digest.startsWith('hmac-sha256:')) {
      if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, data, row.digest)) fail('integrity: pending content differs');
      return row.digest;
    }
    if (!await verifyLegacy(data, row.digest)) fail('integrity: legacy pending content differs');
    const tag = await signSecret(this.env.INTEGRITY_KEY, row.path, data);
    this.ctx.storage.transactionSync(() => {
      const current = this.ctx.storage.sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', row.path).toArray()[0];
      if (!current || current.operation_id !== row.operation_id) fail('conflict: pending operation changed');
      if (current.digest === tag) return;
      if (current.digest !== row.digest) fail('conflict: pending digest changed');
      this.ctx.storage.sql.exec('UPDATE pending SET digest = ? WHERE path = ? AND operation_id = ?', tag, row.path, row.operation_id);
    });
    return tag;
  }

  commit(input: { path: string; operationId: string; itemId: string; digest: string }): VersionRow {
    return this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const finished = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0];
      if (finished) {
        const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', finished.path, finished.version).toArray()[0];
        if (finished.path !== input.path || finished.digest !== input.digest || row.item_id !== input.itemId) fail('conflict: operation ID reused');
        return row;
      }
      const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
      if (!pending || pending.operation_id !== input.operationId) fail('conflict: reservation not found');
      if (pending.digest !== null && pending.digest !== input.digest) fail('conflict: content changed');
      sql.exec('INSERT INTO versions VALUES (?, ?, ?, ?, ?, NULL)', input.path, pending.version, input.itemId, input.digest, pending.created_at);
      sql.exec('INSERT INTO operations VALUES (?, ?, ?, ?)', input.operationId, input.path, pending.version, input.digest);
      sql.exec('UPDATE paths SET current_version = ? WHERE path = ?', pending.version, input.path);
      sql.exec('DELETE FROM pending WHERE path = ?', input.path);
      sql.exec('INSERT INTO audit_outbox VALUES (?, ?, ?, ?, ?)', input.operationId, pending.kind, input.path, pending.version, new Date().toISOString());
      return { path: input.path, version: pending.version, item_id: input.itemId, digest: input.digest, created_at: pending.created_at, deleted_at: null };
    });
  }

  get(input: { path: string; version?: number }): VersionRow {
    const sql = this.ctx.storage.sql;
    const current = sql.exec<{ current_version: number }>('SELECT current_version FROM paths WHERE path = ?', input.path).toArray()[0];
    const version = input.version ?? current?.current_version;
    if (!version) fail('not_found: secret');
    const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', input.path, version).toArray()[0];
    if (!row || row.deleted_at) fail('not_found: secret version');
    return row;
  }

  list(input: { path: string }): string[] {
    const prefix = input.path ? input.path.replace(/\/+$/, '') + '/' : '';
    const rows = this.ctx.storage.sql.exec<{ path: string }>('SELECT path FROM paths WHERE current_version > 0 ORDER BY path').toArray();
    const keys = new Set<string>();
    for (const row of rows) {
      if (!row.path.startsWith(prefix)) continue;
      const rest = row.path.slice(prefix.length);
      if (!rest) continue;
      const slash = rest.indexOf('/');
      keys.add(slash < 0 ? rest : rest.slice(0, slash + 1));
    }
    return [...keys].sort();
  }

  delete(input: { path: string; requestId: string }): void {
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const current = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
      if (!current?.current_version) return;
      if (current.managed) fail('forbidden: managed credential');
      if (sql.exec('SELECT path FROM pending WHERE path = ?', input.path).toArray().length) fail('conflict: a write is pending');
      const now = new Date().toISOString();
      sql.exec('UPDATE versions SET deleted_at = ? WHERE path = ? AND version = ? AND deleted_at IS NULL', now, input.path, current.current_version);
      sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, ?, ?)', input.requestId, 'delete', input.path, current.current_version, now);
    });
  }

  markManaged(input: { path: string; requestId: string }): void {
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      sql.exec('INSERT OR IGNORE INTO paths (path) VALUES (?)', input.path);
      if (sql.exec('SELECT path FROM pending WHERE path = ?', input.path).toArray().length) fail('conflict: a write is pending');
      sql.exec('UPDATE paths SET managed = 1 WHERE path = ?', input.path);
      sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', input.requestId, 'manage', input.path, new Date().toISOString());
    });
  }

  pending(input: { path: string }): PendingRow | null {
    return this.ctx.storage.sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0] ?? null;
  }

  cancelRotation(input: { path: string; jobId: string }): void {
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      if (sql.exec('SELECT operation_id FROM operations WHERE operation_id = ?', input.jobId).toArray().length) fail('conflict: rotation already committed');
      const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
      if (!pending) return;
      if (pending.operation_id !== input.jobId || pending.kind !== 'rotation') fail('conflict: another operation is pending');
      sql.exec('DELETE FROM pending WHERE path = ? AND operation_id = ?', input.path, input.jobId);
      sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', `${input.jobId}:cancel`, 'rotation_cancel', input.path, new Date().toISOString());
    });
  }

  completed(input: { operationId: string }): { path: string; version: number; digest: string } | null {
    return this.ctx.storage.sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0] ?? null;
  }

  beginStage(input: { path: string; operationId: string }): boolean {
    return this.ctx.storage.transactionSync(() => {
      const pending = this.ctx.storage.sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
      if (!pending || pending.operation_id !== input.operationId) fail('conflict: reservation not found');
      const existing = this.ctx.storage.sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id = ?', input.operationId).toArray();
      if (existing.length) return false;
      this.ctx.storage.sql.exec('INSERT INTO stage_attempts VALUES (?)', input.operationId);
      return true;
    });
  }

  auditEvents(): Array<{ id: string; action: string; path: string; version: number | null; created_at: string }> {
    return this.ctx.storage.sql.exec<{ id: string; action: string; path: string; version: number | null; created_at: string }>('SELECT * FROM audit_outbox ORDER BY created_at LIMIT 100').toArray();
  }

  ackAudit(input: { ids: string[] }): void {
    this.ctx.storage.transactionSync(() => { for (const id of input.ids) this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', id); });
  }
}

export default class KvWorker extends WorkerEntrypoint<VaultEnv> {
  private vault() { return this.env.VAULT.getByName('default'); }

  async write(input: { path: string; data: SecretData; cas?: number; requestId?: string }) {
    const operationId = input.requestId ?? crypto.randomUUID();
    const contentDigest = await signSecret(this.env.INTEGRITY_KEY, input.path, input.data);
    const completed = await this.vault().completed({ operationId });
    if (completed) {
      if (completed.path !== input.path) fail('conflict: operation ID reused');
      const row = await this.vault().get({ path: input.path, version: completed.version });
      if (completed.digest !== contentDigest) {
        if (!await verifyLegacy(input.data, completed.digest)) fail('conflict: operation ID reused');
        const actual = await this.env.ADAPTER.readVersion({ itemId: row.item_id });
        if (!await verifyLegacy(actual.data, row.digest)) fail('integrity: legacy secret content differs');
        await this.vault().migrateVersion({ row, tag: contentDigest });
      }
      return { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version };
    }
    const previous = await this.vault().pending({ path: input.path });
    if (previous?.kind === 'write' && previous.operation_id === operationId && previous.digest && !previous.digest.startsWith('hmac-sha256:')) {
      await this.vault().migratePending(previous, input.data);
    }
    if (previous?.kind === 'write' && previous.operation_id !== operationId) {
      const staged = await this.env.ADAPTER.findStagedVersion({ operationId: previous.operation_id });
      if (staged) await this.recover({ path: input.path });
    }
    const reservation = await this.vault().reserve({ path: input.path, cas: input.cas, operationId, digest: contentDigest, kind: 'write' });
    const found = await this.env.ADAPTER.findStagedVersion({ operationId });
    let staged = found;
    if (!staged) {
      const firstAttempt = await this.vault().beginStage({ path: input.path, operationId });
      if (!firstAttempt) fail('needs_recovery: staged item not yet confirmed');
      staged = await this.env.ADAPTER.stageVersion({ operationId, path: input.path, version: reservation.version, data: input.data });
    }
    const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
    if (!await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, contentDigest)) fail('integrity: staged content differs');
    const row = await this.vault().commit({ path: input.path, operationId, itemId: staged.itemId, digest: contentDigest });
    return { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version };
  }

  async read(input: { path: string; version?: number }) {
    const row = await this.vault().get(input);
    const result = await this.env.ADAPTER.readVersion({ itemId: row.item_id });
    if (row.digest.startsWith('hmac-sha256:')) {
      if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, result.data, row.digest)) fail('integrity: secret content differs');
    } else {
      if (!await verifyLegacy(result.data, row.digest)) fail('integrity: legacy secret content differs');
      const tag = await signSecret(this.env.INTEGRITY_KEY, row.path, result.data);
      await this.vault().migrateVersion({ row, tag });
    }
    return { data: result.data, metadata: { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version } };
  }

  async list(input: { path: string }) { return { keys: await this.vault().list(input) }; }
  async delete(input: { path: string; requestId?: string }) { return this.vault().delete({ path: input.path, requestId: input.requestId ?? crypto.randomUUID() }); }
  async recover(input: { path: string }) {
    const pending = await this.vault().pending(input);
    if (!pending || pending.kind !== 'write' || !pending.digest) fail('not_found: pending write');
    const staged = await this.env.ADAPTER.findStagedVersion({ operationId: pending.operation_id });
    if (!staged) fail('needs_recovery: staged item not yet confirmed');
    const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
    const tag = await this.vault().migratePending(pending, actual.data);
    return this.vault().commit({ path: input.path, operationId: pending.operation_id, itemId: staged.itemId, digest: tag });
  }
}

export class RotationKV extends WorkerEntrypoint<VaultEnv> {
  private vault() { return this.env.VAULT.getByName('default'); }
  async markManaged(input: { path: string; requestId?: string }) { return this.vault().markManaged({ path: input.path, requestId: input.requestId ?? crypto.randomUUID() }); }
  async reserveRotation(input: { path: string; jobId: string }) { return this.vault().reserve({ path: input.path, operationId: input.jobId, digest: null, kind: 'rotation' }); }
  async promoteRotation(input: { path: string; jobId: string; itemId: string; digest: string }) {
    const actual = await this.env.ADAPTER.readVersion({ itemId: input.itemId });
    if (!await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, input.digest)) fail('integrity: staged rotation content differs');
    return this.vault().commit({ path: input.path, operationId: input.jobId, itemId: input.itemId, digest: input.digest });
  }
  async pending(input: { path: string }) { return this.vault().pending(input); }
  async cancelRotation(input: { path: string; jobId: string }) { return this.vault().cancelRotation(input); }
}

export class AuditKV extends WorkerEntrypoint<VaultEnv> {
  private vault() { return this.env.VAULT.getByName('default'); }
  async auditEvents() { return this.vault().auditEvents(); }
  async ackAudit(input: { ids: string[] }) { return this.vault().ackAudit(input); }
}
