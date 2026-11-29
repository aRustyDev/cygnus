import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';

type Admission = { id: string; epoch: number; kind: string };
type Issue = { jobId: string; path: string; version: number; accountId: string; serviceTokenId: string; epoch: number; admissionId: string };
type Publication = { operationId: string; path: string; version: number; itemId: string; digest: string };
interface Env { OPERATIONS: DurableObjectNamespace<OperationsState>; OPERATIONS_ARCHIVE: R2Bucket }

/** State in this namespace must never be included in a vault or scheduler restore. */
export class OperationsState extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS control (id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL, maintenance INTEGER NOT NULL)');
      ctx.storage.sql.exec('INSERT OR IGNORE INTO control VALUES (1, 1, 0)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS token_registry (id TEXT PRIMARY KEY, generation INTEGER NOT NULL DEFAULT 0)');
      const tokenColumns = ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(token_registry)').toArray();
      if (!tokenColumns.some(column => column.name === 'generation')) ctx.storage.sql.exec('ALTER TABLE token_registry ADD COLUMN generation INTEGER NOT NULL DEFAULT 0');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS token_writers (token_id TEXT NOT NULL, admission_id TEXT NOT NULL, PRIMARY KEY(token_id, admission_id))');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS token_replay (id INTEGER PRIMARY KEY CHECK (id = 1), cursor TEXT NOT NULL)');
      const replayColumns = ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(token_replay)').toArray();
      if (!replayColumns.some(column => column.name === 'next_generation')) ctx.storage.sql.exec('ALTER TABLE token_replay ADD COLUMN next_generation INTEGER NOT NULL DEFAULT 0');
      ctx.storage.sql.exec("INSERT OR IGNORE INTO token_replay (id, cursor, next_generation) VALUES (1, '', 0)");
      ctx.storage.sql.exec('UPDATE token_replay SET next_generation = MAX(next_generation, COALESCE((SELECT MAX(generation) FROM token_registry), 0)) WHERE id = 1');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS admissions (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS issuer_attempts (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, account_id TEXT NOT NULL, token_id TEXT NOT NULL, admission_id TEXT NOT NULL, created_at TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS vault_publications (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0, UNIQUE(path, version))');
      ctx.storage.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS vault_publication_pending ON vault_publications(path) WHERE completed = 0');
      const columns = ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(issuer_attempts)').toArray();
      if (!columns.some(column => column.name === 'settled')) ctx.storage.sql.exec('ALTER TABLE issuer_attempts ADD COLUMN settled INTEGER NOT NULL DEFAULT 0');
      if (!columns.some(column => column.name === 'version')) ctx.storage.sql.exec('ALTER TABLE issuer_attempts ADD COLUMN version INTEGER');
      ctx.storage.sql.exec('DROP INDEX IF EXISTS issuer_target_locked');
      ctx.storage.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS issuer_target_unsettled ON issuer_attempts(account_id, token_id) WHERE settled = 0');
    });
  }

  private async archivePublication(input: Publication, phase: 'prepared' | 'completed'): Promise<void> {
    const key = `publications/${encodeURIComponent(input.operationId)}/${phase}.json`;
    const content = JSON.stringify({ ...input, phase });
    let written: R2Object | null = null;
    try {
      written = await this.env.OPERATIONS_ARCHIVE.put(key, content, {
        onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' },
      });
    } catch (error) {
      if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error;
    }
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: publication archive differs');
    }
  }

  async preparePublication(input: Publication): Promise<void> {
    if (!input.operationId || !input.path || !Number.isSafeInteger(input.version) || input.version < 1 || !input.itemId || !input.digest) throw new Error('invalid vault publication');
    const admissionId = crypto.randomUUID();
    this.begin({ id: admissionId, kind: 'publication-prepare' });
    let archiveStarted = false;
    try {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const existing = sql.exec<{ path: string; version: number; item_id: string; digest: string }>('SELECT path, version, item_id, digest FROM vault_publications WHERE operation_id = ?', input.operationId).toArray()[0];
        if (existing) {
          if (existing.path !== input.path || existing.version !== input.version || existing.item_id !== input.itemId || existing.digest !== input.digest) throw new Error('conflict: publication differs');
          return;
        }
        if (sql.exec('SELECT operation_id FROM vault_publications WHERE path = ? AND completed = 0', input.path).toArray().length) throw new Error('conflict: publication pending');
        const issuer = sql.exec<{ job_id: string; version: number | null }>('SELECT job_id, version FROM issuer_attempts WHERE path = ? AND settled = 0', input.path).toArray();
        if (issuer.some(attempt => attempt.job_id !== input.operationId || attempt.version !== input.version)) throw new Error('conflict: another issuer attempt is unresolved');
        const highWater = sql.exec<{ version: number }>('SELECT COALESCE(MAX(version), 0) AS version FROM vault_publications WHERE path = ?', input.path).one().version;
        if (input.version <= highWater) throw new Error('conflict: vault version is not above publication high-water mark');
        sql.exec('INSERT INTO vault_publications (operation_id, path, version, item_id, digest) VALUES (?, ?, ?, ?, ?)', input.operationId, input.path, input.version, input.itemId, input.digest);
      });
      archiveStarted = true;
      await this.archivePublication(input, 'prepared');
      this.finish({ id: admissionId });
    } catch (error) {
      if (!archiveStarted) this.finish({ id: admissionId });
      throw error;
    }
  }

  async completePublication(input: Publication): Promise<void> {
    const admissionId = crypto.randomUUID();
    this.begin({ id: admissionId, kind: 'publication-complete' });
    let archiveStarted = false;
    try {
      const row = this.ctx.storage.sql.exec<{ path: string; version: number; item_id: string; digest: string }>('SELECT path, version, item_id, digest FROM vault_publications WHERE operation_id = ?', input.operationId).toArray()[0];
      if (!row || row.path !== input.path || row.version !== input.version || row.item_id !== input.itemId || row.digest !== input.digest) throw new Error('conflict: publication differs');
      archiveStarted = true;
      await this.archivePublication(input, 'completed');
      this.ctx.storage.sql.exec('UPDATE vault_publications SET completed = 1 WHERE operation_id = ?', input.operationId);
      this.finish({ id: admissionId });
    } catch (error) {
      if (!archiveStarted) this.finish({ id: admissionId });
      throw error;
    }
  }

  publicationHighWater(input: { path: string }): number {
    if (!input.path) throw new Error('invalid publication path');
    return this.ctx.storage.sql.exec<{ version: number }>('SELECT COALESCE(MAX(version), 0) AS version FROM vault_publications WHERE path = ?', input.path).one().version;
  }

  publicationRecord(input: { operationId: string }): { operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number } | null {
    return this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number }>(
      'SELECT * FROM vault_publications WHERE operation_id = ?', input.operationId,
    ).toArray()[0] ?? null;
  }

  publicationRecords(input: { after?: string; limit: number }): Array<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number }> {
    if (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 100 || (input.after !== undefined && typeof input.after !== 'string')) throw new Error('invalid publication page');
    return this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number }>(
      'SELECT * FROM vault_publications WHERE operation_id > ? ORDER BY operation_id LIMIT ?', input.after ?? '', input.limit,
    ).toArray();
  }

  registerToken(input: { id: string; admissionId: string }): void {
    if (!/^[0-9a-f]{64}$/.test(input.id) || !input.admissionId) throw new Error('invalid token object id or admission');
    this.ctx.storage.transactionSync(() => {
      const admission = this.ctx.storage.sql.exec<{ completed: number }>('SELECT completed FROM admissions WHERE id = ?', input.admissionId).toArray()[0];
      if (!admission || admission.completed) throw new Error('conflict: token writer admission not active');
      const existing = this.ctx.storage.sql.exec('SELECT token_id FROM token_writers WHERE token_id = ? AND admission_id = ?', input.id, input.admissionId).toArray();
      if (existing.length) return;
      const generation = this.ctx.storage.sql.exec<{ next_generation: number }>('UPDATE token_replay SET next_generation = next_generation + 1 WHERE id = 1 RETURNING next_generation').one().next_generation;
      this.ctx.storage.sql.exec(`INSERT INTO token_registry (id, generation) VALUES (?, ?)
        ON CONFLICT(id) DO UPDATE SET generation = excluded.generation`, input.id, generation);
      this.ctx.storage.sql.exec('INSERT INTO token_writers (token_id, admission_id) VALUES (?, ?)', input.id, input.admissionId);
    });
  }

  endTokenWrite(input: { id: string; admissionId: string }): void {
    this.ctx.storage.sql.exec('DELETE FROM token_writers WHERE token_id = ? AND admission_id = ?', input.id, input.admissionId);
  }

  removeTokenIfIdle(input: { id: string; generation: number }): boolean {
    return this.ctx.storage.transactionSync(() => {
      const result = this.ctx.storage.sql.exec('DELETE FROM token_registry WHERE id = ? AND generation = ? AND NOT EXISTS (SELECT 1 FROM token_writers WHERE token_id = ?) RETURNING id', input.id, input.generation, input.id).toArray();
      return result.length === 1;
    });
  }

  nextTokenBatch(): Array<{ id: string; generation: number }> {
    return this.ctx.storage.transactionSync(() => {
      const cursor = this.ctx.storage.sql.exec<{ cursor: string }>('SELECT cursor FROM token_replay WHERE id = 1').one().cursor;
      const rows = this.ctx.storage.sql.exec<{ id: string; generation: number }>('SELECT id, generation FROM token_registry WHERE id > ? ORDER BY id LIMIT 100', cursor).toArray();
      this.ctx.storage.sql.exec('UPDATE token_replay SET cursor = ? WHERE id = 1', rows.length === 100 ? rows[rows.length - 1].id : '');
      return rows;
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

  async claimIssue(input: Issue): Promise<boolean> {
    if (!input.jobId || !input.path || !Number.isSafeInteger(input.version) || input.version < 1 || !input.accountId || !input.serviceTokenId) throw new Error('invalid issuance claim');
    const claimed = this.ctx.storage.transactionSync(() => {
      this.assertEpoch({ id: input.admissionId, epoch: input.epoch });
      const old = this.ctx.storage.sql.exec('SELECT job_id FROM issuer_attempts WHERE job_id = ?', input.jobId).toArray()[0];
      if (old) return false;
      if (input.version <= this.publicationHighWater({ path: input.path })) throw new Error('conflict: issuer version is at or below the independent publication high-water mark');
      const target = this.ctx.storage.sql.exec('SELECT job_id FROM issuer_attempts WHERE account_id = ? AND token_id = ? AND settled = 0', input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase()).toArray()[0];
      if (target) throw new Error('conflict: issuer target has a previous attempt');
      this.ctx.storage.sql.exec('INSERT INTO issuer_attempts (job_id, path, account_id, token_id, admission_id, created_at, version) VALUES (?, ?, ?, ?, ?, ?, ?)', input.jobId, input.path, input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase(), input.admissionId, new Date().toISOString(), input.version);
      return true;
    });
    if (!claimed) return false;
    const record = JSON.stringify({ jobId: input.jobId, path: input.path, version: input.version, accountId: input.accountId.toLowerCase(),
      serviceTokenId: input.serviceTokenId.toLowerCase(), admissionId: input.admissionId, epoch: input.epoch });
    const written = await this.env.OPERATIONS_ARCHIVE.put(`issuance/${encodeURIComponent(input.jobId)}/attempt.json`, record,
      { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } });
    if (!written) throw new Error('conflict: issuer attempt archive already exists');
    return true;
  }

  async recordReceipt(input: { jobId: string; digest: string }): Promise<void> {
    if (!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) throw new Error('invalid issuer receipt');
    const attempt = this.ctx.storage.sql.exec<{ job_id: string }>('SELECT job_id FROM issuer_attempts WHERE job_id = ?', input.jobId).toArray()[0];
    if (!attempt) throw new Error('conflict: issuer attempt missing');
    const key = `issuance/${encodeURIComponent(input.jobId)}/receipt.json`;
    const content = JSON.stringify({ jobId: input.jobId, digest: input.digest });
    const written = await this.env.OPERATIONS_ARCHIVE.put(key, content,
      { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } });
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: issuer receipt archive differs');
    }
  }

  completeIssue(input: { jobId: string; admissionId: string }): void {
    this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql.exec<{ admission_id: string }>('SELECT admission_id FROM issuer_attempts WHERE job_id = ?', input.jobId).toArray()[0];
      if (!row || row.admission_id !== input.admissionId) throw new Error('conflict: issuer claim does not match admission');
      this.ctx.storage.sql.exec('UPDATE issuer_attempts SET settled = 1 WHERE job_id = ?', input.jobId);
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', input.admissionId);
    });
  }
}

export default class Operations extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }
  private state() { return this.env.OPERATIONS.getByName('control'); }
  status() { return this.state().status(); }
  preparePublication(input: Publication) { return this.state().preparePublication(input); }
  completePublication(input: Publication) { return this.state().completePublication(input); }
  publicationHighWater(input: { path: string }) { return this.state().publicationHighWater(input); }
  publicationRecord(input: { operationId: string }) { return this.state().publicationRecord(input); }
  publicationRecords(input: { after?: string; limit: number }) { return this.state().publicationRecords(input); }
  registerToken(input: { id: string; admissionId: string }) { return this.state().registerToken(input); }
  endTokenWrite(input: { id: string; admissionId: string }) { return this.state().endTokenWrite(input); }
  removeTokenIfIdle(input: { id: string; generation: number }) { return this.state().removeTokenIfIdle(input); }
  nextTokenBatch() { return this.state().nextTokenBatch(); }
  begin(input: { id: string; kind: string }) { return this.state().begin(input); }
  assertEpoch(input: { id: string; epoch: number }) { return this.state().assertEpoch(input); }
  finish(input: { id: string }) { return this.state().finish(input); }
  claimIssue(input: Issue) { return this.state().claimIssue(input); }
  completeIssue(input: { jobId: string; admissionId: string }) { return this.state().completeIssue(input); }
  recordReceipt(input: { jobId: string; digest: string }) { return this.state().recordReceipt(input); }
}

/** Only an authenticated administrative entrypoint should be bound to this service. */
export class OperationsAdmin extends WorkerEntrypoint<Env> {
  private state() { return this.env.OPERATIONS.getByName('control'); }
  status() { return this.state().status(); }
  pause() { return this.state().pause(); }
}
