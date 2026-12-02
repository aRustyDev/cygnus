import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { captureMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';
import { observeSourceManifest, type SourceManifestSpec } from '../../shared/v2-source-manifest';
import { signSecret, verifySecret } from '../../shared/integrity';

type SecretData = Record<string, unknown>;
type VersionRow = { path: string; version: number; item_id: string; digest: string; created_at: string; deleted_at: string | null };
type PendingRow = { path: string; version: number; operation_id: string; digest: string | null; kind: string; created_at: string };
type Deletion = { operationId: string; path: string; version: number; deletedAt: string };
type BootstrapVersion = { operationId: string; version: number; itemId: string; digest: string; createdAt: string; deletedAt: string | null };
type BootstrapSnapshot = { path: string; currentVersion: number; managed: boolean; versions: BootstrapVersion[] };
type VaultEnv = { INTEGRITY_KEY: string; V2_SOURCE_MANIFEST_KEY?: string; VAULT: DurableObjectNamespace<Vault>; ADAPTER: Fetcher & {
  stageVersion(input: { operationId: string; path: string; version: number; data: SecretData }): Promise<{ itemId: string }>;
  findStagedVersion(input: { operationId: string }): Promise<{ itemId: string } | null>;
  findAfterLocalStage?(input: { operationId: string }): Promise<{ itemId: string } | null>;
  readVersion(input: { itemId: string }): Promise<{ data: SecretData }>;
}; MIGRATION_OPERATIONS?: {
  sourceState(input: { id: string; epoch: number }): Promise<{epoch:number;bookmark:string;end:number;maintenance:true;outstanding:1}>;
}; OPERATIONS: {
  begin(input: { id: string; kind: string }): Promise<{ id: string; epoch: number }>;
  status(): Promise<{ maintenance: boolean }>;
  finish(input: { id: string }): Promise<void>;
  preparePublication(input: { operationId: string; path: string; version: number; itemId: string; digest: string }): Promise<void>;
  completePublication(input: { operationId: string; path: string; version: number; itemId: string; digest: string }): Promise<void>;
  publicationRecord(input: { operationId: string }): Promise<{ path: string; version: number } | null>;
  publicationHighWater(input: { path: string }): Promise<number>;
  prepareDeletion(input: Deletion): Promise<void>;
  completeDeletion(input: Deletion): Promise<void>;
  deletionStatus(input: { path: string; version: number }): Promise<Deletion | null>;
  deletionStatuses(input: { path: string; versions: number[] }): Promise<Array<Deletion & { completed: boolean }>>;
}; RECOVERY_OPERATIONS: {
  finish(input: { id: string }): Promise<void>;
  beginQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string }): Promise<{ id: string; epoch: number }>;
  authorizeQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string; epoch: number }): Promise<{ schedulerRevision: number }>;
  authorizeBootstrap(input: { id: string; path: string }): Promise<void>;
  authorizeBridgeCutover(input: { id: string }): Promise<void>;
  consumeRestore(input: { id: string; target: 'vault' | 'scheduler' }): Promise<{ bookmark: string }>;
  recordRestoreBaseline(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void>;
  recordRestoreUndo(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void>;
  authorizeRestoreVerification(input: { id: string; target: 'vault' | 'scheduler' }): Promise<void>;
  recordRestoreVerified(input: { id: string; target: 'vault' | 'scheduler'; operator: string; requestId: string }): Promise<void>;
} };

function fail(message: string): never { throw new Error(message); }

export const VAULT_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS paths (path TEXT PRIMARY KEY, current_version INTEGER NOT NULL DEFAULT 0, managed INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS versions (path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL, created_at TEXT NOT NULL, deleted_at TEXT, PRIMARY KEY (path, version))`,
  `CREATE TABLE IF NOT EXISTS pending (path TEXT PRIMARY KEY, version INTEGER NOT NULL, operation_id TEXT UNIQUE NOT NULL, digest TEXT, kind TEXT NOT NULL, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS audit_outbox (id TEXT PRIMARY KEY, action TEXT NOT NULL, path TEXT NOT NULL, version INTEGER, created_at TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS operations (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS stage_attempts (operation_id TEXT PRIMARY KEY)`,
  `CREATE TABLE IF NOT EXISTS rotation_receipts (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS publication_outbox (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS deletion_outbox (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL UNIQUE, version INTEGER NOT NULL, deleted_at TEXT NOT NULL, committed INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS quarantined_paths (path TEXT PRIMARY KEY, job_id TEXT NOT NULL)`,
] as const;

/** One object owns the state and write ordering for a configured vault. */
export class Vault extends DurableObject<VaultEnv> {
  constructor(ctx: DurableObjectState, env: VaultEnv, deferSchema = false) {
    super(ctx, env);
    if (!deferSchema) ctx.blockConcurrencyWhile(async () => {
      for (const statement of VAULT_SCHEMA) ctx.storage.sql.exec(statement);
    });
  }

  protected operationLedger = () => this.env.OPERATIONS;

  // V2 checks its local stop synchronously in the active-pointer transaction.
  protected assertPublicationCommit = (): void => {};

  protected scheduleRecovery = async (deadline: number): Promise<void> => {
    const existing=await this.ctx.storage.getAlarm();
    if (existing===null || existing>deadline) await this.ctx.storage.setAlarm(deadline);
  };

  async reserve(input: { path: string; cas?: number; operationId: string; digest: string | null; kind: 'write' | 'rotation' }): Promise<PendingRow> {
    return this.guardMutation('reserve', () => this.reserveAdmitted(input), input);
  }

  protected reserveAdmitted = async (input: { path: string; cas?: number; operationId: string; digest: string | null; kind: 'write' | 'rotation' }): Promise<PendingRow> => {
      const highWater = await this.operationLedger().publicationHighWater({ path: input.path });
      const publication = await this.operationLedger().publicationRecord({ operationId: input.operationId });
      const reservation = this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        if (sql.exec('SELECT path FROM quarantined_paths WHERE path = ?', input.path).toArray().length) fail('conflict: path is quarantined');
        const finished = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0];
        if (finished) {
          if (finished.path !== input.path) fail('conflict: operation ID reused');
          const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', finished.path, finished.version).toArray()[0];
          return { path: row.path, version: row.version, operation_id: input.operationId, digest: input.digest, kind: input.kind, created_at: row.created_at };
        }
        if (sql.exec('SELECT path FROM deletion_outbox WHERE path = ?', input.path).toArray().length) fail('conflict: deletion is pending');
        const current = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
        const existing = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (existing) {
          if (existing.operation_id !== input.operationId || existing.digest !== input.digest || existing.kind !== input.kind) fail('conflict: a write is pending');
          if (existing.version <= highWater && (!publication || publication.path !== input.path || publication.version !== existing.version)) fail('conflict: reserved version is at or below the independent publication high-water mark');
          return existing;
        }
        if (input.kind === 'write' && current?.managed) fail('forbidden: managed credential');
        if (input.kind === 'rotation' && !current?.managed) fail('forbidden: credential is not managed');
        const version = current?.current_version ?? 0;
        if (version + 1 <= highWater) fail('conflict: version is at or below the independent publication high-water mark');
        if (input.cas !== undefined && (!Number.isSafeInteger(input.cas) || input.cas < 0 || input.cas !== version)) fail('conflict: check-and-set failed');
        const createdAt = new Date().toISOString();
        sql.exec('INSERT OR IGNORE INTO paths (path) VALUES (?)', input.path);
        sql.exec('INSERT INTO pending VALUES (?, ?, ?, ?, ?, ?)', input.path, version + 1, input.operationId, input.digest, input.kind, createdAt);
        return { path: input.path, version: version + 1, operation_id: input.operationId, digest: input.digest, kind: input.kind, created_at: createdAt };
      });
      if (input.kind === 'write') await this.scheduleRecovery(Date.now() + 60_000);
      return reservation;
  };

  protected guardMutation = async <T>(kind: string, operation: () => Promise<T>, _input?: unknown): Promise<T> => {
    const id = crypto.randomUUID();
    await this.operationLedger().begin({ id, kind: `vault-${kind}` });
    try { return await operation(); }
    finally { await this.operationLedger().finish({ id }); }
  };

  async alarm(): Promise<void> {
    const admissionId = crypto.randomUUID();
    try {
      await this.operationLedger().begin({ id: admissionId, kind: 'vault-alarm' });
    } catch {
      // Do not mutate the target database while maintenance may restore it.
      // A future resume protocol must explicitly rearm stranded alarms.
      throw new Error('maintenance: vault alarm admission unavailable');
    }
    try {
      const publications = this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; item_id: string; digest: string }>(
        'SELECT * FROM publication_outbox ORDER BY operation_id LIMIT 100',
      ).toArray();
      for (const row of publications) {
        try {
          await this.operationLedger().completePublication({ operationId: row.operation_id, path: row.path, version: row.version, itemId: row.item_id, digest: row.digest });
          await this.ackPublication({ operationId: row.operation_id });
        } catch {
          // Keep the outbox entry until the independent archive confirms it.
        }
      }
      const deletions = this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; deleted_at: string }>(
        'SELECT operation_id, path, version, deleted_at FROM deletion_outbox ORDER BY operation_id LIMIT 100',
      ).toArray();
      for (const row of deletions) {
        try { await this.processDeletion({ operationId: row.operation_id, path: row.path, version: row.version, deletedAt: row.deleted_at }); }
        catch { /* Retain the deletion until its tombstone and pointer state are reconciled. */ }
      }
      const rows = this.ctx.storage.sql.exec<PendingRow>("SELECT * FROM pending WHERE kind = 'write'").toArray();
      for (const row of rows) {
        try {
          if (await this.cancelUnstarted({ path: row.path, operationId: row.operation_id })) continue;
          const staged = await this.env.ADAPTER.findStagedVersion({ operationId: row.operation_id });
          if (!staged || !row.digest) continue;
          const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
          if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, actual.data, row.digest, 0, row.operation_id)) fail('integrity: pending content differs');
          const tag = await signSecret(this.env.INTEGRITY_KEY, row.path, actual.data, row.version, staged.itemId);
          await this.commit({ path: row.path, operationId: row.operation_id, itemId: staged.itemId, digest: tag, pendingDigest: row.digest });
        } catch {
          // Keep the reservation for the next reconciliation attempt.
        }
      }
      if (this.ctx.storage.sql.exec("SELECT path FROM pending WHERE kind = 'write' LIMIT 1").toArray().length ||
          this.ctx.storage.sql.exec('SELECT operation_id FROM publication_outbox LIMIT 1').toArray().length ||
          this.ctx.storage.sql.exec('SELECT operation_id FROM deletion_outbox LIMIT 1').toArray().length) {
        await this.ctx.storage.setAlarm(Date.now() + 300_000);
      }
    } finally {
      await this.operationLedger().finish({ id: admissionId });
    }
  }

  async ensureRecoveryAlarm(): Promise<void> {
    return this.guardMutation('rearm', async () => {
      const sql = this.ctx.storage.sql;
      const pending = sql.exec("SELECT path FROM pending WHERE kind = 'write' LIMIT 1").toArray().length ||
        sql.exec('SELECT operation_id FROM publication_outbox LIMIT 1').toArray().length ||
        sql.exec('SELECT operation_id FROM deletion_outbox LIMIT 1').toArray().length;
      if (!pending) return;
      const deadline = Date.now() + 1000;
      const existing = await this.ctx.storage.getAlarm();
      if (existing === null || existing > deadline) await this.ctx.storage.setAlarm(deadline);
    });
  }

  async currentBookmark(): Promise<string> {
    return this.ctx.storage.getCurrentBookmark();
  }

  async applyRestore(input: { id: string }): Promise<void> {
    const permit = await this.env.RECOVERY_OPERATIONS.consumeRestore({ id: input.id, target: 'vault' });
    // Persist a unique marker after the selected bookmark. Its absence after
    // restart proves the SQLite state crossed this point in the restore.
    this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS cygnus_restore_markers (id TEXT PRIMARY KEY)');
    this.ctx.storage.sql.exec('INSERT INTO cygnus_restore_markers (id) VALUES (?)', input.id);
    await this.ctx.storage.sync();
    const baseline = await this.ctx.storage.getCurrentBookmark();
    if (permit.bookmark >= baseline) throw new Error('conflict: restore bookmark does not precede marker');
    if (!this.ctx.storage.sql.exec('SELECT id FROM cygnus_restore_markers WHERE id = ?', input.id).toArray().length) throw new Error('conflict: restore marker missing');
    await this.env.RECOVERY_OPERATIONS.recordRestoreBaseline({ id: input.id, target: 'vault', bookmark: baseline });
    const undo = await this.ctx.storage.onNextSessionRestoreBookmark(permit.bookmark);
    try { await this.env.RECOVERY_OPERATIONS.recordRestoreUndo({ id: input.id, target: 'vault', bookmark: undo }); }
    finally { this.ctx.abort('Restore scheduled; maintenance remains active'); }
  }

  async verifyRestore(input: { id: string; operator: string; requestId: string }): Promise<void> {
    await this.env.RECOVERY_OPERATIONS.authorizeRestoreVerification({ id: input.id, target: 'vault' });
    const table = this.ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'cygnus_restore_markers'").toArray();
    if (table.length && this.ctx.storage.sql.exec('SELECT id FROM cygnus_restore_markers WHERE id = ?', input.id).toArray().length) {
      throw new Error('conflict: target has not crossed the restore marker');
    }
    await this.env.RECOVERY_OPERATIONS.recordRestoreVerified({ ...input, target: 'vault' });
  }

  async bookmarkForTime(input: { timestamp: number }): Promise<string> {
    if (!Number.isSafeInteger(input.timestamp) || input.timestamp < 0) fail('invalid bookmark time');
    return this.ctx.storage.getBookmarkForTime(input.timestamp);
  }

  recoveryPaths(input: { after?: string; limit: number }): Array<{ path: string; current_version: number | null; managed: number | null }> {
    if (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 100 || (input.after !== undefined && typeof input.after !== 'string')) fail('invalid recovery page');
    return this.ctx.storage.sql.exec<{ path: string; current_version: number | null; managed: number | null }>(
      `SELECT inventory.path, paths.current_version, paths.managed FROM
       (SELECT path FROM paths UNION SELECT path FROM quarantined_paths) inventory
       LEFT JOIN paths ON paths.path = inventory.path WHERE inventory.path > ? ORDER BY inventory.path LIMIT ?`, input.after ?? '', input.limit,
    ).toArray();
  }

  recoveryQuarantine(input: { path: string }): string | null {
    if (!input.path) fail('invalid recovery path');
    return this.ctx.storage.sql.exec<{ job_id: string }>('SELECT job_id FROM quarantined_paths WHERE path = ?', input.path).toArray()[0]?.job_id ?? null;
  }

  retirementTargetClear(input: { path: string }): boolean {
    if (!input || typeof input.path !== 'string' || !input.path) fail('invalid recovery path');
    const sql = this.ctx.storage.sql;
    for (const table of ['pending', 'publication_outbox', 'deletion_outbox', 'quarantined_paths']) {
      if (sql.exec(`SELECT path FROM ${table} WHERE path = ? LIMIT 1`, input.path).toArray().length) return false;
    }
    return true;
  }

  recoveryPath(input: { path: string }): { currentVersion: number; managed: boolean; pending: PendingRow | null } | null {
    if (typeof input.path !== 'string' || !input.path) fail('invalid recovery path');
    const sql = this.ctx.storage.sql;
    const row = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
    if (!row) return null;
    return { currentVersion: row.current_version, managed: !!row.managed, pending: this.pending(input) };
  }

  recoveryVersions(input: { path: string; afterVersion?: number; limit: number }): VersionRow[] {
    if (typeof input.path !== 'string' || !input.path || !Number.isInteger(input.limit) || input.limit < 1 || input.limit > 100 ||
        (input.afterVersion !== undefined && (!Number.isSafeInteger(input.afterVersion) || input.afterVersion < 0))) fail('invalid recovery page');
    return this.ctx.storage.sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version > ? ORDER BY version LIMIT ?',
      input.path, input.afterVersion ?? 0, input.limit).toArray();
  }

  /** Read only, bounded source inventory under an externally held v1 fence. */
  async migrationSnapshot(input: { id: string; epoch: number; operationsBookmark: string }): Promise<{bookmark:string;snapshot:string}> {
    const migration = this.env.MIGRATION_OPERATIONS;
    if (!migration || !input || typeof input.operationsBookmark !== 'string' || !input.operationsBookmark) fail('conflict: migration authority unavailable');
    const source = await migration.sourceState(input);
    if (source.bookmark !== input.operationsBookmark) fail('conflict: operations migration bookmark changed');
    const bookmark = await this.currentBookmark();
    const capture = () => {
      const data = captureMigrationRows(this.ctx.storage.sql,vaultMigrationSchema);
      const snapshot = JSON.stringify(['cygnus.v2-vault-state.v1', data]);
      if (new TextEncoder().encode(snapshot).byteLength > 2_000_000) fail('conflict: migration inventory exceeds bound');
      return snapshot;
    };
    const snapshot = capture();
    const after = await migration.sourceState(input);
    if (JSON.stringify(after) !== JSON.stringify(source) || await this.currentBookmark() !== bookmark || capture() !== snapshot) fail('conflict: vault migration inventory changed');
    return {bookmark,snapshot};
  }

  /** Additive observation only. Existing capture and bookmark checks remain unchanged. */
  async observeMigrationState(input:{id:string;epoch:number;operationsBookmark:string;expectedSourceIdentity:string}) {
    const migration=this.env.MIGRATION_OPERATIONS,key=this.env.V2_SOURCE_MANIFEST_KEY;
    if(!migration || !input || typeof input.id!=='string' || !input.id || input.id.length>128 || !Number.isSafeInteger(input.epoch) || input.epoch<1 || typeof input.operationsBookmark!=='string' || !input.operationsBookmark || input.operationsBookmark.length>1024 || !/^sha256:[0-9a-f]{64}$/.test(input.expectedSourceIdentity) || typeof key!=='string' || key===this.env.INTEGRITY_KEY) fail('conflict: migration observation unavailable');
    const objectId=this.ctx.id.toString();if(!/^[0-9a-f]{64}$/.test(objectId))fail('conflict: migration source unavailable');
    const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v1-migration-source.v1','vault',objectId])));
    const identity='sha256:'+Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
    if(identity!==input.expectedSourceIdentity)fail('conflict: migration source differs');
    const check=async()=>{const state=await migration.sourceState({id:input.id,epoch:input.epoch});if(!state || state.epoch!==input.epoch || state.maintenance!==true || state.outstanding!==1 || state.bookmark!==input.operationsBookmark || !Number.isSafeInteger(state.end) || state.end<0)fail('conflict: migration source fence unavailable');return state;};
    const before=await check();
    // Workerd exposes this runtime-owned table in sqlite_schema but forbids
    // reading it. It may remain after a previously scheduled alarm is cleared.
    if(this.ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE name='_cf_METADATA' LIMIT 1").toArray().length) fail('conflict: diagnostic unavailable: _cf_METADATA is inaccessible, including after an alarm is cleared');
    // This schema is deployment-managed, never provided by the caller.
    const vaultSourceManifest:SourceManifestSpec={
      contract:'cygnus.v1-vault-source-schema.v1',
      objects:VAULT_SCHEMA.map((sql,index)=>({type:'table' as const,name:vaultMigrationSchema[index].name,tbl_name:vaultMigrationSchema[index].name,sql:sql.replace(' IF NOT EXISTS','')})),
      tables:vaultMigrationSchema.map(table=>({name:table.name,columns:table.columns.map(c=>c.name),validateRow:row=>table.columns.every(c=>{
        const value=row[c.name];return value===null ? !!c.nullable : c.type==='TEXT' ? typeof value==='string' && new TextEncoder().encode(value).length<=100_000 : Number.isSafeInteger(value);
      }) && new TextEncoder().encode(JSON.stringify(row)).length<=100_000})),
    };
    // The helper uses a narrower structural storage interface than Workers types.
    const storage=this.ctx.storage as unknown as Parameters<typeof observeSourceManifest>[0];
    const first=await observeSourceManifest(storage,vaultSourceManifest,key);
    if(JSON.stringify(before)!==JSON.stringify(await check()))fail('conflict: migration source fence changed');
    const second=await observeSourceManifest(storage,vaultSourceManifest,key);
    if(JSON.stringify(first)!==JSON.stringify(second) || JSON.stringify(before)!==JSON.stringify(await check()))fail('conflict: migration observation changed');
    const body=JSON.stringify(['cygnus.v1-vault-observation.v1',identity,input.id,input.epoch,input.operationsBookmark,before.end,first.tag,first.rows,first.bytes]);
    const signingKey=await crypto.subtle.importKey('raw',Uint8Array.from(atob(key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const signature=new Uint8Array(await crypto.subtle.sign('HMAC',signingKey,new TextEncoder().encode(body)));
    if(JSON.stringify(before)!==JSON.stringify(await check()) || JSON.stringify(first)!==JSON.stringify(await observeSourceManifest(storage,vaultSourceManifest,key)) || JSON.stringify(before)!==JSON.stringify(await check()))fail('conflict: migration observation changed');
    return {format:'cygnus.v1-vault-observation.v1',identity,sourceLease:{id:input.id,epoch:input.epoch},operationsBookmark:input.operationsBookmark,end:before.end,state:first,tag:'hmac-sha256:v1:'+Array.from(signature,x=>x.toString(16).padStart(2,'0')).join(''),activationAuthorized:false as const};
  }

  bootstrapSnapshot(input: { path: string }): BootstrapSnapshot {
    if (!input.path) fail('invalid bootstrap path');
    const sql = this.ctx.storage.sql;
    const path = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
    if (!path || !path.current_version) fail('not_found: secret');
    for (const table of ['pending', 'publication_outbox', 'deletion_outbox', 'quarantined_paths']) {
      if (sql.exec(`SELECT path FROM ${table} WHERE path = ? LIMIT 1`, input.path).toArray().length) fail('conflict: path has unresolved work');
    }
    const rows = sql.exec<VersionRow & { operation_id: string | null; operation_digest: string | null }>(`SELECT v.*, o.operation_id, o.digest AS operation_digest FROM versions v
      LEFT JOIN operations o ON o.path = v.path AND o.version = v.version WHERE v.path = ? ORDER BY v.version`, input.path).toArray();
    if (!rows.length || rows[rows.length - 1].version !== path.current_version ||
        rows.some((row, index) => !row.operation_id || row.operation_digest !== row.digest || (index > 0 && rows[index - 1].version >= row.version))) fail('integrity: incomplete version metadata');
    return { path: input.path, currentVersion: path.current_version, managed: !!path.managed,
      versions: rows.map(row => ({ operationId: row.operation_id!, version: row.version, itemId: row.item_id, digest: row.digest, createdAt: row.created_at, deletedAt: row.deleted_at })) };
  }

  bridgeCutoverSnapshot(): BootstrapSnapshot[] {
    const sql = this.ctx.storage.sql;
    // V1 is deliberately bounded and accepts only fully settled ordinary KV.
    for (const table of ['pending', 'publication_outbox', 'deletion_outbox', 'quarantined_paths', 'audit_outbox']) {
      if (sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length) fail('conflict: vault has unresolved work');
    }
    const paths = sql.exec<{ path: string; managed: number }>('SELECT path, managed FROM paths ORDER BY path LIMIT 9').toArray();
    if (!paths.length || paths.length > 8 || paths.some(row => row.managed)) fail('conflict: cutover inventory unsupported');
    const versionCount = sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM versions').toArray()[0].count;
    if (versionCount > 8) fail('conflict: cutover inventory exceeds limit');
    if (sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM operations').toArray()[0].count !== versionCount ||
        sql.exec('SELECT s.operation_id FROM stage_attempts s LEFT JOIN operations o ON o.operation_id = s.operation_id WHERE o.operation_id IS NULL LIMIT 1').toArray().length ||
        sql.exec('SELECT operation_id FROM rotation_receipts LIMIT 1').toArray().length) fail('conflict: cutover operation inventory differs');
    const snapshots = paths.map(row => this.bootstrapSnapshot({ path: row.path }));
    if (snapshots.reduce((total, snapshot) => total + snapshot.versions.length, 0) !== versionCount) fail('conflict: cutover version inventory differs');
    return snapshots;
  }

  async commit(input: { path: string; operationId: string; itemId: string; digest: string; pendingDigest?: string; rotationReceipt?: string }): Promise<VersionRow> {
    return this.guardMutation('commit', () => this.commitAdmitted(input), input);
  }

  protected commitAdmitted = async (input: { path: string; operationId: string; itemId: string; digest: string; pendingDigest?: string; rotationReceipt?: string }): Promise<VersionRow> => {
      const sql = this.ctx.storage.sql;
      const prior = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0];
      const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
      if (prior) {
        const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', prior.path, prior.version).toArray()[0];
        if (prior.path !== input.path || prior.digest !== input.digest || !row || row.item_id !== input.itemId) fail('conflict: operation ID reused');
        // Existing deployments contain committed versions predating the ledger.
        // They require a separate trusted bootstrap for restore reconciliation.
        if (!await this.operationLedger().publicationRecord({ operationId: input.operationId })) return row;
      } else {
        if (!pending || pending.operation_id !== input.operationId) fail('conflict: reservation not found');
        if (pending.digest !== null && pending.digest !== input.pendingDigest) fail('conflict: content changed');
        if (pending.kind === 'rotation') {
          const receipt = sql.exec<{ digest: string }>('SELECT digest FROM rotation_receipts WHERE operation_id = ? AND path = ? AND version = ?', input.operationId, input.path, pending.version).toArray()[0];
          if (!receipt || receipt.digest !== input.rotationReceipt) fail('integrity: rotation receipt missing or changed');
        }
      }
      const publication = { operationId: input.operationId, path: input.path, version: prior?.version ?? pending!.version, itemId: input.itemId, digest: input.digest };
      await this.operationLedger().preparePublication(publication);
      await this.scheduleRecovery(Date.now() + 1000);
      const result = this.ctx.storage.transactionSync(() => {
        this.assertPublicationCommit();
        const sql = this.ctx.storage.sql;
        if (sql.exec('SELECT path FROM quarantined_paths WHERE path = ?', input.path).toArray().length) fail('conflict: path is quarantined');
        const finished = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0];
        if (finished) {
          const row = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', finished.path, finished.version).toArray()[0];
          if (finished.path !== input.path || finished.digest !== input.digest || row.item_id !== input.itemId) fail('conflict: operation ID reused');
          return row;
        }
        const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (!pending || pending.operation_id !== input.operationId) fail('conflict: reservation not found');
        if (pending.digest !== null && pending.digest !== input.pendingDigest) fail('conflict: content changed');
        if (pending.kind === 'rotation') {
          const receipt = sql.exec<{ digest: string }>('SELECT digest FROM rotation_receipts WHERE operation_id = ? AND path = ? AND version = ?', input.operationId, input.path, pending.version).toArray()[0];
          if (!receipt || receipt.digest !== input.rotationReceipt) fail('integrity: rotation receipt missing or changed');
        }
        sql.exec('INSERT INTO versions VALUES (?, ?, ?, ?, ?, NULL)', input.path, pending.version, input.itemId, input.digest, pending.created_at);
        sql.exec('INSERT INTO operations VALUES (?, ?, ?, ?)', input.operationId, input.path, pending.version, input.digest);
        sql.exec('INSERT INTO publication_outbox VALUES (?, ?, ?, ?, ?)', input.operationId, input.path, pending.version, input.itemId, input.digest);
        sql.exec('UPDATE paths SET current_version = ? WHERE path = ?', pending.version, input.path);
        sql.exec('DELETE FROM pending WHERE path = ?', input.path);
        sql.exec('INSERT INTO audit_outbox VALUES (?, ?, ?, ?, ?)', input.operationId, pending.kind, input.path, pending.version, new Date().toISOString());
        return { path: input.path, version: pending.version, item_id: input.itemId, digest: input.digest, created_at: pending.created_at, deleted_at: null };
      });
      await this.operationLedger().completePublication(publication);
      this.#ackPublicationAdmitted({ operationId: input.operationId });
      return result;
  };

  async ackPublication(input: { operationId: string }): Promise<void> {
    return this.guardMutation('ackPublication', async () => this.#ackPublicationAdmitted(input), input);
  }

  #ackPublicationAdmitted(input: { operationId: string }): void {
    this.ctx.storage.sql.exec('DELETE FROM publication_outbox WHERE operation_id = ?', input.operationId);
  }

  get(input: { path: string; version?: number }): VersionRow {
    const sql = this.ctx.storage.sql;
    if (sql.exec('SELECT path FROM quarantined_paths WHERE path = ?', input.path).toArray().length) fail('conflict: path is quarantined');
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

  async delete(input: { path: string; requestId: string }): Promise<void> {
    return this.guardMutation('delete', async () => {
      const sql = this.ctx.storage.sql;
      const current = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
      if (!current?.current_version) return;
      if (current.managed) fail('forbidden: managed credential');
      if (sql.exec('SELECT path FROM pending WHERE path = ?', input.path).toArray().length) fail('conflict: a write is pending');
      const version = sql.exec<VersionRow>('SELECT * FROM versions WHERE path = ? AND version = ?', input.path, current.current_version).toArray()[0];
      if (!version) fail('integrity: current version missing');
      const existing = await this.operationLedger().deletionStatus({ path: input.path, version: current.current_version });
      const proposed: Deletion = existing ?? { operationId: input.requestId, path: input.path, version: current.current_version, deletedAt: version.deleted_at ?? new Date().toISOString() };
      await this.scheduleRecovery(Date.now() + 1000);
      const row = this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const latest = sql.exec<{ current_version: number; managed: number }>('SELECT current_version, managed FROM paths WHERE path = ?', input.path).toArray()[0];
        if (!latest || latest.current_version !== current.current_version || latest.managed) fail('conflict: current version changed');
        if (sql.exec('SELECT path FROM pending WHERE path = ?', input.path).toArray().length) fail('conflict: a write is pending');
        const pending = sql.exec<{ operation_id: string; path: string; version: number; deleted_at: string }>('SELECT operation_id, path, version, deleted_at FROM deletion_outbox WHERE path = ?', input.path).toArray()[0];
        if (pending) return { operationId: pending.operation_id, path: pending.path, version: pending.version, deletedAt: pending.deleted_at };
        sql.exec('INSERT INTO deletion_outbox (operation_id, path, version, deleted_at) VALUES (?, ?, ?, ?)', proposed.operationId, proposed.path, proposed.version, proposed.deletedAt);
        return proposed;
      });
      await this.#processDeletionAdmitted(row);
    }, input);
  }

  async processDeletion(input: Deletion): Promise<void> {
    return this.guardMutation('processDeletion', () => this.#processDeletionAdmitted(input), input);
  }

  async #processDeletionAdmitted(input: Deletion): Promise<void> {
      await this.operationLedger().prepareDeletion(input);
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const outbox = sql.exec<{ path: string; version: number; deleted_at: string }>('SELECT path, version, deleted_at FROM deletion_outbox WHERE operation_id = ?', input.operationId).toArray()[0];
        const row = sql.exec<{ deleted_at: string | null }>('SELECT deleted_at FROM versions WHERE path = ? AND version = ?', input.path, input.version).toArray()[0];
        if (!outbox && row?.deleted_at === input.deletedAt) return;
        if (!outbox || outbox.path !== input.path || outbox.version !== input.version || outbox.deleted_at !== input.deletedAt) fail('conflict: deletion changed');
        if (!row || (row.deleted_at && row.deleted_at !== input.deletedAt)) fail('conflict: deleted version changed');
        sql.exec('UPDATE versions SET deleted_at = ? WHERE path = ? AND version = ?', input.deletedAt, input.path, input.version);
        sql.exec('UPDATE deletion_outbox SET committed = 1 WHERE operation_id = ?', input.operationId);
        sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, ?, ?)', input.operationId, 'delete', input.path, input.version, input.deletedAt);
      });
      await this.operationLedger().completeDeletion(input);
      this.ctx.storage.sql.exec('DELETE FROM deletion_outbox WHERE operation_id = ? AND committed = 1', input.operationId);
  }

  async markManaged(input: { path: string; requestId: string }): Promise<void> {
    return this.guardMutation('markManaged', async () => {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        if (sql.exec('SELECT path FROM quarantined_paths WHERE path = ?', input.path).toArray().length) fail('conflict: path is quarantined');
        sql.exec('INSERT OR IGNORE INTO paths (path) VALUES (?)', input.path);
        if (sql.exec('SELECT path FROM pending WHERE path = ?', input.path).toArray().length) fail('conflict: a write is pending');
        sql.exec('UPDATE paths SET managed = 1 WHERE path = ?', input.path);
        sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', input.requestId, 'manage', input.path, new Date().toISOString());
      });
    }, input);
  }

  async quarantineRotation(input: { path: string; jobId: string; requestId: string }): Promise<void> {
    return this.guardMutation('quarantine', async () => {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const row = sql.exec<{ job_id: string }>('SELECT job_id FROM quarantined_paths WHERE path = ?', input.path).toArray()[0];
        if (row && row.job_id !== input.jobId) fail('conflict: path is quarantined by another job');
        if (!row) sql.exec('INSERT INTO quarantined_paths VALUES (?, ?)', input.path, input.jobId);
        sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', `${input.requestId}:quarantine`, 'rotation_quarantine', input.path, new Date().toISOString());
      });
    }, input);
  }

  async reapplyQuarantine(input: { path: string; jobId: string; requestId: string; admissionId: string; epoch: number }): Promise<void> {
    await this.env.RECOVERY_OPERATIONS.authorizeQuarantineReapply({ id: input.admissionId, target: 'vault', path: input.path, jobId: input.jobId, epoch: input.epoch });
    this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const row = sql.exec<{ job_id: string }>('SELECT job_id FROM quarantined_paths WHERE path = ?', input.path).toArray()[0];
      if (row && row.job_id !== input.jobId) fail('conflict: path is quarantined by another job');
      if (!row) {
        sql.exec('INSERT INTO quarantined_paths VALUES (?, ?)', input.path, input.jobId);
        sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', `${input.requestId}:reapply`, 'rotation_quarantine_reapplied', input.path, new Date().toISOString());
      }
    });
  }

  pending(input: { path: string }): PendingRow | null {
    return this.ctx.storage.sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0] ?? null;
  }

  async cancelRotation(input: { path: string; jobId: string }): Promise<void> {
    return this.guardMutation('cancelRotation', () => this.cancelRotationAdmitted(input), input);
  }

  protected cancelRotationAdmitted = async (input: { path: string; jobId: string }): Promise<void> => {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        if (sql.exec('SELECT operation_id FROM operations WHERE operation_id = ?', input.jobId).toArray().length) fail('conflict: rotation already committed');
        const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (!pending) return;
        if (pending.operation_id !== input.jobId || pending.kind !== 'rotation') fail('conflict: another operation is pending');
        sql.exec('DELETE FROM pending WHERE path = ? AND operation_id = ?', input.path, input.jobId);
        sql.exec('INSERT OR IGNORE INTO audit_outbox VALUES (?, ?, ?, NULL, ?)', `${input.jobId}:cancel`, 'rotation_cancel', input.path, new Date().toISOString());
      });
  };

  completed(input: { operationId: string }): { path: string; version: number; digest: string } | null {
    return this.ctx.storage.sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM operations WHERE operation_id = ?', input.operationId).toArray()[0] ?? null;
  }

  async recordRotationReceipt(input: { path: string; jobId: string; version: number; digest: string }): Promise<void> {
    return this.guardMutation('recordRotationReceipt', async () => {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (!pending || pending.kind !== 'rotation' || pending.operation_id !== input.jobId || pending.version !== input.version) fail('conflict: rotation reservation not found');
        if (!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) fail('integrity: invalid rotation receipt');
        const old = sql.exec<{ path: string; version: number; digest: string }>('SELECT path, version, digest FROM rotation_receipts WHERE operation_id = ?', input.jobId).toArray()[0];
        if (old && (old.path !== input.path || old.version !== input.version || old.digest !== input.digest)) fail('conflict: rotation receipt differs');
        if (!old) sql.exec('INSERT INTO rotation_receipts VALUES (?, ?, ?, ?)', input.jobId, input.path, input.version, input.digest);
      });
    }, input);
  }

  rotationReceipt(input: { path: string; jobId: string; version: number }): string | null {
    return this.ctx.storage.sql.exec<{ digest: string }>('SELECT digest FROM rotation_receipts WHERE operation_id = ? AND path = ? AND version = ?', input.jobId, input.path, input.version).toArray()[0]?.digest ?? null;
  }

  async cancelUnstarted(input: { path: string; operationId: string }): Promise<boolean> {
    return this.guardMutation('cancelUnstarted', () => this.cancelUnstartedAdmitted(input), input);
  }

  protected cancelUnstartedAdmitted = async (input: { path: string; operationId: string }): Promise<boolean> => {
      return this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const pending = sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (!pending || pending.operation_id !== input.operationId || pending.kind !== 'write') return false;
        if (sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id = ?', input.operationId).toArray().length) return false;
        sql.exec('DELETE FROM pending WHERE path = ? AND operation_id = ?', input.path, input.operationId);
        return true;
      });
  };

  async beginStage(input: { path: string; operationId: string }): Promise<boolean> {
    return this.guardMutation('beginStage', () => this.beginStageAdmitted(input), input);
  }

  protected beginStageAdmitted = async (input: { path: string; operationId: string }): Promise<boolean> => {
      return this.ctx.storage.transactionSync(() => {
        const pending = this.ctx.storage.sql.exec<PendingRow>('SELECT * FROM pending WHERE path = ?', input.path).toArray()[0];
        if (!pending || pending.operation_id !== input.operationId) fail('conflict: reservation not found');
        const existing = this.ctx.storage.sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id = ?', input.operationId).toArray();
        if (existing.length) return false;
        this.ctx.storage.sql.exec('INSERT INTO stage_attempts VALUES (?)', input.operationId);
        return true;
      });
  };

  auditEvents(): Array<{ id: string; action: string; path: string; version: number | null; created_at: string }> {
    return this.ctx.storage.sql.exec<{ id: string; action: string; path: string; version: number | null; created_at: string }>('SELECT * FROM audit_outbox ORDER BY created_at LIMIT 100').toArray();
  }

  async ackAudit(input: { ids: string[] }): Promise<void> {
    return this.guardMutation('ackAudit', async () => {
      this.ctx.storage.transactionSync(() => { for (const id of input.ids) this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', id); });
    }, input);
  }
}

export default class KvWorker extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }

  async scheduled(): Promise<void> {
    try {
      if ((await this.env.OPERATIONS.status()).maintenance) return;
      await this.#vault().ensureRecoveryAlarm();
    } catch (error) {
      console.error(JSON.stringify({ event: 'vault_rearm_failed' }));
      throw error;
    }
  }

  async write(input: { path: string; data: SecretData; cas?: number; requestId?: string }) {
    const operationId = input.requestId ?? crypto.randomUUID();
    const contentDigest = await signSecret(this.env.INTEGRITY_KEY, input.path, input.data, 0, operationId);
    const completed = await this.#vault().completed({ operationId });
    if (completed) {
      if (completed.path !== input.path) fail('conflict: operation ID reused');
      const row = await this.#vault().get({ path: input.path, version: completed.version });
      if (await this.env.OPERATIONS.deletionStatus({ path: row.path, version: row.version })) fail('not_found: secret version');
      if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, input.data, row.digest, row.version, row.item_id)) fail('conflict: operation ID reused');
      await this.#vault().commit({ path: input.path, operationId, itemId: row.item_id, digest: row.digest });
      return { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version };
    }
    const previous = await this.#vault().pending({ path: input.path });
    if (previous?.kind === 'write' && previous.operation_id !== operationId) {
      if (!await this.#vault().cancelUnstarted({ path: input.path, operationId: previous.operation_id })) {
        const staged = await this.env.ADAPTER.findStagedVersion({ operationId: previous.operation_id });
        if (staged) await this.recover({ path: input.path });
      }
    }
    const reservation = await this.#vault().reserve({ path: input.path, cas: input.cas, operationId, digest: contentDigest, kind: 'write' });
    let found: { itemId: string } | null;
    try { found = await this.env.ADAPTER.findStagedVersion({ operationId }); }
    catch (error) {
      await this.#vault().cancelUnstarted({ path: input.path, operationId });
      throw error;
    }
    let staged = found;
    if (!staged) {
      const admissionId = `1password-stage:${operationId}`;
      await this.env.OPERATIONS.begin({ id: admissionId, kind: '1password-stage' });
      let stageStarted = false;
      try {
        const firstAttempt = await this.#vault().beginStage({ path: input.path, operationId });
        if (!firstAttempt) fail('needs_recovery: staged item not yet confirmed');
        stageStarted = true;
        staged = await this.env.ADAPTER.stageVersion({ operationId, path: input.path, version: reservation.version, data: input.data });
        await this.env.OPERATIONS.finish({ id: admissionId });
      } catch (error) {
        // A failed RPC can leave an upstream create in flight. Keep its admission
        // until it is reconciled, but release a claim that never called stage.
        if (!stageStarted) await this.env.OPERATIONS.finish({ id: admissionId });
        throw error;
      }
    }
    const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
    if (!await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, contentDigest, 0, operationId)) fail('integrity: staged content differs');
    const digest = await signSecret(this.env.INTEGRITY_KEY, input.path, actual.data, reservation.version, staged.itemId);
    const row = await this.#vault().commit({ path: input.path, operationId, itemId: staged.itemId, digest, pendingDigest: contentDigest });
    return { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version };
  }

  async read(input: { path: string; version?: number }) {
    const row = await this.#vault().get(input);
    if (await this.env.OPERATIONS.deletionStatus({ path: row.path, version: row.version })) fail('not_found: secret version');
    const result = await this.env.ADAPTER.readVersion({ itemId: row.item_id });
    if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, result.data, row.digest, row.version, row.item_id)) fail('integrity: secret content differs or requires trusted re-import');
    return { data: result.data, metadata: { created_time: row.created_at, deletion_time: row.deleted_at ?? '', destroyed: false, version: row.version } };
  }

  async list(input: { path: string }) { return { keys: await this.#vault().list(input) }; }
  async delete(input: { path: string; requestId?: string }) { return this.#vault().delete({ path: input.path, requestId: input.requestId ?? crypto.randomUUID() }); }
  async recover(input: { path: string }) {
    const pending = await this.#vault().pending(input);
    if (!pending || pending.kind !== 'write' || !pending.digest) fail('not_found: pending write');
    const staged = await this.env.ADAPTER.findStagedVersion({ operationId: pending.operation_id });
    if (!staged) fail('needs_recovery: staged item not yet confirmed');
    const actual = await this.env.ADAPTER.readVersion({ itemId: staged.itemId });
    if (!await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, pending.digest, 0, pending.operation_id)) fail('integrity: pending content differs');
    const digest = await signSecret(this.env.INTEGRITY_KEY, input.path, actual.data, pending.version, staged.itemId);
    return this.#vault().commit({ path: input.path, operationId: pending.operation_id, itemId: staged.itemId, digest, pendingDigest: pending.digest });
  }
}

export class RotationKV extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  async markManaged(input: { path: string; requestId?: string }) { return this.#vault().markManaged({ path: input.path, requestId: input.requestId ?? crypto.randomUUID() }); }
  async quarantineRotation(input: { path: string; jobId: string; requestId: string }) { return this.#vault().quarantineRotation(input); }
  async reserveRotation(input: { path: string; jobId: string }) { return this.#vault().reserve({ path: input.path, operationId: input.jobId, digest: null, kind: 'rotation' }); }
  async getReceipt(input: { path: string; jobId: string; version: number }) { return this.#vault().rotationReceipt(input); }
  async promoteRotation(input: { path: string; jobId: string; itemId: string; digest: string }) {
    const actual = await this.env.ADAPTER.readVersion({ itemId: input.itemId });
    const pending = await this.#vault().pending({ path: input.path });
    const completed = await this.#vault().completed({ operationId: input.jobId });
    const version = pending?.operation_id === input.jobId ? pending.version : completed?.path === input.path ? completed.version : undefined;
    if (!version || !await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, input.digest, version, input.itemId)) fail('integrity: staged rotation content differs');
    const receipt = await this.#vault().rotationReceipt({ path: input.path, jobId: input.jobId, version });
    if (!receipt || !await verifySecret(this.env.INTEGRITY_KEY, input.path, actual.data, receipt, version, `rotation-receipt:${input.jobId}`)) fail('integrity: rotation receipt missing or content differs');
    return this.#vault().commit({ path: input.path, operationId: input.jobId, itemId: input.itemId, digest: input.digest, rotationReceipt: receipt });
  }
  async pending(input: { path: string }) { return this.#vault().pending(input); }
  async cancelRotation(input: { path: string; jobId: string }) { return this.#vault().cancelRotation(input); }
}

// Exposes only receipt registration and lookup to the issuer, never KV promotion.
export class IssuerKV extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  async recordReceipt(input: { path: string; jobId: string; version: number; digest: string }) { return this.#vault().recordRotationReceipt(input); }
  async getReceipt(input: { path: string; jobId: string; version: number }) { return this.#vault().rotationReceipt(input); }
}

export class AuditKV extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  async auditEvents() { return this.#vault().auditEvents(); }
  async ackAudit(input: { ids: string[] }) { return this.#vault().ackAudit(input); }
}

/** Bind only to the migration coordinator, never the public gateway. */
export class VaultMigrationSource extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  async sourceIdentity() {
    const objectId=this.env.VAULT.idFromName('default').toString();
    if (!/^[0-9a-f]{64}$/.test(objectId)) fail('invalid vault source identity');
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v1-migration-source.v1','vault',objectId])));
    return 'sha256:'+Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
  }
  async capture(input: {id:string;epoch:number;operationsBookmark:string}): Promise<{bookmark:string;snapshot:string}> {
    const before = await this.#vault().migrationSnapshot(input);
    const parsed = JSON.parse(before.snapshot) as [string, Array<[string, Array<Record<string, unknown>>]>];
    const table = (name: string) => parsed[1].find(([key]) => key === name)?.[1] ?? [];
    const verifiedReceipts = new Set<string>();
    for (const row of table('versions')) {
      if (typeof row.path !== 'string' || typeof row.item_id !== 'string' || typeof row.digest !== 'string' || !Number.isSafeInteger(row.version)) fail('integrity: migration version invalid');
      const item = await this.env.ADAPTER.readVersion({itemId:row.item_id});
      if (!await verifySecret(this.env.INTEGRITY_KEY,row.path,item.data,row.digest,row.version as number,row.item_id)) fail('integrity: migration item mismatch');
      const operation = table('operations').find(x => x.path === row.path && x.version === row.version);
      const receipt = operation && table('rotation_receipts').find(x => x.operation_id === operation.operation_id && x.path === row.path && x.version === row.version);
      if (receipt) {
        if (typeof receipt.operation_id !== 'string' || typeof receipt.digest !== 'string' || !await verifySecret(this.env.INTEGRITY_KEY,row.path,item.data,receipt.digest,row.version as number,`rotation-receipt:${receipt.operation_id}`)) fail('integrity: migration rotation receipt mismatch');
        verifiedReceipts.add(receipt.operation_id);
      }
    }
    for (const row of table('pending')) {
      if (typeof row.path !== 'string' || typeof row.operation_id !== 'string' || !Number.isSafeInteger(row.version) || !['write','rotation'].includes(String(row.kind))) fail('integrity: migration reservation invalid');
      const staged = await this.env.ADAPTER.findStagedVersion({operationId:row.operation_id});
      if (!staged) continue; // Absence is not proof of a failed issuer call.
      const item = await this.env.ADAPTER.readVersion({itemId:staged.itemId});
      const receipt = table('rotation_receipts').find(x => x.operation_id === row.operation_id && x.path === row.path && x.version === row.version);
      const digest = row.kind === 'write' ? row.digest : receipt?.digest;
      const binding = row.kind === 'write' ? row.operation_id : `rotation-receipt:${row.operation_id}`;
      const version = row.kind === 'write' ? 0 : row.version as number;
      if (typeof digest !== 'string' || !await verifySecret(this.env.INTEGRITY_KEY,row.path,item.data,digest,version,binding)) fail('integrity: migration staged item mismatch');
      if (row.kind === 'rotation') verifiedReceipts.add(row.operation_id);
    }
    for (const receipt of table('rotation_receipts')) {
      if (typeof receipt.operation_id !== 'string' || typeof receipt.path !== 'string' || !Number.isSafeInteger(receipt.version) ||
          typeof receipt.digest !== 'string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(receipt.digest)) fail('integrity: migration rotation receipt invalid');
      if (!verifiedReceipts.has(receipt.operation_id)) fail('conflict: migration rotation receipt unresolved');
    }
    const after = await this.#vault().migrationSnapshot(input);
    if (JSON.stringify(before) !== JSON.stringify(after)) fail('conflict: migration inventory changed');
    return before;
  }
}

/** Separate, optional diagnostic binding; never a migration authorization. */
export class VaultMigrationObservation extends WorkerEntrypoint<VaultEnv> {
  observeState(input:{id:string;epoch:number;operationsBookmark:string;expectedSourceIdentity:string}) { return this.env.VAULT.getByName('default').observeMigrationState(input); }
}

// Read-only recovery entrypoint. Restoration remains unavailable until all
// requests and background operations participate in the maintenance fence.
export class VaultRecovery extends WorkerEntrypoint<VaultEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  currentBookmark() { return this.#vault().currentBookmark(); }
  retirementTargetClear(input: { path: string }) { return this.#vault().retirementTargetClear(input); }
  async captureBridgeCutover(input: { id: string }): Promise<BootstrapSnapshot[]> {
    await this.env.RECOVERY_OPERATIONS.authorizeBridgeCutover(input);
    const snapshot = await this.#vault().bridgeCutoverSnapshot();
    for (const path of snapshot) for (const row of path.versions) {
      const { data } = await this.env.ADAPTER.readVersion({ itemId: row.itemId });
      if (!await verifySecret(this.env.INTEGRITY_KEY, path.path, data, row.digest, row.version, row.itemId)) fail('integrity: cutover item mismatch');
    }
    await this.env.RECOVERY_OPERATIONS.authorizeBridgeCutover(input);
    const after = await this.#vault().bridgeCutoverSnapshot();
    if (JSON.stringify(after) !== JSON.stringify(snapshot)) fail('conflict: cutover inventory changed');
    return snapshot;
  }
  async reapplyQuarantine(input: { path: string; jobId: string; requestId: string }): Promise<void> {
    const id = crypto.randomUUID();
    const admission = await this.env.RECOVERY_OPERATIONS.beginQuarantineReapply({ id, target: 'vault', path: input.path, jobId: input.jobId });
    await this.#vault().reapplyQuarantine({ ...input, admissionId: id, epoch: admission.epoch });
    await this.env.RECOVERY_OPERATIONS.finish({ id });
  }
  applyRestore(input: { id: string }) { return this.#vault().applyRestore(input); }
  verifyRestore(input: { id: string; operator: string; requestId: string }) { return this.#vault().verifyRestore(input); }
  bookmarkForTime(input: { timestamp: number }) { return this.#vault().bookmarkForTime(input); }
  paths(input: { after?: string; limit: number }) { return this.#vault().recoveryPaths(input); }
  quarantineStatus(input: { path: string }) { return this.#vault().recoveryQuarantine(input); }
  async inspect(input: { path: string }) {
    const row = await this.#vault().recoveryPath(input);
    if (!row) return null;
    const deletion = row.currentVersion ? await this.env.OPERATIONS.deletionStatus({ path: input.path, version: row.currentVersion }) : null;
    return { ...row, tombstone: deletion };
  }
  async versions(input: { path: string; afterVersion?: number; limit: number }) {
    const rows = await this.#vault().recoveryVersions(input);
    const tombstones = await this.env.OPERATIONS.deletionStatuses({ path: input.path, versions: rows.map(row => row.version) });
    const byVersion = new Map(tombstones.map(row => [row.version, row]));
    return rows.map(row => ({ ...row, tombstone: byVersion.get(row.version) ?? null }));
  }
  async captureBootstrap(input: { id: string; path: string }): Promise<BootstrapSnapshot> {
    await this.env.RECOVERY_OPERATIONS.authorizeBootstrap(input);
    const snapshot = await this.#vault().bootstrapSnapshot({ path: input.path });
    for (const row of snapshot.versions) {
      const { data } = await this.env.ADAPTER.readVersion({ itemId: row.itemId });
      if (!await verifySecret(this.env.INTEGRITY_KEY, snapshot.path, data, row.digest, row.version, row.itemId)) fail('integrity: bootstrap item mismatch');
    }
    await this.env.RECOVERY_OPERATIONS.authorizeBootstrap(input);
    const after = await this.#vault().bootstrapSnapshot({ path: input.path });
    if (JSON.stringify(after) !== JSON.stringify(snapshot)) fail('conflict: bootstrap snapshot changed');
    return snapshot;
  }
  async verifyActive(input: { path: string }): Promise<{ version: number; itemId: string; digest: string }> {
    const row = await this.#vault().get(input);
    if (await this.env.OPERATIONS.deletionStatus({ path: row.path, version: row.version })) fail('not_found: secret version');
    const { data } = await this.env.ADAPTER.readVersion({ itemId: row.item_id });
    if (!await verifySecret(this.env.INTEGRITY_KEY, row.path, data, row.digest, row.version, row.item_id)) fail('integrity: recovery item mismatch');
    const current = await this.#vault().get(input);
    if (current.version !== row.version || current.item_id !== row.item_id || current.digest !== row.digest) fail('conflict: recovery pointer changed during verification');
    return { version: row.version, itemId: row.item_id, digest: row.digest };
  }
}
