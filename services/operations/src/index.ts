import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { captureMigrationRows, operationsMigrationSchema } from '../../shared/migration-inventory-schema';

// SQLite BINARY orders text by UTF-8 bytes, not JavaScript UTF-16 units.
function sqliteBinaryCompare(a:string,b:string):number {let i=0,j=0;while(i<a.length && j<b.length){const x=a.codePointAt(i)!,y=b.codePointAt(j)!;if(x!==y)return x-y;i+=x>0xffff?2:1;j+=y>0xffff?2:1;}return (a.length-i)-(b.length-j);}

type Admission = { id: string; epoch: number; kind: string };
type Issue = { jobId: string; path: string; version: number; accountId: string; serviceTokenId: string; epoch: number; admissionId: string };
type Publication = { operationId: string; path: string; version: number; itemId: string; digest: string };
type Deletion = { operationId: string; path: string; version: number; deletedAt: string };
type BootstrapVersion = { operationId: string; version: number; itemId: string; digest: string; createdAt: string; deletedAt: string | null };
type BootstrapSnapshot = { path: string; currentVersion: number; managed: boolean; versions: BootstrapVersion[] };
type BootstrapActor = { id: string; operator: string; requestId: string };
type RestorePreview = { id: string; target: 'vault' | 'scheduler'; bookmark: string; undoBookmark: string; reason: string; operator: string; requestId: string; undoOf?: string };
type RestoreActor = { id: string; operator: string; requestId: string };
type RecoveryManifest = { id: string; epoch: number; createdAt: string; path: string; accountId: string; serviceTokenId: string; probeUrl: string; consumers: Array<{ role: string; subject: string }>; schedulerRevision: number; schedulerBookmark: string; oldJobId: string | null; oldVersion: number | null; evidence: string; operator: string; attested: true };
type ReplacementEvidence = { manifestId: string; replacementJobId: string; version: number; sourceEpoch: number; schedulerBookmark: string; schedulerRevision?: number; vaultBookmark: string; checkedAt: string; acknowledged: Array<{ role: string; subject: string }> };
type SchedulerMigrationPage = { id: string; epoch: number; after: number; limit: number; bookmark: string; end: number };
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
      ctx.storage.sql.exec('CREATE INDEX IF NOT EXISTS admissions_outstanding ON admissions(id) WHERE completed = 0');
      // Any active history admission without a marker could have been created
      // by an older binary. Conservatively fence it on every object startup.
      ctx.storage.transactionSync(() => {
        ctx.storage.sql.exec("CREATE TABLE IF NOT EXISTS scheduler_history_dispatch (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, revision INTEGER, snapshot TEXT, state TEXT NOT NULL)");
        ctx.storage.sql.exec("INSERT OR IGNORE INTO scheduler_history_dispatch SELECT id,epoch,NULL,NULL,'legacy' FROM admissions WHERE completed=0 AND (kind='scheduler-history-recovery' OR kind='scheduler-history-archive')");
      });
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS retirement (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, reason TEXT NOT NULL, operator TEXT NOT NULL, request_id TEXT NOT NULL, created_at TEXT NOT NULL, state TEXT NOT NULL, evidence TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS retirement_admissions (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS bridge_cutovers (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, operator TEXT NOT NULL, request_id TEXT NOT NULL, evidence TEXT NOT NULL, state TEXT NOT NULL, proof TEXT, commit_operator TEXT, commit_request_id TEXT)');
      // A timed-out Workflow create/restart must fence any further attempt for
      // that job until its outcome has been reconciled.
      ctx.storage.sql.exec("CREATE UNIQUE INDEX IF NOT EXISTS active_workflow_launch ON admissions(kind) WHERE completed = 0 AND kind GLOB 'rotation-workflow-launch:*'");
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS issuer_attempts (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, account_id TEXT NOT NULL, token_id TEXT NOT NULL, admission_id TEXT NOT NULL, created_at TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS quarantined_targets (path TEXT PRIMARY KEY, account_id TEXT NOT NULL, token_id TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE, UNIQUE(account_id, token_id))');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS vault_publications (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0, UNIQUE(path, version))');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS vault_deletions (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, deleted_at TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0, UNIQUE(path, version))');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS bootstrap_sessions (id TEXT PRIMARY KEY, path TEXT NOT NULL, evidence TEXT NOT NULL, reason TEXT NOT NULL, operator TEXT NOT NULL, request_id TEXT NOT NULL, epoch INTEGER NOT NULL, state TEXT NOT NULL, snapshot TEXT, commit_operator TEXT, commit_request_id TEXT)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS scheduler_history (revision INTEGER PRIMARY KEY, snapshot TEXT NOT NULL)');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS recovery_manifests (id TEXT PRIMARY KEY, path TEXT NOT NULL, evidence TEXT NOT NULL, operator TEXT NOT NULL, request_id TEXT NOT NULL, epoch INTEGER NOT NULL, created_at TEXT NOT NULL, state TEXT NOT NULL, manifest TEXT)');
      ctx.storage.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS vault_publication_pending ON vault_publications(path) WHERE completed = 0');
      ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS restore_previews (id TEXT PRIMARY KEY, target TEXT NOT NULL, bookmark TEXT NOT NULL, undo_bookmark TEXT NOT NULL, reason TEXT NOT NULL, operator TEXT NOT NULL, epoch INTEGER NOT NULL, state TEXT NOT NULL, actual_undo_bookmark TEXT)');
      const restoreColumns = ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(restore_previews)').toArray();
      for (const name of ['preview_request_id', 'claim_operator', 'claim_request_id', 'cancel_operator', 'cancel_request_id', 'verify_operator', 'verify_request_id', 'undo_of']) {
        if (!restoreColumns.some(column => column.name === name)) ctx.storage.sql.exec(`ALTER TABLE restore_previews ADD COLUMN ${name} TEXT`);
      }
      const columns = ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(issuer_attempts)').toArray();
      if (!columns.some(column => column.name === 'settled')) ctx.storage.sql.exec('ALTER TABLE issuer_attempts ADD COLUMN settled INTEGER NOT NULL DEFAULT 0');
      if (!columns.some(column => column.name === 'version')) ctx.storage.sql.exec('ALTER TABLE issuer_attempts ADD COLUMN version INTEGER');
      ctx.storage.sql.exec('DROP INDEX IF EXISTS issuer_target_locked');
      ctx.storage.sql.exec('CREATE UNIQUE INDEX IF NOT EXISTS issuer_target_unsettled ON issuer_attempts(account_id, token_id) WHERE settled = 0');
    });
  }

  private restoreReady(): number {
    this.assertNotRetired();
    const state = this.status();
    if (!state.maintenance || state.outstanding !== 0) throw new Error('conflict: maintenance must be active and admissions drained');
    return state.epoch;
  }

  currentBookmark(): Promise<string> { return this.ctx.storage.getCurrentBookmark(); }

  bridgeCutoverTokens(input: { id: string }): Array<{ id: string; generation: number }> {
    this.authorizeBridgeCutover(input);
    if (this.ctx.storage.sql.exec('SELECT token_id FROM token_writers LIMIT 1').toArray().length) throw new Error('conflict: token writers remain');
    const tokens = this.ctx.storage.sql.exec<{ id: string; generation: number }>('SELECT id, generation FROM token_registry ORDER BY id LIMIT 9').toArray();
    if (tokens.length > 8) throw new Error('conflict: token inventory exceeds cutover bound');
    return tokens;
  }

  private assertNotRetired(): void {
    if (this.ctx.storage.sql.exec('SELECT id FROM retirement LIMIT 1').toArray().length) throw new Error('conflict: namespace is retired');
  }

  bridgeCutoverStatus(input: { id: string }): { id: string; epoch: number; state: string; evidence: string; proof: string | null; operator: string; request_id: string } | null {
    return this.ctx.storage.sql.exec<{ id: string; epoch: number; state: string; evidence: string; proof: string | null; operator: string; request_id: string }>(
      'SELECT id, epoch, state, evidence, proof, operator, request_id FROM bridge_cutovers WHERE id = ?', input.id,
    ).toArray()[0] ?? null;
  }

  beginBridgeCutover(input: { id: string; operator: string; requestId: string; evidence: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }): void {
    if (!/^[0-9a-f-]{36}$/i.test(input.id) || !input.operator || !input.requestId || typeof input.evidence !== 'string' || !input.evidence.trim() || input.evidence.length > 2048 || input.attested !== true || input.registryComplete !== true || input.noOutOfBandRestore !== true) throw new Error('invalid bridge cutover');
    this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const existing = this.bridgeCutoverStatus({ id: input.id });
      if (existing) {
        if (existing.operator !== input.operator || existing.evidence !== input.evidence || !['verifying', 'prepared', 'committing', 'completed'].includes(existing.state)) throw new Error('conflict: bridge cutover differs');
        return;
      }
      const epoch = this.restoreReady();
      if (this.ctx.storage.sql.exec("SELECT id FROM bridge_cutovers WHERE state != 'cancelled' LIMIT 1").toArray().length ||
          this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state != 'cancelled' LIMIT 1").toArray().length ||
          this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: cutover requires pre-restore maintenance');
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, epoch, 'bridge-cutover');
      this.ctx.storage.sql.exec("INSERT INTO bridge_cutovers (id, epoch, operator, request_id, evidence, state) VALUES (?, ?, ?, ?, ?, 'verifying')", input.id, epoch, input.operator, input.requestId, input.evidence);
    });
  }

  authorizeBridgeCutover(input: { id: string }): void {
    this.assertNotRetired();
    const row = this.bridgeCutoverStatus(input);
    const admission = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
    const state = this.status();
    if (!row || !['verifying', 'prepared', 'committing'].includes(row.state) || !state.maintenance || state.epoch !== row.epoch || state.outstanding !== 1 || !admission || admission.kind !== 'bridge-cutover' || admission.completed || admission.epoch !== row.epoch ||
        this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state != 'cancelled' LIMIT 1").toArray().length) throw new Error('conflict: bridge cutover unavailable');
  }

  async prepareBridgeCutover(input: { id: string; proof: string; operator: string }): Promise<void> {
    if (!input.operator || typeof input.proof !== 'string' || !input.proof || input.proof.length > 100000) throw new Error('invalid bridge cutover proof');
    this.authorizeBridgeCutover(input);
    const row = this.bridgeCutoverStatus(input)!;
    if (row.operator !== input.operator || (row.proof && row.proof !== input.proof)) throw new Error('conflict: bridge cutover proof or operator changed');
    const content = JSON.stringify({ id: row.id, epoch: row.epoch, operator: row.operator, requestId: row.request_id, evidence: row.evidence, proof: JSON.parse(input.proof), attested: true, registryComplete: true, noOutOfBandRestore: true });
    const key = `bridge-cutovers/${encodeURIComponent(input.id)}/prepared.json`;
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) { const prior = await this.env.OPERATIONS_ARCHIVE.get(key); if (!prior || await prior.text() !== content) throw new Error('conflict: bridge cutover archive differs'); }
    this.ctx.storage.transactionSync(() => {
      this.authorizeBridgeCutover(input);
      const changed = this.ctx.storage.sql.exec("UPDATE bridge_cutovers SET state = 'prepared', proof = ? WHERE id = ? AND state IN ('verifying', 'prepared') AND (proof IS NULL OR proof = ?) RETURNING id", input.proof, input.id, input.proof).toArray();
      if (!changed.length) throw new Error('conflict: bridge cutover changed');
    });
  }

  async commitBridgeCutover(input: { id: string; proof: string; operator: string; requestId: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }): Promise<void> {
    if (!input.operator || !input.requestId || input.attested !== true || input.registryComplete !== true || input.noOutOfBandRestore !== true) throw new Error('invalid bridge cutover attestation');
    const row = this.ctx.storage.transactionSync(() => {
      this.authorizeBridgeCutover(input);
      const current = this.bridgeCutoverStatus(input)!;
      if (current.operator !== input.operator || !['prepared', 'committing'].includes(current.state) || current.proof !== input.proof) throw new Error('conflict: bridge cutover proof or operator differs');
      this.ctx.storage.sql.exec("UPDATE bridge_cutovers SET state = 'committing', commit_operator = COALESCE(commit_operator, ?), commit_request_id = COALESCE(commit_request_id, ?) WHERE id = ?", input.operator, input.requestId, input.id);
      const actor = this.ctx.storage.sql.exec<{ commit_operator: string; commit_request_id: string }>('SELECT commit_operator, commit_request_id FROM bridge_cutovers WHERE id = ?', input.id).one();
      return { ...current, ...actor };
    });
    const content = JSON.stringify({ id: input.id, epoch: row.epoch, operator: row.commit_operator, requestId: row.commit_request_id, evidence: row.evidence, proof: JSON.parse(input.proof), attested: true, registryComplete: true, noOutOfBandRestore: true });
    const key = `bridge-cutovers/${encodeURIComponent(input.id)}/committed.json`;
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) { const prior = await this.env.OPERATIONS_ARCHIVE.get(key); if (!prior || await prior.text() !== content) throw new Error('conflict: bridge cutover archive differs'); }
    this.ctx.storage.transactionSync(() => {
      this.authorizeBridgeCutover(input);
      const changed = this.ctx.storage.sql.exec("UPDATE bridge_cutovers SET state = 'completed' WHERE id = ? AND state = 'committing' AND proof = ? RETURNING id", input.id, input.proof).toArray();
      if (!changed.length) throw new Error('conflict: bridge cutover changed');
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ? AND kind = ?', input.id, 'bridge-cutover');
      this.ctx.storage.sql.exec('UPDATE control SET maintenance = 0 WHERE id = 1');
    });
  }

  cancelBridgeCutover(input: { id: string }): void {
    this.ctx.storage.transactionSync(() => {
      this.authorizeBridgeCutover(input);
      const changed = this.ctx.storage.sql.exec("UPDATE bridge_cutovers SET state = 'cancelled' WHERE id = ? AND state IN ('verifying', 'prepared') RETURNING id", input.id).toArray();
      if (!changed.length) throw new Error('conflict: bridge cutover cannot be cancelled');
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ? AND kind = ?', input.id, 'bridge-cutover');
    });
  }

  beginBootstrap(input: BootstrapActor & { path: string; evidence: string; reason: string }): void {
    if (!/^[0-9a-f-]{36}$/i.test(input.id) || !input.path || !input.evidence || input.evidence.length > 2048 ||
        !input.reason || input.reason.length > 512 || !input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid bootstrap request');
    this.ctx.storage.transactionSync(() => {
      const epoch = this.restoreReady();
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state != 'cancelled' LIMIT 1").toArray().length) throw new Error('conflict: bootstrap must precede any restore');
      if (this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: a bootstrap is pending');
      this.ctx.storage.sql.exec('INSERT INTO bootstrap_sessions (id, path, evidence, reason, operator, request_id, epoch, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        input.id, input.path, input.evidence, input.reason, input.operator, input.requestId, epoch, 'preparing');
    });
  }

  authorizeBootstrap(input: { id: string; path: string }): void {
    const row = this.ctx.storage.sql.exec<{ path: string; epoch: number; state: string }>('SELECT path, epoch, state FROM bootstrap_sessions WHERE id = ?', input.id).toArray()[0];
    if (!row || row.path !== input.path || !['preparing', 'preview', 'committing'].includes(row.state) || row.epoch !== this.restoreReady()) throw new Error('conflict: bootstrap unavailable');
  }

  bootstrapStatus(input: { id?: string }): { id: string; path: string; epoch: number; state: string; evidence: string; reason: string; operator: string; snapshot: string | null } | null {
    const sql = this.ctx.storage.sql;
    const query = input.id ? 'SELECT id, path, epoch, state, evidence, reason, operator, snapshot FROM bootstrap_sessions WHERE id = ?' :
      'SELECT id, path, epoch, state, evidence, reason, operator, snapshot FROM bootstrap_sessions ORDER BY rowid DESC LIMIT 1';
    const cursor = input.id ? sql.exec<{ id: string; path: string; epoch: number; state: string; evidence: string; reason: string; operator: string; snapshot: string | null }>(query, input.id) :
      sql.exec<{ id: string; path: string; epoch: number; state: string; evidence: string; reason: string; operator: string; snapshot: string | null }>(query);
    return cursor.toArray()[0] ?? null;
  }

  private async archiveBootstrap(id: string, phase: string, record: Record<string, unknown>): Promise<void> {
    const key = `bootstraps/${encodeURIComponent(id)}/${phase}.json`;
    const content = JSON.stringify(record);
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: bootstrap archive differs');
    }
  }

  private checkBootstrap(snapshot: BootstrapSnapshot): void {
    if (!snapshot.path || !Number.isSafeInteger(snapshot.currentVersion) || snapshot.currentVersion < 1 || typeof snapshot.managed !== 'boolean' ||
        !Array.isArray(snapshot.versions) || !snapshot.versions.length) throw new Error('invalid bootstrap snapshot');
    const versions = new Map<number, BootstrapVersion>();
    const operationIds = new Set<string>();
    const itemIds = new Set<string>();
    let maxVersion = 0;
    for (const version of snapshot.versions) {
      if (!Number.isSafeInteger(version.version) || version.version < 1 || !version.operationId || !version.itemId ||
          !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(version.digest) || !Number.isFinite(Date.parse(version.createdAt)) ||
          (version.deletedAt !== null && !Number.isFinite(Date.parse(version.deletedAt))) || versions.has(version.version) ||
          operationIds.has(version.operationId) || itemIds.has(version.itemId)) throw new Error('invalid bootstrap version');
      versions.set(version.version, version);
      operationIds.add(version.operationId);
      itemIds.add(version.itemId);
      maxVersion = Math.max(maxVersion, version.version);
    }
    if (maxVersion !== snapshot.currentVersion) throw new Error('conflict: invalid current version');
    if (versions.size !== snapshot.currentVersion) throw new Error('conflict: version history has gaps');
    const sql = this.ctx.storage.sql;
    const publications = sql.exec<{ operation_id: string; version: number; item_id: string; digest: string; completed: number }>('SELECT operation_id, version, item_id, digest, completed FROM vault_publications WHERE path = ?', snapshot.path).toArray();
    for (const row of publications) {
      const version = versions.get(row.version);
      if (!version || !row.completed || row.operation_id !== version.operationId || row.item_id !== version.itemId || row.digest !== version.digest) throw new Error('conflict: publication history differs');
    }
    const deletions = sql.exec<{ version: number; deleted_at: string; completed: number }>('SELECT version, deleted_at, completed FROM vault_deletions WHERE path = ?', snapshot.path).toArray();
    for (const row of deletions) {
      const version = versions.get(row.version);
      if (!version || !row.completed || version.deletedAt !== row.deleted_at) throw new Error('conflict: deletion history differs');
    }
    for (const version of snapshot.versions) {
      const row = sql.exec<{ path: string; version: number }>('SELECT path, version FROM vault_publications WHERE operation_id = ?', version.operationId).toArray()[0];
      if (row && (row.path !== snapshot.path || row.version !== version.version)) throw new Error('conflict: operation ID belongs to another version');
    }
  }

  async saveBootstrapPreview(input: { id: string; snapshot: BootstrapSnapshot }): Promise<void> {
    const row = this.ctx.storage.sql.exec<{ path: string; evidence: string; reason: string; operator: string; request_id: string; epoch: number; state: string; snapshot: string | null }>(
      'SELECT path, evidence, reason, operator, request_id, epoch, state, snapshot FROM bootstrap_sessions WHERE id = ?', input.id,
    ).toArray()[0];
    if (!row || !['preparing', 'preview'].includes(row.state) || row.path !== input.snapshot.path || row.epoch !== this.restoreReady()) throw new Error('conflict: bootstrap unavailable');
    const serialized = JSON.stringify(input.snapshot);
    if (row.snapshot && row.snapshot !== serialized) throw new Error('conflict: bootstrap snapshot changed');
    this.checkBootstrap(input.snapshot);
    await this.archiveBootstrap(input.id, 'preview', { id: input.id, evidence: row.evidence, reason: row.reason, operator: row.operator,
      requestId: row.request_id, epoch: row.epoch, snapshot: input.snapshot });
    this.ctx.storage.transactionSync(() => {
      if (row.epoch !== this.restoreReady()) throw new Error('conflict: maintenance epoch changed');
      this.checkBootstrap(input.snapshot);
      const updated = this.ctx.storage.sql.exec("UPDATE bootstrap_sessions SET snapshot = ?, state = 'preview' WHERE id = ? AND state IN ('preparing', 'preview') AND (snapshot IS NULL OR snapshot = ?) RETURNING id", serialized, input.id, serialized).toArray();
      if (!updated.length) throw new Error('conflict: bootstrap preview changed');
    });
  }

  async commitBootstrap(input: BootstrapActor & { snapshot: BootstrapSnapshot; attested: boolean }): Promise<void> {
    if (input.attested !== true || !input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid bootstrap attestation');
    const serialized = JSON.stringify(input.snapshot);
    const row = this.ctx.storage.transactionSync(() => {
      const epoch = this.restoreReady();
      const session = this.ctx.storage.sql.exec<{ path: string; evidence: string; reason: string; epoch: number; state: string; snapshot: string | null; commit_operator: string | null; commit_request_id: string | null }>(
        'SELECT path, evidence, reason, epoch, state, snapshot, commit_operator, commit_request_id FROM bootstrap_sessions WHERE id = ?', input.id,
      ).toArray()[0];
      if (!session || !['preview', 'committing'].includes(session.state) || session.epoch !== epoch || session.path !== input.snapshot.path || session.snapshot !== serialized) throw new Error('conflict: bootstrap preview changed');
      this.checkBootstrap(input.snapshot);
      if (session.state === 'preview') {
        this.ctx.storage.sql.exec("UPDATE bootstrap_sessions SET state = 'committing', commit_operator = ?, commit_request_id = ? WHERE id = ?", input.operator, input.requestId, input.id);
        return { ...session, commit_operator: input.operator, commit_request_id: input.requestId };
      }
      return session;
    });
    await this.archiveBootstrap(input.id, 'commit', { id: input.id, evidence: row.evidence, reason: row.reason, epoch: row.epoch,
      operator: row.commit_operator, requestId: row.commit_request_id, attested: true, snapshot: input.snapshot });
    this.ctx.storage.transactionSync(() => {
      if (row.epoch !== this.restoreReady()) throw new Error('conflict: maintenance epoch changed');
      const session = this.ctx.storage.sql.exec<{ state: string; snapshot: string }>('SELECT state, snapshot FROM bootstrap_sessions WHERE id = ?', input.id).toArray()[0];
      if (!session || session.state !== 'committing' || session.snapshot !== serialized) throw new Error('conflict: bootstrap changed');
      this.checkBootstrap(input.snapshot);
      for (const version of input.snapshot.versions) {
        this.ctx.storage.sql.exec('INSERT OR IGNORE INTO vault_publications (operation_id, path, version, item_id, digest, completed) VALUES (?, ?, ?, ?, ?, 1)',
          version.operationId, input.snapshot.path, version.version, version.itemId, version.digest);
        if (version.deletedAt) this.ctx.storage.sql.exec('INSERT OR IGNORE INTO vault_deletions (operation_id, path, version, deleted_at, completed) VALUES (?, ?, ?, ?, 1)',
          `bootstrap-delete:${input.id}:${version.version}`, input.snapshot.path, version.version, version.deletedAt);
        if (version.deletedAt) {
          const deletion = this.deletionStatus({ path: input.snapshot.path, version: version.version });
          if (!deletion || !deletion.completed || deletion.deletedAt !== version.deletedAt) throw new Error('conflict: deletion bootstrap failed');
        }
      }
      this.ctx.storage.sql.exec("UPDATE bootstrap_sessions SET state = 'committed' WHERE id = ?", input.id);
    });
  }

  cancelBootstrap(input: { id: string }): void {
    this.ctx.storage.transactionSync(() => {
      const epoch = this.restoreReady();
      const updated = this.ctx.storage.sql.exec("UPDATE bootstrap_sessions SET state = 'cancelled' WHERE id = ? AND epoch = ? AND state IN ('preparing', 'preview') RETURNING id", input.id, epoch).toArray();
      if (!updated.length) throw new Error('conflict: bootstrap cannot be cancelled');
    });
  }

  private async archiveRestore(id: string, phase: string, record: Record<string, unknown>): Promise<void> {
    const key = `restores/${encodeURIComponent(id)}/${phase}.json`;
    const content = JSON.stringify(record);
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: restore archive differs');
    }
  }

  async createRestorePreview(input: RestorePreview): Promise<void> {
    if (!/^[0-9a-f-]{36}$/i.test(input.id) || !['vault', 'scheduler'].includes(input.target) ||
        !input.bookmark || input.bookmark.length > 512 || /\s/.test(input.bookmark) ||
        !input.undoBookmark || input.undoBookmark.length > 512 || /\s/.test(input.undoBookmark) ||
        !input.reason || input.reason.length > 512 || !input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256 ||
        (input.undoOf !== undefined && !/^[0-9a-f-]{36}$/i.test(input.undoOf))) throw new Error('invalid restore preview');
    this.ctx.storage.transactionSync(() => {
      const current = this.restoreReady();
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state IN ('preparing', 'preview', 'cancelling', 'claiming', 'claimed', 'consumed', 'baseline_recorded', 'undo_recorded', 'verifying') LIMIT 1").toArray().length) throw new Error('conflict: a restore is already pending');
      if (this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: a bootstrap is pending');
      if (input.undoOf) {
        const original = this.ctx.storage.sql.exec<{ target: string; actual_undo_bookmark: string | null }>('SELECT target, actual_undo_bookmark FROM restore_previews WHERE id = ?', input.undoOf).toArray()[0];
        if (!this.isLatestVerifiedRestore({ id: input.undoOf }) || !original || original.target !== input.target || original.actual_undo_bookmark !== input.bookmark) {
          throw new Error('conflict: undo target is no longer the latest verified restore');
        }
      }
      this.ctx.storage.sql.exec('INSERT INTO restore_previews (id, target, bookmark, undo_bookmark, reason, operator, epoch, state, preview_request_id, undo_of) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', input.id, input.target, input.bookmark, input.undoBookmark, input.reason, input.operator, current, 'preparing', input.requestId, input.undoOf ?? null);
    });
    await this.retryRestorePreview({ id: input.id });
  }

  async retryRestorePreview(input: { id: string; operator?: string; requestId?: string }): Promise<void> {
    if ((input.operator === undefined) !== (input.requestId === undefined) ||
        (input.operator !== undefined && (!input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256))) throw new Error('invalid restore actor');
    const row = this.ctx.storage.sql.exec<{ id: string; target: string; bookmark: string; undo_bookmark: string; reason: string; operator: string; preview_request_id: string | null; undo_of: string | null; epoch: number; state: string }>(
      'SELECT id, target, bookmark, undo_bookmark, reason, operator, preview_request_id, undo_of, epoch, state FROM restore_previews WHERE id = ?', input.id,
    ).toArray()[0];
    if (!row || !['preparing', 'preview'].includes(row.state) || row.epoch !== this.restoreReady()) throw new Error('conflict: restore preview unavailable');
    const record = { id: row.id, target: row.target, bookmark: row.bookmark, undoBookmark: row.undo_bookmark, reason: row.reason,
      operator: row.operator, ...(row.preview_request_id ? { requestId: row.preview_request_id } : {}), ...(row.undo_of ? { undoOf: row.undo_of } : {}), epoch: row.epoch };
    await this.archiveRestore(input.id, 'preview', record);
    this.ctx.storage.transactionSync(() => {
      if (this.restoreReady() !== row.epoch) throw new Error('conflict: maintenance epoch changed');
      const updated = this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'preview' WHERE id = ? AND state IN ('preparing', 'preview') RETURNING id", input.id).toArray();
      if (!updated.length) throw new Error('conflict: restore preview changed');
    });
    if (input.operator && input.requestId) await this.archiveRestore(input.id, `preview-attempt-${encodeURIComponent(input.requestId)}`,
      { id: input.id, target: row.target, epoch: row.epoch, operator: input.operator, requestId: input.requestId });
  }

  async claimRestore(input: RestoreActor): Promise<{ target: 'vault' | 'scheduler' }> {
    if (!input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid restore actor');
    const row = this.ctx.storage.transactionSync(() => {
      const current = this.restoreReady();
      const preview = this.ctx.storage.sql.exec<{ id: string; target: 'vault' | 'scheduler'; epoch: number; state: string; claim_operator: string | null; claim_request_id: string | null }>('SELECT id, target, epoch, state, claim_operator, claim_request_id FROM restore_previews WHERE id = ?', input.id).toArray()[0];
      if (!preview || !['preview', 'claiming', 'claimed'].includes(preview.state) || preview.epoch !== current) throw new Error('conflict: restore preview unavailable');
      if (preview.state === 'preview') {
        this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'claiming', claim_operator = ?, claim_request_id = ? WHERE id = ?", input.operator, input.requestId, input.id);
        return { ...preview, state: 'claiming', claim_operator: input.operator, claim_request_id: input.requestId };
      }
      return preview;
    });
    if (row.state === 'claiming') {
      await this.archiveRestore(input.id, 'apply', { id: input.id, target: row.target, epoch: row.epoch,
        ...(row.claim_operator && row.claim_request_id ? { operator: row.claim_operator, requestId: row.claim_request_id } : {}) });
      this.ctx.storage.transactionSync(() => {
        if (this.restoreReady() !== row.epoch) throw new Error('conflict: maintenance epoch changed');
        const updated = this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'claimed' WHERE id = ? AND state = 'claiming' RETURNING id", input.id).toArray();
        if (!updated.length) throw new Error('conflict: restore claim changed');
      });
    }
    await this.archiveRestore(input.id, `apply-attempt-${encodeURIComponent(input.requestId)}`, { id: input.id, target: row.target,
      epoch: row.epoch, operator: input.operator, requestId: input.requestId });
    return { target: row.target };
  }

  async cancelRestorePreview(input: RestoreActor): Promise<void> {
    if (!input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid restore actor');
    const row = this.ctx.storage.transactionSync(() => {
      const current = this.restoreReady();
      const preview = this.ctx.storage.sql.exec<{ target: string; epoch: number; state: string; cancel_operator: string | null; cancel_request_id: string | null }>('SELECT target, epoch, state, cancel_operator, cancel_request_id FROM restore_previews WHERE id = ?', input.id).toArray()[0];
      if (!preview || !['preparing', 'preview', 'claiming', 'cancelling', 'cancelled'].includes(preview.state) || preview.epoch !== current) throw new Error('conflict: restore preview cannot be cancelled');
      if (!['cancelling', 'cancelled'].includes(preview.state)) {
        this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'cancelling', cancel_operator = ?, cancel_request_id = ? WHERE id = ?", input.operator, input.requestId, input.id);
        return { ...preview, state: 'cancelling', cancel_operator: input.operator, cancel_request_id: input.requestId };
      }
      return preview;
    });
    await this.archiveRestore(input.id, 'cancel', { id: input.id, target: row.target, epoch: row.epoch,
      ...(row.cancel_operator && row.cancel_request_id ? { operator: row.cancel_operator, requestId: row.cancel_request_id } : {}) });
    this.ctx.storage.transactionSync(() => {
      if (this.restoreReady() !== row.epoch) throw new Error('conflict: maintenance epoch changed');
      const updated = this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'cancelled' WHERE id = ? AND state IN ('cancelling', 'cancelled') RETURNING id", input.id).toArray();
      if (!updated.length) throw new Error('conflict: restore cancellation changed');
    });
    await this.archiveRestore(input.id, `cancel-attempt-${encodeURIComponent(input.requestId)}`, { id: input.id, target: row.target,
      epoch: row.epoch, operator: input.operator, requestId: input.requestId });
  }

  consumeRestore(input: { id: string; target: 'vault' | 'scheduler' }): { bookmark: string } {
    return this.ctx.storage.transactionSync(() => {
      const epoch = this.restoreReady();
      const row = this.ctx.storage.sql.exec<{ target: string; bookmark: string; epoch: number; state: string }>('SELECT target, bookmark, epoch, state FROM restore_previews WHERE id = ?', input.id).toArray()[0];
      if (!row || row.state !== 'claimed' || row.target !== input.target || row.epoch !== epoch) throw new Error('conflict: restore permit unavailable');
      this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'consumed' WHERE id = ?", input.id);
      return { bookmark: row.bookmark };
    });
  }

  async recordRestoreUndo(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void> {
    if (!input.bookmark || input.bookmark.length > 512 || /\s/.test(input.bookmark)) throw new Error('invalid undo bookmark');
    const row = this.ctx.storage.sql.exec<{ target: string; epoch: number; state: string }>('SELECT target, epoch, state FROM restore_previews WHERE id = ?', input.id).toArray()[0];
    if (!row || row.target !== input.target || row.state !== 'baseline_recorded' || row.epoch !== this.restoreReady()) throw new Error('conflict: restore permit unavailable');
    await this.archiveRestore(input.id, 'undo', input);
    this.ctx.storage.transactionSync(() => {
      if (row.epoch !== this.restoreReady()) throw new Error('conflict: maintenance epoch changed');
      this.ctx.storage.sql.exec("UPDATE restore_previews SET actual_undo_bookmark = ?, state = 'undo_recorded' WHERE id = ? AND state = 'baseline_recorded'", input.bookmark, input.id);
    });
  }

  authorizeRestoreVerification(input: { id: string; target: 'vault' | 'scheduler' }): void {
    const row = this.ctx.storage.sql.exec<{ target: string; epoch: number; state: string }>(
      'SELECT target, epoch, state FROM restore_previews WHERE id = ?', input.id).toArray()[0];
    if (!row || row.target !== input.target || !['undo_recorded', 'verifying', 'verified'].includes(row.state) || row.epoch !== this.restoreReady()) {
      throw new Error('conflict: restore scheduling is not confirmed');
    }
  }

  async verifiedRestoreEvidence(input: { id: string; target: 'vault' | 'scheduler' }): Promise<void> {
    const row = this.ctx.storage.sql.exec<{ target: string; epoch: number; state: string; verify_operator: string | null; verify_request_id: string | null }>(
      'SELECT target, epoch, state, verify_operator, verify_request_id FROM restore_previews WHERE id = ?', input.id).toArray()[0];
    if (!row || row.target !== input.target || row.state !== 'verified' || row.epoch !== this.restoreReady() || !row.verify_operator || !row.verify_request_id) {
      throw new Error('conflict: verified restore evidence unavailable');
    }
    const archived = await this.env.OPERATIONS_ARCHIVE.get(`restores/${encodeURIComponent(input.id)}/verified.json`);
    const expected = JSON.stringify({ id: input.id, target: row.target, epoch: row.epoch,
      operator: row.verify_operator, requestId: row.verify_request_id, marker: 'absent' });
    if (!archived || await archived.text() !== expected || row.epoch !== this.restoreReady()) throw new Error('conflict: verified restore evidence unavailable');
  }

  async recordRestoreVerified(input: { id: string; target: 'vault' | 'scheduler'; operator: string; requestId: string }): Promise<void> {
    if (!input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid restore actor');
    const row = this.ctx.storage.transactionSync(() => {
      this.authorizeRestoreVerification(input);
      const found = this.ctx.storage.sql.exec<{ target: string; epoch: number; state: string; verify_operator: string | null; verify_request_id: string | null }>(
        'SELECT target, epoch, state, verify_operator, verify_request_id FROM restore_previews WHERE id = ?', input.id).one();
      if (found.state === 'undo_recorded') {
        this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'verifying', verify_operator = ?, verify_request_id = ? WHERE id = ?", input.operator, input.requestId, input.id);
        return { ...found, state: 'verifying', verify_operator: input.operator, verify_request_id: input.requestId };
      }
      return found;
    });
    if (!row.verify_operator || !row.verify_request_id) throw new Error('conflict: restore verification attribution missing');
    await this.archiveRestore(input.id, 'verified', { id: input.id, target: row.target, epoch: row.epoch,
      operator: row.verify_operator, requestId: row.verify_request_id, marker: 'absent' });
    this.ctx.storage.transactionSync(() => {
      if (this.restoreReady() !== row.epoch) throw new Error('conflict: maintenance epoch changed');
      const updated = this.ctx.storage.sql.exec("UPDATE restore_previews SET state = 'verified' WHERE id = ? AND state IN ('verifying', 'verified') RETURNING id", input.id).toArray();
      if (!updated.length) throw new Error('conflict: restore verification changed');
    });
    await this.archiveRestore(input.id, `verify-attempt-${encodeURIComponent(input.requestId)}`,
      { id: input.id, target: row.target, epoch: row.epoch, operator: input.operator, requestId: input.requestId });
  }

  async recordRestoreBaseline(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }): Promise<void> {
    if (!input.bookmark || input.bookmark.length > 512 || /\s/.test(input.bookmark)) throw new Error('invalid undo bookmark');
    const row = this.ctx.storage.sql.exec<{ target: string; bookmark: string; epoch: number; state: string }>('SELECT target, bookmark, epoch, state FROM restore_previews WHERE id = ?', input.id).toArray()[0];
    if (!row || row.target !== input.target || row.state !== 'consumed' || row.epoch !== this.restoreReady() || row.bookmark >= input.bookmark) throw new Error('conflict: restore permit unavailable');
    await this.archiveRestore(input.id, 'baseline', input);
    this.ctx.storage.transactionSync(() => {
      if (row.epoch !== this.restoreReady()) throw new Error('conflict: maintenance epoch changed');
      this.ctx.storage.sql.exec("UPDATE restore_previews SET undo_bookmark = ?, state = 'baseline_recorded' WHERE id = ? AND state = 'consumed'", input.bookmark, input.id);
    });
  }

  isLatestVerifiedRestore(input: { id: string }): boolean {
    const row = this.ctx.storage.sql.exec<{ target: string; state: string }>('SELECT target, state FROM restore_previews WHERE id = ?', input.id).toArray()[0];
    if (!row || row.state !== 'verified') return false;
    const latest = this.ctx.storage.sql.exec<{ id: string }>("SELECT id FROM restore_previews WHERE target = ? AND state = 'verified' ORDER BY rowid DESC LIMIT 1", row.target).toArray()[0];
    return latest?.id === input.id;
  }

  restoreStatus(input: { id?: string }): { id: string; target: string; bookmark: string; undo_bookmark: string; actual_undo_bookmark: string | null; epoch: number; state: string } | null {
    const sql = this.ctx.storage.sql;
    const query = input.id ? 'SELECT id, target, bookmark, undo_bookmark, actual_undo_bookmark, epoch, state FROM restore_previews WHERE id = ?' :
      'SELECT id, target, bookmark, undo_bookmark, actual_undo_bookmark, epoch, state FROM restore_previews ORDER BY rowid DESC LIMIT 1';
    const cursor = input.id ? sql.exec<{ id: string; target: string; bookmark: string; undo_bookmark: string; actual_undo_bookmark: string | null; epoch: number; state: string }>(query, input.id) :
      sql.exec<{ id: string; target: string; bookmark: string; undo_bookmark: string; actual_undo_bookmark: string | null; epoch: number; state: string }>(query);
    return cursor.toArray()[0] ?? null;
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

  private async archiveDeletion(input: Deletion, phase: 'prepared' | 'completed'): Promise<void> {
    const key = `deletions/${encodeURIComponent(input.operationId)}/${phase}.json`;
    const content = JSON.stringify({ operationId: input.operationId, path: input.path, version: input.version, deletedAt: input.deletedAt, phase });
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
      if (!existing || await existing.text() !== content) throw new Error('conflict: deletion archive differs');
    }
  }

  deletionStatus(input: { path: string; version: number }): (Deletion & { completed: boolean }) | null {
    if (!input.path || !Number.isSafeInteger(input.version) || input.version < 1) throw new Error('invalid deletion lookup');
    const row = this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; deleted_at: string; completed: number }>(
      'SELECT operation_id, path, version, deleted_at, completed FROM vault_deletions WHERE path = ? AND version = ?', input.path, input.version,
    ).toArray()[0];
    return row ? { operationId: row.operation_id, path: row.path, version: row.version, deletedAt: row.deleted_at, completed: !!row.completed } : null;
  }

  deletionStatuses(input: { path: string; versions: number[] }): Array<Deletion & { completed: boolean }> {
    if (!input.path || !Array.isArray(input.versions) || input.versions.length > 100 ||
        input.versions.some(version => !Number.isSafeInteger(version) || version < 1)) throw new Error('invalid deletion lookup');
    if (!input.versions.length) return [];
    const placeholders = input.versions.map(() => '?').join(',');
    const rows = this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; deleted_at: string; completed: number }>(
      `SELECT operation_id, path, version, deleted_at, completed FROM vault_deletions WHERE path = ? AND version IN (${placeholders})`, input.path, ...input.versions,
    ).toArray();
    return rows.map(row => ({ operationId: row.operation_id, path: row.path, version: row.version, deletedAt: row.deleted_at, completed: !!row.completed }));
  }

  async prepareDeletion(input: Deletion): Promise<void> {
    if (!input.operationId || !input.path || !Number.isSafeInteger(input.version) || input.version < 1 || !Number.isFinite(Date.parse(input.deletedAt))) throw new Error('invalid deletion');
    const id = crypto.randomUUID();
    this.begin({ id, kind: 'deletion-prepare' });
    let archiveStarted = false;
    try {
      this.ctx.storage.transactionSync(() => {
        const existing = this.deletionStatus(input);
        if (existing) {
          if (existing.operationId !== input.operationId || existing.deletedAt !== input.deletedAt) throw new Error('conflict: deletion differs');
          return;
        }
        this.ctx.storage.sql.exec('INSERT INTO vault_deletions (operation_id, path, version, deleted_at) VALUES (?, ?, ?, ?)',
          input.operationId, input.path, input.version, input.deletedAt);
      });
      archiveStarted = true;
      await this.archiveDeletion(input, 'prepared');
      this.finish({ id });
    } catch (error) {
      if (!archiveStarted) this.finish({ id });
      throw error;
    }
  }

  async completeDeletion(input: Deletion): Promise<void> {
    const id = crypto.randomUUID();
    this.begin({ id, kind: 'deletion-complete' });
    let archiveStarted = false;
    try {
      const existing = this.deletionStatus(input);
      if (!existing || existing.operationId !== input.operationId || existing.deletedAt !== input.deletedAt) throw new Error('conflict: deletion differs');
      archiveStarted = true;
      await this.archiveDeletion(input, 'completed');
      this.ctx.storage.sql.exec('UPDATE vault_deletions SET completed = 1 WHERE operation_id = ?', input.operationId);
      this.finish({ id });
    } catch (error) {
      if (!archiveStarted) this.finish({ id });
      throw error;
    }
  }

  async recordSchedulerHistory(input: { revision: number; snapshot: string }): Promise<void> {
    input=structuredClone(input);
    this.validateSchedulerHistoryInput(input);
    const id = crypto.randomUUID();
    const admission=this.ctx.storage.transactionSync(()=>{
      this.assertNotRetired();const current=this.status(),sql=this.ctx.storage.sql;
      if(current.maintenance)throw new Error('maintenance: service unavailable');
      if(sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
      sql.exec("INSERT INTO admissions (id,epoch,kind) VALUES (?,?,'scheduler-history-archive')",id,current.epoch);
      sql.exec("INSERT INTO scheduler_history_dispatch VALUES (?,?,?,?,'inflight')",id,current.epoch,input.revision,input.snapshot);
      return {id,epoch:current.epoch,kind:'scheduler-history-archive'};
    });
    await this.archiveSchedulerHistory(input,admission,()=>{this.assertNotRetired();this.assertEpoch(admission);},true);
  }

  private validateSchedulerHistoryInput(input:{revision:number;snapshot:string}):void {
    if (!input || !Number.isSafeInteger(input.revision) || input.revision < 1 || typeof input.snapshot !== 'string' || !input.snapshot || new TextEncoder().encode(input.snapshot).byteLength>4*1024*1024) throw new Error('invalid scheduler history');
  }

  private reserveSchedulerHistoryDispatch(admission:Admission,input:{revision:number;snapshot:string},assertAdmission:()=>void):void {
    this.ctx.storage.transactionSync(()=>{
      assertAdmission();const sql=this.ctx.storage.sql;
      if(sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
      sql.exec("INSERT INTO scheduler_history_dispatch VALUES (?,?,?,?,'inflight')",admission.id,admission.epoch,input.revision,input.snapshot);
    });
  }

  private async archiveSchedulerHistory(input: { revision: number; snapshot: string }, admission:Admission, assertAdmission:()=>void, finish:boolean): Promise<void> {
    this.validateSchedulerHistoryInput(input);
    const key = `scheduler-history/${input.revision}.json`;
    const content = JSON.stringify({ revision: input.revision, snapshot: input.snapshot });
    // A rejected PUT remains uncertain even if readback matches.
    const written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } });
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: scheduler history differs');
    }
    this.ctx.storage.transactionSync(() => {
      // The R2 request may already have succeeded even if admission or source
      // retirement changed. Preserve that uncertainty and never finish it here.
      assertAdmission();
      const sql = this.ctx.storage.sql;
      const old = sql.exec<{ snapshot: string }>('SELECT snapshot FROM scheduler_history WHERE revision = ?', input.revision).toArray()[0];
      if (old && old.snapshot !== input.snapshot) throw new Error('conflict: scheduler history differs');
      if (!old) sql.exec('INSERT INTO scheduler_history VALUES (?, ?)', input.revision, input.snapshot);
      const removed=sql.exec("DELETE FROM scheduler_history_dispatch WHERE id=? AND epoch=? AND revision=? AND snapshot=? AND state='inflight' RETURNING id",admission.id,admission.epoch,input.revision,input.snapshot).toArray();
      if(removed.length!==1)throw new Error('conflict: scheduler history dispatch changed');
      if(finish && sql.exec("UPDATE admissions SET completed=1 WHERE id=? AND epoch=? AND kind='scheduler-history-archive' AND completed=0 RETURNING id",admission.id,admission.epoch).toArray().length!==1)throw new Error('conflict: scheduler history admission changed');
    });
  }

  beginSchedulerHistoryRecovery(input: { id: string }): Admission {
    if (!input.id) throw new Error('invalid recovery admission');
    return this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const status = this.status();
      if (!status.maintenance) throw new Error('conflict: maintenance is not active');
      if(this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
      if (this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: a bootstrap is pending');
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state IN ('preparing', 'preview', 'cancelling', 'claiming', 'claimed', 'consumed', 'baseline_recorded', 'undo_recorded', 'verifying') LIMIT 1").toArray().length) throw new Error('conflict: a restore is pending');
      if (this.ctx.storage.sql.exec("SELECT id FROM admissions WHERE completed = 0 AND kind NOT LIKE 'quarantine-reapply:%' AND kind != 'scheduler-history-recovery' LIMIT 1").toArray().length) throw new Error('conflict: normal admissions have not drained');
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, status.epoch, 'scheduler-history-recovery');
      return { id: input.id, epoch: status.epoch, kind: 'scheduler-history-recovery' };
    });
  }

  async recordSchedulerHistoryRecovery(input: { id: string; epoch: number; revision: number; snapshot: string }): Promise<void> {
    input=structuredClone(input);
    const assertAdmission=()=>{
      const status = this.status();
      const row = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (!status.maintenance || status.epoch !== input.epoch || !row || row.completed || row.epoch !== input.epoch || row.kind !== 'scheduler-history-recovery') throw new Error('conflict: scheduler history recovery admission unavailable');
      this.assertNotRetired();
    };
    this.validateSchedulerHistoryInput(input);
    const admission={id:input.id,epoch:input.epoch,kind:'scheduler-history-recovery'};
    this.reserveSchedulerHistoryDispatch(admission,input,assertAdmission);
    await this.archiveSchedulerHistory(input,admission,assertAdmission,false);
  }

  /** Exact readback is informational. Neither absence nor a match proves drain. */
  async schedulerHistoryDispatchStatus(input:{id:string;epoch:number;revision:number;snapshot:string}):Promise<{state:'inflight'|'legacy';archive:'matched'|'not_observed'|'different'|'unknown';quiescenceProven:false;retryAuthorized:false;abandonAuthorized:false}> {
    input=structuredClone(input);
    if(!input||typeof input.id!=='string'||!input.id||!Number.isSafeInteger(input.epoch)||input.epoch<1)throw new Error('invalid scheduler history dispatch');
    const read=()=>this.ctx.storage.sql.exec<{id:string;epoch:number;revision:number|null;snapshot:string|null;state:string}>('SELECT id,epoch,revision,snapshot,state FROM scheduler_history_dispatch WHERE id=?',input.id).toArray()[0];
    const before=read();if(!before||before.epoch!==input.epoch)throw new Error('conflict: scheduler history dispatch unavailable');
    if(before.state==='legacy')return {state:'legacy',archive:'unknown',quiescenceProven:false,retryAuthorized:false,abandonAuthorized:false};
    this.validateSchedulerHistoryInput(input);
    if(before.state!=='inflight'||before.revision!==input.revision||before.snapshot!==input.snapshot)throw new Error('conflict: scheduler history dispatch differs');
    const item=await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${input.revision}.json`);
    let archive:'matched'|'not_observed'|'different'='not_observed';
    if(item){if(!Number.isSafeInteger(item.size)||item.size<1||item.size>8*1024*1024)throw new Error('conflict: scheduler history archive invalid');const value=await item.text();if(new TextEncoder().encode(value).byteLength!==item.size)throw new Error('conflict: scheduler history archive invalid');archive=value===JSON.stringify({revision:input.revision,snapshot:input.snapshot})?'matched':'different';}
    if(JSON.stringify(read())!==JSON.stringify(before))throw new Error('conflict: scheduler history dispatch changed');
    return {state:'inflight',archive,quiescenceProven:false,retryAuthorized:false,abandonAuthorized:false};
  }

  async verifySchedulerRebase(input: { id: string; epoch: number; baseRevision: number; snapshot: string }): Promise<boolean> {
    const validateAdmission = () => {
      const status = this.status();
      const admission = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (!status.maintenance || status.epoch !== input.epoch || !admission || admission.completed || admission.epoch !== input.epoch || admission.kind !== 'scheduler-history-recovery' || this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length) throw new Error('conflict: scheduler history recovery admission unavailable');
    };
    validateAdmission();
    if (!Number.isSafeInteger(input.baseRevision) || input.baseRevision < 1 || typeof input.snapshot !== 'string' || !this.schedulerHistoryStatus().complete) return false;
    const baseline = this.ctx.storage.sql.exec<{ snapshot: string }>('SELECT snapshot FROM scheduler_history WHERE revision = ?', input.baseRevision).toArray()[0];
    if (!baseline) return false;
    const archived = await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${input.baseRevision}.json`);
    if (!archived || await archived.text() !== JSON.stringify({ revision: input.baseRevision, snapshot: baseline.snapshot })) return false;
    const quarantines = this.ctx.storage.sql.exec<{ path: string; account_id: string; token_id: string; job_id: string }>('SELECT path, account_id, token_id, job_id FROM quarantined_targets ORDER BY path').toArray();
    for (const item of quarantines) {
      const record = await this.env.OPERATIONS_ARCHIVE.get(`quarantines/${encodeURIComponent(item.job_id)}.json`);
      if (!record || await record.text() !== JSON.stringify({ path: item.path, accountId: item.account_id, serviceTokenId: item.token_id, jobId: item.job_id })) return false;
    }
    validateAdmission();
    try {
      const expected = JSON.parse(baseline.snapshot) as { schedules: Array<{ path: string }>; pendingSchedules: Array<{ path: string }>; jobs: Array<{ path: string; state: string; job: string }>; adoption: unknown[] };
      if (!Array.isArray(expected.schedules) || !Array.isArray(expected.pendingSchedules) || !Array.isArray(expected.jobs) || !Array.isArray(expected.adoption)) return false;
      const paths = new Set(quarantines.map(item => item.path));
      expected.schedules = expected.schedules.filter(row => !paths.has(row.path));
      expected.pendingSchedules = expected.pendingSchedules.filter(row => !paths.has(row.path));
      for (const row of expected.jobs) {
        if (paths.has(row.path) && row.state !== 'complete' && row.state !== 'superseded') {
          const job = JSON.parse(row.job) as { state: string };
          job.state = 'superseded';
          row.state = 'superseded';
          row.job = JSON.stringify(job);
        }
      }
      return JSON.stringify(expected) === input.snapshot;
    } catch { return false; }
  }

  schedulerHistoryStatus(): { revision: number; snapshot: string | null; complete: boolean } {
    const sql = this.ctx.storage.sql;
    const latest = sql.exec<{ revision: number; snapshot: string }>('SELECT revision, snapshot FROM scheduler_history ORDER BY revision DESC LIMIT 1').toArray()[0];
    const count = sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM scheduler_history').toArray()[0].count;
    return { revision: latest?.revision ?? 0, snapshot: latest?.snapshot ?? null, complete: !!latest && count === latest.revision };
  }

  // Avoid loading the latest full snapshot solely to bound an archive inventory.
  schedulerHistoryHighWater(): number {
    return this.ctx.storage.sql.exec<{ revision: number }>('SELECT revision FROM scheduler_history ORDER BY revision DESC LIMIT 1').toArray()[0]?.revision ?? 0;
  }

  // Observes one retained revision; this is not a completeness or restore proof.
  async inspectSchedulerHistoryArchive(input: { revision: number }): Promise<{ revision: number; match: boolean }> {
    if (!Number.isSafeInteger(input.revision) || input.revision < 1) throw new Error('invalid scheduler history revision');
    const read = () => this.ctx.storage.sql.exec<{ snapshot: string }>('SELECT snapshot FROM scheduler_history WHERE revision = ?', input.revision).toArray()[0];
    const before = read();
    if (!before) return { revision: input.revision, match: false };
    const archived = await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${input.revision}.json`);
    const match = !!archived && await archived.text() === JSON.stringify({ revision: input.revision, snapshot: before.snapshot });
    const after = read();
    return { revision: input.revision, match: match && !!after && after.snapshot === before.snapshot };
  }

  // Private migration source. A dedicated recovery admission keeps the source
  // paused; this method never mutates history or releases that admission.
  private schedulerMigrationFence(input: { id: string; epoch: number }): { end: number } {
    this.assertNotRetired();
    const status = this.status();
    const admission = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
    if (!status.maintenance || status.epoch !== input.epoch || status.outstanding !== 1 || !admission ||
        admission.epoch !== input.epoch || admission.completed !== 0 || admission.kind !== 'scheduler-history-recovery' ||
        this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length) throw new Error('conflict: scheduler migration fence changed');
    return { end: this.schedulerHistoryHighWater() };
  }

  async schedulerMigrationState(input: { id: string; epoch: number }): Promise<{ epoch: number; bookmark: string; end: number; maintenance: true; outstanding: 1 }> {
    if (!input || typeof input.id !== 'string' || !input.id || input.id.length > 128 || !Number.isSafeInteger(input.epoch) || input.epoch < 1) throw new Error('invalid scheduler migration admission');
    const before = this.schedulerMigrationFence(input);
    const bookmark = await this.currentBookmark();
    if (!bookmark || bookmark.length > 1024 || this.schedulerMigrationFence(input).end !== before.end) throw new Error('conflict: scheduler migration state changed');
    if (await this.currentBookmark() !== bookmark || this.schedulerMigrationFence(input).end !== before.end) throw new Error('conflict: scheduler migration state changed');
    return { epoch: input.epoch, bookmark, end: before.end, maintenance: true, outstanding: 1 };
  }

  /** Read both source facts under the same pinned migration fence and bookmark. */
  async schedulerMigrationStateWithLatest(input:{id:string;epoch:number}) {
    const state=await this.schedulerMigrationState(input);
    const latest=await this.schedulerMigrationPage({...input,after:state.end-1,limit:1,bookmark:state.bookmark,end:state.end});
    const after=await this.schedulerMigrationState(input);
    if(JSON.stringify(after)!==JSON.stringify(state)) throw new Error('conflict: scheduler migration state changed');
    return {state,latest};
  }

  /**
   * Source metadata inventory. Operator-controlled text may contain secrets.
   * This observes a frozen v1 ledger; it is
   * not an authorization to activate v2 or a proof of archive completeness.
   * The target must also reconcile the independent archive and Vault items.
   */
  async vaultLedgerMigrationSnapshot(input: { id: string; epoch: number; bookmark: string }): Promise<string> {
    if (!input || typeof input.bookmark !== 'string' || !input.bookmark || input.bookmark.length > 1024) throw new Error('invalid ledger migration bookmark');
    const state = await this.schedulerMigrationState(input);
    if (state.bookmark !== input.bookmark) throw new Error('conflict: ledger migration bookmark changed');
    const capture = () => {
      const data = captureMigrationRows(this.ctx.storage.sql,operationsMigrationSchema);
      const snapshot = JSON.stringify(['cygnus.v1-ledger-inventory.v2', data]);
      if (new TextEncoder().encode(snapshot).byteLength > 2_000_000) throw new Error('conflict: ledger migration inventory exceeds bound');
      return snapshot;
    };
    const snapshot = capture();
    const after = await this.schedulerMigrationState(input);
    if (JSON.stringify(after) !== JSON.stringify(state) || capture() !== snapshot) throw new Error('conflict: ledger migration inventory changed');
    return snapshot;
  }

  /** Complete bounded observations, not a statement that records reconcile. */
  async vaultLedgerMigrationArchive(input: { id: string; epoch: number; bookmark: string }): Promise<string> {
    if (!input || typeof input.bookmark !== 'string' || !input.bookmark) throw new Error('invalid ledger migration bookmark');
    const state = await this.schedulerMigrationState(input);
    if (state.bookmark !== input.bookmark) throw new Error('conflict: ledger migration bookmark changed');
    const prefixes = ['publications/', 'deletions/', 'issuance/', 'quarantines/', 'bootstraps/', 'retirements/',
      'bridge-cutovers/', 'restores/', 'recovery-manifests/', 'replacement-evidence/', 'retirement-readiness/'];
    const capture = async () => {
      const records: Array<[string, string]> = [];
      let count = 0, totalBytes = 0;
      for (const prefix of prefixes) {
        const listed = await this.env.OPERATIONS_ARCHIVE.list({prefix, limit:1000});
        if (listed.truncated || !Array.isArray(listed.objects)) throw new Error('conflict: ledger migration archive exceeds bound');
        let last = '';
        for (const object of listed.objects) {
          totalBytes += object.size;
          if (!object.key.startsWith(prefix) || object.key <= last || ++count > 1000 || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > 100_000 || totalBytes > 2_000_000) throw new Error('conflict: ledger migration archive invalid');
          last = object.key;
          const read = await this.env.OPERATIONS_ARCHIVE.get(object.key);
          if (!read || read.size !== object.size) throw new Error('conflict: ledger migration archive changed');
          const body = await read.text();
          if (new TextEncoder().encode(body).byteLength !== object.size) throw new Error('conflict: ledger migration archive changed');
          records.push([object.key, body]);
        }
      }
      const result = JSON.stringify(['cygnus.v1-ledger-archive.v1',records]);
      if (new TextEncoder().encode(result).byteLength > 2_000_000) throw new Error('conflict: ledger migration archive exceeds bound');
      return result;
    };
    const before = await capture(), after = await capture();
    if (before !== after || JSON.stringify(await this.schedulerMigrationState(input)) !== JSON.stringify(state)) throw new Error('conflict: ledger migration archive changed');
    return before;
  }

  async schedulerMigrationPage(input: SchedulerMigrationPage): Promise<{ records: Array<{ revision: number; snapshot: string }>; nextAfter: number | null; end: number; bookmark: string; epoch: number }> {
    const maxRecordBytes = 4 * 1024 * 1024, maxPageBytes = 8 * 1024 * 1024;
    if (!input || typeof input.id !== 'string' || !input.id || input.id.length > 128 ||
        !Number.isSafeInteger(input.epoch) || input.epoch < 1 || !Number.isSafeInteger(input.after) || input.after < 0 ||
        !Number.isSafeInteger(input.end) || input.end < input.after || !Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 8 ||
        typeof input.bookmark !== 'string' || !input.bookmark || input.bookmark.length > 1024) throw new Error('invalid scheduler migration page');
    const checkFence = () => {
      if (this.schedulerMigrationFence(input).end !== input.end) throw new Error('conflict: scheduler migration fence changed');
    };
    checkFence();
    if (await this.currentBookmark() !== input.bookmark) throw new Error('conflict: scheduler migration bookmark changed');
    checkFence();
    const records: Array<{ revision: number; snapshot: string }> = [];
    let bytes = 0;
    while (records.length < input.limit && input.after + records.length < input.end) {
      const revision = input.after + records.length + 1;
      const size = this.ctx.storage.sql.exec<{ bytes: number }>('SELECT length(CAST(snapshot AS BLOB)) AS bytes FROM scheduler_history WHERE revision = ?', revision).toArray()[0];
      if (!size || !Number.isSafeInteger(size.bytes) || size.bytes < 1 || size.bytes > maxRecordBytes) throw new Error('conflict: scheduler migration source missing or oversized');
      const row = this.ctx.storage.sql.exec<{ snapshot: string }>('SELECT snapshot FROM scheduler_history WHERE revision = ?', revision).toArray()[0];
      if (!row) throw new Error('conflict: scheduler migration source missing');
      const archive = await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${revision}.json`);
      if (!archive || !Number.isSafeInteger(archive.size) || archive.size < 1 || archive.size > maxRecordBytes) throw new Error('conflict: scheduler migration archive missing or oversized');
      if (bytes + archive.size > maxPageBytes) break;
      if (await archive.text() !== JSON.stringify({ revision, snapshot: row.snapshot })) throw new Error('conflict: scheduler migration archive differs');
      bytes += archive.size;
      records.push({ revision, snapshot: row.snapshot });
      checkFence();
    }
    if (await this.currentBookmark() !== input.bookmark) throw new Error('conflict: scheduler migration bookmark changed');
    checkFence();
    for (const record of records) {
      const current = this.ctx.storage.sql.exec<{ snapshot: string }>('SELECT snapshot FROM scheduler_history WHERE revision = ?', record.revision).toArray()[0];
      if (!current || current.snapshot !== record.snapshot) throw new Error('conflict: scheduler migration source changed');
    }
    const last = input.after + records.length;
    return { records, nextAfter: last < input.end ? last : null, end: input.end, bookmark: input.bookmark, epoch: input.epoch };
  }

  beginRecoveryManifest(input: { id: string; path: string; evidence: string; operator: string; requestId: string; attested: boolean }): void {
    if (!/^[0-9a-f-]{36}$/i.test(input.id) || !input.path || !input.evidence?.trim() || input.evidence.length > 2048 || !input.operator || !input.requestId || input.attested !== true) throw new Error('invalid recovery manifest request');
    this.ctx.storage.transactionSync(() => {
      const epoch = this.restoreReady();
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state != 'cancelled' LIMIT 1").toArray().length) throw new Error('conflict: manifest must precede restore');
      if (this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: bootstrap is pending');
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, epoch, 'recovery-manifest');
      this.ctx.storage.sql.exec('INSERT INTO recovery_manifests (id, path, evidence, operator, request_id, epoch, created_at, state) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', input.id, input.path, input.evidence, input.operator, input.requestId, epoch, new Date().toISOString(), 'capturing');
    });
  }

  recoveryManifestStatus(input: { id?: string }): { id: string; state: string; path: string } | null {
    return this.ctx.storage.sql.exec<{ id: string; state: string; path: string }>(input.id ? 'SELECT id, state, path FROM recovery_manifests WHERE id = ?' : "SELECT id, state, path FROM recovery_manifests WHERE state = 'capturing' ORDER BY rowid DESC LIMIT 1", ...(input.id ? [input.id] : [])).toArray()[0] ?? null;
  }

  cancelRecoveryManifest(input: { id: string }): void {
    this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const changed = this.ctx.storage.sql.exec("UPDATE recovery_manifests SET state = 'cancelled' WHERE id = ? AND state = 'capturing' RETURNING id", input.id).toArray();
      if (!changed.length) throw new Error('conflict: manifest capture is not pending');
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ? AND kind = ?', input.id, 'recovery-manifest');
    });
  }

  async completeRecoveryManifest(input: { id: string; scheduler: { revision: number; snapshot: string; pending: number; rebased: boolean }; bookmark: string }): Promise<RecoveryManifest> {
    const getCapture = () => {
      this.assertNotRetired();
      const row = this.ctx.storage.sql.exec<{ id: string; path: string; evidence: string; operator: string; epoch: number; created_at: string; state: string }>('SELECT id, path, evidence, operator, epoch, created_at, state FROM recovery_manifests WHERE id = ?', input.id).toArray()[0];
      const admission = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      const status = this.status();
      if (!row || row.state !== 'capturing' || !status.maintenance || status.epoch !== row.epoch || status.outstanding !== 1 || !admission || admission.kind !== 'recovery-manifest' || admission.completed || admission.epoch !== row.epoch) throw new Error('conflict: manifest capture unavailable');
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state != 'cancelled' LIMIT 1").toArray().length) throw new Error('conflict: manifest must precede restore');
      return row;
    };
    const row = getCapture();
    const history = this.schedulerHistoryStatus();
    if (!input.bookmark || input.scheduler.pending !== 0 || input.scheduler.rebased || !history.complete || history.revision !== input.scheduler.revision || history.snapshot !== input.scheduler.snapshot) throw new Error('conflict: scheduler history is not anchored');
    const archive = await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${history.revision}.json`);
    if (!archive || await archive.text() !== JSON.stringify({ revision: history.revision, snapshot: history.snapshot })) throw new Error('conflict: scheduler history archive differs');
    const snapshot = JSON.parse(input.scheduler.snapshot) as { schedules: Array<{ path: string; config: string }>; pendingSchedules: Array<{ path: string }>; jobs: Array<{ id: string; path: string; state: string; job: string }>; adoption: Array<{ path: string; job_id: string; version: number; consumers: string }> };
    if (!Array.isArray(snapshot.schedules) || !Array.isArray(snapshot.pendingSchedules) || !Array.isArray(snapshot.jobs) || !Array.isArray(snapshot.adoption) || snapshot.pendingSchedules.some(item => item.path === row.path) || snapshot.jobs.some(item => item.path === row.path && !['complete', 'superseded'].includes(item.state))) throw new Error('conflict: scheduler snapshot invalid or active job exists');
    const schedules = snapshot.schedules.filter(item => item.path === row.path);
    if (schedules.length !== 1) throw new Error('conflict: source schedule unavailable');
    const config = JSON.parse(schedules[0].config) as { path: string; accountId: string; serviceTokenId: string; probeUrl: string; consumers: Array<{ role: string; subject: string }> };
    if (config.path !== row.path || !/^[0-9a-f]{32}$/i.test(config.accountId) || !/^[0-9a-f-]{36}$/i.test(config.serviceTokenId) || typeof config.probeUrl !== 'string' || !config.probeUrl || !Array.isArray(config.consumers) || !config.consumers.length || config.consumers.some(c => !c || typeof c.role !== 'string' || !c.role || typeof c.subject !== 'string' || !c.subject) || new Set(config.consumers.map(c => JSON.stringify([c.role, c.subject]))).size !== config.consumers.length) throw new Error('conflict: source schedule invalid');
    const adoption = snapshot.adoption.filter(item => item.path === row.path);
    if (adoption.length !== 1 || !adoption[0].job_id || !Number.isSafeInteger(adoption[0].version) || adoption[0].version < 1) throw new Error('conflict: source adoption invalid');
    {
      const consumers = JSON.parse(adoption[0].consumers) as Array<{ role: string; subject: string }>;
      if (!Array.isArray(consumers) || consumers.length !== config.consumers.length || consumers.some(c => !c || !config.consumers.some(expected => expected.role === c.role && expected.subject === c.subject)) || new Set(consumers.map(c => JSON.stringify([c.role, c.subject]))).size !== consumers.length) throw new Error('conflict: current and adopted consumer rosters differ');
    }
    const jobs = snapshot.jobs.filter(item => item.id === adoption[0].job_id && item.path === row.path && item.state === 'complete');
    if (jobs.length !== 1) throw new Error('conflict: adopted source job unavailable');
    const oldJob = JSON.parse(jobs[0].job) as { jobId: string; path: string; state: string; accountId: string; serviceTokenId: string; probeUrl: string; consumers: Array<{ role: string; subject: string }> };
    if (oldJob.jobId !== adoption[0].job_id || oldJob.path !== row.path || oldJob.state !== 'complete' || oldJob.accountId?.toLowerCase() !== config.accountId.toLowerCase() || oldJob.serviceTokenId?.toLowerCase() !== config.serviceTokenId.toLowerCase() || oldJob.probeUrl !== config.probeUrl || !Array.isArray(oldJob.consumers) || oldJob.consumers.length !== config.consumers.length || oldJob.consumers.some(c => !c || !config.consumers.some(expected => expected.role === c.role && expected.subject === c.subject)) || new Set(oldJob.consumers.map(c => JSON.stringify([c.role, c.subject]))).size !== oldJob.consumers.length) throw new Error('conflict: adopted source target differs');
    const publication = this.publicationPath({ path: row.path });
    if (!publication.latest || publication.latest.operation_id !== adoption[0].job_id || publication.latest.version !== adoption[0].version || !publication.latest.completed || publication.unresolvedIssuance) throw new Error('conflict: adopted source publication differs');
    const versions = await this.recoveryVersions({ path: row.path, afterVersion: adoption[0].version - 1, limit: 1 });
    if (versions.length !== 1 || versions[0].version !== adoption[0].version || versions[0].publication?.operation_id !== adoption[0].job_id || !versions[0].publicationArchiveVerified || versions[0].deletion) throw new Error('conflict: source publication archive differs');
    const manifest: RecoveryManifest = { id: row.id, epoch: row.epoch, createdAt: row.created_at, path: row.path, accountId: config.accountId.toLowerCase(), serviceTokenId: config.serviceTokenId.toLowerCase(), probeUrl: config.probeUrl, consumers: config.consumers, schedulerRevision: history.revision, schedulerBookmark: input.bookmark, oldJobId: adoption[0]?.job_id ?? null, oldVersion: adoption[0]?.version ?? null, evidence: row.evidence, operator: row.operator, attested: true };
    const content = JSON.stringify(manifest);
    const key = `recovery-manifests/${row.id}.json`;
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) { const prior = await this.env.OPERATIONS_ARCHIVE.get(key); if (!prior || await prior.text() !== content) throw new Error('conflict: recovery manifest archive differs'); }
    this.ctx.storage.transactionSync(() => {
      getCapture();
      const current = this.schedulerHistoryStatus();
      if (!current.complete || current.revision !== history.revision || current.snapshot !== history.snapshot) throw new Error('conflict: scheduler history changed');
      this.ctx.storage.sql.exec("UPDATE recovery_manifests SET state = 'complete', manifest = ? WHERE id = ?", content, row.id);
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', row.id);
    });
    return manifest;
  }

  async recoveryManifest(input: { id: string }): Promise<RecoveryManifest> {
    const check = () => {
      const row = this.ctx.storage.sql.exec<{ epoch: number; state: string; manifest: string | null }>('SELECT epoch, state, manifest FROM recovery_manifests WHERE id = ?', input.id).toArray()[0];
      const status = this.status();
      if (!row || row.state !== 'complete' || !row.manifest || !status.maintenance || status.epoch !== row.epoch || status.outstanding !== 0 || this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state NOT IN ('cancelled', 'verified') LIMIT 1").toArray().length) throw new Error('conflict: recovery manifest unavailable');
      const manifest = JSON.parse(row.manifest) as RecoveryManifest;
      const history = this.schedulerHistoryStatus();
      if (!history.complete || history.revision !== manifest.schedulerRevision) throw new Error('conflict: scheduler history changed');
      return { row, manifest };
    };
    const first = check();
    const archive = await this.env.OPERATIONS_ARCHIVE.get(`recovery-manifests/${input.id}.json`);
    if (!archive || await archive.text() !== first.row.manifest) throw new Error('conflict: recovery manifest archive differs');
    check();
    return first.manifest;
  }

  async recordReplacementEvidence(input: { id: string; epoch: number; evidence: ReplacementEvidence }): Promise<void> {
    const e = input.evidence;
    if (!e || !/^[0-9a-f-]{36}$/i.test(e.manifestId) || !/^[0-9a-f-]{36}$/i.test(e.replacementJobId) || !Number.isSafeInteger(e.version) || e.version < 1 || !Number.isSafeInteger(e.sourceEpoch) || e.sourceEpoch < 1 || typeof e.schedulerBookmark !== 'string' || !e.schedulerBookmark || e.schedulerBookmark.length > 2048 || typeof e.vaultBookmark !== 'string' || !e.vaultBookmark || e.vaultBookmark.length > 2048 || typeof e.checkedAt !== 'string' || !Number.isFinite(Date.parse(e.checkedAt)) || !Array.isArray(e.acknowledged) || !e.acknowledged.length || e.acknowledged.length > 100 || e.acknowledged.some(a => !a || typeof a.role !== 'string' || !a.role || a.role.length > 512 || typeof a.subject !== 'string' || !a.subject || a.subject.length > 512)) throw new Error('invalid replacement evidence');
    if (e.schedulerRevision !== undefined && (!Number.isSafeInteger(e.schedulerRevision) || e.schedulerRevision < 0)) throw new Error('invalid replacement scheduler revision');
    const assertVerificationAdmission = () => {
      this.assertEpoch(input);
      const row = this.ctx.storage.sql.exec<{ kind: string }>('SELECT kind FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (!row || row.kind !== 'recovery-replacement-verification') throw new Error('conflict: replacement verification admission unavailable');
    };
    assertVerificationAdmission();
    const content = JSON.stringify({ manifestId: e.manifestId, replacementJobId: e.replacementJobId, version: e.version, sourceEpoch: e.sourceEpoch, schedulerBookmark: e.schedulerBookmark, ...(e.schedulerRevision !== undefined ? { schedulerRevision: e.schedulerRevision } : {}), vaultBookmark: e.vaultBookmark, checkedAt: e.checkedAt, acknowledged: e.acknowledged.map(({ role, subject }) => ({ role, subject })) });
    const key = `replacement-evidence/${e.manifestId}/${e.replacementJobId}/${input.id}.json`;
    let written: R2Object | null = null;
    try { written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
    catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
    if (!written) { const prior = await this.env.OPERATIONS_ARCHIVE.get(key); if (!prior || await prior.text() !== content) throw new Error('conflict: replacement evidence archive differs'); }
    assertVerificationAdmission();
  }

  async preparePublication(input: Publication): Promise<void> {
    if (!input.operationId || !input.path || !Number.isSafeInteger(input.version) || input.version < 1 || !input.itemId || !input.digest) throw new Error('invalid vault publication');
    const admissionId = crypto.randomUUID();
    this.begin({ id: admissionId, kind: 'publication-prepare' });
    let archiveStarted = false;
    try {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        if (sql.exec('SELECT path FROM quarantined_targets WHERE path = ?', input.path).toArray().length) throw new Error('conflict: path is quarantined');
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

  // Compare the independent immutable journal and SQLite record to the exact
  // active item; this is an observation and does not fence future changes.
  async verifyRetirementPublication(input: Publication): Promise<boolean> {
    if (!input || typeof input.operationId !== 'string' || !input.operationId || typeof input.path !== 'string' || !input.path ||
        !Number.isSafeInteger(input.version) || input.version < 1 || typeof input.itemId !== 'string' || !input.itemId || typeof input.digest !== 'string' || !input.digest) throw new Error('invalid vault publication');
    const matches = () => {
      const row = this.publicationRecord({ operationId: input.operationId });
      return !!row && row.completed === 1 && row.path === input.path && row.version === input.version && row.item_id === input.itemId && row.digest === input.digest && this.publicationHighWater({ path: input.path }) === input.version;
    };
    if (!matches()) return false;
    const value = { operationId: input.operationId, path: input.path, version: input.version, itemId: input.itemId, digest: input.digest };
    for (const phase of ['prepared', 'completed'] as const) {
      const item = await this.env.OPERATIONS_ARCHIVE.get(`publications/${encodeURIComponent(input.operationId)}/${phase}.json`);
      if (!item || await item.text() !== JSON.stringify({ ...value, phase })) return false;
    }
    return matches();
  }

  publicationRecords(input: { after?: string; limit: number }): Array<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number }> {
    if (!Number.isInteger(input.limit) || input.limit < 1 || input.limit > 100 || (input.after !== undefined && typeof input.after !== 'string')) throw new Error('invalid publication page');
    return this.ctx.storage.sql.exec<{ operation_id: string; path: string; version: number; item_id: string; digest: string; completed: number }>(
      'SELECT * FROM vault_publications WHERE operation_id > ? ORDER BY operation_id LIMIT ?', input.after ?? '', input.limit,
    ).toArray();
  }

  recoveryPaths(input: { after?: string; limit: number }): string[] {
    if (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 100 || (input.after !== undefined && typeof input.after !== 'string')) throw new Error('invalid recovery page');
    return this.ctx.storage.sql.exec<{ path: string }>(`SELECT path FROM (
      SELECT path FROM vault_publications UNION SELECT path FROM vault_deletions
      UNION SELECT path FROM issuer_attempts UNION SELECT path FROM quarantined_targets UNION SELECT path FROM bootstrap_sessions
    ) WHERE path > ? ORDER BY path LIMIT ?`, input.after ?? '', input.limit).toArray().map(row => row.path);
  }

  recoveryPathState(input: { path: string }): { unresolvedIssuance: number; quarantined: boolean; quarantineJobId: string | null; pendingBootstraps: number } {
    if (!input.path) throw new Error('invalid recovery path');
    const sql = this.ctx.storage.sql;
    const row = sql.exec<{ unresolvedIssuance: number; quarantined: number; pendingBootstraps: number }>(`SELECT
      (SELECT COUNT(*) FROM issuer_attempts WHERE path = ? AND settled = 0) AS unresolvedIssuance,
      (SELECT COUNT(*) FROM quarantined_targets WHERE path = ?) AS quarantined,
      (SELECT COUNT(*) FROM bootstrap_sessions WHERE path = ? AND state NOT IN ('committed', 'cancelled')) AS pendingBootstraps`, input.path, input.path, input.path).one();
    const quarantineJobId = sql.exec<{ job_id: string }>('SELECT job_id FROM quarantined_targets WHERE path = ?', input.path).toArray()[0]?.job_id ?? null;
    return { unresolvedIssuance: row.unresolvedIssuance, quarantined: row.quarantined > 0, quarantineJobId, pendingBootstraps: row.pendingBootstraps };
  }

  async recoveryVersions(input: { path: string; afterVersion?: number; limit: number }) {
    if (!input.path || !Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 8 ||
        !Number.isSafeInteger(input.afterVersion ?? 0) || (input.afterVersion ?? 0) < 0) throw new Error('invalid recovery versions');
    const sql = this.ctx.storage.sql;
    const versions = sql.exec<{ version: number }>(`SELECT version FROM (
      SELECT version FROM vault_publications WHERE path = ? UNION SELECT version FROM vault_deletions WHERE path = ?
    ) WHERE version > ? ORDER BY version LIMIT ?`, input.path, input.path, input.afterVersion ?? 0, input.limit).toArray();
    return Promise.all(versions.map(async ({ version }) => {
      const pub = sql.exec<{ operation_id: string; item_id: string; digest: string; completed: number }>('SELECT operation_id, item_id, digest, completed FROM vault_publications WHERE path = ? AND version = ?', input.path, version).toArray()[0];
      const del = this.deletionStatus({ path: input.path, version });
      const checkArchive = async (key: string, expected: unknown) => {
        const object = await this.env.OPERATIONS_ARCHIVE.get(key);
        return !!object && await object.text() === JSON.stringify(expected);
      };
      let publicationArchiveVerified = false, deletionArchiveVerified = false;
      if (pub?.completed) {
        const value = { operationId: pub.operation_id, path: input.path, version, itemId: pub.item_id, digest: pub.digest };
        publicationArchiveVerified = await checkArchive(`publications/${encodeURIComponent(pub.operation_id)}/prepared.json`, { ...value, phase: 'prepared' }) &&
          await checkArchive(`publications/${encodeURIComponent(pub.operation_id)}/completed.json`, { ...value, phase: 'completed' });
      }
      if (del?.completed) {
        const value = { operationId: del.operationId, path: del.path, version: del.version, deletedAt: del.deletedAt };
        deletionArchiveVerified = await checkArchive(`deletions/${encodeURIComponent(del.operationId)}/prepared.json`, { ...value, phase: 'prepared' }) &&
          await checkArchive(`deletions/${encodeURIComponent(del.operationId)}/completed.json`, { ...value, phase: 'completed' });
      }
      // Bootstrapped records currently have a different archive format. Treat them
      // as unverified until the attestation and snapshot are independently checked.
      return { version, publication: pub ?? null, deletion: del, publicationArchiveVerified, deletionArchiveVerified };
    }));
  }

  publicationPath(input: { path: string }): { latest: { operation_id: string; version: number; item_id: string; completed: number } | null; unresolvedIssuance: number } {
    if (typeof input.path !== 'string' || !input.path) throw new Error('invalid publication path');
    const sql = this.ctx.storage.sql;
    const latest = sql.exec<{ operation_id: string; version: number; item_id: string; completed: number }>(
      'SELECT operation_id, version, item_id, completed FROM vault_publications WHERE path = ? ORDER BY version DESC LIMIT 1', input.path,
    ).toArray()[0] ?? null;
    const unresolvedIssuance = sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM issuer_attempts WHERE path = ? AND settled = 0', input.path).one().count;
    return { latest, unresolvedIssuance };
  }

  // Narrow read-only observation for retirement readiness. It does not fence
  // later work, and cannot prove that an external provider call has stopped.
  retirementTargetClear(input: { path: string; accountId: string; serviceTokenId: string }): boolean {
    if (!input || typeof input.path !== 'string' || !input.path || !/^[0-9a-f]{32}$/i.test(input.accountId) || !/^[0-9a-f-]{36}$/i.test(input.serviceTokenId)) throw new Error('invalid retirement target');
    this.assertNotRetired();
    if (this.status().maintenance) return false;
    const sql = this.ctx.storage.sql, account = input.accountId.toLowerCase(), token = input.serviceTokenId.toLowerCase();
    return !sql.exec('SELECT job_id FROM issuer_attempts WHERE settled = 0 AND (path = ? OR (account_id = ? AND token_id = ?)) LIMIT 1', input.path, account, token).toArray().length &&
      !sql.exec('SELECT path FROM quarantined_targets WHERE path = ? OR (account_id = ? AND token_id = ?) LIMIT 1', input.path, account, token).toArray().length &&
      !sql.exec('SELECT operation_id FROM vault_publications WHERE path = ? AND completed = 0 LIMIT 1', input.path).toArray().length &&
      !sql.exec('SELECT operation_id FROM vault_deletions WHERE path = ? AND completed = 0 LIMIT 1', input.path).toArray().length &&
      !sql.exec("SELECT id FROM bootstrap_sessions WHERE path = ? AND state NOT IN ('committed', 'cancelled') LIMIT 1", input.path).toArray().length;
  }

  registerToken(input: { id: string; admissionId: string }): void {
    this.registerTokenWriter(input, false);
  }

  // A delayed revoke must not recreate an index entry after its token was
  // pruned. Check existence and register the writer in one transaction.
  registerExistingToken(input: { id: string; admissionId: string }): boolean {
    return this.registerTokenWriter(input, true);
  }

  private registerTokenWriter(input: { id: string; admissionId: string }, requireExisting: boolean): boolean {
    if (!/^[0-9a-f]{64}$/.test(input.id) || !input.admissionId) throw new Error('invalid token object id or admission');
    return this.ctx.storage.transactionSync(() => {
      const admission = this.ctx.storage.sql.exec<{ completed: number }>('SELECT completed FROM admissions WHERE id = ?', input.admissionId).toArray()[0];
      if (!admission || admission.completed) throw new Error('conflict: token writer admission not active');
      const existing = this.ctx.storage.sql.exec('SELECT token_id FROM token_writers WHERE token_id = ? AND admission_id = ?', input.id, input.admissionId).toArray();
      if (existing.length) return true;
      if (requireExisting && !this.ctx.storage.sql.exec('SELECT id FROM token_registry WHERE id = ?', input.id).toArray().length) return false;
      const generation = this.ctx.storage.sql.exec<{ next_generation: number }>('UPDATE token_replay SET next_generation = next_generation + 1 WHERE id = 1 RETURNING next_generation').one().next_generation;
      this.ctx.storage.sql.exec(`INSERT INTO token_registry (id, generation) VALUES (?, ?)
        ON CONFLICT(id) DO UPDATE SET generation = excluded.generation`, input.id, generation);
      this.ctx.storage.sql.exec('INSERT INTO token_writers (token_id, admission_id) VALUES (?, ?)', input.id, input.admissionId);
      return true;
    });
  }

  endTokenWrite(input: { id: string; admissionId: string }): void {
    this.ctx.storage.sql.exec('DELETE FROM token_writers WHERE token_id = ? AND admission_id = ?', input.id, input.admissionId);
  }

  // An unknown bearer must not instantiate a TokenRecord Durable Object.
  // The registry is written before a token becomes usable and removed only
  // after its outbox and active-token state have drained.
  hasRegisteredToken(input: { id: string }): boolean {
    if (!input || typeof input.id !== 'string' || !/^[0-9a-f]{64}$/.test(input.id)) throw new Error('invalid token object id');
    return this.ctx.storage.sql.exec('SELECT id FROM token_registry WHERE id = ? LIMIT 1', input.id).toArray().length === 1;
  }

  removeTokenIfIdle(input: { id: string; generation: number }): boolean {
    return this.ctx.storage.transactionSync(() => {
      const result = this.ctx.storage.sql.exec('DELETE FROM token_registry WHERE id = ? AND generation = ? AND NOT EXISTS (SELECT 1 FROM token_writers WHERE token_id = ?) RETURNING id', input.id, input.generation, input.id).toArray();
      return result.length === 1;
    });
  }

  nextTokenBatch(): Array<{ id: string; generation: number }> {
    return this.ctx.storage.transactionSync(() => {
      const control = this.ctx.storage.sql.exec<{ maintenance: number }>('SELECT maintenance FROM control WHERE id = 1').one();
      if (control.maintenance) return [];
      const cursor = this.ctx.storage.sql.exec<{ cursor: string }>('SELECT cursor FROM token_replay WHERE id = 1').one().cursor;
      const rows = this.ctx.storage.sql.exec<{ id: string; generation: number }>('SELECT id, generation FROM token_registry WHERE id > ? ORDER BY id LIMIT 100', cursor).toArray();
      this.ctx.storage.sql.exec('UPDATE token_replay SET cursor = ? WHERE id = 1', rows.length === 100 ? rows[rows.length - 1].id : '');
      return rows;
    });
  }

  status(): { epoch: number; maintenance: boolean; outstanding: number } {
    const state = this.ctx.storage.sql.exec<{ epoch: number; maintenance: number }>('SELECT epoch, maintenance FROM control WHERE id = 1').one();
    const outstanding = this.ctx.storage.sql.exec<{ count: number }>('SELECT count(*) AS count FROM (SELECT id FROM admissions WHERE completed = 0 UNION SELECT id FROM scheduler_history_dispatch)').one().count;
    return { epoch: state.epoch, maintenance: !!state.maintenance, outstanding };
  }

  retentionMetrics(): { registryCountLowerBound: number; registryCountCapped: boolean; tokenWritersLowerBound: number; tokenWritersCapped: boolean; admissionsCountLowerBound: number; admissionsCountCapped: boolean; admissionsOutstandingLowerBound: number; admissionsOutstandingCapped: boolean; databaseBytes: number } {
    const sql = this.ctx.storage.sql;
    // Never enumerate token IDs or unbounded history. Counts at the limit are lower bounds.
    const registry = sql.exec('SELECT 1 FROM token_registry LIMIT 1001').toArray().length;
    const writers = sql.exec('SELECT 1 FROM token_writers LIMIT 1001').toArray().length;
    const admissions = sql.exec('SELECT 1 FROM admissions LIMIT 1001').toArray().length;
    const outstanding = sql.exec('SELECT id FROM (SELECT id FROM admissions WHERE completed = 0 UNION SELECT id FROM scheduler_history_dispatch) LIMIT 1001').toArray().length;
    return { registryCountLowerBound: registry, registryCountCapped: registry === 1001,
      tokenWritersLowerBound: writers, tokenWritersCapped: writers === 1001,
      admissionsCountLowerBound: admissions, admissionsCountCapped: admissions === 1001,
      admissionsOutstandingLowerBound: outstanding, admissionsOutstandingCapped: outstanding === 1001,
      databaseBytes: sql.databaseSize };
  }

  outstandingAdmissions(input: { after?: string; limit: number }): Array<{ id: string; epoch: number; kind: string }> {
    if (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 100 ||
        (input.after !== undefined && (typeof input.after !== 'string' || input.after.length > 256))) {
      throw new Error('invalid admissions page');
    }
    if(this.ctx.storage.sql.exec("SELECT d.id FROM scheduler_history_dispatch d LEFT JOIN admissions a ON a.id=d.id WHERE a.id IS NULL OR a.epoch!=d.epoch OR a.kind NOT IN ('scheduler-history-recovery','scheduler-history-archive') LIMIT 1").toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
    return this.ctx.storage.sql.exec<{ id: string; epoch: number; kind: string }>(
      'SELECT id, epoch, kind FROM admissions WHERE (completed = 0 OR id IN (SELECT id FROM scheduler_history_dispatch)) AND id > ? ORDER BY id LIMIT ?', input.after ?? '', input.limit,
    ).toArray();
  }

  retirementStatus(): { id: string; epoch: number; reason: string; operator: string; createdAt: string; state: string; preserved: number; outstanding: number } | null {
    const row = this.ctx.storage.sql.exec<{ id: string; epoch: number; reason: string; operator: string; created_at: string; state: string }>('SELECT id, epoch, reason, operator, created_at, state FROM retirement LIMIT 1').toArray()[0];
    if (!row) return null;
    const count = this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM retirement_admissions').one().count;
    return { id: row.id, epoch: row.epoch, reason: row.reason, operator: row.operator, createdAt: row.created_at, state: row.state, preserved: count, outstanding: this.status().outstanding };
  }

  /** Unknown application tables are not included in the captured inventory. */
  private assertRetiredInventorySchema(): void {
    const expected=[...operationsMigrationSchema.map(table=>table.name),'scheduler_history','scheduler_history_dispatch'].sort();
    const actual=this.ctx.storage.sql.exec<{name:string}>("SELECT name FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT IN ('_cf_METADATA','_cf_KV','__cf_kv','__miniflare_do_name') ORDER BY name").toArray().map(row=>row.name);
    // This source version defines no application triggers or views. Their
    // behavior is not captured in the migrated rows or Scheduler history.
    const extra=this.ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE type IN ('trigger','view') AND name NOT GLOB 'sqlite_*' LIMIT 1").toArray();
    if(JSON.stringify(actual)!==JSON.stringify(expected) || extra.length) throw new Error('conflict: retired migration schema unavailable');
    // Neither history table is part of the 15-table inventory. History is
    // exported separately, and dispatch must be empty, so reject additional or
    // changed columns rather than silently discarding unrecognized state.
    for (const [table, shape] of [
      ['scheduler_history', [['revision','INTEGER',0,1],['snapshot','TEXT',1,0]]],
      ['scheduler_history_dispatch', [['id','TEXT',0,1],['epoch','INTEGER',1,0],['revision','INTEGER',0,0],['snapshot','TEXT',0,0],['state','TEXT',1,0]]],
    ] as const) {
      const columns=this.ctx.storage.sql.exec<{name:string;type:string;notnull:number;pk:number;hidden:number}>(`PRAGMA table_xinfo(${table})`).toArray();
      if (columns.length!==shape.length || columns.some((c,i)=>c.name!==shape[i][0] || c.type.toUpperCase()!==shape[i][1] || c.notnull!==shape[i][2] || c.pk!==shape[i][3] || c.hidden!==0)) throw new Error('conflict: retired migration schema unavailable');
    }
  }

  /** KV entries and alarms are not represented in the retired SQL inventory. */
  private async assertRetiredStorageEmpty(): Promise<void> {
    if ((await this.ctx.storage.list({limit:1})).size!==0 || await this.ctx.storage.getAlarm()!==null) throw new Error('conflict: retired migration non-SQL state requires reconciliation');
  }

  async retiredMigrationObservation(input:{id:string}):Promise<{bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string}> {
    if (!input || typeof input.id!=='string' || !/^[0-9a-f-]{36}$/i.test(input.id)) throw new Error('conflict: retired migration source unavailable');
    const capture=()=>{
      const state=this.status(), retirement=this.retirementStatus();
      if (!retirement || retirement.id!==input.id || retirement.state!=='archived' || !state.maintenance || state.epoch!==retirement.epoch) throw new Error('conflict: retired migration source unavailable');
      this.assertRetiredInventorySchema();
      // A history dispatch can share an ID with an outstanding admission, so
      // the aggregate outstanding count alone does not account for it.
      if (this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length) throw new Error('conflict: scheduler history dispatch requires reconciliation');
      const snapshot=JSON.stringify(['cygnus.v1-ledger-inventory.v2',captureMigrationRows(this.ctx.storage.sql,operationsMigrationSchema)]);
      if (new TextEncoder().encode(snapshot).byteLength>2_000_000) throw new Error('conflict: retired migration source unavailable');
      return {epoch:state.epoch,maintenance:true as const,outstanding:state.outstanding,snapshot};
    };
    const before=capture();await this.assertRetiredStorageEmpty();const bookmark=await this.currentBookmark();
    if (!bookmark || bookmark.length>1024) throw new Error('conflict: retired migration source unavailable');
    const object=await this.env.OPERATIONS_ARCHIVE.get(`retirements/${encodeURIComponent(input.id)}.json`);
    if (!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>100_000) throw new Error('conflict: retired migration archive unavailable');
    const retirementArchive=await object.text();
    await this.assertRetiredStorageEmpty();
    if (new TextEncoder().encode(retirementArchive).byteLength!==object.size || await this.currentBookmark()!==bookmark || JSON.stringify(capture())!==JSON.stringify(before)) throw new Error('conflict: retired migration source changed');
    return {bookmark,...before,retirementArchive};
  }

  /** Historical read only. A retired source can still have external writers. */
  async retiredSchedulerHistoryState(input:{id:string}):Promise<{retirementId:string;epoch:number;bookmark:string;end:number}> {
    input=structuredClone(input);
    if(!input || typeof input.id!=='string' || !/^[0-9a-f-]{36}$/i.test(input.id)) throw new Error('conflict: retired scheduler history unavailable');
    const capture=()=>{
      const status=this.status(),retirement=this.retirementStatus();
      if(!retirement || retirement.id!==input.id || retirement.state!=='archived' || !status.maintenance || status.epoch!==retirement.epoch) throw new Error('conflict: retired scheduler history unavailable');
      this.assertRetiredInventorySchema();
      if(this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length) throw new Error('conflict: scheduler history dispatch requires reconciliation');
      const row=this.ctx.storage.sql.exec<{n:number;min:number|null;max:number|null}>('SELECT COUNT(*) AS n,MIN(revision) AS min,MAX(revision) AS max FROM scheduler_history').one();
      if(!Number.isSafeInteger(row.n) || row.n<0 || row.n>4096 || (row.n===0 ? row.min!==null || row.max!==null : row.min!==1 || row.max!==row.n)) throw new Error('conflict: retired scheduler history incomplete');
      return {retirementId:input.id,epoch:status.epoch,end:row.n};
    };
    const before=capture();await this.assertRetiredStorageEmpty();const bookmark=await this.currentBookmark();
    if(!bookmark || bookmark.length>1024 || JSON.stringify(capture())!==JSON.stringify(before) || await this.currentBookmark()!==bookmark || JSON.stringify(capture())!==JSON.stringify(before)) throw new Error('conflict: retired scheduler history changed');
    await this.assertRetiredStorageEmpty();
    if(await this.currentBookmark()!==bookmark || JSON.stringify(capture())!==JSON.stringify(before)) throw new Error('conflict: retired scheduler history changed');
    return {...before,bookmark};
  }

  /** Reads one committed SQL row and its exact retained v1 archive bytes. */
  async retiredSchedulerHistoryRecord(input:{id:string;epoch:number;bookmark:string;end:number;revision:number}):Promise<{revision:number;snapshot:string;archive:string}> {
    input=structuredClone(input);
    if(!input || !Number.isSafeInteger(input.revision) || input.revision<1 || !Number.isSafeInteger(input.end) || input.revision>input.end || !Number.isSafeInteger(input.epoch) || typeof input.bookmark!=='string') throw new Error('conflict: retired scheduler history unavailable');
    const expected={retirementId:input.id,epoch:input.epoch,end:input.end,bookmark:input.bookmark};
    if(JSON.stringify(await this.retiredSchedulerHistoryState({id:input.id}))!==JSON.stringify(expected)) throw new Error('conflict: retired scheduler history changed');
    const read=()=>this.ctx.storage.sql.exec<{snapshot:string}>('SELECT snapshot FROM scheduler_history WHERE revision=?',input.revision).toArray()[0];
    const row=read();if(!row || typeof row.snapshot!=='string' || !row.snapshot || new TextEncoder().encode(row.snapshot).length>4*1024*1024) throw new Error('conflict: retired scheduler history unavailable');
    const object=await this.env.OPERATIONS_ARCHIVE.get(`scheduler-history/${input.revision}.json`);
    if(!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>8*1024*1024) throw new Error('conflict: retired scheduler archive unavailable');
    const archive=await object.text();if(new TextEncoder().encode(archive).length!==object.size || archive!==JSON.stringify({revision:input.revision,snapshot:row.snapshot})) throw new Error('conflict: retired scheduler archive differs');
    if(JSON.stringify(await this.retiredSchedulerHistoryState({id:input.id}))!==JSON.stringify(expected) || read()?.snapshot!==row.snapshot) throw new Error('conflict: retired scheduler history changed');
    return {revision:input.revision,snapshot:row.snapshot,archive};
  }

  async retire(input: { id: string; expectedAdmissionIds: string[]; reason: string; operator: string; requestId: string; confirm: boolean }): Promise<ReturnType<OperationsState['retirementStatus']>> {
    if (!/^[0-9a-f-]{36}$/i.test(input.id) || input.confirm !== true || !Array.isArray(input.expectedAdmissionIds) || input.expectedAdmissionIds.length < 1 || input.expectedAdmissionIds.length > 100 || input.expectedAdmissionIds.some(id => typeof id !== 'string' || !id || id.length > 256) || new Set(input.expectedAdmissionIds).size !== input.expectedAdmissionIds.length || typeof input.reason !== 'string' || !input.reason.trim() || input.reason.length > 512 || !input.operator || input.operator.length > 512 || !input.requestId || input.requestId.length > 256) throw new Error('invalid retirement request');
    const expected = [...input.expectedAdmissionIds].sort(sqliteBinaryCompare);
    const evidence = this.ctx.storage.transactionSync(() => {
      const sql = this.ctx.storage.sql;
      const previous = sql.exec<{ id: string; reason: string; evidence: string }>('SELECT id, reason, evidence FROM retirement LIMIT 1').toArray()[0];
      if (previous) {
        const original = JSON.parse(previous.evidence) as { admissions: Array<{ id: string }> };
        if (previous.id !== input.id || previous.reason !== input.reason || JSON.stringify(original.admissions.map(row => row.id).sort(sqliteBinaryCompare)) !== JSON.stringify(expected)) throw new Error('conflict: namespace is already retired');
        return previous.evidence;
      }
      if(sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
      const admissions = sql.exec<{ id: string; epoch: number; kind: string }>('SELECT id, epoch, kind FROM admissions WHERE completed = 0 ORDER BY id').toArray();
      if (JSON.stringify(admissions.map(row => row.id)) !== JSON.stringify(expected)) throw new Error('conflict: outstanding admissions changed');
      // Advance even if already paused: any in-flight recovery admission must
      // lose its epoch before this namespace becomes permanently retired.
      sql.exec('UPDATE control SET maintenance = 1, epoch = epoch + 1 WHERE id = 1');
      const epoch = this.status().epoch;
      const createdAt = new Date().toISOString();
      const record = JSON.stringify({ id: input.id, epoch, reason: input.reason, operator: input.operator, requestId: input.requestId, createdAt, admissions, disposition: 'unresolved', resumeAuthorized: false });
      sql.exec("INSERT INTO retirement (id, epoch, reason, operator, request_id, created_at, state, evidence) VALUES (?, ?, ?, ?, ?, ?, 'archive_pending', ?)", input.id, epoch, input.reason, input.operator, input.requestId, createdAt, record);
      for (const row of admissions) sql.exec('INSERT INTO retirement_admissions (id, epoch, kind) VALUES (?, ?, ?)', row.id, row.epoch, row.kind);
      return record;
    });
    // Retirement has already fenced the namespace. An uncertain R2 result
    // never rolls that decision back; the same id can safely retry archival.
    const key = `retirements/${encodeURIComponent(input.id)}.json`;
    try {
      let written: R2Object | null = null;
      try { written = await this.env.OPERATIONS_ARCHIVE.put(key, evidence, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } }); }
      catch (error) { if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error; }
      if (!written) {
        const prior = await this.env.OPERATIONS_ARCHIVE.get(key);
        if (!prior || await prior.text() !== evidence) throw new Error('conflict: retirement archive differs');
      }
    } catch (error) {
      console.error(JSON.stringify({ event: 'retirement_archive_failed' }));
      throw error;
    }
    this.ctx.storage.transactionSync(() => {
      const changed = this.ctx.storage.sql.exec("UPDATE retirement SET state = 'archived' WHERE id = ? AND evidence = ? RETURNING id", input.id, evidence).toArray();
      if (!changed.length) throw new Error('conflict: retirement state changed');
    });
    return this.retirementStatus();
  }

  begin(input: { id: string; kind: string }): Admission {
    if (!input.id || !input.kind) throw new Error('invalid admission');
    const normalizedKind = input.kind.toLowerCase();
    if (normalizedKind.startsWith('quarantine-reapply:') || normalizedKind === 'scheduler-history-recovery' || normalizedKind === 'scheduler-history-archive' || normalizedKind === 'recovery-manifest' || normalizedKind === 'bridge-cutover') throw new Error('invalid reserved admission kind');
    const launch = normalizedKind.startsWith('rotation-workflow-launch:');
    if (launch && !/^rotation-workflow-launch:[0-9a-f-]{36}$/.test(normalizedKind)) throw new Error('invalid workflow launch admission');
    const kind = launch ? normalizedKind : input.kind;
    return this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const state = this.status();
      if (state.maintenance) throw new Error('maintenance: service unavailable');
      const old = this.ctx.storage.sql.exec<Admission & { completed: number }>('SELECT id, epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (old) throw new Error('conflict: admission ID already used');
      if (launch && this.ctx.storage.sql.exec('SELECT id FROM admissions WHERE kind = ? AND completed = 0', kind).toArray().length) {
        throw new Error('conflict: workflow launch outcome is unresolved');
      }
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, state.epoch, kind);
      return { id: input.id, epoch: state.epoch, kind };
    });
  }

  beginWorkflowLaunch(input: { id: string; jobId: string }): Admission {
    if (!input || typeof input.jobId !== 'string' || !/^[0-9a-f-]{36}$/i.test(input.jobId)) throw new Error('invalid workflow launch admission');
    return this.begin({ id: input.id, kind: `rotation-workflow-launch:${input.jobId}` });
  }

  // Only a returned busy result proves this invocation did not acquire an
  // admission. RPC failures remain ambiguous to the caller.
  tryBeginWorkflowLaunch(input: { id: string; jobId: string }): { status: 'busy' } | { status: 'admitted'; admission: Admission } {
    if (!input || typeof input.id !== 'string' || !input.id || typeof input.jobId !== 'string' || !/^[0-9a-f-]{36}$/i.test(input.jobId)) throw new Error('invalid workflow launch admission');
    const kind = `rotation-workflow-launch:${input.jobId.toLowerCase()}`;
    return this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const state = this.status();
      if (state.maintenance) throw new Error('maintenance: service unavailable');
      if (this.ctx.storage.sql.exec('SELECT id FROM admissions WHERE id = ?', input.id).toArray().length) throw new Error('conflict: admission ID already used');
      if (this.ctx.storage.sql.exec('SELECT id FROM admissions WHERE kind = ? AND completed = 0', kind).toArray().length) return { status: 'busy' as const };
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, state.epoch, kind);
      return { status: 'admitted' as const, admission: { id: input.id, epoch: state.epoch, kind } };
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
    this.ctx.storage.transactionSync(() => {
      if (this.ctx.storage.sql.exec('SELECT id FROM retirement_admissions WHERE id = ?', input.id).toArray().length) throw new Error('conflict: retired admission is preserved');
      const row = this.ctx.storage.sql.exec<{ kind: string }>('SELECT kind FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (row?.kind.toLowerCase()==='scheduler-history-archive' || this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch WHERE id=?',input.id).toArray().length) throw new Error('conflict: scheduler history dispatch requires reconciliation');
      if (row && (row.kind.toLowerCase().startsWith('quarantine-reapply:') || row.kind.toLowerCase() === 'scheduler-history-recovery' || row.kind.toLowerCase() === 'recovery-manifest' || row.kind.toLowerCase() === 'bridge-cutover')) throw new Error('conflict: recovery admission requires recovery entrypoint');
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', input.id);
    });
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
      this.assertNotRetired();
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
      if (this.ctx.storage.sql.exec('SELECT path FROM quarantined_targets WHERE path = ? OR (account_id = ? AND token_id = ?)', input.path, input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase()).toArray().length) throw new Error('conflict: issuer target is quarantined');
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

  async quarantineTarget(input: { path: string; accountId: string; serviceTokenId: string; jobId: string }): Promise<void> {
    if (!input.path || !input.jobId || !/^[0-9a-f]{32}$/i.test(input.accountId) || !/^[0-9a-f-]{36}$/i.test(input.serviceTokenId)) throw new Error('invalid quarantine target');
    const id = crypto.randomUUID();
    this.begin({ id, kind: 'target-quarantine' });
    const accountId = input.accountId.toLowerCase();
    const serviceTokenId = input.serviceTokenId.toLowerCase();
    let archived = false;
    try {
      this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const existing = sql.exec<{ path: string; account_id: string; token_id: string; job_id: string }>('SELECT * FROM quarantined_targets WHERE path = ? OR (account_id = ? AND token_id = ?) OR job_id = ?', input.path, accountId, serviceTokenId, input.jobId).toArray();
        if (existing.length && (existing.length !== 1 || existing[0].path !== input.path || existing[0].account_id !== accountId || existing[0].token_id !== serviceTokenId || existing[0].job_id !== input.jobId)) throw new Error('conflict: quarantine target differs');
        if (!existing.length) sql.exec('INSERT INTO quarantined_targets VALUES (?, ?, ?, ?)', input.path, accountId, serviceTokenId, input.jobId);
      });
      const content = JSON.stringify({ path: input.path, accountId, serviceTokenId, jobId: input.jobId });
      const key = `quarantines/${encodeURIComponent(input.jobId)}.json`;
      archived = true;
      let written: R2Object | null = null;
      try {
        written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } });
      } catch (error) {
        if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error;
      }
      if (!written) {
        const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
        if (!existing || await existing.text() !== content) throw new Error('conflict: quarantine archive differs');
      }
      this.finish({ id });
    } catch (error) {
      if (!archived) this.finish({ id });
      throw error;
    }
  }

  isQuarantined(input: { path: string; accountId: string; serviceTokenId: string; jobId: string }): boolean {
    return this.ctx.storage.sql.exec('SELECT path FROM quarantined_targets WHERE path = ? AND account_id = ? AND token_id = ? AND job_id = ?', input.path, input.accountId.toLowerCase(), input.serviceTokenId.toLowerCase(), input.jobId).toArray().length === 1;
  }

  quarantinePage(input: { after?: string; limit: number }): Array<{ path: string; accountId: string; serviceTokenId: string; jobId: string }> {
    if (!Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 100 || (input.after !== undefined && typeof input.after !== 'string')) throw new Error('invalid quarantine page');
    const rows = this.ctx.storage.sql.exec<{ path: string; account_id: string; token_id: string; job_id: string }>('SELECT path, account_id, token_id, job_id FROM quarantined_targets WHERE path > ? ORDER BY path LIMIT ?', input.after ?? '', input.limit).toArray();
    return rows.map(row => ({ path: row.path, accountId: row.account_id, serviceTokenId: row.token_id, jobId: row.job_id }));
  }

  beginQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string }): Admission {
    if (!input.id || !['vault', 'scheduler'].includes(input.target) || !input.path || !input.jobId) throw new Error('invalid reapply request');
    return this.ctx.storage.transactionSync(() => {
      this.assertNotRetired();
      const status = this.status();
      if (!status.maintenance) throw new Error('conflict: maintenance is not active');
      if(this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
      if (this.ctx.storage.sql.exec("SELECT id FROM bootstrap_sessions WHERE state NOT IN ('committed', 'cancelled') LIMIT 1").toArray().length) throw new Error('conflict: a bootstrap is pending');
      if (this.ctx.storage.sql.exec("SELECT id FROM admissions WHERE completed = 0 AND kind NOT LIKE 'quarantine-reapply:%' LIMIT 1").toArray().length) throw new Error('conflict: normal admissions have not drained');
      if (this.ctx.storage.sql.exec("SELECT id FROM restore_previews WHERE state IN ('preparing', 'preview', 'cancelling', 'claiming', 'claimed', 'consumed', 'baseline_recorded', 'undo_recorded', 'verifying') LIMIT 1").toArray().length) throw new Error('conflict: a restore is pending');
      if (!this.ctx.storage.sql.exec('SELECT path FROM quarantined_targets WHERE path = ? AND job_id = ?', input.path, input.jobId).toArray().length) throw new Error('conflict: quarantine is not recorded');
      const kind = `quarantine-reapply:${input.target}:${input.jobId}`;
      this.ctx.storage.sql.exec('INSERT INTO admissions (id, epoch, kind) VALUES (?, ?, ?)', input.id, status.epoch, kind);
      return { id: input.id, epoch: status.epoch, kind };
    });
  }

  authorizeQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string; epoch: number }): { schedulerRevision: number } {
    const status = this.status();
    if(this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch LIMIT 1').toArray().length)throw new Error('conflict: scheduler history dispatch requires reconciliation');
    const kind = `quarantine-reapply:${input.target}:${input.jobId}`;
    const admission = this.ctx.storage.sql.exec<{ epoch: number; kind: string; completed: number }>('SELECT epoch, kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
    if (!status.maintenance || status.epoch !== input.epoch || !admission || admission.completed || admission.epoch !== input.epoch || admission.kind !== kind ||
        !this.ctx.storage.sql.exec('SELECT path FROM quarantined_targets WHERE path = ? AND job_id = ?', input.path, input.jobId).toArray().length) throw new Error('conflict: quarantine reapply admission unavailable');
    return { schedulerRevision: this.schedulerHistoryStatus().revision };
  }

  finishRecovery(input: { id: string }): void {
    this.ctx.storage.transactionSync(() => {
      if (this.ctx.storage.sql.exec('SELECT id FROM retirement_admissions WHERE id = ?', input.id).toArray().length) throw new Error('conflict: retired admission is preserved');
      const admission = this.ctx.storage.sql.exec<{ kind: string; completed: number }>('SELECT kind, completed FROM admissions WHERE id = ?', input.id).toArray()[0];
      if (this.ctx.storage.sql.exec('SELECT id FROM scheduler_history_dispatch WHERE id=?',input.id).toArray().length) throw new Error('conflict: scheduler history dispatch requires reconciliation');
      if (!admission || (!admission.kind.startsWith('quarantine-reapply:') && admission.kind !== 'scheduler-history-recovery')) throw new Error('conflict: recovery admission unavailable');
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', input.id);
    });
  }

  async recordRetirementReadiness(input: { path: string; accountId: string; serviceTokenId: string; jobId: string; replacementJobId: string; requestId: string; checkedAt: string; version: number; acknowledged: Array<{ role: string; subject: string }> }): Promise<void> {
    if (!input.replacementJobId || !input.requestId || !input.checkedAt || !Number.isSafeInteger(input.version) || input.version < 1 || !Array.isArray(input.acknowledged) || !this.isQuarantined(input)) throw new Error('conflict: target is not quarantined or readiness evidence is invalid');
    const id = crypto.randomUUID();
    this.begin({ id, kind: 'target-retirement-readiness-archive' });
    const content = JSON.stringify({ path: input.path, accountId: input.accountId.toLowerCase(), serviceTokenId: input.serviceTokenId.toLowerCase(), jobId: input.jobId, replacementJobId: input.replacementJobId, requestId: input.requestId, checkedAt: input.checkedAt, version: input.version, acknowledged: input.acknowledged });
    const key = `retirement-readiness/${encodeURIComponent(input.jobId)}/${encodeURIComponent(input.requestId)}.json`;
    let written: R2Object | null = null;
    try {
      written = await this.env.OPERATIONS_ARCHIVE.put(key, content, { onlyIf: new Headers({ 'If-None-Match': '*' }), httpMetadata: { contentType: 'application/json' } });
    } catch (error) {
      if (!await this.env.OPERATIONS_ARCHIVE.head(key)) throw error;
    }
    if (!written) {
      const existing = await this.env.OPERATIONS_ARCHIVE.get(key);
      if (!existing || await existing.text() !== content) throw new Error('conflict: retirement readiness archive differs');
    }
    this.finish({ id });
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
      this.assertNotRetired();
      const row = this.ctx.storage.sql.exec<{ admission_id: string }>('SELECT admission_id FROM issuer_attempts WHERE job_id = ?', input.jobId).toArray()[0];
      if (!row || row.admission_id !== input.admissionId) throw new Error('conflict: issuer claim does not match admission');
      this.ctx.storage.sql.exec('UPDATE issuer_attempts SET settled = 1 WHERE job_id = ?', input.jobId);
      this.ctx.storage.sql.exec('UPDATE admissions SET completed = 1 WHERE id = ?', input.admissionId);
    });
  }
}

export default class Operations extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }
  #state() { return this.env.OPERATIONS.getByName('control'); }
  status() { return this.#state().status(); }
  preparePublication(input: Publication) { return this.#state().preparePublication(input); }
  prepareDeletion(input: Deletion) { return this.#state().prepareDeletion(input); }
  completeDeletion(input: Deletion) { return this.#state().completeDeletion(input); }
  deletionStatus(input: { path: string; version: number }) { return this.#state().deletionStatus(input); }
  deletionStatuses(input: { path: string; versions: number[] }) { return this.#state().deletionStatuses(input); }
  recordSchedulerHistory(input: { revision: number; snapshot: string }) { return this.#state().recordSchedulerHistory(input); }
  completePublication(input: Publication) { return this.#state().completePublication(input); }
  publicationHighWater(input: { path: string }) { return this.#state().publicationHighWater(input); }
  retirementTargetClear(input: { path: string; accountId: string; serviceTokenId: string }) { return this.#state().retirementTargetClear(input); }
  publicationRecord(input: { operationId: string }) { return this.#state().publicationRecord(input); }
  verifyRetirementPublication(input: Publication) { return this.#state().verifyRetirementPublication(input); }
  publicationRecords(input: { after?: string; limit: number }) { return this.#state().publicationRecords(input); }
  registerToken(input: { id: string; admissionId: string }) { return this.#state().registerToken(input); }
  registerExistingToken(input: { id: string; admissionId: string }) { return this.#state().registerExistingToken(input); }
  hasRegisteredToken(input: { id: string }) { return this.#state().hasRegisteredToken(input); }
  endTokenWrite(input: { id: string; admissionId: string }) { return this.#state().endTokenWrite(input); }
  removeTokenIfIdle(input: { id: string; generation: number }) { return this.#state().removeTokenIfIdle(input); }
  nextTokenBatch() { return this.#state().nextTokenBatch(); }
  begin(input: { id: string; kind: string }) { return this.#state().begin(input); }
  beginWorkflowLaunch(input: { id: string; jobId: string }) { return this.#state().beginWorkflowLaunch(input); }
  tryBeginWorkflowLaunch(input: { id: string; jobId: string }) { return this.#state().tryBeginWorkflowLaunch(input); }
  assertEpoch(input: { id: string; epoch: number }) { return this.#state().assertEpoch(input); }
  finish(input: { id: string }) { return this.#state().finish(input); }
  claimIssue(input: Issue) { return this.#state().claimIssue(input); }
  quarantineTarget(input: { path: string; accountId: string; serviceTokenId: string; jobId: string }) { return this.#state().quarantineTarget(input); }
  isQuarantined(input: { path: string; accountId: string; serviceTokenId: string; jobId: string }) { return this.#state().isQuarantined(input); }
  recordRetirementReadiness(input: { path: string; accountId: string; serviceTokenId: string; jobId: string; replacementJobId: string; requestId: string; checkedAt: string; version: number; acknowledged: Array<{ role: string; subject: string }> }) { return this.#state().recordRetirementReadiness(input); }
  completeIssue(input: { jobId: string; admissionId: string }) { return this.#state().completeIssue(input); }
  recordReceipt(input: { jobId: string; digest: string }) { return this.#state().recordReceipt(input); }
}

/** Maintenance capabilities are bound only to private Vault and Scheduler recovery services. */
export class OperationsRecovery extends WorkerEntrypoint<Env> {
  #state() { return this.env.OPERATIONS.getByName('control'); }
  authorizeBridgeCutover(input: { id: string }) { return this.#state().authorizeBridgeCutover(input); }
  authorizeBootstrap(input: { id: string; path: string }) { return this.#state().authorizeBootstrap(input); }
  consumeRestore(input: { id: string; target: 'vault' | 'scheduler' }) { return this.#state().consumeRestore(input); }
  recordRestoreBaseline(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }) { return this.#state().recordRestoreBaseline(input); }
  recordRestoreUndo(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string }) { return this.#state().recordRestoreUndo(input); }
  authorizeRestoreVerification(input: { id: string; target: 'vault' | 'scheduler' }) { return this.#state().authorizeRestoreVerification(input); }
  recordRestoreVerified(input: { id: string; target: 'vault' | 'scheduler'; operator: string; requestId: string }) { return this.#state().recordRestoreVerified(input); }
  beginQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string }) { return this.#state().beginQuarantineReapply(input); }
  authorizeQuarantineReapply(input: { id: string; target: 'vault' | 'scheduler'; path: string; jobId: string; epoch: number }) { return this.#state().authorizeQuarantineReapply(input); }
  beginSchedulerHistoryRecovery(input: { id: string }) { return this.#state().beginSchedulerHistoryRecovery(input); }
  recordSchedulerHistoryRecovery(input: { id: string; epoch: number; revision: number; snapshot: string }) { return this.#state().recordSchedulerHistoryRecovery(input); }
  schedulerHistoryDispatchStatus(input:{id:string;epoch:number;revision:number;snapshot:string}) { return this.#state().schedulerHistoryDispatchStatus(input); }
  verifySchedulerRebase(input: { id: string; epoch: number; baseRevision: number; snapshot: string }) { return this.#state().verifySchedulerRebase(input); }
  finish(input: { id: string }) { return this.#state().finishRecovery(input); }
}

/** Read-only binding for a separately deployed replacement namespace. */
export class OperationsManifest extends WorkerEntrypoint<Env> {
  recoveryManifest(input: { id: string }) { return this.env.OPERATIONS.getByName('control').recoveryManifest(input); }
}

/** Target-side append-only record of a verified replacement observation. */
export class OperationsEvidence extends WorkerEntrypoint<Env> {
  recordReplacementEvidence(input: { id: string; epoch: number; evidence: ReplacementEvidence }) { return this.env.OPERATIONS.getByName('control').recordReplacementEvidence(input); }
}

/** Aggregate-only read binding for a private retention watchdog. */
export class OperationsMetrics extends WorkerEntrypoint<Env> {
  retentionMetrics() { return this.env.OPERATIONS.getByName('control').retentionMetrics(); }
}

/** Private read-only history source for a fenced migration coordinator. */
export class OperationsMigration extends WorkerEntrypoint<Env> {
  async sourceIdentity() {
    const objectId=this.env.OPERATIONS.idFromName('control').toString();
    if (!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('invalid operations source identity');
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v1-migration-source.v1','operations',objectId])));
    return 'sha256:'+Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
  }
  sourceState(input: { id: string; epoch: number }) { return this.env.OPERATIONS.getByName('control').schedulerMigrationState(input); }
  async sourceStateWithLatest(input: {id:string;epoch:number}) {
    const sourceOperationsIdentity=await this.sourceIdentity();
    const observed=await this.env.OPERATIONS.getByName('control').schedulerMigrationStateWithLatest(input);
    return {...observed,sourceOperationsIdentity};
  }
  async historyPage(input: SchedulerMigrationPage) {
    const sourceOperationsIdentity=await this.sourceIdentity();
    const page=await this.env.OPERATIONS.getByName('control').schedulerMigrationPage(input);
    return {...page,sourceOperationsIdentity};
  }
  vaultLedgerSnapshot(input: { id: string; epoch: number; bookmark: string }) { return this.env.OPERATIONS.getByName('control').vaultLedgerMigrationSnapshot(input); }
  vaultLedgerArchive(input: { id: string; epoch: number; bookmark: string }) { return this.env.OPERATIONS.getByName('control').vaultLedgerMigrationArchive(input); }
}

/** Separate read-only post-retirement source for an independent witness.
 * The response is sensitive metadata, not proof of external writer drain. */
export class OperationsRetiredMigration extends WorkerEntrypoint<Env> {
  async sourceIdentity() {
    const objectId=this.env.OPERATIONS.idFromName('control').toString();
    if (!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('invalid operations source identity');
    const digest=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v1-migration-source.v1','operations',objectId])));
    return 'sha256:'+Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
  }
  observe(input:{id:string}) { return this.env.OPERATIONS.getByName('control').retiredMigrationObservation(input); }
  historyState(input:{id:string}) { return this.env.OPERATIONS.getByName('control').retiredSchedulerHistoryState(input); }
  historyRecord(input:{id:string;epoch:number;bookmark:string;end:number;revision:number}) { return this.env.OPERATIONS.getByName('control').retiredSchedulerHistoryRecord(input); }
}

/** Vault's read-only fence proof: it cannot read inventories or alter the lease. */
export class OperationsMigrationFence extends WorkerEntrypoint<Env> {
  sourceState(input: { id: string; epoch: number }) { return this.env.OPERATIONS.getByName('control').schedulerMigrationState(input); }
}

/** Only an authenticated administrative entrypoint should be bound to this service. */
export class OperationsAdmin extends WorkerEntrypoint<Env> {
  #state() { return this.env.OPERATIONS.getByName('control'); }
  bridgeCutoverTokens(input: { id: string }) { return this.#state().bridgeCutoverTokens(input); }
  bridgeCutoverStatus(input: { id: string }) { return this.#state().bridgeCutoverStatus(input); }
  beginBridgeCutover(input: { id: string; operator: string; requestId: string; evidence: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }) { return this.#state().beginBridgeCutover(input); }
  prepareBridgeCutover(input: { id: string; proof: string; operator: string }) { return this.#state().prepareBridgeCutover(input); }
  commitBridgeCutover(input: { id: string; proof: string; operator: string; requestId: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }) { return this.#state().commitBridgeCutover(input); }
  cancelBridgeCutover(input: { id: string }) { return this.#state().cancelBridgeCutover(input); }
  status() { return this.#state().status(); }
  retirementStatus() { return this.#state().retirementStatus(); }
  retire(input: { id: string; expectedAdmissionIds: string[]; reason: string; operator: string; requestId: string; confirm: boolean }) { return this.#state().retire(input); }
  currentBookmark() { return this.#state().currentBookmark(); }
  beginRecoveryManifest(input: { id: string; path: string; evidence: string; operator: string; requestId: string; attested: boolean }) { return this.#state().beginRecoveryManifest(input); }
  completeRecoveryManifest(input: { id: string; scheduler: { revision: number; snapshot: string; pending: number; rebased: boolean }; bookmark: string }) { return this.#state().completeRecoveryManifest(input); }
  recoveryManifestStatus(input: { id?: string }) { return this.#state().recoveryManifestStatus(input); }
  cancelRecoveryManifest(input: { id: string }) { return this.#state().cancelRecoveryManifest(input); }
  beginBootstrap(input: BootstrapActor & { path: string; evidence: string; reason: string }) { return this.#state().beginBootstrap(input); }
  bootstrapStatus(input: { id?: string }) { return this.#state().bootstrapStatus(input); }
  saveBootstrapPreview(input: { id: string; snapshot: BootstrapSnapshot }) { return this.#state().saveBootstrapPreview(input); }
  commitBootstrap(input: BootstrapActor & { snapshot: BootstrapSnapshot; attested: boolean }) { return this.#state().commitBootstrap(input); }
  cancelBootstrap(input: { id: string }) { return this.#state().cancelBootstrap(input); }
  quarantinePage(input: { after?: string; limit: number }) { return this.#state().quarantinePage(input); }
  schedulerHistoryStatus() { return this.#state().schedulerHistoryStatus(); }
  schedulerHistoryHighWater() { return this.#state().schedulerHistoryHighWater(); }
  inspectSchedulerHistoryArchive(input: { revision: number }) { return this.#state().inspectSchedulerHistoryArchive(input); }
  outstandingAdmissions(input: { after?: string; limit: number }) { return this.#state().outstandingAdmissions(input); }
  pause() { return this.#state().pause(); }
  createRestorePreview(input: RestorePreview) { return this.#state().createRestorePreview(input); }
  retryRestorePreview(input: { id: string; operator?: string; requestId?: string }) { return this.#state().retryRestorePreview(input); }
  claimRestore(input: RestoreActor) { return this.#state().claimRestore(input); }
  cancelRestorePreview(input: RestoreActor) { return this.#state().cancelRestorePreview(input); }
  restoreStatus(input: { id?: string }) { return this.#state().restoreStatus(input); }
  verifiedRestoreEvidence(input: { id: string; target: 'vault' | 'scheduler' }) { return this.#state().verifiedRestoreEvidence(input); }
  isLatestVerifiedRestore(input: { id: string }) { return this.#state().isLatestVerifiedRestore(input); }
  recoveryPaths(input: { after?: string; limit: number }) { return this.#state().recoveryPaths(input); }
  recoveryPathState(input: { path: string }) { return this.#state().recoveryPathState(input); }
  recoveryVersions(input: { path: string; afterVersion?: number; limit: number }) { return this.#state().recoveryVersions(input); }
  publicationPath(input: { path: string }) { return this.#state().publicationPath(input); }
}
