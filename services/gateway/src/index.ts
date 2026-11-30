interface Identity {
  bridgeCutoverState(tokens: Array<{ id: string; generation: number }>): Promise<Array<{ id: string; generation: number; pending: number; bookmark: string }>>;
  login(role: string, jwt: string, requestId: string): Promise<Record<string, unknown>>;
  verifyOperator(role: string, jwt: string): Promise<{ role: string; subject: string }>;
  lookup(token: string): Promise<{ role: string; subject: string; expiresAt: number } | null>;
  revoke(token: string, requestId: string): Promise<boolean>;
}
interface Policy { authorize(role: string, path: string, capability: string): Promise<boolean>; authorizeMount(role: string, mount: string): Promise<boolean> }
interface KV {
  read(input: { path: string; version?: number }): Promise<unknown>;
  write(input: { path: string; data: Record<string, unknown>; cas?: number; requestId: string }): Promise<unknown>;
  list(input: { path: string }): Promise<unknown>;
  delete(input: { path: string; requestId: string }): Promise<unknown>;
}
interface Rotation {
  acknowledge(input: { path: string; version: number; role: string; subject: string; requestId: string }): Promise<unknown>;
  enrollLegacy(input: { jobId: string; consumers: Array<{ role: string; subject: string }>; requestId: string }): Promise<unknown>;
  retirementReadiness(input: { jobId: string; replacementJobId: string; requestId: string }): Promise<unknown>;
  configure(input: Record<string, unknown>, requestId: string): Promise<unknown>;
  disable(input: { path: string; accountId?: string; serviceTokenId?: string; requestId: string }): Promise<void>;
  getSchedule(input: { path: string }): Promise<{ config: { path: string; accountId: string; serviceTokenId: string } } | null>;
  start(input: Record<string, unknown>): Promise<unknown>;
  status(input: { jobId: string }): Promise<{ path: string; accountId: string; serviceTokenId: string } | null>;
  recover(input: { jobId: string; requestId: string }): Promise<unknown>;
  quarantine(input: { jobId: string; requestId: string }): Promise<unknown>;
}
interface Audit { record(input: Record<string, unknown>): Promise<void>; bridgeCutoverState(): Promise<{ bookmark: string; pending: number }> }
interface Operations {
  begin(input: { id: string; kind: string }): Promise<{ id: string; epoch: number }>;
  finish(input: { id: string }): Promise<void>;
  assertEpoch(input: { id: string; epoch: number }): Promise<void>;
}
interface OperationsAdmin {
  bridgeCutoverTokens(input: { id: string }): Promise<Array<{ id: string; generation: number }>>;
  currentBookmark(): Promise<string>;
  bridgeCutoverStatus(input: { id: string }): Promise<{ id: string; epoch: number; state: string; evidence: string; proof: string | null } | null>;
  beginBridgeCutover(input: { id: string; operator: string; requestId: string; evidence: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }): Promise<void>;
  prepareBridgeCutover(input: { id: string; proof: string; operator: string }): Promise<void>;
  commitBridgeCutover(input: { id: string; proof: string; operator: string; requestId: string; attested: boolean; registryComplete: boolean; noOutOfBandRestore: boolean }): Promise<void>;
  cancelBridgeCutover(input: { id: string }): Promise<void>;
  retirementStatus(): Promise<unknown>;
  retire(input: { id: string; expectedAdmissionIds: string[]; reason: string; operator: string; requestId: string; confirm: boolean }): Promise<unknown>;
  beginRecoveryManifest(input: { id: string; path: string; evidence: string; operator: string; requestId: string; attested: boolean }): Promise<void>;
  completeRecoveryManifest(input: { id: string; scheduler: { revision: number; snapshot: string; pending: number; rebased: boolean }; bookmark: string }): Promise<unknown>;
  recoveryManifestStatus(input: { id?: string }): Promise<{ id: string; state: string; path: string } | null>;
  cancelRecoveryManifest(input: { id: string }): Promise<void>;
  recoveryPaths(input: { after?: string; limit: number }): Promise<string[]>;
  recoveryPathState(input: { path: string }): Promise<{ unresolvedIssuance: number; quarantined: boolean; quarantineJobId: string | null; pendingBootstraps: number }>;
  recoveryVersions(input: { path: string; afterVersion?: number; limit: number }): Promise<Array<{ version: number; publication: { operation_id: string; item_id: string; digest: string; completed: number } | null; deletion: { deletedAt: string; completed: boolean } | null; publicationArchiveVerified: boolean; deletionArchiveVerified: boolean }>>;
  status(): Promise<{ epoch: number; maintenance: boolean; outstanding: number }>;
  quarantinePage(input: { after?: string; limit: number }): Promise<Array<{ path: string; accountId: string; serviceTokenId: string; jobId: string }>>;
  schedulerHistoryStatus(): Promise<{ revision: number; snapshot: string | null; complete: boolean }>;
  schedulerHistoryHighWater(): Promise<number>;
  inspectSchedulerHistoryArchive(input: { revision: number }): Promise<{ revision: number; match: boolean }>;
  pause(): Promise<unknown>;
  beginBootstrap(input: { id: string; path: string; evidence: string; reason: string; operator: string; requestId: string }): Promise<void>;
  bootstrapStatus(input: { id?: string }): Promise<{ id: string; path: string; state: string; evidence: string; reason: string; snapshot: string | null } | null>;
  saveBootstrapPreview(input: { id: string; snapshot: BootstrapSnapshot }): Promise<void>;
  commitBootstrap(input: { id: string; operator: string; requestId: string; snapshot: BootstrapSnapshot; attested: boolean }): Promise<void>;
  cancelBootstrap(input: { id: string }): Promise<void>;
  outstandingAdmissions(input: { after?: string; limit: number }): Promise<unknown>;
  createRestorePreview(input: { id: string; target: 'vault' | 'scheduler'; bookmark: string; undoBookmark: string; reason: string; operator: string; requestId: string; undoOf?: string }): Promise<void>;
  retryRestorePreview(input: { id: string; operator: string; requestId: string }): Promise<void>;
  claimRestore(input: { id: string; operator: string; requestId: string }): Promise<{ target: 'vault' | 'scheduler' }>;
  cancelRestorePreview(input: { id: string; operator: string; requestId: string }): Promise<void>;
  restoreStatus(input: { id?: string }): Promise<{ id: string; state: string; target: 'vault' | 'scheduler'; actual_undo_bookmark?: string | null } | null>;
  isLatestVerifiedRestore(input: { id: string }): Promise<boolean>;
  verifiedRestoreEvidence(input: { id: string; target: 'vault' | 'scheduler' }): Promise<void>;
  publicationPath(input: { path: string }): Promise<{ latest: { operation_id: string; version: number; item_id: string; completed: number } | null; unresolvedIssuance: number }>;
}
type BootstrapSnapshot = { path: string; currentVersion: number; managed: boolean; versions: Array<{ operationId: string; version: number; itemId: string; digest: string; createdAt: string; deletedAt: string | null }> };
interface VaultRecovery {
  captureBridgeCutover(input: { id: string }): Promise<BootstrapSnapshot[]>;
  quarantineStatus(input: { path: string }): Promise<string | null>;
  paths(input: { after?: string; limit: number }): Promise<Array<{ path: string; current_version: number | null; managed: number | null }>>;
  reapplyQuarantine(input: { path: string; jobId: string; requestId: string }): Promise<void>;
  inspect(input: { path: string }): Promise<{ currentVersion: number; managed: boolean; pending: unknown | null; tombstone: { operationId: string; version: number; deletedAt: string; completed?: boolean } | null } | null>;
  versions(input: { path: string; afterVersion?: number; limit: number }): Promise<unknown[]>;
  verifyActive(input: { path: string }): Promise<{ version: number; itemId: string }>;
  captureBootstrap(input: { id: string; path: string }): Promise<BootstrapSnapshot>;
  currentBookmark(): Promise<string>;
  bookmarkForTime(input: { timestamp: number }): Promise<string>;
  applyRestore(input: { id: string }): Promise<void>;
  verifyRestore(input: { id: string; operator: string; requestId: string }): Promise<void>;
}
interface SchedulerRecovery {
  bridgeCutoverState(): Promise<{ revision: number; snapshot: string; pending: number; rebased: boolean; auditPending: number }>;
  resolveRebase(input: { requestId: string }): Promise<{ resolved: boolean; reason?: string }>;
  drainHistory(): Promise<{ pending: number }>;
  reapplyQuarantine(input: { path: string; jobId: string; requestId: string }): Promise<void>;
  historyState(): Promise<{ revision: number; snapshot: string; pending: number; rebased: boolean }>;
  currentBookmark(): Promise<string>;
  bookmarkForTime(input: { timestamp: number }): Promise<string>;
  applyRestore(input: { id: string }): Promise<void>;
  verifyRestore(input: { id: string; operator: string; requestId: string }): Promise<void>;
}
interface Env { IDENTITY: Identity; POLICY: Policy; KV: KV; ROTATION: Rotation; AUDIT: Audit; AUDIT_OPERATOR: Audit; OPERATIONS: Operations; OPERATIONS_ADMIN: OperationsAdmin; VAULT_RECOVERY: VaultRecovery; SCHEDULER_RECOVERY: SchedulerRecovery; RECOVERY_TARGET: { verifyReplacement(input: { manifestId: string; replacementJobId: string }): Promise<unknown> }; KV_MOUNT?: string }

// The source remains paused under a dedicated cutover admission while this
// bounded, complete inventory is compared with its independent archive.
async function bridgeCutoverProof(env: Env, id: string): Promise<string> {
  const before = await env.OPERATIONS_ADMIN.status();
  if (!before.maintenance || before.outstanding !== 1) throw new Error('conflict: cutover is not isolated');
  const [vaultBookmark, schedulerBookmark, operationsBookmark] = await Promise.all([
    env.VAULT_RECOVERY.currentBookmark(), env.SCHEDULER_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark(),
  ]);
  const [paths, independent, scheduler, schedulerLedger, tokens, audit] = await Promise.all([
    env.VAULT_RECOVERY.captureBridgeCutover({ id }), env.OPERATIONS_ADMIN.recoveryPaths({ limit: 9 }),
    env.SCHEDULER_RECOVERY.bridgeCutoverState(), env.OPERATIONS_ADMIN.schedulerHistoryStatus(),
    env.OPERATIONS_ADMIN.bridgeCutoverTokens({ id }), env.AUDIT_OPERATOR.bridgeCutoverState(),
  ]);
  const tokenStates = await env.IDENTITY.bridgeCutoverState(tokens);
  if (audit.pending !== 0 || !audit.bookmark || tokenStates.length !== tokens.length || tokenStates.some((token, index) => token.id !== tokens[index].id || token.generation !== tokens[index].generation || token.pending !== 0 || !token.bookmark)) throw new Error('conflict: audit or identity outbox is not drained');
  if (!paths.length || paths.length > 8 || paths.some(row => !validStoredPath(row.path)) || paths.reduce((count, row) => count + row.versions.length, 0) > 8 || independent.length !== paths.length ||
      JSON.stringify(independent) !== JSON.stringify(paths.map(row => row.path).sort(sqliteTextCompare))) throw new Error('conflict: cutover path inventory differs');
  const history = JSON.parse(scheduler.snapshot) as { schedules?: unknown[]; pendingSchedules?: unknown[]; jobs?: unknown[]; adoption?: unknown[] };
  if (scheduler.revision !== 0 || scheduler.pending !== 0 || scheduler.auditPending !== 0 || scheduler.rebased || schedulerLedger.revision !== 0 || schedulerLedger.snapshot !== null ||
      !history || !['schedules', 'pendingSchedules', 'jobs', 'adoption'].every(key => Array.isArray(history[key as keyof typeof history]) && history[key as keyof typeof history]!.length === 0)) throw new Error('conflict: cutover requires an empty scheduler');
  for (const path of paths) {
    if (path.managed || !path.versions.length) throw new Error('conflict: managed path is unsupported');
    const [state, ledger] = await Promise.all([
      env.OPERATIONS_ADMIN.recoveryPathState({ path: path.path }), env.OPERATIONS_ADMIN.recoveryVersions({ path: path.path, limit: 8 }),
    ]);
    if (state.unresolvedIssuance || state.quarantined || state.pendingBootstraps || ledger.length !== path.versions.length) throw new Error('conflict: cutover ledger incomplete');
    const extra = await env.OPERATIONS_ADMIN.recoveryVersions({ path: path.path, afterVersion: ledger[ledger.length - 1].version, limit: 1 });
    if (extra.length) throw new Error('conflict: cutover ledger has additional versions');
    for (let index = 0; index < path.versions.length; index++) {
      const local = path.versions[index], archived = ledger[index], publication = archived.publication;
      if (archived.version !== local.version || !publication || publication.operation_id !== local.operationId || publication.item_id !== local.itemId || publication.digest !== local.digest || publication.completed !== 1 || !archived.publicationArchiveVerified ||
          (local.deletedAt === null ? Boolean(archived.deletion) : !archived.deletion || !archived.deletion.completed || archived.deletion.deletedAt !== local.deletedAt || !archived.deletionArchiveVerified)) throw new Error('conflict: cutover version ledger differs');
    }
  }
  const [after, vaultAfter, schedulerAfter, operationsAfter, auditAfter, tokenAfter, registryAfter] = await Promise.all([
    env.OPERATIONS_ADMIN.status(), env.VAULT_RECOVERY.currentBookmark(), env.SCHEDULER_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark(),
    env.AUDIT_OPERATOR.bridgeCutoverState(), env.IDENTITY.bridgeCutoverState(tokens), env.OPERATIONS_ADMIN.bridgeCutoverTokens({ id }),
  ]);
  if (!after.maintenance || after.outstanding !== 1 || after.epoch !== before.epoch || vaultAfter !== vaultBookmark || schedulerAfter !== schedulerBookmark || operationsAfter !== operationsBookmark || JSON.stringify(auditAfter) !== JSON.stringify(audit) || JSON.stringify(tokenAfter) !== JSON.stringify(tokenStates) || JSON.stringify(registryAfter) !== JSON.stringify(tokens)) throw new Error('conflict: cutover state changed');
  return JSON.stringify({ epoch: before.epoch, vaultBookmark, schedulerBookmark, audit, tokens: tokenStates, paths });
}

function response(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}
function envelope(requestId: string, data: unknown) {
  return { request_id: requestId, lease_id: '', renewable: false, lease_duration: 0, data, wrap_info: null, warnings: null, auth: null };
}
function error(status: number, message: string): Response { return response(status, { errors: [message] }); }
// SQLite orders TEXT by UTF-8 bytes. Match that order when merging two pages.
function sqliteTextCompare(a: string, b: string): number {
  const encoder = new TextEncoder(), left = encoder.encode(a), right = encoder.encode(b);
  for (let i = 0; i < Math.min(left.length, right.length); i++) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return left.length - right.length;
}
function canonicalPath(encoded: string): string {
  const parts = encoded.split('/').map((part) => decodeURIComponent(part));
  if (parts.some((part) => part === '.' || part === '..' || part.includes('/') || part.includes('\\') || /[\x00-\x1f]/.test(part))) throw new Error('invalid path');
  return parts.filter(Boolean).join('/');
}
// Inventory keys are already decoded; decoding again would change literal '%' keys.
function validStoredPath(path: string): boolean {
  return Boolean(path) && path.split('/').every(part => Boolean(part) && part !== '.' && part !== '..' &&
    !part.includes('\\') && !/[\x00-\x1f]/.test(part));
}
async function json(request: Request): Promise<Record<string, unknown>> {
  const body = await request.json();
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('invalid body');
  return body as Record<string, unknown>;
}
async function handle(request: Request, env: Env, requestId: string): Promise<Response> {
    const rejectEarly = async (status: number, message: string) => {
      try { await env.AUDIT.record({ requestId, path: 'invalid-request', phase: 'failure', status }); }
      catch { return error(503, 'service unavailable'); }
      return error(status, message);
    };
    let path: string;
    try { path = canonicalPath(new URL(request.url).pathname); } catch { return rejectEarly(400, 'invalid path'); }
    const mount = env.KV_MOUNT || 'secret';
    if (!path.startsWith('v1/')) return rejectEarly(404, 'unsupported path');
    const route = path.slice(3);
    const audit = (event: Record<string, unknown>) => env.AUDIT.record({ requestId, path: route, ...event });
    let principal: { role: string; subject: string } | null = null;
    const reject = async (status: number, message: string) => {
      await audit({ ...principal, phase: 'failure', status });
      return error(status, message);
    };
    const denied = async () => { await audit({ ...principal, phase: 'denied', status: 403 }); return error(403, 'permission denied'); };
    try {
      if (route === 'auth/jwt/login' && (request.method === 'POST' || request.method === 'PUT')) {
        const body = await json(request);
        if (typeof body.role !== 'string' || typeof body.jwt !== 'string') return await reject(400, 'role and jwt are required');
        await audit({ role: body.role, phase: 'request' });
        const auth = await env.IDENTITY.login(body.role, body.jwt, requestId);
        await audit({ role: body.role, phase: 'success' }).catch(() => {});
        return response(200, { ...envelope(requestId, null), auth });
      }
      const token = request.headers.get('x-vault-token') || '';
      const identity = token ? await env.IDENTITY.lookup(token) : null;
      if (!identity) return await denied();
      principal = identity;
      if ((route === 'auth/token/lookup-self' && request.method === 'GET') || (route === 'auth/token/revoke-self' && (request.method === 'POST' || request.method === 'PUT'))) {
        await audit({ role: identity.role, subject: identity.subject, phase: 'request' });
        if (route === 'auth/token/revoke-self') await env.IDENTITY.revoke(token, requestId);
        const outcome = audit({ role: identity.role, subject: identity.subject, phase: 'success' });
        if (route === 'auth/token/revoke-self') await outcome.catch(() => {});
        else await outcome;
        return route === 'auth/token/revoke-self' ? response(204) : response(200, envelope(requestId, { policies: [identity.role], meta: { role: identity.role, subject: identity.subject }, expire_time: new Date(identity.expiresAt).toISOString() }));
      }
      let capability = '';
      let action = '';
      let key = '';
      if (route.startsWith(`${mount}/data/`)) {
        key = route.slice(`${mount}/data/`.length);
        if (request.method === 'GET') { action = 'read'; capability = 'read'; }
        if (request.method === 'POST' || request.method === 'PUT') { action = 'write'; capability = 'write'; }
        if (request.method === 'DELETE') { action = 'delete'; capability = 'delete'; }
      } else if (route === `${mount}/metadata` || route.startsWith(`${mount}/metadata/`)) {
        key = route.slice(`${mount}/metadata`.length).replace(/^\//, '');
        if (request.method === 'LIST' || (request.method === 'GET' && new URL(request.url).searchParams.get('list') === 'true')) { action = 'list'; capability = 'list'; }
      } else if (route === 'rotation/ack' && request.method === 'POST') { action = 'ack'; capability = 'read'; }
      else if (route.startsWith('rotation/')) { action = 'rotation'; capability = 'rotate'; }
      else if (route.startsWith('sys/internal/ui/mounts/')) {
        const target = route.slice('sys/internal/ui/mounts/'.length);
        if (!target.startsWith(`${mount}/`) && target !== mount) return await reject(404, 'mount not found');
        if (target === mount) {
          if (!await env.POLICY.authorizeMount(identity.role, mount)) return await denied();
        } else {
          const suffix = target.slice(mount.length).replace(/^\//, '');
          const mountPath = `${mount}/data/${suffix}`;
          if (!await env.POLICY.authorize(identity.role, mountPath, 'read') && !await env.POLICY.authorize(identity.role, mountPath, 'write') && !await env.POLICY.authorize(identity.role, `${mount}/metadata/${suffix}`, 'list')) return await denied();
        }
        await audit({ role: identity.role, subject: identity.subject, capability: 'discover', phase: 'request' });
        await audit({ role: identity.role, subject: identity.subject, capability: 'discover', phase: 'success' });
        return response(200, envelope(requestId, { path: `${mount}/`, type: 'kv', options: { version: '2' }, accessor: 'kv', uuid: 'kv' }));
      }
      if (!action || (action !== 'list' && action !== 'rotation' && action !== 'ack' && !key)) return await reject(404, 'unsupported path');
      if (action !== 'ack' && !await env.POLICY.authorize(identity.role, route, capability)) return await denied();
      await env.AUDIT.record({ requestId, role: identity.role, subject: identity.subject, path: route, capability, phase: 'request' });
      let result: unknown;
      if (action === 'ack') {
        const body = await json(request);
        if (typeof body.path !== 'string' || !body.path || canonicalPath(body.path) !== body.path || body.path.includes('%') ||
            !Number.isSafeInteger(body.version) || Number(body.version) < 1) return await reject(400, 'invalid acknowledgement');
        if (!await env.POLICY.authorize(identity.role, `${mount}/data/${body.path}`, 'read')) return await denied();
        await env.ROTATION.acknowledge({ path: body.path, version: Number(body.version), role: identity.role, subject: identity.subject, requestId });
        result = { version: Number(body.version), acknowledged: true };
      } else if (action === 'read') {
        const raw = new URL(request.url).searchParams.get('version');
        const version = raw === null ? undefined : Number(raw);
        if (version !== undefined && (!Number.isInteger(version) || version < 1)) return await reject(400, 'invalid version');
        result = await env.KV.read({ path: key, version });
      } else if (action === 'write') {
        const body = await json(request);
        if (!body.data || typeof body.data !== 'object' || Array.isArray(body.data)) return await reject(400, 'data must be an object');
        const options = body.options as { cas?: unknown } | undefined;
        if (options?.cas !== undefined && (!Number.isInteger(options.cas) || Number(options.cas) < 0)) return await reject(400, 'invalid cas');
        result = await env.KV.write({ path: key, data: body.data as Record<string, unknown>, cas: options?.cas as number | undefined, requestId });
      } else if (action === 'list') result = await env.KV.list({ path: key });
      else if (action === 'delete') { await env.KV.delete({ path: key, requestId }); result = null; }
      else {
        const parts = route.split('/');
        let target: { path: string; accountId: string; serviceTokenId: string } | null = null;
        let body: Record<string, unknown> = {};
        let jobId = '';
        let schedule: Awaited<ReturnType<Rotation['getSchedule']>> = null;
        if (parts[1] === 'jobs' && parts[2] && parts.length === 3 && request.method === 'GET') {
          jobId = parts[2];
          target = await env.ROTATION.status({ jobId });
        } else if (['recover', 'enroll', 'quarantine', 'retirement-readiness'].includes(parts[1]) && parts.length === 2 && request.method === 'POST') {
          body = await json(request);
          if (typeof body.jobId !== 'string' || !body.jobId) return await reject(400, 'jobId is required');
          jobId = body.jobId;
          target = await env.ROTATION.status({ jobId });
        } else if (parts.length === 2 && ['schedule', 'configure', 'disable', 'start'].includes(parts[1])) {
          if (parts[1] === 'schedule' && request.method === 'GET') body.path = new URL(request.url).searchParams.get('path');
          else if (parts[1] !== 'schedule' && request.method === 'POST') body = await json(request);
          else return await reject(404, 'unsupported path');
          if (typeof body.path !== 'string' || !body.path || canonicalPath(body.path) !== body.path || body.path.includes('%')) return await reject(400, 'invalid rotation path');
          if (parts[1] === 'configure') {
            if (typeof body.accountId !== 'string' || !/^[0-9a-f]{32}$/i.test(body.accountId) ||
                typeof body.serviceTokenId !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.serviceTokenId)) return await reject(400, 'invalid rotation target');
            target = { path: body.path, accountId: body.accountId, serviceTokenId: body.serviceTokenId };
          } else {
            schedule = await env.ROTATION.getSchedule({ path: body.path });
            target = schedule?.config ?? null;
          }
        } else return await reject(404, 'unsupported path');
        if (!target) return await reject(404, 'rotation target not found');
        if (parts[1] === 'quarantine' && !await env.POLICY.authorize(identity.role, route, 'delete')) return await denied();
        if (typeof target.path !== 'string' || canonicalPath(target.path) !== target.path || target.path.includes('%') ||
            !/^[0-9a-f]{32}$/i.test(target.accountId) || !/^[0-9a-f-]{36}$/i.test(target.serviceTokenId) ||
            !await env.POLICY.authorize(identity.role, `${mount}/data/${target.path}`, 'rotate') ||
            !await env.POLICY.authorize(identity.role, `providers/access/${target.accountId.toLowerCase()}/${target.serviceTokenId.toLowerCase()}`, 'rotate')) return await denied();
        if (parts[1] === 'jobs') result = target;
        else if (parts[1] === 'recover') result = await env.ROTATION.recover({ jobId, requestId });
        else if (parts[1] === 'retirement-readiness') {
          if (typeof body.replacementJobId !== 'string' || !body.replacementJobId) return await reject(400, 'replacementJobId is required');
          const replacement = await env.ROTATION.status({ jobId: body.replacementJobId });
          if (!replacement) return await reject(404, 'replacement target not found');
          if (typeof replacement.path !== 'string' || canonicalPath(replacement.path) !== replacement.path || replacement.path.includes('%') ||
              !/^[0-9a-f]{32}$/i.test(replacement.accountId) || !/^[0-9a-f-]{36}$/i.test(replacement.serviceTokenId) ||
              !await env.POLICY.authorize(identity.role, `${mount}/data/${replacement.path}`, 'rotate') ||
              !await env.POLICY.authorize(identity.role, `providers/access/${replacement.accountId.toLowerCase()}/${replacement.serviceTokenId.toLowerCase()}`, 'rotate')) return await denied();
          result = await env.ROTATION.retirementReadiness({ jobId, replacementJobId: body.replacementJobId, requestId });
        }
        else if (parts[1] === 'quarantine') result = await env.ROTATION.quarantine({ jobId, requestId });
        else if (parts[1] === 'enroll') {
          if (!Array.isArray(body.consumers)) return await reject(400, 'consumers are required');
          result = await env.ROTATION.enrollLegacy({ jobId, consumers: body.consumers as Array<{ role: string; subject: string }>, requestId });
        }
        else if (parts[1] === 'schedule') result = schedule;
        else if (parts[1] === 'configure') result = await env.ROTATION.configure(body, requestId);
        else if (parts[1] === 'disable') { await env.ROTATION.disable({ path: target.path, accountId: target.accountId, serviceTokenId: target.serviceTokenId, requestId }); result = null; }
        else result = await env.ROTATION.start({ path: target.path, accountId: target.accountId, serviceTokenId: target.serviceTokenId, requestId });
      }
      // A committed mutation must not be reported as failed if only the audit acknowledgement fails.
      // KV mutations also have a durable transactional outbox.
      const outcome = env.AUDIT.record({ requestId, role: identity.role, subject: identity.subject, path: route, capability, phase: 'success' });
      if (action === 'read' || action === 'list' || (action === 'rotation' && request.method === 'GET')) await outcome;
      else await outcome.catch(() => {});
      return action === 'delete' ? response(204) : response(200, envelope(requestId, result));
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : '';
      const status = /invalid credentials|forbidden/i.test(message) ? 403 : /not[_ ]found/i.test(message) ? 404 : /cas|conflict|pending/i.test(message) ? 400 : /invalid|malformed/i.test(message) || cause instanceof SyntaxError ? 400 : 503;
      try {
        await audit({ ...principal, phase: 'failure', status });
      } catch {
        // An unsuccessful request may only return its original outcome after
        // the audit journal has durably recorded it.
        return error(503, 'service unavailable');
      }
      return error(status, status === 503 ? 'service unavailable' : message);
    }
}

async function operatorRequest(request: Request, env: Env): Promise<Response> {
  const path = new URL(request.url).pathname;
  const operation = path.slice('/v1/operations/'.length);
  if (!((['status', 'retirement-status', 'bridge-cutover-status', 'reconcile', 'readiness', 'inventory-paths', 'inventory-versions', 'reconcile-versions', 'reconcile-scheduler', 'inspect-scheduler-archive', 'inventory-scheduler-archives', 'quarantines', 'admissions', 'restore-status', 'bootstrap-status', 'recovery-manifest-status'].includes(operation) && request.method === 'GET') || (['pause', 'retire', 'bridge-cutover-prepare', 'bridge-cutover-commit', 'bridge-cutover-cancel', 'restore-preview', 'restore-retry', 'restore-apply', 'restore-cancel', 'restore-verify', 'restore-undo-preview', 'quarantine-reapply', 'reconcile-scheduler-drain', 'reconcile-scheduler-rebase', 'inventory-paths', 'inventory-versions', 'bootstrap-preview', 'bootstrap-retry', 'bootstrap-commit', 'bootstrap-cancel', 'recovery-manifest', 'recovery-manifest-retry', 'recovery-manifest-cancel', 'verify-replacement'].includes(operation) && request.method === 'POST'))) return error(404, 'unsupported path');
  const role = request.headers.get('x-cygnus-operator-role');
  const auth = request.headers.get('authorization');
  if (!role || !auth?.startsWith('Bearer ')) {
    console.error(JSON.stringify({ event: 'operator_authentication_failed', reason: 'missing_credentials' }));
    return error(403, 'permission denied');
  }
  const requestId = crypto.randomUUID();
  let event: { requestId: string; role: string; subject: string; path: string; capability: string; jobId?: string } | undefined;
  try {
    const identity = await env.IDENTITY.verifyOperator(role, auth.slice(7));
    event = { requestId, role: identity.role, subject: identity.subject, path: `operations/${operation}`, capability: 'operator' };
    await env.AUDIT_OPERATOR.record({ ...event, phase: 'request' });
    let result: unknown;
    if (operation === 'status') result = await env.OPERATIONS_ADMIN.status();
    else if (operation === 'retirement-status') result = await env.OPERATIONS_ADMIN.retirementStatus();
    else if (operation === 'pause') result = await env.OPERATIONS_ADMIN.pause();
    else if (operation === 'bridge-cutover-status') {
      const id = new URL(request.url).searchParams.get('id');
      if (!id || !/^[0-9a-f-]{36}$/i.test(id)) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'invalid cutover id'); }
      const state = await env.OPERATIONS_ADMIN.bridgeCutoverStatus({ id });
      result = state ? { id: state.id, epoch: state.epoch, state: state.state, evidence: state.evidence } : null;
    }
    else if (['bridge-cutover-prepare', 'bridge-cutover-commit', 'bridge-cutover-cancel'].includes(operation)) {
      const body = await json(request);
      if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id)) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'invalid cutover id'); }
      const id = body.id;
      event = { ...event, jobId: id };
      if (operation === 'bridge-cutover-cancel') {
        await env.OPERATIONS_ADMIN.cancelBridgeCutover({ id });
        result = { id, state: 'cancelled', maintenanceRequired: true };
      } else if (operation === 'bridge-cutover-prepare') {
        if (body.attested !== true || body.registryComplete !== true || body.noOutOfBandRestore !== true || typeof body.evidence !== 'string' || !body.evidence.trim() || body.evidence.length > 2048) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'explicit binding, registry and restore attestations with evidence required'); }
        const operator = JSON.stringify([identity.role, identity.subject]);
        await env.OPERATIONS_ADMIN.beginBridgeCutover({ id, operator, requestId, evidence: body.evidence, attested: true, registryComplete: true, noOutOfBandRestore: true });
        const proof = await bridgeCutoverProof(env, id);
        await env.OPERATIONS_ADMIN.prepareBridgeCutover({ id, proof, operator });
        result = { id, state: 'prepared', maintenanceRequired: true };
      } else {
        if (body.attested !== true || body.registryComplete !== true || body.noOutOfBandRestore !== true) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'explicit binding, registry and restore attestations required'); }
        const proof = await bridgeCutoverProof(env, id);
        await env.OPERATIONS_ADMIN.commitBridgeCutover({ id, proof, operator: JSON.stringify([identity.role, identity.subject]), requestId, attested: true, registryComplete: true, noOutOfBandRestore: true });
        result = { id, state: 'completed', maintenanceRequired: false };
      }
    }
    else if (operation === 'retire') {
      const body = await json(request);
      if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id) || !Array.isArray(body.expectedAdmissionIds) || body.expectedAdmissionIds.length < 1 || body.expectedAdmissionIds.length > 100 || body.expectedAdmissionIds.some(id => typeof id !== 'string' || !id || id.length > 256) || new Set(body.expectedAdmissionIds).size !== body.expectedAdmissionIds.length || typeof body.reason !== 'string' || !body.reason.trim() || body.reason.length > 512 || body.confirm !== true) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid retirement request');
      }
      event = { ...event, jobId: body.id };
      result = await env.OPERATIONS_ADMIN.retire({ id: body.id, expectedAdmissionIds: body.expectedAdmissionIds as string[], reason: body.reason, operator: `${identity.role}:${identity.subject}`, requestId, confirm: true });
    }
    else if (operation === 'recovery-manifest-status') {
      const id = new URL(request.url).searchParams.get('id');
      if (id !== null && !/^[0-9a-f-]{36}$/i.test(id)) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'invalid manifest id'); }
      result = await env.OPERATIONS_ADMIN.recoveryManifestStatus({ id: id ?? undefined });
    }
    else if (operation === 'verify-replacement') {
      const body = await json(request);
      if (typeof body.manifestId !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.manifestId) || typeof body.replacementJobId !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.replacementJobId)) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'invalid replacement request'); }
      event = { ...event, jobId: body.replacementJobId };
      result = await env.RECOVERY_TARGET.verifyReplacement({ manifestId: body.manifestId, replacementJobId: body.replacementJobId });
    }
    else if (['recovery-manifest', 'recovery-manifest-retry', 'recovery-manifest-cancel'].includes(operation)) {
      const body = await json(request);
      let id: string;
      if (operation === 'recovery-manifest') {
        if (typeof body.path !== 'string' || !body.path || body.path.includes('%') || canonicalPath(body.path) !== body.path || typeof body.evidence !== 'string' || !body.evidence.trim() || body.evidence.length > 2048 || body.attested !== true) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'explicit completeness attestation and evidence required'); }
        id = crypto.randomUUID();
        event = { ...event, jobId: id };
        await env.OPERATIONS_ADMIN.beginRecoveryManifest({ id, path: body.path, evidence: body.evidence, attested: true, operator: `${identity.role}:${identity.subject}`, requestId });
      } else {
        if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id)) { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 }); return error(400, 'invalid manifest id'); }
        id = body.id;
        event = { ...event, jobId: id };
      }
      if (operation === 'recovery-manifest-cancel') {
        await env.OPERATIONS_ADMIN.cancelRecoveryManifest({ id });
        result = { id, state: 'cancelled', resumeAuthorized: false };
      } else {
        const first = await env.SCHEDULER_RECOVERY.currentBookmark();
        const scheduler = await env.SCHEDULER_RECOVERY.historyState();
        const second = await env.SCHEDULER_RECOVERY.currentBookmark();
        if (first !== second) throw new Error('conflict: scheduler changed during manifest capture');
        const manifest = await env.OPERATIONS_ADMIN.completeRecoveryManifest({ id, scheduler, bookmark: first });
        result = { manifest, resumeAuthorized: false };
      }
    }
    else if (operation === 'bootstrap-status') {
      const id = new URL(request.url).searchParams.get('id');
      if (id !== null && !/^[0-9a-f-]{36}$/i.test(id)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid bootstrap id');
      }
      const session = await env.OPERATIONS_ADMIN.bootstrapStatus({ id: id ?? undefined });
      result = session ? { ...session, restoreAuthorized: false } : null;
    }
    else if (operation === 'bootstrap-preview') {
      const body = await json(request);
      const key = body.path;
      let valid = false;
      try { valid = typeof key === 'string' && Boolean(key && !key.includes('%') && canonicalPath(key) === key); } catch { /* Invalid path. */ }
      if (!valid || typeof key !== 'string' || typeof body.evidence !== 'string' || !body.evidence.trim() || body.evidence.length > 2048 ||
          typeof body.reason !== 'string' || !body.reason.trim() || body.reason.length > 512) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid bootstrap request');
      }
      const id = crypto.randomUUID();
      event = { ...event, jobId: id };
      await env.OPERATIONS_ADMIN.beginBootstrap({ id, path: key, evidence: body.evidence, reason: body.reason,
        operator: `${identity.role}:${identity.subject}`, requestId });
      const snapshot = await env.VAULT_RECOVERY.captureBootstrap({ id, path: key });
      await env.OPERATIONS_ADMIN.saveBootstrapPreview({ id, snapshot });
      result = { id, snapshot, evidence: body.evidence, reason: body.reason, state: 'preview', restoreAuthorized: false,
        attestation: 'The current metadata and deletion history are authoritative and predate any restore.' };
    }
    else if (['bootstrap-retry', 'bootstrap-commit', 'bootstrap-cancel'].includes(operation)) {
      const body = await json(request);
      if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid bootstrap id');
      }
      event = { ...event, jobId: body.id };
      const session = await env.OPERATIONS_ADMIN.bootstrapStatus({ id: body.id });
      if (!session) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 404 });
        return error(404, 'bootstrap not found');
      }
      if (operation === 'bootstrap-cancel') {
        await env.OPERATIONS_ADMIN.cancelBootstrap({ id: body.id });
        result = { id: body.id, state: 'cancelled', restoreAuthorized: false };
      } else if (operation === 'bootstrap-commit' && body.attested !== true) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'explicit attestation is required');
      } else if (operation === 'bootstrap-commit' && session.state === 'committed') {
        result = { id: body.id, state: 'committed', restoreAuthorized: false };
      } else {
        const snapshot = await env.VAULT_RECOVERY.captureBootstrap({ id: body.id, path: session.path });
        if (operation === 'bootstrap-retry') {
          await env.OPERATIONS_ADMIN.saveBootstrapPreview({ id: body.id, snapshot });
          result = { id: body.id, snapshot, evidence: session.evidence, reason: session.reason, state: 'preview', restoreAuthorized: false };
        } else {
          await env.OPERATIONS_ADMIN.commitBootstrap({ id: body.id, snapshot, attested: true, operator: `${identity.role}:${identity.subject}`, requestId });
          result = { id: body.id, state: 'committed', restoreAuthorized: false };
        }
      }
    }
    else if (operation === 'reconcile-scheduler-drain') {
      const drain = await env.SCHEDULER_RECOVERY.drainHistory();
      result = { ...drain, maintenanceRequired: true };
    }
    else if (operation === 'reconcile-scheduler-rebase') {
      const resolution = await env.SCHEDULER_RECOVERY.resolveRebase({ requestId });
      result = { ...resolution, restoreAuthorized: false, maintenanceRequired: true };
    }
    else if (operation === 'quarantines') {
      const params = new URL(request.url).searchParams;
      const limit = params.has('limit') ? Number(params.get('limit')) : 100;
      const after = params.get('after') ?? undefined;
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || (after !== undefined && after.length > 2048)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid quarantine page');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const targets = await env.OPERATIONS_ADMIN.quarantinePage({ after, limit });
      const afterStatus = await env.OPERATIONS_ADMIN.status();
      if (!afterStatus.maintenance || afterStatus.outstanding !== 0 || afterStatus.epoch !== before.epoch) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance state changed');
      }
      result = { targets, next: targets.length === limit ? targets[targets.length - 1].path : null };
    }
    else if (operation === 'quarantine-reapply') {
      const body = await json(request);
      if ((body.target !== 'vault' && body.target !== 'scheduler') || typeof body.path !== 'string' || !body.path || body.path.includes('%') || canonicalPath(body.path) !== body.path || typeof body.jobId !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.jobId)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid quarantine reapply');
      }
      const source = body.target === 'vault' ? env.VAULT_RECOVERY : env.SCHEDULER_RECOVERY;
      await source.reapplyQuarantine({ path: body.path, jobId: body.jobId, requestId });
      result = { target: body.target, path: body.path, jobId: body.jobId, maintenanceRequired: true };
    }
    else if (operation === 'inventory-paths' || operation === 'inventory-versions') {
      let params = new URL(request.url).searchParams;
      if (request.method === 'POST') {
        const body = await json(request);
        if (Object.values(body).some(value => typeof value !== 'string' && typeof value !== 'number')) {
          await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
          return error(400, 'invalid inventory page');
        }
        params = new URLSearchParams(Object.entries(body).map(([key, value]) => [key, String(value)]));
      }
      const limit = params.has('limit') ? Number(params.get('limit')) : (operation === 'inventory-versions' ? 8 : 10);
      const after = params.get('after') ?? '';
      const path = params.get('path');
      const afterVersion = params.has('afterVersion') ? Number(params.get('afterVersion')) : 0;
      const expectedVault = params.get('vaultBookmark');
      const expectedOperations = params.get('operationsBookmark');
      const expectedEpoch = params.get('epoch');
      let validPath = operation === 'inventory-paths';
      if (path) validPath = validStoredPath(path);
      const hasSnapshot = expectedVault !== null || expectedOperations !== null || expectedEpoch !== null;
      if (!validPath || !Number.isSafeInteger(limit) || limit < 1 || limit > (operation === 'inventory-versions' ? 8 : 20) ||
          !Number.isSafeInteger(afterVersion) || afterVersion < 0 || ((!hasSnapshot) && (after !== '' || afterVersion !== 0)) || (hasSnapshot && (!expectedVault || !expectedOperations ||
          !expectedEpoch || !Number.isSafeInteger(Number(expectedEpoch)) || expectedVault.length > 4096 || expectedOperations.length > 4096))) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid inventory page');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const [vaultBookmark, operationsBookmark] = await Promise.all([env.VAULT_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark()]);
      if (hasSnapshot && (expectedVault !== vaultBookmark || expectedOperations !== operationsBookmark || Number(expectedEpoch) !== before.epoch)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'inventory snapshot changed; restart traversal');
      }
      let page: unknown, next: string | number | null;
      if (operation === 'inventory-paths') {
        const [local, independent] = await Promise.all([
          env.VAULT_RECOVERY.paths({ after, limit }), env.OPERATIONS_ADMIN.recoveryPaths({ after, limit }),
        ]);
        const names = [...new Set([...local.map(row => row.path), ...independent])].sort(sqliteTextCompare).slice(0, limit);
        page = await Promise.all(names.map(async name => {
          const localPath = local.find(row => row.path === name);
          const [state, vault, ledger, localQuarantine] = await Promise.all([
            env.OPERATIONS_ADMIN.recoveryPathState({ path: name }), env.VAULT_RECOVERY.inspect({ path: name }),
            env.OPERATIONS_ADMIN.publicationPath({ path: name }), env.VAULT_RECOVERY.quarantineStatus({ path: name }),
          ]);
          const findings: string[] = [];
          if (!vault && independent.includes(name)) findings.push('path_missing_from_vault');
          if (localPath?.current_version !== null && localPath && (!vault || vault.currentVersion !== localPath.current_version || vault.managed !== !!localPath.managed)) findings.push('vault_path_metadata_changed');
          if (vault?.pending) findings.push('vault_write_pending');
          if (state.unresolvedIssuance) findings.push('issuer_outcome_unresolved');
          if (state.pendingBootstraps) findings.push('bootstrap_pending');
          if (localQuarantine !== state.quarantineJobId) findings.push('quarantine_state_disagrees');
          if (vault?.currentVersion && (!ledger.latest || ledger.latest.version !== vault.currentVersion || ledger.latest.completed !== 1)) findings.push('publication_high_water_disagrees');
          if (ledger.latest && (!vault || ledger.latest.version !== vault.currentVersion || ledger.latest.completed !== 1)) findings.push('publication_high_water_disagrees');
          return { path: name, inVault: !!vault, inIndependentLedger: independent.includes(name),
            currentVersion: vault?.currentVersion ?? null, managed: vault?.managed ?? null, pending: Boolean(vault?.pending),
            ledgerVersion: ledger.latest?.version ?? null, quarantineApplied: localQuarantine !== null, ...state, findings: [...new Set(findings)] };
        }));
        next = names.length === limit ? names[names.length - 1] : null;
      } else {
        const [rawLocal, independent] = await Promise.all([
          env.VAULT_RECOVERY.versions({ path: path!, afterVersion, limit }), env.OPERATIONS_ADMIN.recoveryVersions({ path: path!, afterVersion, limit }),
        ]);
        const local = rawLocal as Array<{ version: number; item_id: string; digest: string; deleted_at: string | null }>;
        const numbers = [...new Set([...local.map(row => row.version), ...independent.map(row => row.version)])].sort((a, b) => a - b).slice(0, limit);
        page = numbers.map(version => {
          const a = local.find(row => row.version === version), b = independent.find(row => row.version === version);
          const findings: string[] = [];
          if (!a) findings.push('version_missing_from_vault');
          if (!b?.publication) findings.push('publication_missing_from_ledger');
          else {
            if (b.publication.completed !== 1 || !a || a.item_id !== b.publication.item_id || a.digest !== b.publication.digest) findings.push('publication_disagrees_with_vault');
            if (!b.publicationArchiveVerified) findings.push('publication_archive_unverified');
          }
          if ((a?.deleted_at ?? null) !== (b?.deletion?.deletedAt ?? null) || (b?.deletion && !b.deletion.completed)) findings.push('deletion_disagrees_with_vault');
          if (b?.deletion && !b.deletionArchiveVerified) findings.push('deletion_archive_unverified');
          return { version, findings };
        });
        next = numbers.length === limit ? numbers[numbers.length - 1] : null;
      }
      const [afterStatus, vaultAfter, operationsAfter] = await Promise.all([
        env.OPERATIONS_ADMIN.status(), env.VAULT_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark(),
      ]);
      if (!afterStatus.maintenance || afterStatus.outstanding !== 0 || afterStatus.epoch !== before.epoch || vaultAfter !== vaultBookmark || operationsAfter !== operationsBookmark) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'inventory changed during observation');
      }
      result = { page, next, snapshot: { epoch: before.epoch, vaultBookmark, operationsBookmark }, resumeAuthorized: false,
        limitations: ['independent_bootstrap_archive_not_verified', 'provider_and_issuer_state_not_verified', 'cross_page_coverage_not_attested'] };
    }
    else if (operation === 'readiness') {
      // This is an observational, path-scoped report, never permission to resume.
      const key = new URL(request.url).searchParams.get('path');
      let valid = false;
      try { valid = Boolean(key && !key.includes('%') && canonicalPath(key) === key); } catch { /* Invalid path. */ }
      if (!key || !valid) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid recovery path');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const [vaultBookmark, schedulerBookmark, operationsBookmark] = await Promise.all([
        env.VAULT_RECOVERY.currentBookmark(), env.SCHEDULER_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark(),
      ]);
      const [vault, ledger, rawVersions, scheduler, schedulerLedger, restore, quarantines, bootstrap] = await Promise.all([
        env.VAULT_RECOVERY.inspect({ path: key }), env.OPERATIONS_ADMIN.publicationPath({ path: key }),
        env.VAULT_RECOVERY.versions({ path: key, limit: 100 }), env.SCHEDULER_RECOVERY.historyState(),
        env.OPERATIONS_ADMIN.schedulerHistoryStatus(), env.OPERATIONS_ADMIN.restoreStatus({}),
        env.OPERATIONS_ADMIN.quarantinePage({ limit: 100 }), env.OPERATIONS_ADMIN.bootstrapStatus({}),
      ]);
      const findings: string[] = [
        'global_inventory_and_historical_publications_not_fully_verified',
        'access_provider_generation_and_consumers_not_verified',
        'identity_audit_and_external_provider_state_not_verified',
        'no_safe_resume_gate_implemented',
      ];
      if (!vault) findings.push('vault_path_missing');
      if (vault?.pending) findings.push('vault_write_pending');
      if (ledger.unresolvedIssuance) findings.push('issuer_outcome_unresolved');
      if (bootstrap && !['committed', 'cancelled'].includes(bootstrap.state)) findings.push('bootstrap_pending');
      if (ledger.latest && (!vault || ledger.latest.version !== vault.currentVersion || ledger.latest.completed !== 1)) findings.push('publication_high_water_disagrees_with_vault');
      if (restore && !['verified', 'cancelled'].includes(restore.state)) findings.push('restore_not_verified');
      if (quarantines.length) findings.push('quarantines_require_full_reconciliation');
      if (quarantines.length === 100) findings.push('quarantine_inventory_truncated');
      const schedulerMatches = schedulerLedger.complete && !scheduler.rebased && scheduler.pending === 0 &&
        scheduler.revision === schedulerLedger.revision && scheduler.snapshot === schedulerLedger.snapshot;
      if (!schedulerMatches) findings.push('scheduler_history_requires_reconciliation');
      const versions = rawVersions as Array<{ version: number; deleted_at: string | null; tombstone: { deletedAt: string; completed?: boolean } | null }>;
      if (versions.length === 100) findings.push('version_inventory_may_be_truncated');
      if (versions.some(row => row.deleted_at ? !row.tombstone?.completed || row.tombstone.deletedAt !== row.deleted_at : Boolean(row.tombstone))) {
        findings.push('deletion_ledger_disagrees_with_vault');
      }
      let active: { version: number; itemId: string } | null = null;
      if (vault?.currentVersion && !vault.tombstone) {
        try { active = await env.VAULT_RECOVERY.verifyActive({ path: key }); }
        catch { findings.push('active_item_integrity_unverified'); }
      }
      if (vault?.currentVersion && !vault.tombstone && (!active || !ledger.latest || ledger.latest.completed !== 1 ||
          active.version !== ledger.latest.version || active.itemId !== ledger.latest.item_id)) findings.push('active_publication_mismatch');
      if (vault?.tombstone && !vault.tombstone.completed) findings.push('current_deletion_unsettled');
      const [after, vaultAfter, schedulerAfter, operationsAfter] = await Promise.all([
        env.OPERATIONS_ADMIN.status(), env.VAULT_RECOVERY.currentBookmark(), env.SCHEDULER_RECOVERY.currentBookmark(), env.OPERATIONS_ADMIN.currentBookmark(),
      ]);
      if (!after.maintenance || after.outstanding !== 0 || after.epoch !== before.epoch ||
          vaultAfter !== vaultBookmark || schedulerAfter !== schedulerBookmark || operationsAfter !== operationsBookmark) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'recovery state changed during observation');
      }
      result = { path: key, epoch: before.epoch, coverage: 'partial', resumeAuthorized: false,
        versionsObserved: versions.length, schedulerMatches, findings };
    }
    else if (operation === 'reconcile-versions') {
      const params = new URL(request.url).searchParams;
      const key = params.get('path');
      const limit = params.has('limit') ? Number(params.get('limit')) : 100;
      const afterVersion = params.has('afterVersion') ? Number(params.get('afterVersion')) : 0;
      let valid = false;
      try { valid = Boolean(key && !key.includes('%') && canonicalPath(key) === key); } catch { /* Invalid path. */ }
      if (!key || !valid || !Number.isSafeInteger(limit) || limit < 1 || limit > 100 || !Number.isSafeInteger(afterVersion) || afterVersion < 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid recovery page');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const versions = await env.VAULT_RECOVERY.versions({ path: key, afterVersion, limit });
      const after = await env.OPERATIONS_ADMIN.status();
      if (!after.maintenance || after.outstanding !== 0 || after.epoch !== before.epoch) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance state changed');
      }
      result = { path: key, epoch: before.epoch, versions, restoreAuthorized: false };
    }
    else if (operation === 'inventory-scheduler-archives') {
      const params = new URL(request.url).searchParams;
      const parse = (value: string | null): number => value !== null && /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : NaN;
      const after = params.has('after') ? parse(params.get('after')) : 0;
      const limit = params.has('limit') ? parse(params.get('limit')) : 10;
      const expectedEnd = params.has('end') ? parse(params.get('end')) : null;
      const expectedEpoch = params.has('epoch') ? parse(params.get('epoch')) : null;
      const expectedBookmark = params.get('bookmark');
      if (!Number.isSafeInteger(after) || !Number.isSafeInteger(limit) || limit < 1 || limit > 10 ||
          (after === 0 && (expectedEnd !== null || expectedEpoch !== null || expectedBookmark !== null)) ||
          (after > 0 && (!Number.isSafeInteger(expectedEnd) || !Number.isSafeInteger(expectedEpoch) || !expectedBookmark || expectedBookmark.length > 1024))) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid scheduler archive page');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const bookmark = await env.OPERATIONS_ADMIN.currentBookmark();
      const end = await env.OPERATIONS_ADMIN.schedulerHistoryHighWater();
      if (!Number.isSafeInteger(end) || end < 0 || after > end ||
          (after > 0 && (expectedEnd !== end || expectedEpoch !== before.epoch || expectedBookmark !== bookmark))) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'scheduler inventory state changed');
      }
      let checkedThrough = after, firstMismatch: number | null = null;
      for (let n = 0; n < limit && checkedThrough < end; n++) {
        const revision = checkedThrough + 1;
        const observation = await env.OPERATIONS_ADMIN.inspectSchedulerHistoryArchive({ revision });
        if (observation.revision !== revision || observation.match !== true) { firstMismatch = revision; break; }
        checkedThrough = revision;
      }
      const [afterStatus, bookmarkAfter, endAfter] = await Promise.all([env.OPERATIONS_ADMIN.status(), env.OPERATIONS_ADMIN.currentBookmark(), env.OPERATIONS_ADMIN.schedulerHistoryHighWater()]);
      if (!afterStatus.maintenance || afterStatus.outstanding !== 0 || afterStatus.epoch !== before.epoch || bookmarkAfter !== bookmark || endAfter !== end) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'recovery state changed during observation');
      }
      result = { after, checkedThrough, end, firstMismatch, nextAfter: firstMismatch === null && checkedThrough < end ? checkedThrough : null,
        epoch: before.epoch, operationsBookmark: bookmark, coverage: 'page_only', restoreAuthorized: false };
    }
    else if (operation === 'inspect-scheduler-archive') {
      const raw = new URL(request.url).searchParams.get('revision');
      const revision = raw && /^[1-9][0-9]*$/.test(raw) ? Number(raw) : NaN;
      if (!Number.isSafeInteger(revision)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid scheduler history revision');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const bookmark = await env.OPERATIONS_ADMIN.currentBookmark();
      const observation = await env.OPERATIONS_ADMIN.inspectSchedulerHistoryArchive({ revision });
      const [after, bookmarkAfter] = await Promise.all([env.OPERATIONS_ADMIN.status(), env.OPERATIONS_ADMIN.currentBookmark()]);
      if (!after.maintenance || after.outstanding !== 0 || after.epoch !== before.epoch || bookmarkAfter !== bookmark) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'recovery state changed during observation');
      }
      result = { ...observation, epoch: before.epoch, operationsBookmark: bookmark,
        coverage: 'single_revision', restoreAuthorized: false };
    }
    else if (operation === 'reconcile-scheduler') {
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const [current, ledger] = await Promise.all([env.SCHEDULER_RECOVERY.historyState(), env.OPERATIONS_ADMIN.schedulerHistoryStatus()]);
      const after = await env.OPERATIONS_ADMIN.status();
      if (!after.maintenance || after.outstanding !== 0 || after.epoch !== before.epoch) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance state changed');
      }
      const matches = ledger.complete && !current.rebased && current.pending === 0 && current.revision === ledger.revision && current.snapshot === ledger.snapshot;
      result = { epoch: before.epoch, currentRevision: current.revision, archivedRevision: ledger.revision, pending: current.pending,
        complete: ledger.complete, rebased: current.rebased, matches, restoreAuthorized: false };
    }
    else if (operation === 'restore-status') {
      const id = new URL(request.url).searchParams.get('id');
      if (id !== null && !/^[0-9a-f-]{36}$/i.test(id)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid restore id');
      }
      const record = await env.OPERATIONS_ADMIN.restoreStatus({ id: id ?? undefined });
      if (record?.state === 'verified') await env.OPERATIONS_ADMIN.verifiedRestoreEvidence({ id: record.id, target: record.target });
      const started = record && ['claiming', 'claimed', 'consumed', 'baseline_recorded', 'undo_recorded', 'verifying', 'verified'].includes(record.state);
      result = record ? { ...record, phase: record.state === 'undo_recorded' ? 'scheduled' : record.state,
        outcome: record.state === 'verified' ? 'rollback_verified' : started ? 'unknown' : 'not_applied',
        ...(record.state === 'verified' ? { evidenceScope: 'historical', currentStateVerified: false } : {}), maintenanceRequired: true } : null;
    }
    else if (operation === 'restore-preview') {
      const body = await json(request);
      const target = body.target;
      const timestamp = body.timestamp;
      const reason = body.reason;
      if ((target !== 'vault' && target !== 'scheduler') || !Number.isSafeInteger(timestamp) || Number(timestamp) > Date.now() ||
          Number(timestamp) < Date.now() - 30 * 86400_000 || typeof reason !== 'string' || !reason.trim() || reason.length > 512) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid restore preview');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const source = target === 'vault' ? env.VAULT_RECOVERY : env.SCHEDULER_RECOVERY;
      const [bookmark, undoBookmark] = await Promise.all([source.bookmarkForTime({ timestamp: Number(timestamp) }), source.currentBookmark()]);
      const id = crypto.randomUUID();
      await env.OPERATIONS_ADMIN.createRestorePreview({ id, target, bookmark, undoBookmark, reason, operator: `${identity.role}:${identity.subject}`, requestId });
      result = { id, target, timestamp, bookmark, undoBookmark, coordinated: false, maintenanceRequired: true };
    }
    else if (operation === 'restore-undo-preview') {
      const body = await json(request);
      if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id) ||
          typeof body.reason !== 'string' || !body.reason.trim() || body.reason.length > 512) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid undo preview');
      }
      const previous = await env.OPERATIONS_ADMIN.restoreStatus({ id: body.id });
      if (!previous || previous.state !== 'verified' || !previous.actual_undo_bookmark || !['vault', 'scheduler'].includes(previous.target) ||
          !await env.OPERATIONS_ADMIN.isLatestVerifiedRestore({ id: body.id })) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'verified restore and exact undo bookmark required');
      }
      await env.OPERATIONS_ADMIN.verifiedRestoreEvidence({ id: body.id, target: previous.target });
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const source = previous.target === 'vault' ? env.VAULT_RECOVERY : env.SCHEDULER_RECOVERY;
      const current = await source.currentBookmark();
      const id = crypto.randomUUID();
      await env.OPERATIONS_ADMIN.createRestorePreview({ id, target: previous.target, bookmark: previous.actual_undo_bookmark,
        undoBookmark: current, reason: body.reason, operator: `${identity.role}:${identity.subject}`, requestId, undoOf: body.id });
      result = { id, target: previous.target, undoOf: body.id, bookmark: previous.actual_undo_bookmark,
        undoBookmark: current, coordinated: false, maintenanceRequired: true };
    }
    else if (operation === 'restore-apply' || operation === 'restore-cancel' || operation === 'restore-retry' || operation === 'restore-verify') {
      const body = await json(request);
      if (typeof body.id !== 'string' || !/^[0-9a-f-]{36}$/i.test(body.id)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid restore id');
      }
      const actor = { id: body.id, operator: `${identity.role}:${identity.subject}`, requestId };
      if (operation === 'restore-verify') {
        const record = await env.OPERATIONS_ADMIN.restoreStatus({ id: body.id });
        if (!record || !['undo_recorded', 'verifying', 'verified'].includes(record.state) || !['vault', 'scheduler'].includes(record.target)) {
          await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
          return error(409, 'restore scheduling is not confirmed');
        }
        if (record.state === 'verified') {
          await env.OPERATIONS_ADMIN.verifiedRestoreEvidence({ id: body.id, target: record.target });
        } else {
          const source = record.target === 'vault' ? env.VAULT_RECOVERY : env.SCHEDULER_RECOVERY;
          await source.verifyRestore(actor);
          await env.OPERATIONS_ADMIN.verifiedRestoreEvidence({ id: body.id, target: record.target });
        }
        result = { id: body.id, target: record.target, phase: 'verified', outcome: 'rollback_verified',
          evidenceScope: 'historical', currentStateVerified: false, maintenanceRequired: true };
      } else if (operation === 'restore-cancel') {
        await env.OPERATIONS_ADMIN.cancelRestorePreview(actor);
        result = { id: body.id, state: 'cancelled', maintenanceRequired: true };
      } else if (operation === 'restore-retry') {
        await env.OPERATIONS_ADMIN.retryRestorePreview(actor);
        result = { id: body.id, state: 'preview', maintenanceRequired: true };
      } else {
        const claimed = await env.OPERATIONS_ADMIN.claimRestore(actor);
        const source = claimed.target === 'vault' ? env.VAULT_RECOVERY : env.SCHEDULER_RECOVERY;
        try { await source.applyRestore({ id: body.id }); } catch { /* The Durable Object aborts to apply the restore. */ }
        const state = await env.OPERATIONS_ADMIN.restoreStatus({ id: body.id });
        if (state?.state !== 'undo_recorded') {
          await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 503 });
          return error(503, 'restore outcome unknown; inspect restore status while maintenance remains active');
        }
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'accepted', status: 202 });
        return response(202, envelope(requestId, { id: body.id, target: claimed.target, phase: 'scheduled',
          outcome: 'unknown', recordState: state.state, maintenanceRequired: true }));
      }
    }
    else if (operation === 'admissions') {
      const params = new URL(request.url).searchParams;
      const raw = params.get('limit');
      const limit = raw === null ? 100 : Number(raw);
      const after = params.get('after') ?? undefined;
      if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100 || (after !== undefined && after.length > 256)) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid admissions page');
      }
      result = await env.OPERATIONS_ADMIN.outstandingAdmissions({ after, limit });
    }
    else {
      const key = new URL(request.url).searchParams.get('path');
      let valid = false;
      try { valid = Boolean(key && !key.includes('%') && canonicalPath(key) === key); } catch { /* Invalid encoding or path component. */ }
      if (!key || !valid) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 400 });
        return error(400, 'invalid recovery path');
      }
      const before = await env.OPERATIONS_ADMIN.status();
      if (!before.maintenance || before.outstanding !== 0) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance must be active and admissions drained');
      }
      const [vault, ledger] = await Promise.all([env.VAULT_RECOVERY.inspect({ path: key }), env.OPERATIONS_ADMIN.publicationPath({ path: key })]);
      let active: { version: number; itemId: string } | null = null;
      let integrity: 'verified' | 'unavailable' | 'not_present' | 'deleted' = vault?.tombstone ? 'deleted' : 'not_present';
      if (vault?.currentVersion && !vault.tombstone) {
        try { active = await env.VAULT_RECOVERY.verifyActive({ path: key }); integrity = 'verified'; }
        catch { integrity = 'unavailable'; }
      }
      const after = await env.OPERATIONS_ADMIN.status();
      if (!after.maintenance || after.outstanding !== 0 || after.epoch !== before.epoch) {
        await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status: 409 });
        return error(409, 'maintenance state changed');
      }
      const matchesLedger = Boolean(active && ledger.latest && ledger.latest.completed === 1 &&
        active.version === ledger.latest.version && active.itemId === ledger.latest.item_id);
      result = { path: key, epoch: before.epoch, vault, ledger, integrity, matchesLedger,
        restoreAuthorized: false,
        limitations: ['issuer_generation_unverified', 'full_mutation_history_unavailable', 'coordinated_restore_unimplemented'] };
    }
    await env.AUDIT_OPERATOR.record({ ...event, phase: 'success' });
    return response(200, envelope(requestId, result));
  } catch (cause) {
    const status = cause instanceof Error && /invalid credentials/.test(cause.message) ? 403 : 503;
    if (!event && status === 403) {
      console.error(JSON.stringify({ event: 'operator_authentication_failed', reason: 'invalid_credentials' }));
    }
    if (event) {
      try { await env.AUDIT_OPERATOR.record({ ...event, phase: 'failure', status }); }
      catch { return error(503, 'operator request failed'); }
    }
    return error(status, 'operator request failed');
  }
}

// These routes only read vault and identity state. Audit writes have their own
// admissions, so a failed read cannot leave a late untracked mutation.
function isVaultRead(request: Request, env: Env): boolean {
  try {
    const url = new URL(request.url);
    const path = canonicalPath(url.pathname);
    const mount = env.KV_MOUNT || 'secret';
    if (request.method === 'GET' && path.startsWith(`v1/${mount}/data/`)) return true;
    const metadata = `v1/${mount}/metadata`;
    return (path === metadata || path.startsWith(`${metadata}/`)) &&
      (request.method === 'LIST' || (request.method === 'GET' && url.searchParams.get('list') === 'true'));
  } catch { return false; }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (new URL(request.url).pathname.startsWith('/v1/operations/')) return operatorRequest(request, env);
    const id = crypto.randomUUID();
    const readOnly = isVaultRead(request, env);
    let admission: { id: string; epoch: number };
    try { admission = await env.OPERATIONS.begin({ id, kind: readOnly ? 'gateway-read' : 'gateway' }); }
    catch { return error(503, 'service unavailable'); }
    let result: Response;
    try { result = await handle(request, env, id); }
    catch {
      if (readOnly) { try { await env.OPERATIONS.finish({ id }); } catch { /* remain fenced */ } }
      return error(503, 'service unavailable');
    }
    // A failed RPC can leave downstream work in flight. Keep its admission
    // outstanding for reconciliation unless this is a read with independently
    // fenced audit writes. The returned error carries no secret data.
    if (result.status >= 500) {
      if (readOnly) { try { await env.OPERATIONS.finish({ id }); } catch { /* remain fenced */ } }
      return error(503, 'service unavailable');
    }
    try {
      await env.OPERATIONS.assertEpoch(admission);
      await env.OPERATIONS.finish({ id });
      return result;
    } catch {
      // If the epoch changed, the completed handler can safely drain. An RPC
      // failure still leaves the admission in place unless finish succeeds.
      try { await env.OPERATIONS.finish({ id }); } catch { /* remain fenced */ }
      return error(503, 'service unavailable');
    }
  },
};
