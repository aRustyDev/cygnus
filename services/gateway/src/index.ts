interface Identity {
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
  configure(input: Record<string, unknown>, requestId: string): Promise<unknown>;
  disable(input: { path: string; accountId?: string; serviceTokenId?: string; requestId: string }): Promise<void>;
  getSchedule(input: { path: string }): Promise<{ config: { path: string; accountId: string; serviceTokenId: string } } | null>;
  start(input: Record<string, unknown>): Promise<unknown>;
  status(input: { jobId: string }): Promise<{ path: string; accountId: string; serviceTokenId: string } | null>;
  recover(input: { jobId: string; requestId: string }): Promise<unknown>;
}
interface Audit { record(input: Record<string, unknown>): Promise<void> }
interface Operations {
  begin(input: { id: string; kind: string }): Promise<{ id: string; epoch: number }>;
  finish(input: { id: string }): Promise<void>;
  assertEpoch(input: { id: string; epoch: number }): Promise<void>;
}
interface OperationsAdmin { status(): Promise<unknown>; pause(): Promise<unknown> }
interface Env { IDENTITY: Identity; POLICY: Policy; KV: KV; ROTATION: Rotation; AUDIT: Audit; AUDIT_OPERATOR: Audit; OPERATIONS: Operations; OPERATIONS_ADMIN: OperationsAdmin; KV_MOUNT?: string }

function response(status: number, body?: unknown): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });
}
function envelope(requestId: string, data: unknown) {
  return { request_id: requestId, lease_id: '', renewable: false, lease_duration: 0, data, wrap_info: null, warnings: null, auth: null };
}
function error(status: number, message: string): Response { return response(status, { errors: [message] }); }
function canonicalPath(encoded: string): string {
  const parts = encoded.split('/').map((part) => decodeURIComponent(part));
  if (parts.some((part) => part === '.' || part === '..' || part.includes('/') || part.includes('\\') || /[\x00-\x1f]/.test(part))) throw new Error('invalid path');
  return parts.filter(Boolean).join('/');
}
async function json(request: Request): Promise<Record<string, unknown>> {
  const body = await request.json();
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('invalid body');
  return body as Record<string, unknown>;
}
async function handle(request: Request, env: Env): Promise<Response> {
    const requestId = crypto.randomUUID();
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
        } else if (['recover', 'enroll'].includes(parts[1]) && parts.length === 2 && request.method === 'POST') {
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
        if (typeof target.path !== 'string' || canonicalPath(target.path) !== target.path || target.path.includes('%') ||
            !/^[0-9a-f]{32}$/i.test(target.accountId) || !/^[0-9a-f-]{36}$/i.test(target.serviceTokenId) ||
            !await env.POLICY.authorize(identity.role, `${mount}/data/${target.path}`, 'rotate') ||
            !await env.POLICY.authorize(identity.role, `providers/access/${target.accountId.toLowerCase()}/${target.serviceTokenId.toLowerCase()}`, 'rotate')) return await denied();
        if (parts[1] === 'jobs') result = target;
        else if (parts[1] === 'recover') result = await env.ROTATION.recover({ jobId, requestId });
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
  if (!((operation === 'status' && request.method === 'GET') || (operation === 'pause' && request.method === 'POST'))) return error(404, 'unsupported path');
  const role = request.headers.get('x-cygnus-operator-role');
  const auth = request.headers.get('authorization');
  if (!role || !auth?.startsWith('Bearer ')) return error(403, 'permission denied');
  const requestId = crypto.randomUUID();
  try {
    const identity = await env.IDENTITY.verifyOperator(role, auth.slice(7));
    const event = { requestId, role: identity.role, subject: identity.subject, path: `operations/${operation}`, capability: 'operator' };
    await env.AUDIT_OPERATOR.record({ ...event, phase: 'request' });
    const result = operation === 'status' ? await env.OPERATIONS_ADMIN.status() : await env.OPERATIONS_ADMIN.pause();
    await env.AUDIT_OPERATOR.record({ ...event, phase: 'success' });
    return response(200, envelope(requestId, result));
  } catch (cause) {
    return error(cause instanceof Error && /invalid credentials/.test(cause.message) ? 403 : 503, 'operator request failed');
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (new URL(request.url).pathname.startsWith('/v1/operations/')) return operatorRequest(request, env);
    const id = crypto.randomUUID();
    let admission: { id: string; epoch: number };
    try { admission = await env.OPERATIONS.begin({ id, kind: 'gateway' }); }
    catch { return error(503, 'service unavailable'); }
    let result: Response;
    try { result = await handle(request, env); }
    catch { return error(503, 'service unavailable'); }
    // A failed RPC can leave downstream work in flight. Keep its admission
    // outstanding for reconciliation instead of allowing a premature restore.
    if (result.status >= 500) return error(503, 'service unavailable');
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
