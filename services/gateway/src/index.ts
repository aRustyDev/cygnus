interface Identity {
  login(role: string, jwt: string): Promise<Record<string, unknown>>;
  lookup(token: string): Promise<{ role: string; subject: string; expiresAt: number } | null>;
  revoke(token: string): Promise<boolean>;
}
interface Policy { authorize(role: string, path: string, capability: string): Promise<boolean>; authorizeMount(role: string, mount: string): Promise<boolean> }
interface KV {
  read(input: { path: string; version?: number }): Promise<unknown>;
  write(input: { path: string; data: Record<string, unknown>; cas?: number; requestId: string }): Promise<unknown>;
  list(input: { path: string }): Promise<unknown>;
  delete(input: { path: string; requestId: string }): Promise<unknown>;
}
interface Rotation {
  configure(input: Record<string, unknown>): Promise<unknown>;
  disable(input: { path: string }): Promise<void>;
  getSchedule(input: { path: string }): Promise<unknown>;
  start(input: Record<string, unknown>): Promise<unknown>;
  status(input: { jobId: string }): Promise<unknown>;
  recover(input: { jobId: string }): Promise<unknown>;
}
interface Audit { record(input: Record<string, unknown>): Promise<void> }
interface Env { IDENTITY: Identity; POLICY: Policy; KV: KV; ROTATION: Rotation; AUDIT: Audit; KV_MOUNT?: string }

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
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const requestId = crypto.randomUUID();
    let path: string;
    try { path = canonicalPath(new URL(request.url).pathname); } catch { return error(400, 'invalid path'); }
    const mount = env.KV_MOUNT || 'secret';
    if (!path.startsWith('v1/')) return error(404, 'unsupported path');
    const route = path.slice(3);
    try {
      if (route === 'auth/jwt/login' && (request.method === 'POST' || request.method === 'PUT')) {
        const body = await json(request);
        if (typeof body.role !== 'string' || typeof body.jwt !== 'string') return error(400, 'role and jwt are required');
        const auth = await env.IDENTITY.login(body.role, body.jwt);
        return response(200, { ...envelope(requestId, null), auth });
      }
      const token = request.headers.get('x-vault-token') || '';
      const identity = token ? await env.IDENTITY.lookup(token) : null;
      if (!identity) return error(403, 'permission denied');
      if (route === 'auth/token/lookup-self' && request.method === 'GET') return response(200, envelope(requestId, { policies: [identity.role], meta: { role: identity.role, subject: identity.subject }, expire_time: new Date(identity.expiresAt).toISOString() }));
      if (route === 'auth/token/revoke-self' && (request.method === 'POST' || request.method === 'PUT')) { await env.IDENTITY.revoke(token); return response(204); }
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
      } else if (route.startsWith('rotation/')) { action = 'rotation'; capability = 'rotate'; }
      else if (route.startsWith('sys/internal/ui/mounts/')) {
        const target = route.slice('sys/internal/ui/mounts/'.length);
        if (!target.startsWith(`${mount}/`) && target !== mount) return error(404, 'mount not found');
        if (target === mount) {
          if (!await env.POLICY.authorizeMount(identity.role, mount)) return error(403, 'permission denied');
        } else {
          const suffix = target.slice(mount.length).replace(/^\//, '');
          const mountPath = `${mount}/data/${suffix}`;
          if (!await env.POLICY.authorize(identity.role, mountPath, 'read') && !await env.POLICY.authorize(identity.role, mountPath, 'write') && !await env.POLICY.authorize(identity.role, `${mount}/metadata/${suffix}`, 'list')) return error(403, 'permission denied');
        }
        return response(200, envelope(requestId, { path: `${mount}/`, type: 'kv', options: { version: '2' }, accessor: 'kv', uuid: 'kv' }));
      }
      if (!action || (action !== 'list' && action !== 'rotation' && !key)) return error(404, 'unsupported path');
      if (!await env.POLICY.authorize(identity.role, route, capability)) return error(403, 'permission denied');
      await env.AUDIT.record({ requestId, role: identity.role, subject: identity.subject, path: route, capability, phase: 'request' });
      let result: unknown;
      if (action === 'read') {
        const raw = new URL(request.url).searchParams.get('version');
        const version = raw === null ? undefined : Number(raw);
        if (version !== undefined && (!Number.isInteger(version) || version < 1)) return error(400, 'invalid version');
        result = await env.KV.read({ path: key, version });
      } else if (action === 'write') {
        const body = await json(request);
        if (!body.data || typeof body.data !== 'object' || Array.isArray(body.data)) return error(400, 'data must be an object');
        const options = body.options as { cas?: unknown } | undefined;
        if (options?.cas !== undefined && (!Number.isInteger(options.cas) || Number(options.cas) < 0)) return error(400, 'invalid cas');
        result = await env.KV.write({ path: key, data: body.data as Record<string, unknown>, cas: options?.cas as number | undefined, requestId });
      } else if (action === 'list') result = await env.KV.list({ path: key });
      else if (action === 'delete') { await env.KV.delete({ path: key, requestId }); result = null; }
      else {
        const parts = route.split('/');
        if (parts[1] === 'jobs' && parts[2] && request.method === 'GET') result = await env.ROTATION.status({ jobId: parts[2] });
        else if (parts[1] === 'schedule' && request.method === 'GET') {
          const path = new URL(request.url).searchParams.get('path');
          if (!path) return error(400, 'path is required');
          result = await env.ROTATION.getSchedule({ path });
        }
        else if (parts[1] === 'configure' && request.method === 'POST') result = await env.ROTATION.configure(await json(request));
        else if (parts[1] === 'disable' && request.method === 'POST') {
          const body = await json(request);
          if (typeof body.path !== 'string' || !body.path) return error(400, 'path is required');
          await env.ROTATION.disable({ path: body.path });
          result = null;
        }
        else if (parts[1] === 'start' && request.method === 'POST') result = await env.ROTATION.start(await json(request));
        else if (parts[1] === 'recover' && request.method === 'POST') {
          const body = await json(request);
          if (typeof body.jobId !== 'string') return error(400, 'jobId is required');
          result = await env.ROTATION.recover({ jobId: body.jobId });
        }
        else return error(404, 'unsupported path');
      }
      await env.AUDIT.record({ requestId, role: identity.role, path: route, capability, phase: 'success' });
      return action === 'delete' ? response(204) : response(200, envelope(requestId, result));
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : '';
      const status = /invalid credentials|forbidden/i.test(message) ? 403 : /not[_ ]found/i.test(message) ? 404 : /cas|conflict|pending/i.test(message) ? 400 : /invalid|malformed/i.test(message) ? 400 : 503;
      await env.AUDIT.record({ requestId, path: route, phase: 'failure', status }).catch(() => {});
      return error(status, status === 503 ? 'service unavailable' : message);
    }
  },
};
