import { importPKCS8, SignJWT } from 'jose';
import { consumeCandidate } from './replacement.ts';

interface Env {
  GATEWAY: Fetcher;
  HEARTBEAT: { record(input: { releaseId: string; path: string; version: number }): Promise<void> };
  CONSUMER_RELEASE_ID: string;
  CANDIDATE_PATH?: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  JWT_SUBJECT: string;
  JWT_ROLE: string;
  JWT_KEY_ID: string;
  JWT_PRIVATE_KEY: string;
  PUBLIC_JWK: string;
  SECRET_PATH: string;
  KV_MOUNT: string;
  PROBE_URL: string;
}

type PublicKey = { kty: 'EC'; crv: 'P-256'; x: string; y: string; kid: string; alg: 'ES256'; use: 'sig' };
class ConsumerSecretMissing extends Error {}

function publicKey(env: Env): PublicKey {
  const key = JSON.parse(env.PUBLIC_JWK) as Record<string, unknown>;
  if (!key || key.kty !== 'EC' || key.crv !== 'P-256' || typeof key.x !== 'string' ||
      typeof key.y !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key.x) || !/^[A-Za-z0-9_-]{43}$/.test(key.y) ||
      !env.JWT_KEY_ID || key.d !== undefined) throw new Error('invalid public key');
  return { kty: 'EC', crv: 'P-256', x: key.x, y: key.y, kid: env.JWT_KEY_ID, alg: 'ES256', use: 'sig' };
}

function validate(env: Env): void {
  if (![env.JWT_ISSUER, env.JWT_AUDIENCE, env.JWT_SUBJECT, env.JWT_ROLE, env.JWT_KEY_ID, env.JWT_PRIVATE_KEY].every(value => typeof value === 'string' && value.length > 0) ||
      !/^[A-Za-z0-9_-]+$/.test(env.KV_MOUNT) ||
      !/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(env.SECRET_PATH)) throw new Error('invalid consumer configuration');
  const probe = new URL(env.PROBE_URL);
  if (probe.protocol !== 'https:' || probe.username || probe.password || probe.hash || probe.search) throw new Error('invalid probe');
  publicKey(env);
}

// Bound JSON bodies from the gateway; provider and gateway errors are never logged.
async function json(response: Response): Promise<unknown> {
  if (!response.ok || !response.body) throw new Error('gateway request failed');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 65536) throw new Error('gateway response too large');
      chunks.push(value);
    }
  } finally { await reader.cancel().catch(() => {}); }
  const data = new Uint8Array(size); let offset = 0;
  for (const chunk of chunks) { data.set(chunk, offset); offset += chunk.byteLength; }
  return JSON.parse(new TextDecoder().decode(data));
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('invalid gateway response');
  return value as Record<string, unknown>;
}

function request(env: Env, path: string, options: RequestInit = {}): Promise<Response> {
  return env.GATEWAY.fetch(new Request(`https://cygnus.internal/v1/${path}`, {
    ...options, redirect: 'manual', signal: AbortSignal.timeout(15000),
  }));
}

// Each scheduled invocation signs a short-lived JWT; no token or credential is persisted.
export async function consume(env: Env, probeFetch: typeof fetch = fetch): Promise<number> {
  validate(env);
  const key = await importPKCS8(env.JWT_PRIVATE_KEY, 'ES256');
  const jwt = await new SignJWT({}).setProtectedHeader({ alg: 'ES256', kid: env.JWT_KEY_ID })
    .setIssuer(env.JWT_ISSUER).setAudience(env.JWT_AUDIENCE).setSubject(env.JWT_SUBJECT)
    .setIssuedAt().setExpirationTime('2m').sign(key);
  const login = object(await json(await request(env, 'auth/jwt/login', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ role: env.JWT_ROLE, jwt }),
  })));
  const token = object(login.auth).client_token;
  if (typeof token !== 'string' || !token) throw new Error('invalid token');
  try {
    const readResponse = await request(env, `${env.KV_MOUNT}/data/${env.SECRET_PATH}`, { headers: { 'x-vault-token': token } });
    // Missing is also possible after publication; never classify it as a successful refresh.
    if (readResponse.status === 404) { await readResponse.body?.cancel(); throw new ConsumerSecretMissing(); }
    const read = object(await json(readResponse));
    const outer = object(read.data), data = object(outer.data), metadata = object(outer.metadata);
    const version = metadata.version;
    if (!Number.isSafeInteger(version) || Number(version) < 1 || typeof data.client_id !== 'string' || !data.client_id ||
        typeof data.client_secret !== 'string' || !data.client_secret) throw new Error('invalid credential');
    // An open endpoint or one that ignores the secret cannot prove adoption.
    const denied = [301, 302, 303, 307, 308, 401, 403];
    const anonymous = await probeFetch(env.PROBE_URL, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(15000) });
    await anonymous.body?.cancel();
    if (!denied.includes(anonymous.status)) throw new Error('probe does not enforce authentication');
    const invalid = await probeFetch(env.PROBE_URL, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(15000),
      headers: { 'CF-Access-Client-Id': data.client_id, 'CF-Access-Client-Secret': crypto.randomUUID() } });
    await invalid.body?.cancel();
    if (!denied.includes(invalid.status)) throw new Error('probe accepts invalid credentials');
    const probe = await probeFetch(env.PROBE_URL, { method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(15000),
      headers: { 'CF-Access-Client-Id': data.client_id, 'CF-Access-Client-Secret': data.client_secret } });
    await probe.body?.cancel();
    if (!probe.ok) throw new Error('credential probe failed');
    const acknowledged = object(await json(await request(env, 'rotation/ack', { method: 'POST', headers: { 'content-type': 'application/json', 'x-vault-token': token },
      body: JSON.stringify({ path: env.SECRET_PATH, version }) })));
    const result = object(acknowledged.data);
    if (result.acknowledged !== true || result.version !== version) throw new Error('acknowledgement not confirmed');
    return Number(version);
  } finally {
    try {
      const response = await request(env, 'auth/token/revoke-self', { method: 'POST', headers: { 'x-vault-token': token } });
      await response.body?.cancel();
      if (!response.ok) console.error(JSON.stringify({ event: 'consumer_revoke_failed' }));
    } catch {
      // Do not obscure the refresh outcome; the short-lived token will expire.
      console.error(JSON.stringify({ event: 'consumer_revoke_failed' }));
    }
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method !== 'GET' || new URL(request.url).pathname !== '/jwks.json') return new Response('Not found', { status: 404 });
    try { return Response.json({ keys: [publicKey(env)] }, { headers: { 'cache-control': 'public, max-age=60' } }); }
    catch { return new Response('Unavailable', { status: 503 }); }
  },
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    try {
      const version = await consume(env);
      console.log(JSON.stringify({ event: 'consumer_acknowledged', version }));
      try { await env.HEARTBEAT.record({ releaseId: env.CONSUMER_RELEASE_ID, path: env.SECRET_PATH, version }); }
      catch { console.error(JSON.stringify({ event: 'consumer_heartbeat_report_failed' })); }
    }
    catch (error) { console.error(JSON.stringify({ event: error instanceof ConsumerSecretMissing ? 'consumer_secret_missing' : 'consumer_refresh_failed' })); }
    try {
      const version = await consumeCandidate(env, consume);
      if (version !== null) console.log(JSON.stringify({ event: 'consumer_candidate_acknowledged', version }));
    } catch { console.error(JSON.stringify({ event: 'consumer_candidate_failed' })); }
  },
};
