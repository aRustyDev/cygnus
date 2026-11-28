import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';
import { createRemoteJWKSet, jwtVerify } from 'jose';

interface Role {
  issuer: string;
  audience: string;
  jwksUri: string;
  boundClaims: Record<string, string | string[]>;
  ttlSeconds: number;
}

export interface Identity {
  role: string;
  subject: string;
  expiresAt: number;
}

interface Env {
  JWT_ROLES: string;
  TOKENS: DurableObjectNamespace<TokenRecord>;
  AUDIT: { record(input: Record<string, unknown>): Promise<void> };
}

function getRole(config: string, name: string): Role | null {
  const roles: unknown = JSON.parse(config);
  if (!roles || typeof roles !== 'object' || Array.isArray(roles)) return null;
  if (!Object.hasOwn(roles, name)) return null;
  const role = (roles as Record<string, Role>)[name];
  if (!role || typeof role.issuer !== 'string' || !role.issuer ||
      typeof role.audience !== 'string' || !role.audience ||
      typeof role.jwksUri !== 'string' || !role.boundClaims ||
      typeof role.boundClaims !== 'object' || Array.isArray(role.boundClaims) ||
      !Number.isInteger(role.ttlSeconds) || role.ttlSeconds < 1 || role.ttlSeconds > 3600) return null;
  const url = new URL(role.jwksUri);
  if (url.protocol !== 'https:') return null;
  return role;
}

function matchesClaims(payload: Record<string, unknown>, expected: Role['boundClaims']): boolean {
  return Object.entries(expected).every(([key, value]) => {
    const accepted = Array.isArray(value) ? value : [value];
    const claim = payload[key];
    return accepted.length > 0 && accepted.every((item) => typeof item === 'string') &&
      (typeof claim === 'string' ? accepted.includes(claim) :
        Array.isArray(claim) && claim.some((item) => typeof item === 'string' && accepted.includes(item)));
  });
}

async function digest(token: string): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export class TokenRecord extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS token (
      id INTEGER PRIMARY KEY CHECK (id = 1), role TEXT NOT NULL,
      subject TEXT NOT NULL, expires_at INTEGER NOT NULL
    )`);
    this.ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)`);
  }

  async issue(identity: Identity, requestId: string): Promise<void> {
    // Schedule first so a crash after the transaction cannot strand the outbox.
    await this.ctx.storage.setAlarm(Date.now() + 1000);
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec('INSERT INTO token (id, role, subject, expires_at) VALUES (1, ?, ?, ?)',
        identity.role, identity.subject, identity.expiresAt);
      this.ctx.storage.sql.exec('INSERT INTO audit_outbox VALUES (?, ?)', requestId + ':issue', JSON.stringify({
        requestId, role: identity.role, subject: identity.subject, path: 'auth/jwt/login', phase: 'token-issued',
      }));
    });
  }

  async alarm(): Promise<void> {
    const events = this.ctx.storage.sql.exec<{ id: string; event: string }>('SELECT id, event FROM audit_outbox ORDER BY rowid').toArray();
    for (const event of events) {
      try {
        await this.env.AUDIT.record(JSON.parse(event.event) as Record<string, unknown>);
        this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', event.id);
      } catch {
        await this.ctx.storage.setAlarm(Date.now() + 60_000);
        return;
      }
    }
  }

  async lookup(): Promise<Identity | null> {
    const row = this.ctx.storage.sql.exec<{ role: string; subject: string; expires_at: number }>(
      'SELECT role, subject, expires_at FROM token WHERE id = 1 AND expires_at > ?', Date.now()).toArray()[0];
    return row ? { role: row.role, subject: row.subject, expiresAt: row.expires_at } : null;
  }

  async revoke(requestId: string): Promise<boolean> {
    await this.ctx.storage.setAlarm(Date.now() + 1000);
    return this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql.exec<{ role: string; subject: string }>(
        'DELETE FROM token WHERE id = 1 AND expires_at > ? RETURNING role, subject', Date.now()).toArray()[0];
      if (!row) return false;
      this.ctx.storage.sql.exec('INSERT INTO audit_outbox VALUES (?, ?)', requestId + ':revoke', JSON.stringify({
        requestId, role: row.role, subject: row.subject, path: 'auth/token/revoke-self', phase: 'token-revoked',
      }));
      return true;
    });
  }
}

export default class IdentityWorker extends WorkerEntrypoint<Env> {
  async login(roleName: string, jwt: string, requestId = crypto.randomUUID()) {
    const role = getRole(this.env.JWT_ROLES, roleName);
    if (!role || typeof jwt !== 'string' || jwt.length > 16384) throw new Error('invalid credentials');
    let payload: Awaited<ReturnType<typeof jwtVerify>>['payload'];
    try {
      const keySet = createRemoteJWKSet(new URL(role.jwksUri));
      ({ payload } = await jwtVerify(jwt, keySet, {
        issuer: role.issuer,
        audience: role.audience,
        requiredClaims: ['iss', 'sub', 'aud', 'exp'],
        algorithms: ['RS256', 'ES256', 'EdDSA'],
      }));
    } catch (cause) {
      // Only credential-related JOSE codes are authentication failures. Network
      // failures, timeouts, invalid JWKS documents, and upstream HTTP errors
      // must remain service failures so clients can retry them.
      const code = cause && typeof cause === 'object' && 'code' in cause ? cause.code : undefined;
      if (typeof code === 'string' && (code.startsWith('ERR_JWT_') || code.startsWith('ERR_JWS_') ||
          code === 'ERR_JOSE_ALG_NOT_ALLOWED' || code === 'ERR_JOSE_NOT_SUPPORTED' || code === 'ERR_JWKS_NO_MATCHING_KEY')) {
        throw new Error('invalid credentials');
      }
      throw new Error('identity provider unavailable');
    }
    if (typeof payload.sub !== 'string' || !payload.sub || typeof payload.exp !== 'number' ||
        !matchesClaims(payload, role.boundClaims)) throw new Error('invalid credentials');
    const ttl = Math.min(role.ttlSeconds, Math.floor(payload.exp - Date.now() / 1000));
    if (ttl <= 0) throw new Error('invalid credentials');
    const subject = payload.sub;
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const token = `hvs.${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
    const identity = { role: roleName, subject, expiresAt: Date.now() + ttl * 1000 };
    await this.env.TOKENS.getByName(await digest(token)).issue(identity, requestId);
    return { client_token: token, lease_duration: ttl, renewable: false, policies: [roleName],
      metadata: { role: roleName, subject } };
  }

  async lookup(token: string): Promise<Identity | null> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return null;
    return this.env.TOKENS.getByName(await digest(token)).lookup();
  }

  async revoke(token: string, requestId = crypto.randomUUID()): Promise<boolean> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return false;
    return this.env.TOKENS.getByName(await digest(token)).revoke(requestId);
  }
}
