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
  }

  async issue(identity: Identity): Promise<void> {
    this.ctx.storage.sql.exec('INSERT INTO token (id, role, subject, expires_at) VALUES (1, ?, ?, ?)',
      identity.role, identity.subject, identity.expiresAt);
  }

  async lookup(): Promise<Identity | null> {
    const row = this.ctx.storage.sql.exec<{ role: string; subject: string; expires_at: number }>(
      'SELECT role, subject, expires_at FROM token WHERE id = 1 AND expires_at > ?', Date.now()).toArray()[0];
    return row ? { role: row.role, subject: row.subject, expiresAt: row.expires_at } : null;
  }

  async revoke(): Promise<boolean> {
    const row = this.ctx.storage.sql.exec<{ id: number }>(
      'DELETE FROM token WHERE id = 1 AND expires_at > ? RETURNING id', Date.now()).toArray()[0];
    return Boolean(row);
  }
}

export default class IdentityWorker extends WorkerEntrypoint<Env> {
  async login(roleName: string, jwt: string) {
    const role = getRole(this.env.JWT_ROLES, roleName);
    if (!role || typeof jwt !== 'string' || jwt.length > 16384) throw new Error('invalid credentials');
    try {
      const keySet = createRemoteJWKSet(new URL(role.jwksUri));
      const { payload } = await jwtVerify(jwt, keySet, {
        issuer: role.issuer,
        audience: role.audience,
        requiredClaims: ['iss', 'sub', 'aud', 'exp'],
        algorithms: ['RS256', 'ES256', 'EdDSA'],
      });
      if (typeof payload.sub !== 'string' || !payload.sub || typeof payload.exp !== 'number' ||
          !matchesClaims(payload, role.boundClaims)) throw new Error('invalid claims');
      const ttl = Math.min(role.ttlSeconds, Math.floor(payload.exp - Date.now() / 1000));
      if (ttl <= 0) throw new Error('expired token');
      const bytes = crypto.getRandomValues(new Uint8Array(32));
      const token = `hvs.${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
      const identity = { role: roleName, subject: payload.sub, expiresAt: Date.now() + ttl * 1000 };
      await this.env.TOKENS.getByName(await digest(token)).issue(identity);
      return { client_token: token, lease_duration: ttl, renewable: false, policies: [roleName],
        metadata: { role: roleName, subject: payload.sub } };
    } catch {
      throw new Error('invalid credentials');
    }
  }

  async lookup(token: string): Promise<Identity | null> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return null;
    return this.env.TOKENS.getByName(await digest(token)).lookup();
  }

  async revoke(token: string): Promise<boolean> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return false;
    return this.env.TOKENS.getByName(await digest(token)).revoke();
  }
}
