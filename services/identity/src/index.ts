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
  epoch?: number;
}

interface Env {
  JWT_ROLES: string;
  OPERATOR_ROLES: string;
  OPERATIONS: { status(): Promise<{ epoch: number; maintenance: boolean }>; begin(input: { id: string; kind: string }): Promise<unknown>; finish(input: { id: string }): Promise<void>; registerToken(input: { id: string; admissionId: string }): Promise<void>; registerExistingToken(input: { id: string; admissionId: string }): Promise<boolean>; hasRegisteredToken(input: { id: string }): Promise<boolean>; endTokenWrite(input: { id: string; admissionId: string }): Promise<void>; removeTokenIfIdle(input: { id: string; generation: number }): Promise<boolean>; nextTokenBatch(): Promise<Array<{ id: string; generation: number }>> };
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
    // A delayed lookup for an object whose storage was reclaimed must remain
    // read-only. Upgrade existing records, but initialize new ones only after
    // an issue has acquired the independent writer fence.
    if (this.hasSchema()) this.ensureSchema();
  }

  private hasSchema(): boolean {
    const tables = this.ctx.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_schema WHERE type = 'table' AND name IN ('token', 'audit_outbox')").toArray();
    const tokenExists = tables.some(table => table.name === 'token');
    const outboxExists = tables.some(table => table.name === 'audit_outbox');
    if (tokenExists !== outboxExists) {
      throw new Error('token storage is inconsistent');
    }
    return tokenExists;
  }

  private ensureSchema(): void {
    if (!this.hasSchema()) {
      // An empty token table alone is not evidence that no audit event was
      // lost. Create both tables atomically and reject all partial schemas.
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec(`CREATE TABLE token (
          id INTEGER PRIMARY KEY CHECK (id = 1), role TEXT NOT NULL,
          subject TEXT NOT NULL, expires_at INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 1
        )`);
        this.ctx.storage.sql.exec('CREATE TABLE audit_outbox (id TEXT PRIMARY KEY, event TEXT NOT NULL)');
      });
      return;
    }
    const columns = this.ctx.storage.sql.exec<{ name: string }>('PRAGMA table_info(token)').toArray();
    if (!columns.some(column => column.name === 'epoch')) this.ctx.storage.sql.exec('ALTER TABLE token ADD COLUMN epoch INTEGER NOT NULL DEFAULT 1');
  }

  async issue(identity: Identity, requestId: string): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'identity-issue' });
    try {
      await this.env.OPERATIONS.registerToken({ id: this.ctx.id.toString(), admissionId: id });
      this.ensureSchema();
      // The independent index is committed before the local outbox.
      // Schedule first so a crash after the transaction cannot strand the outbox.
      await this.ctx.storage.setAlarm(Date.now() + 1000);
      this.ctx.storage.transactionSync(() => {
        this.ctx.storage.sql.exec('INSERT INTO token (id, role, subject, expires_at, epoch) VALUES (1, ?, ?, ?, ?)',
          identity.role, identity.subject, identity.expiresAt, identity.epoch ?? 1);
        this.ctx.storage.sql.exec('INSERT INTO audit_outbox VALUES (?, ?)', requestId + ':issue', JSON.stringify({
          requestId, role: identity.role, subject: identity.subject, path: 'auth/jwt/login', phase: 'token-issued',
        }));
      });
    } finally {
      await this.env.OPERATIONS.endTokenWrite({ id: this.ctx.id.toString(), admissionId: id });
      await this.env.OPERATIONS.finish({ id });
    }
  }

  async alarm(): Promise<void> {
    const id = crypto.randomUUID();
    // Leave storage untouched when maintenance rejects this invocation.
    // Throw so the platform retries the alarm.
    await this.env.OPERATIONS.begin({ id, kind: 'identity-alarm' });
    try {
      if (!this.hasSchema()) return;
      const events = this.ctx.storage.sql.exec<{ id: string; event: string }>('SELECT id, event FROM audit_outbox ORDER BY rowid').toArray();
      for (const event of events) {
        try {
          await this.env.AUDIT.record(JSON.parse(event.event) as Record<string, unknown>);
          this.ctx.storage.sql.exec('DELETE FROM audit_outbox WHERE id = ?', event.id);
        } catch {
          // AuditJournal protects its own mutation with a separate admission.
          await this.ctx.storage.setAlarm(Date.now() + 60_000);
          return;
        }
      }
    } finally {
      await this.env.OPERATIONS.finish({ id });
    }
  }

  async rearmOutbox(generation: number): Promise<void> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'identity-rearm' });
    try {
      if (!this.hasSchema()) {
        await this.env.OPERATIONS.removeTokenIfIdle({ id: this.ctx.id.toString(), generation });
        return;
      }
      const pending = this.ctx.storage.sql.exec('SELECT id FROM audit_outbox LIMIT 1').toArray().length;
      if (pending && await this.ctx.storage.getAlarm() === null) await this.ctx.storage.setAlarm(Date.now() + 1000);
      // Clear expired identity payloads only after the local audit outbox has
      // drained. This is logical data minimization, not whole-object storage
      // reclamation; the independent writer/generation fence still decides
      // whether the registry entry can be removed.
      const idle = this.ctx.storage.transactionSync(() => {
        const sql = this.ctx.storage.sql;
        const now = Date.now();
        if (sql.exec('SELECT id FROM audit_outbox LIMIT 1').toArray().length ||
            sql.exec('SELECT id FROM token WHERE expires_at > ? LIMIT 1', now).toArray().length) return false;
        sql.exec('DELETE FROM token WHERE expires_at <= ?', now);
        return true;
      });
      if (idle) await this.env.OPERATIONS.removeTokenIfIdle({ id: this.ctx.id.toString(), generation });
    } finally { await this.env.OPERATIONS.finish({ id }); }
  }

  async lookup(): Promise<Identity | null> {
    if (!this.hasSchema()) return null;
    const row = this.ctx.storage.sql.exec<{ role: string; subject: string; expires_at: number; epoch: number }>(
      'SELECT role, subject, expires_at, epoch FROM token WHERE id = 1 AND expires_at > ?', Date.now()).toArray()[0];
    return row ? { role: row.role, subject: row.subject, expiresAt: row.expires_at, epoch: row.epoch } : null;
  }

  async bridgeCutoverState(): Promise<{ bookmark: string; pending: number }> {
    const pending = this.hasSchema() ? this.ctx.storage.sql.exec<{ count: number }>('SELECT COUNT(*) AS count FROM audit_outbox').toArray()[0].count : 0;
    return { pending, bookmark: await this.ctx.storage.getCurrentBookmark() };
  }

  async revoke(requestId: string): Promise<boolean> {
    const id = crypto.randomUUID();
    await this.env.OPERATIONS.begin({ id, kind: 'identity-revoke' });
    try {
      if (!await this.env.OPERATIONS.registerExistingToken({ id: this.ctx.id.toString(), admissionId: id }) || !this.hasSchema()) return false;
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
    } finally {
      await this.env.OPERATIONS.endTokenWrite({ id: this.ctx.id.toString(), admissionId: id });
      await this.env.OPERATIONS.finish({ id });
    }
  }
}

export default class IdentityWorker extends WorkerEntrypoint<Env> {
  async bridgeCutoverState(tokens: Array<{ id: string; generation: number }>): Promise<Array<{ id: string; generation: number; pending: number; bookmark: string }>> {
    if (!Array.isArray(tokens) || tokens.length > 8 || tokens.some(token => typeof token.id !== 'string' || !Number.isSafeInteger(token.generation))) throw new Error('invalid token inventory');
    return Promise.all(tokens.map(async token => ({ ...token, ...await this.env.TOKENS.get(this.env.TOKENS.idFromString(token.id)).bridgeCutoverState() })));
  }
  private async verifyWorkload(config: string, roleName: string, jwt: string) {
    const role = getRole(config, roleName);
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
    return { role, payload: payload as typeof payload & { sub: string; exp: number } };
  }

  async verifyOperator(roleName: string, jwt: string): Promise<{ role: string; subject: string }> {
    const { payload } = await this.verifyWorkload(this.env.OPERATOR_ROLES, roleName, jwt);
    return { role: roleName, subject: payload.sub as string };
  }

  async login(roleName: string, jwt: string, requestId = crypto.randomUUID()) {
    const { role, payload } = await this.verifyWorkload(this.env.JWT_ROLES, roleName, jwt);
    const ttl = Math.min(role.ttlSeconds, Math.floor(payload.exp - Date.now() / 1000));
    if (ttl <= 0) throw new Error('invalid credentials');
    const subject = payload.sub;
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const token = `hvs.${Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
    const identity = { role: roleName, subject, expiresAt: Date.now() + ttl * 1000, epoch: (await this.env.OPERATIONS.status()).epoch };
    await this.env.TOKENS.getByName(await digest(token)).issue(identity, requestId);
    return { client_token: token, lease_duration: ttl, renewable: false, policies: [roleName],
      metadata: { role: roleName, subject } };
  }

  async scheduled(): Promise<void> {
    // Keep the replay cursor stable while maintenance forbids rearming.
    if ((await this.env.OPERATIONS.status()).maintenance) return;
    const ids = await this.env.OPERATIONS.nextTokenBatch();
    for (const { id, generation } of ids) {
      try { await this.env.TOKENS.get(this.env.TOKENS.idFromString(id)).rearmOutbox(generation); }
      catch { console.error(JSON.stringify({ event: 'identity_outbox_rearm_failed', objectId: id })); }
    }
  }

  async lookup(token: string): Promise<Identity | null> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return null;
    // A retired or paused source must not authenticate even if a restored or
    // orphaned token happens to carry its current epoch. The second check
    // detects maintenance entered while registry and object reads were in flight.
    const before = await this.env.OPERATIONS.status();
    if (!before || before.maintenance !== false || !Number.isSafeInteger(before.epoch) || before.epoch < 1) return null;
    const id = this.env.TOKENS.idFromName(await digest(token));
    // The registry is established before issue commits. Avoid constructing a
    // persistent TokenRecord for every arbitrary, unauthenticated token.
    if (await this.env.OPERATIONS.hasRegisteredToken({ id: id.toString() }) !== true) return null;
    const identity = await this.env.TOKENS.get(id).lookup();
    const after = await this.env.OPERATIONS.status();
    if (!identity || !after || after.maintenance !== false || after.epoch !== before.epoch || identity.epoch !== before.epoch) return null;
    return identity;
  }

  async revoke(token: string, requestId = crypto.randomUUID()): Promise<boolean> {
    if (!/^hvs\.[0-9a-f]{64}$/.test(token)) return false;
    const id = this.env.TOKENS.idFromName(await digest(token));
    if (await this.env.OPERATIONS.hasRegisteredToken({ id: id.toString() }) !== true) return false;
    return this.env.TOKENS.get(id).revoke(requestId);
  }
}
