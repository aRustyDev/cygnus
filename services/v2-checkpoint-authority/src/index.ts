import { DurableObject } from 'cloudflare:workers';
import { RetainedCheckpoint, type CheckpointStore } from '../../v2-generation-authority/src/checkpoint';

interface Env {
  ENABLED: string;
  AUTHORITY_ID: string;
  SOURCE_ROOT: string;
  OBJECT_ID: string;
  SIGNING_KEY: string;
  VERIFY_KEY: string;
  ARCHIVE: R2Bucket;
}

type Head = { sequence: number; digest: string };
function fail(): never { throw new Error('conflict: checkpoint authority unavailable'); }
function decode(value: string): Uint8Array<ArrayBuffer> {
  try {
    if (!value || value.length > 2048) fail();
    const raw = atob(value);
    if (btoa(raw) !== value) fail();
    return Uint8Array.from(raw, character => character.charCodeAt(0));
  } catch { return fail(); }
}

/** Deploy under a separately administered Worker and DO namespace. */
export class CheckpointAuthority extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS checkpoint_state (id INTEGER PRIMARY KEY CHECK(id = 1), value TEXT NOT NULL)');
  }

  private async checkpoint(): Promise<RetainedCheckpoint> {
    if (this.env.ENABLED !== 'true' || this.ctx.id.toString() !== this.env.OBJECT_ID) fail();
    const sql = this.ctx.storage.sql;
    const store: CheckpointStore = {
      read: () => sql.exec<{ value: string }>('SELECT value FROM checkpoint_state WHERE id = 1').toArray()[0]?.value ?? null,
      compareAndSet: (previous, next) => {
        let changed = false;
        this.ctx.storage.transactionSync(() => {
          const current = sql.exec<{ value: string }>('SELECT value FROM checkpoint_state WHERE id = 1').toArray()[0]?.value ?? null;
          if (current !== previous) return;
          sql.exec('INSERT OR REPLACE INTO checkpoint_state (id, value) VALUES (1, ?)', next);
          changed = true;
        });
        return changed;
      },
    };
    const signingKey = await crypto.subtle.importKey('pkcs8', decode(this.env.SIGNING_KEY), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const verificationKey = await crypto.subtle.importKey('spki', decode(this.env.VERIFY_KEY), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return new RetainedCheckpoint(store, this.env.ARCHIVE, this.env.AUTHORITY_ID, this.env.SOURCE_ROOT, signingKey, verificationKey);
  }

  async commit(expected: Head | null, journalHead: string) {
    return (await this.checkpoint()).commit(expected, journalHead);
  }

  async observe() {
    return (await this.checkpoint()).observe();
  }

  async assertCurrent(expected: Head, journalHead: string) {
    return (await this.checkpoint()).assertCurrent(expected, journalHead);
  }
}

export default { fetch() { return new Response(null, { status: 404 }); } };
