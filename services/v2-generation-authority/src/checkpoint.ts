/** A non-authorizing checkpoint for a separately administered authority.
 * The store must provide durable, atomic compare-and-set across process restarts.
 */
export interface CheckpointStore {
  read(): string | null;
  compareAndSet(previous: string | null, next: string): boolean;
}

export interface CheckpointArchive {
  get(key: string): Promise<{ text(): Promise<string> } | null>;
  put(key: string, value: string, options: { onlyIf: Headers }): Promise<unknown>;
}

type Head = { sequence: number; digest: string };
type RecordBody = { authority: string; root: string; sequence: number; previous: string | null; journalHead: string };
type Record = { body: RecordBody; signature: string };
type State = { committed: Head | null; pending: Record | null };

const encoder = new TextEncoder();
const digestPattern = /^sha256:[0-9a-f]{64}$/;
const identifierPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const signaturePattern = /^ecdsa-p256-sha256:[0-9a-f]{128}$/;
function fail(): never { throw new Error('conflict: checkpoint unavailable'); }
function hex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
}
async function digest(value: string): Promise<string> {
  return 'sha256:' + hex(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
}
function fields(body: RecordBody): unknown[] {
  return ['cygnus.checkpoint.record.v1', body.authority, body.root, body.sequence, body.previous, body.journalHead];
}

export class RetainedCheckpoint {
  constructor(
    private readonly store: CheckpointStore,
    private readonly archive: CheckpointArchive,
    private readonly authority: string,
    private readonly root: string,
    private readonly signingKey: CryptoKey,
    private readonly verificationKey: CryptoKey,
  ) {
    if (!identifierPattern.test(authority) || !digestPattern.test(root)) fail();
  }

  private path(sequence: number): string {
    return `v2-checkpoint/${this.root}/${this.authority}/${String(sequence).padStart(16, '0')}.json`;
  }

  private state(): { raw: string | null; value: State } {
    const raw = this.store.read();
    if (raw === null) return { raw, value: { committed: null, pending: null } };
    try {
      const value = JSON.parse(raw) as State;
      if (!value || Object.keys(value).sort().join(',') !== 'committed,pending') fail();
      if (value.committed && (!Number.isSafeInteger(value.committed.sequence) || value.committed.sequence < 1 || !digestPattern.test(value.committed.digest))) fail();
      if (value.pending && (!value.pending.body || !signaturePattern.test(value.pending.signature))) fail();
      return { raw, value };
    } catch { return fail(); }
  }

  private async verify(record: Record): Promise<void> {
    const body = record.body;
    if (!body || Object.keys(body).sort().join(',') !== 'authority,journalHead,previous,root,sequence' || body.authority !== this.authority || body.root !== this.root || !Number.isSafeInteger(body.sequence) || body.sequence < 1 || !digestPattern.test(body.journalHead) || (body.previous !== null && !digestPattern.test(body.previous)) || !signaturePattern.test(record.signature)) fail();
    const signature = Uint8Array.from(record.signature.slice(18).match(/../g)!, part => parseInt(part, 16));
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, this.verificationKey, signature, encoder.encode(JSON.stringify(fields(body))))) fail();
  }

  /** Records an observation only. It cannot grant activation or dispatch. */
  async commit(expected: Head | null, journalHead: string): Promise<{ head: Head; activationAuthorized: false }> {
    expected = structuredClone(expected);
    if (!digestPattern.test(journalHead) || (expected !== null && (!expected || Object.keys(expected).sort().join(',') !== 'digest,sequence' || !Number.isSafeInteger(expected.sequence) || expected.sequence < 1 || !digestPattern.test(expected.digest)))) fail();
    const observation = await this.observe();
    if (JSON.stringify(observation.head) !== JSON.stringify(expected)) fail();
    const captured = this.state();
    if (JSON.stringify(captured.value.committed) !== JSON.stringify(expected)) fail();
    const body: RecordBody = { authority: this.authority, root: this.root, sequence: (expected?.sequence ?? 0) + 1, previous: expected?.digest ?? null, journalHead };
    let record = captured.value.pending;
    if (record) {
      if (JSON.stringify(record.body) !== JSON.stringify(body)) fail();
    } else {
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.signingKey, encoder.encode(JSON.stringify(fields(body))));
      record = { body, signature: 'ecdsa-p256-sha256:' + hex(signature) };
      const next = JSON.stringify({ committed: expected, pending: record });
      if (!this.store.compareAndSet(captured.raw, next)) {
        const current = this.state().value;
        if (JSON.stringify(current.committed) !== JSON.stringify(expected) || !current.pending || JSON.stringify(current.pending.body) !== JSON.stringify(body)) fail();
        record = current.pending;
      }
    }
    await this.verify(record);
    const serialized = JSON.stringify(record);
    const key = this.path(body.sequence);
    try { await this.archive.put(key, serialized, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* The write may have committed. */ }
    const item = await this.archive.get(key);
    if (!item || await item.text() !== serialized) fail();
    const head = { sequence: body.sequence, digest: await digest(serialized) };
    const before = this.state();
    if (JSON.stringify(before.value.committed) === JSON.stringify(head) && before.value.pending === null) return { head, activationAuthorized: false };
    if (JSON.stringify(before.value.committed) !== JSON.stringify(expected) || JSON.stringify(before.value.pending) !== serialized || !this.store.compareAndSet(before.raw, JSON.stringify({ committed: head, pending: null }))) fail();
    return { head, activationAuthorized: false };
  }

  async observe(): Promise<{ head: Head | null; journalHead: string | null; pending: boolean; activationAuthorized: false }> {
    const captured = this.state();
    let journalHead: string | null = null;
    if (captured.value.committed) {
      const head = captured.value.committed;
      const item = await this.archive.get(this.path(head.sequence));
      if (!item) fail();
      const serialized = await item.text();
      if (await digest(serialized) !== head.digest) fail();
      let record: Record;
      try { record = JSON.parse(serialized) as Record; } catch { return fail(); }
      await this.verify(record);
      if (record.body.sequence !== head.sequence) fail();
      journalHead = record.body.journalHead;
    }
    if (captured.value.pending) {
      await this.verify(captured.value.pending);
      const body = captured.value.pending.body;
      if (body.sequence !== (captured.value.committed?.sequence ?? 0) + 1 || body.previous !== (captured.value.committed?.digest ?? null)) fail();
    }
    if (captured.raw !== this.store.read()) fail();
    return { head: captured.value.committed, journalHead, pending: captured.value.pending !== null, activationAuthorized: false };
  }

  /** Reports a point-in-time observation; it never authorizes a later effect. */
  async assertCurrent(expected: Head, journalHead: string): Promise<{ current: true; activationAuthorized: false }> {
    const pinned = structuredClone(expected);
    if (!pinned || Object.keys(pinned).sort().join(',') !== 'digest,sequence' || !Number.isSafeInteger(pinned.sequence) || pinned.sequence < 1 || !digestPattern.test(pinned.digest) || !digestPattern.test(journalHead)) fail();
    const observed = await this.observe();
    if (observed.pending || !observed.head || observed.head.sequence !== pinned.sequence || observed.head.digest !== pinned.digest || observed.journalHead !== journalHead) fail();
    return { current: true, activationAuthorized: false };
  }
}
