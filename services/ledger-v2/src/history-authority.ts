import { migrationBundleDigest, assertGenesisPrefix, type MigrationInput, type BoundMigrationProof } from '../../shared/v2-migration-target';

/** Independently retained authenticated ledger high-water journal. */
export type LedgerAdmission = { id: string; kind: string; epoch: number; capability: string };
interface Storage { sql: SqlStorage; transactionSync<T>(fn: () => T): T }
interface Archive { list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>; head(key: string): Promise<unknown>; get(key: string): Promise<{ size: number; text(): Promise<string> } | null>; put(key: string, body: string, options: { onlyIf: Headers }): Promise<unknown> }
interface Control { assertEpoch(input: LedgerAdmission): Promise<void>; assertReconcile(input: LedgerAdmission): Promise<void> }
type AdmissionVerifier = { id: string; kind: string; epoch: number; verifier: string };
type State = { revision: number; digest: string; stateDigest: string; body: string; pending: { revision: number; stateDigest: string; admission: AdmissionVerifier } | null };
const tag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const hash = /^sha256:[0-9a-f]{64}$/;
const enc = new TextEncoder();
function fail(message: string): never { throw new Error(`v2 ledger authority: ${message}`); }
export class V2LedgerAuthority {
  constructor(private storage: Storage, private archive: Archive, private control: Control, private namespace: string, private key: string, private proofPublicKey: string, private migrationProof?: BoundMigrationProof) {
    if (!hash.test(namespace) || !/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length !== 32 || btoa(atob(key)) !== key) fail('invalid configuration');
    if (typeof proofPublicKey !== 'string' || proofPublicKey.length > 4096) fail('invalid public proof key');
    try { if (!atob(proofPublicKey) || btoa(atob(proofPublicKey)) !== proofPublicKey) fail('invalid public proof key'); } catch { fail('invalid public proof key'); }
    storage.sql.exec('CREATE TABLE IF NOT EXISTS v2_ledger_authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), state TEXT NOT NULL)');
  }
  private prefix() { return `v2-ledger-history/${this.namespace}/`; }
  private path(revision: number) { return `${this.prefix()}${String(revision).padStart(16,'0')}.json`; }
  private state(): State | null {
    const rows = this.storage.sql.exec<{ state: string }>('SELECT state FROM v2_ledger_authority WHERE singleton=1').toArray();
    if (!rows.length) return null;
    let s: State;
    try { s = JSON.parse(rows[0].state) as State; } catch { return fail('invalid state'); }
    if (rows.length !== 1 || !Number.isSafeInteger(s.revision) || s.revision < 0 || !tag.test(s.digest) || !tag.test(s.stateDigest) || typeof s.body !== 'string' || s.body.length > 8192 || (s.pending !== null && (!s.pending || s.pending.revision !== s.revision + 1 || !tag.test(s.pending.stateDigest)))) fail('invalid state');
    return s;
  }
  private same(s: State): void { if (JSON.stringify(this.state()) !== JSON.stringify(s)) fail('state changed'); }
  private async sign(fields: unknown[]): Promise<string> {
    const raw = Uint8Array.from(atob(this.key), c => c.charCodeAt(0));
    const k = await crypto.subtle.importKey('raw', raw, { name:'HMAC', hash:'SHA-256' }, false, ['sign']);
    const sig = await crypto.subtle.sign('HMAC', k, enc.encode(JSON.stringify(fields)));
    return 'hmac-sha256:v2:' + Array.from(new Uint8Array(sig), x => x.toString(16).padStart(2,'0')).join('');
  }
  private async exact(key: string, body: string): Promise<boolean> {
    const object = await this.archive.get(key);
    if (!object || object.size !== enc.encode(body).byteLength || object.size > 8192) return false;
    return await object.text() === body;
  }
  private async verify(s: State): Promise<void> {
    let fields: unknown;
    try { fields = JSON.parse(s.body); } catch { return fail('invalid journal event'); }
    if (!Array.isArray(fields) || fields.length !== 7 || JSON.stringify(fields) !== s.body || fields[0] !== 'cygnus.v2-ledger-history.v1' || fields[1] !== this.namespace || fields[2] !== s.revision || fields[4] !== s.stateDigest || fields[6] !== s.digest || await this.sign(fields.slice(0,6)) !== s.digest || !await this.exact(this.path(s.revision), s.body)) fail('journal differs');
    this.same(s);
  }
  private async stable(s: State): Promise<void> {
    if (s.pending) fail('pending journal event');
    await this.verify(s);
    if (await this.archive.head(this.path(s.revision + 1))) fail('journal rollback');
    this.same(s);
  }
  private async createExact(revision: number, body: string): Promise<void> {
    // Matching readback cannot prove a rejected PUT has stopped.  Keep the
    // upstream registered writer unresolved until separate reconciliation.
    try { await this.archive.put(this.path(revision), body, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { fail('journal write outcome unknown'); }
    if (!await this.exact(this.path(revision), body)) fail('journal write unavailable or differs');
  }
  private async admissionVerifier(admission: LedgerAdmission): Promise<AdmissionVerifier> {
    return {id:admission.id,kind:admission.kind,epoch:admission.epoch,verifier:await this.sign(['cygnus.v2-ledger-history-admission.v1',this.namespace,admission.id,admission.kind,admission.epoch,admission.capability])};
  }
  private async verifyProof(fields: unknown[], proof: string): Promise<void> {
    if (typeof proof !== 'string' || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(proof)) fail('invalid reconciliation proof');
    const k=await crypto.subtle.importKey('spki',Uint8Array.from(atob(this.proofPublicKey),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    const signature=Uint8Array.from(proof.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},k,signature,enc.encode(JSON.stringify(fields)))) fail('invalid reconciliation proof');
  }
  /** Read-only readiness under the same live target admission and target key. */
  async assertBootstrapReady(input:{admission:LedgerAdmission;proof:string}):Promise<void> {
    if (!input?.admission || input.admission.kind!=='vault-v2-mutation') fail('invalid bootstrap readiness');
    await this.control.assertEpoch(input.admission);
    await this.verifyProof(['cygnus.v2-ledger-empty-ready.v1',this.namespace,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability],input.proof);
    if (this.state()) fail('bootstrap authority already initialized');
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    if (this.state()) fail('bootstrap authority changed');
    await this.control.assertEpoch(input.admission);
  }
  /** Trusted only when called by the isolated ledger for its verified empty genesis. */
  async bootstrap(input: { stateDigest: string; admission: LedgerAdmission }): Promise<{ revision: number; digest: string; stateDigest: string }> {
    return this.bootstrapInner(input,false);
  }
  async bootstrapReconcile(input: { stateDigest: string; admission: LedgerAdmission; proof: string }): Promise<{ revision: number; digest: string; stateDigest: string }> {
    if (!input?.admission) fail('invalid bootstrap');
    await this.verifyProof(['cygnus.v2-ledger-genesis-proof.v1',this.namespace,input.stateDigest,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability],input.proof);
    return this.bootstrapInner(input,true);
  }
  private async bootstrapInner(input: { stateDigest: string; admission: LedgerAdmission }, recovery: boolean): Promise<{ revision: number; digest: string; stateDigest: string }> {
    if (!input || !tag.test(input.stateDigest) || input.admission?.kind !== 'vault-v2-mutation') fail('invalid bootstrap');
    await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
    const admission = await this.admissionVerifier(input.admission);
    let s = this.state();
    if (s) {
      let fields: unknown; try { fields = JSON.parse(s.body); } catch { return fail('invalid genesis'); }
      if (s.pending || s.revision !== 0 || s.stateDigest !== input.stateDigest || !Array.isArray(fields) || fields.length !== 7 ||
          JSON.stringify(fields) !== s.body || fields[0] !== 'cygnus.v2-ledger-history.v1' || fields[1] !== this.namespace ||
          fields[2] !== 0 || fields[3] !== null || fields[4] !== input.stateDigest || JSON.stringify(fields[5]) !== JSON.stringify(admission) ||
          fields[6] !== s.digest || await this.sign(fields.slice(0,6)) !== s.digest) fail('bootstrap differs');
      this.same(s);
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);
      await this.createExact(0, s.body);
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},false);
      await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
      await this.stable(s);
      return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
    }
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    const fields = ['cygnus.v2-ledger-history.v1', this.namespace, 0, null, input.stateDigest, admission];
    const digest = await this.sign(fields), body = JSON.stringify([...fields,digest]);
    // Bootstrap is fail closed after a lost response: a durable genesis intent
    // precedes the conditional object write and can only be retried exactly.
    s = { revision:0,digest,stateDigest:input.stateDigest,body,pending:null };
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    this.storage.transactionSync(() => { if (this.state()) fail('state changed'); this.storage.sql.exec('INSERT INTO v2_ledger_authority VALUES (1,?)', JSON.stringify(s)); });
    await this.createExact(0, body);
    await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body},false);
    await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
    await this.stable(s);
    return {revision:0,digest,stateDigest:input.stateDigest};
  }
  /** Verifies target key separation and the held bound lease without mutating authority state. */
  async assertMigrationReady(input: MigrationInput & {proof:string;stateDigest:string|null}):Promise<void> {
    if (!input || !this.migrationProof || input.bundle?.fields?.names?.targetLedgerNamespace!==this.namespace || !input.lease || typeof input.lease.id!=='string' || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || typeof input.lease.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.lease.capability)) fail('invalid migration readiness');
    const bound={lease:input.lease,bundle:input.bundle}, bundleDigest=await migrationBundleDigest(input.bundle);
    await this.migrationProof.assertTargetKey({...bound,kind:'ledger',publicKey:this.proofPublicKey});
    if (input.stateDigest!==null && !tag.test(input.stateDigest)) fail('invalid migration readiness');
    await this.verifyProof(['cygnus.v2-ledger-migration-ready.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest,input.stateDigest],input.proof);
    const s=this.state();
    if (!s) {
      await assertGenesisPrefix(this.archive,this.prefix(),null,true);
      if (this.state()) fail('migration authority changed');
    } else {
      if (!input.stateDigest) fail('migration authority already contains history');
      const verifier=await this.sign(['cygnus.v2-ledger-migration-lease.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest]);
      const identity={kind:'migration',id:input.lease.id,epoch:input.lease.epoch,verifier,bundleDigest};
      let fields:unknown;try {fields=JSON.parse(s.body);} catch {return fail('invalid migration genesis');}
      if (s.pending || s.revision!==0 || s.stateDigest!==input.stateDigest || !Array.isArray(fields) || fields.length!==7 || JSON.stringify(fields)!==s.body ||
          fields[0]!=='cygnus.v2-ledger-history.v1' || fields[1]!==this.namespace || fields[2]!==0 || fields[3]!==null || fields[4]!==input.stateDigest ||
          JSON.stringify(fields[5])!==JSON.stringify(identity) || fields[6]!==s.digest || await this.sign(fields.slice(0,6))!==s.digest) fail('migration authority genesis differs');
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);
      this.same(s);
    }
    await this.migrationProof.assertTargetKey({...bound,kind:'ledger',publicKey:this.proofPublicKey});
  }
  /** One-time, exact genesis under the independently bound migration lease. */
  async bootstrapMigration(input: MigrationInput & {stateDigest:string;proof:string}):Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input || !this.migrationProof || !tag.test(input.stateDigest) || input.bundle?.fields?.names?.targetLedgerNamespace!==this.namespace ||
        !input.lease || typeof input.lease.id!=='string' || !input.lease.id || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || typeof input.lease.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.lease.capability)) fail('invalid migration genesis');
    const bound={lease:input.lease,bundle:input.bundle}, bundleDigest=await migrationBundleDigest(input.bundle);
    await this.migrationProof.assertTargetKey({...bound,kind:'ledger',publicKey:this.proofPublicKey});
    await this.verifyProof(['cygnus.v2-ledger-migration-genesis.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest,input.stateDigest],input.proof);
    const verifier=await this.sign(['cygnus.v2-ledger-migration-lease.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest]);
    const identity={kind:'migration',id:input.lease.id,epoch:input.lease.epoch,verifier,bundleDigest};
    let s=this.state();
    if (s) {
      let fields:unknown;try {fields=JSON.parse(s.body);} catch {return fail('invalid migration genesis');}
      if (s.pending || s.revision!==0 || s.stateDigest!==input.stateDigest || !Array.isArray(fields) || fields.length!==7 || JSON.stringify(fields)!==s.body ||
          fields[0]!=='cygnus.v2-ledger-history.v1' || fields[1]!==this.namespace || fields[2]!==0 || fields[3]!==null || fields[4]!==input.stateDigest ||
          JSON.stringify(fields[5])!==JSON.stringify(identity) || fields[6]!==s.digest || await this.sign(fields.slice(0,6))!==s.digest) fail('migration genesis differs');
      this.same(s);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);await this.createExact(0,s.body);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},false);await this.migrationProof.assertBound(bound);await this.stable(s);
      return {revision:0,digest:s.digest,stateDigest:s.stateDigest};
    }
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    const fields=['cygnus.v2-ledger-history.v1',this.namespace,0,null,input.stateDigest,identity],digest=await this.sign(fields),body=JSON.stringify([...fields,digest]);
    s={revision:0,digest,stateDigest:input.stateDigest,body,pending:null};
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    this.storage.transactionSync(()=>{if(this.state()) fail('migration genesis changed');this.storage.sql.exec('INSERT INTO v2_ledger_authority VALUES (1,?)',JSON.stringify(s));});
    await this.createExact(0,body);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body},false);await this.migrationProof.assertBound(bound);await this.stable(s);
    return {revision:0,digest,stateDigest:input.stateDigest};
  }
  // Verifies the current event and detects an immediate successor; this does
  // not traverse or authenticate every older object in the retained archive.
  async current(): Promise<{revision:number;digest:string;stateDigest:string}> {
    const s=this.state(); if (!s) fail('not bootstrapped'); await this.stable(s);
    return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
  }
  async record(input: { revision:number; previousDigest:string; stateDigest:string; admission:LedgerAdmission }): Promise<{revision:number;digest:string;stateDigest:string}> {
    return this.recordInner(input,false);
  }
  /** Proof must be generated only by the ledger after a durable dirty mutation. */
  async recordReconcile(input: { revision:number; previousDigest:string; stateDigest:string; admission:LedgerAdmission; proof:string }): Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input?.admission) fail('invalid reconciliation proof');
    await this.verifyProof(['cygnus.v2-ledger-dirty-proof.v1',this.namespace,input.revision,input.previousDigest,input.stateDigest,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability],input.proof);
    return this.recordInner(input,true);
  }
  private async recordInner(input: { revision:number; previousDigest:string; stateDigest:string; admission:LedgerAdmission }, recovery:boolean): Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input || !Number.isSafeInteger(input.revision) || input.revision < 1 || !tag.test(input.previousDigest) || !tag.test(input.stateDigest) || !['vault-v2-mutation','issuer-v2-dispatch'].includes(input.admission?.kind)) fail('invalid record');
    await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
    let s=this.state(); if (!s) fail('not bootstrapped');
    if (!s.pending && s.revision === input.revision) {
      await this.stable(s);
      let fields: unknown; try { fields=JSON.parse(s.body); } catch { return fail('invalid journal event'); }
      if (!Array.isArray(fields) || fields[3] !== input.previousDigest || fields[4] !== input.stateDigest || JSON.stringify(fields[5]) !== JSON.stringify(await this.admissionVerifier(input.admission))) fail('record differs');
      await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
      return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
    }
    const admission=await this.admissionVerifier(input.admission);
    const pending={revision:input.revision,stateDigest:input.stateDigest,admission};
    if (!s.pending) {
      await this.stable(s);
      if (input.revision !== s.revision+1 || input.previousDigest !== s.digest) fail('head differs');
      const before=s;
      this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE v2_ledger_authority SET state=? WHERE singleton=1',JSON.stringify({...before,pending})); });
      s=this.state()!;
    } else if (JSON.stringify(s.pending) !== JSON.stringify(pending) || input.previousDigest !== s.digest) fail('pending event differs');
    await this.verify(s);
    if (await this.archive.head(this.path(s.revision+2))) fail('journal rollback');
    const fields=['cygnus.v2-ledger-history.v1',this.namespace,input.revision,s.digest,input.stateDigest,admission];
    const digest=await this.sign(fields), body=JSON.stringify([...fields,digest]);
    await this.createExact(input.revision,body);
    await (recovery ? this.control.assertReconcile(input.admission) : this.control.assertEpoch(input.admission));
    if (await this.archive.head(this.path(input.revision+1))) fail('journal rollback');
    const before=s;
    const next: State={revision:input.revision,digest,stateDigest:input.stateDigest,body,pending:null};
    this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE v2_ledger_authority SET state=? WHERE singleton=1',JSON.stringify(next)); });
    return {revision:next.revision,digest:next.digest,stateDigest:next.stateDigest};
  }
}
