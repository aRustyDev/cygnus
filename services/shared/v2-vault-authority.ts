import { migrationBundleDigest, assertGenesisPrefix, type MigrationInput, type BoundMigrationProof } from './v2-migration-target';

/** Independently retained authenticated Vault high-water journal. */
export type VaultAdmission = { id: string; kind: string; epoch: number; capability: string };
interface Storage { sql: SqlStorage; transactionSync<T>(fn: () => T): T }
interface Archive { list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>; head(key: string): Promise<unknown>; get(key: string): Promise<{ size: number; text(): Promise<string> } | null>; put(key: string, body: string, options: { onlyIf: Headers }): Promise<unknown> }
interface Control { assertEpoch(input: VaultAdmission): Promise<void>; assertReconcile?(input: VaultAdmission): Promise<void> }
type AdmissionVerifier = {id:string;kind:string;epoch:number;verifier:string};
type State = { revision: number; digest: string; stateDigest: string; body: string; pending: { revision: number; stateDigest: string; admission: AdmissionVerifier } | null };
export type VaultMigrationMarker={lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null};
const tag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const hash = /^sha256:[0-9a-f]{64}$/;
const enc = new TextEncoder();
function fail(message: string): never { throw new Error(`v2 vault authority: ${message}`); }
export class V2VaultAuthority {
  constructor(private storage: Storage, private archive: Archive, private control: Control, private namespace: string, private key: string, private proofPublicKey?: string, private migrationProof?: BoundMigrationProof) {
    if (!hash.test(namespace) || !/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length !== 32 || btoa(atob(key)) !== key) fail('invalid configuration');
    storage.sql.exec('CREATE TABLE IF NOT EXISTS v2_vault_authority (singleton INTEGER PRIMARY KEY CHECK(singleton=1), state TEXT NOT NULL)');
  }
  private prefix() { return `v2-vault-history/${this.namespace}/`; }
  private path(revision: number) { return `${this.prefix()}${String(revision).padStart(16,'0')}.json`; }
  private state(): State | null {
    const rows = this.storage.sql.exec<{ state: string }>('SELECT state FROM v2_vault_authority WHERE singleton=1').toArray();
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
  private async admissionVerifier(admission:VaultAdmission):Promise<AdmissionVerifier> {
    return {id:admission.id,kind:admission.kind,epoch:admission.epoch,verifier:await this.sign(['cygnus.v2-vault-history-admission.v1',this.namespace,admission.id,admission.kind,admission.epoch,admission.capability])};
  }
  private async verifyProof(fields:unknown[], proof:string):Promise<void> {
    if (!this.proofPublicKey || typeof proof!=='string' || !/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(proof)) fail('reconciliation proof unavailable');
    let key:CryptoKey;
    try { key=await crypto.subtle.importKey('spki',Uint8Array.from(atob(this.proofPublicKey),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']); } catch { return fail('invalid reconciliation key'); }
    const signature=Uint8Array.from(proof.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,enc.encode(JSON.stringify(fields)))) fail('invalid reconciliation proof');
  }
  /** Read-only key-authenticated check; it never acquires an admission. */
  async assertEmptyReady(input:{proof:string}):Promise<void> {
    if (!input) fail('invalid empty readiness');
    await this.verifyProof(['cygnus.v2-vault-empty-ready.v1',this.namespace],input.proof);
    if (this.state()) fail('bootstrap authority already initialized');
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    if (this.state()) fail('bootstrap authority changed');
  }
  private async exact(key: string, body: string): Promise<boolean> {
    const object = await this.archive.get(key);
    if (!object || object.size !== enc.encode(body).byteLength || object.size > 8192) return false;
    return await object.text() === body;
  }
  private async verify(s: State): Promise<void> {
    let fields: unknown;
    try { fields = JSON.parse(s.body); } catch { return fail('invalid journal event'); }
    if (!Array.isArray(fields) || fields.length !== 7 || JSON.stringify(fields) !== s.body || fields[0] !== 'cygnus.v2-vault-history.v1' || fields[1] !== this.namespace || fields[2] !== s.revision || fields[4] !== s.stateDigest || fields[6] !== s.digest || await this.sign(fields.slice(0,6)) !== s.digest || !await this.exact(this.path(s.revision), s.body)) fail('journal differs');
    this.same(s);
  }
  private async stable(s: State): Promise<void> {
    if (s.pending) fail('pending journal event');
    await this.verify(s);
    if (await this.archive.head(this.path(s.revision + 1))) fail('journal rollback');
    this.same(s);
  }
  private async createExact(revision: number, body: string): Promise<void> {
    // A rejected request may still finish later, even if the exact object is
    // already visible. Propagate ambiguity so a guarded writer remains open.
    try { await this.archive.put(this.path(revision), body, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { fail('journal write unavailable or differs'); }
    if (!await this.exact(this.path(revision), body)) fail('journal write unavailable or differs');
  }
  /** Verify the private recovery key matches before any issuer call. */
  async assertRecoveryReady(input: {admission:VaultAdmission;proof:string}):Promise<void> {
    if (!input?.admission || input.admission.kind!=='issuer-v2-dispatch') fail('invalid issuer proof');
    await this.control.assertEpoch(input.admission);
    await this.verifyProof(['cygnus.v2-vault-recovery-ready.v1',this.namespace,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability],input.proof);
    await this.control.assertEpoch(input.admission);
  }
  /** Trusted only when called by the isolated Vault for its verified empty genesis. */
  async bootstrap(input: { stateDigest: string; admission: VaultAdmission; proof:string }): Promise<{ revision: number; digest: string; stateDigest: string }> {
    return this.bootstrapExact(input,false);
  }
  async bootstrapReconcile(input: { stateDigest: string; admission: VaultAdmission; proof:string }): Promise<{ revision: number; digest: string; stateDigest: string }> {
    return this.bootstrapExact(input,true);
  }
  private async bootstrapExact(input: { stateDigest: string; admission: VaultAdmission; proof:string }, recovery:boolean): Promise<{ revision: number; digest: string; stateDigest: string }> {
    if (!input || !tag.test(input.stateDigest) || input.admission?.kind !== 'vault-v2-mutation') fail('invalid bootstrap');
    const assertAdmission=()=>recovery ? this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')) : this.control.assertEpoch(input.admission);
    await assertAdmission();
    await this.verifyProof(['cygnus.v2-vault-empty-genesis.v1',this.namespace,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability,input.stateDigest],input.proof);
    await assertAdmission();
    let s = this.state();
    if (s) {
      let fields: unknown; try { fields = JSON.parse(s.body); } catch { return fail('invalid genesis'); }
      if (s.pending || s.revision !== 0 || s.stateDigest !== input.stateDigest || !Array.isArray(fields) || fields.length !== 7 ||
          JSON.stringify(fields) !== s.body || fields[0] !== 'cygnus.v2-vault-history.v1' || fields[1] !== this.namespace ||
          fields[2] !== 0 || fields[3] !== null || fields[4] !== input.stateDigest || JSON.stringify(fields[5]) !== JSON.stringify(await this.admissionVerifier(input.admission)) ||
          fields[6] !== s.digest || await this.sign(fields.slice(0,6)) !== s.digest) fail('bootstrap differs');
      this.same(s);
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);
      await this.createExact(0, s.body);
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},false);
      await assertAdmission();
      await this.stable(s);
      return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
    }
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    const fields = ['cygnus.v2-vault-history.v1', this.namespace, 0, null, input.stateDigest, await this.admissionVerifier(input.admission)];
    const digest = await this.sign(fields), body = JSON.stringify([...fields,digest]);
    // Bootstrap is fail closed after a lost response: a durable genesis intent
    // precedes the conditional object write and can only be retried exactly.
    s = { revision:0,digest,stateDigest:input.stateDigest,body,pending:null };
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    await assertAdmission();
    this.storage.transactionSync(() => { if (this.state()) fail('state changed'); this.storage.sql.exec('INSERT INTO v2_vault_authority VALUES (1,?)', JSON.stringify(s)); });
    await this.createExact(0, body);
    await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body},false);
    await assertAdmission();
    await this.stable(s);
    return {revision:0,digest,stateDigest:input.stateDigest};
  }
  /** Verifies target key separation and the held bound lease without mutating authority state. */
  async assertMigrationReady(input: MigrationInput & {proof:string;stateDigest:string|null}):Promise<void> {
    if (!input || !this.migrationProof || !this.proofPublicKey || input.bundle?.fields?.names?.targetVaultNamespace!==this.namespace || !input.lease || typeof input.lease.id!=='string' || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || typeof input.lease.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.lease.capability)) fail('invalid migration readiness');
    const bound={lease:input.lease,bundle:input.bundle}, bundleDigest=await migrationBundleDigest(input.bundle);
    await this.migrationProof.assertTargetKey({...bound,kind:'vault',publicKey:this.proofPublicKey});
    if (input.stateDigest!==null && !tag.test(input.stateDigest)) fail('invalid migration readiness');
    await this.verifyProof(['cygnus.v2-vault-migration-ready.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest,input.stateDigest],input.proof);
    const s=this.state();
    if (!s) {
      await assertGenesisPrefix(this.archive,this.prefix(),null,true);
      if (this.state()) fail('migration authority changed');
    } else {
      if (!input.stateDigest) fail('migration authority already contains history');
      const verifier=await this.sign(['cygnus.v2-vault-migration-lease.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest]);
      const identity={kind:'migration',id:input.lease.id,epoch:input.lease.epoch,verifier,bundleDigest};
      let fields:unknown;try {fields=JSON.parse(s.body);} catch {return fail('invalid migration genesis');}
      if (s.pending || s.revision!==0 || s.stateDigest!==input.stateDigest || !Array.isArray(fields) || fields.length!==7 || JSON.stringify(fields)!==s.body ||
          fields[0]!=='cygnus.v2-vault-history.v1' || fields[1]!==this.namespace || fields[2]!==0 || fields[3]!==null || fields[4]!==input.stateDigest ||
          JSON.stringify(fields[5])!==JSON.stringify(identity) || fields[6]!==s.digest || await this.sign(fields.slice(0,6))!==s.digest) fail('migration authority genesis differs');
      await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);
      this.same(s);
    }
    await this.migrationProof.assertTargetKey({...bound,kind:'vault',publicKey:this.proofPublicKey});
  }
  /** One-time, exact genesis under the independently bound migration lease. */
  async bootstrapMigration(input: MigrationInput & {stateDigest:string;proof:string}):Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input || !this.migrationProof || !tag.test(input.stateDigest) || input.bundle?.fields?.names?.targetVaultNamespace!==this.namespace ||
        !input.lease || typeof input.lease.id!=='string' || !input.lease.id || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || typeof input.lease.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(input.lease.capability)) fail('invalid migration genesis');
    const bound={lease:input.lease,bundle:input.bundle}, bundleDigest=await migrationBundleDigest(input.bundle);
    await this.migrationProof.assertTargetKey({...bound,kind:'vault',publicKey:this.proofPublicKey!});
    await this.verifyProof(['cygnus.v2-vault-migration-genesis.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest,input.stateDigest],input.proof);
    const verifier=await this.sign(['cygnus.v2-vault-migration-lease.v1',this.namespace,input.lease.id,input.lease.epoch,input.lease.capability,bundleDigest]);
    const identity={kind:'migration',id:input.lease.id,epoch:input.lease.epoch,verifier,bundleDigest};
    let s=this.state();
    if (s) {
      let fields:unknown;try {fields=JSON.parse(s.body);} catch {return fail('invalid migration genesis');}
      if (s.pending || s.revision!==0 || s.stateDigest!==input.stateDigest || !Array.isArray(fields) || fields.length!==7 || JSON.stringify(fields)!==s.body ||
          fields[0]!=='cygnus.v2-vault-history.v1' || fields[1]!==this.namespace || fields[2]!==0 || fields[3]!==null || fields[4]!==input.stateDigest ||
          JSON.stringify(fields[5])!==JSON.stringify(identity) || fields[6]!==s.digest || await this.sign(fields.slice(0,6))!==s.digest) fail('migration genesis differs');
      this.same(s);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},true);await this.createExact(0,s.body);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body:s.body},false);await this.migrationProof.assertBound(bound);await this.stable(s);
      return {revision:0,digest:s.digest,stateDigest:s.stateDigest};
    }
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    const fields=['cygnus.v2-vault-history.v1',this.namespace,0,null,input.stateDigest,identity],digest=await this.sign(fields),body=JSON.stringify([...fields,digest]);
    s={revision:0,digest,stateDigest:input.stateDigest,body,pending:null};
    await assertGenesisPrefix(this.archive,this.prefix(),null,true);
    this.storage.transactionSync(()=>{if(this.state()) fail('migration genesis changed');this.storage.sql.exec('INSERT INTO v2_vault_authority VALUES (1,?)',JSON.stringify(s));});
    await this.createExact(0,body);await assertGenesisPrefix(this.archive,this.prefix(),{key:this.path(0),body},false);await this.migrationProof.assertBound(bound);await this.stable(s);
    return {revision:0,digest,stateDigest:input.stateDigest};
  }
  // Verifies the current event and detects an immediate successor; this does
  // not traverse or authenticate every older object in the retained archive.
  async current(): Promise<{revision:number;digest:string;stateDigest:string}> {
    const s=this.state(); if (!s) fail('not bootstrapped'); await this.stable(s);
    return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
  }
  /** Bind the full local marker while its original migration lease is held. */
  async bindMigrationMarker(input:MigrationInput & {marker:VaultMigrationMarker;proof:string}):Promise<void> {
    const m=input?.marker,lease=input?.lease;
    if(!this.migrationProof || !m || !lease || Object.keys(m).sort().join(',')!=='authority_digest,bundle_digest,lease_epoch,lease_id,phase,state_digest,verifier' || m.phase!=='complete' || m.lease_id!==lease.id || m.lease_epoch!==lease.epoch || !tag.test(m.verifier) || !hash.test(m.bundle_digest) || !tag.test(m.state_digest??'') || !tag.test(m.authority_digest??''))fail('invalid migration marker');
    const digest=await migrationBundleDigest(input.bundle);if(m.bundle_digest!==digest)fail('migration marker bundle differs');
    await this.migrationProof.assertBound(input);
    await this.verifyProof(['cygnus.v2-vault-migration-marker-proof.v1',this.namespace,lease.id,lease.epoch,lease.capability,m],input.proof);
    const state=this.state();if(!state || state.revision!==0 || state.digest!==m.authority_digest || state.stateDigest!==m.state_digest)fail('migration genesis differs');
    await this.stable(state);
    let genesis:unknown;try{genesis=JSON.parse(state.body);}catch{return fail('invalid migration genesis');}
    const identity=Array.isArray(genesis)?genesis[5]:null;
    if(!identity || typeof identity!=='object' || (identity as Record<string,unknown>).kind!=='migration' || (identity as Record<string,unknown>).id!==m.lease_id || (identity as Record<string,unknown>).epoch!==m.lease_epoch || (identity as Record<string,unknown>).bundleDigest!==m.bundle_digest)fail('migration marker identity differs');
    const fields=['cygnus.v2-vault-migration-marker.v1',this.namespace,m],body=JSON.stringify([...fields,await this.sign(fields)]);
    const path=`v2-vault-migration-markers/${this.namespace}/marker.json`;
    try{await this.archive.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Exact readback safely reconciles this observation. */}
    if(!await this.exact(path,body))fail('migration marker archive differs');
    await this.migrationProof.assertBound(input);this.same(state);
  }
  /** Migration observation requires the exact retained marker before release. */
  async assertMigrationMarkerBound(input:MigrationInput & {marker:VaultMigrationMarker}):Promise<void>{
    const m=input?.marker,lease=input?.lease;if(!this.migrationProof || !m || !lease || m.phase!=='complete' || m.lease_id!==lease.id || m.lease_epoch!==lease.epoch || m.bundle_digest!==await migrationBundleDigest(input.bundle))fail('invalid migration marker');
    await this.migrationProof.assertBound(input);
    const state=this.state();if(!state || state.revision!==0 || state.digest!==m.authority_digest || state.stateDigest!==m.state_digest)fail('migration genesis differs');await this.stable(state);
    const fields=['cygnus.v2-vault-migration-marker.v1',this.namespace,m],body=JSON.stringify([...fields,await this.sign(fields)]);
    if(!await this.exact(`v2-vault-migration-markers/${this.namespace}/marker.json`,body))fail('migration marker not attested');
    await this.migrationProof.assertBound(input);this.same(state);
  }
  /** Compare a local marker to independently retained genesis and attestation. */
  async #assertMarker(input:{admission:VaultAdmission;marker:VaultMigrationMarker|null},reconcile:boolean):Promise<void>{
    if(!input || input.admission?.kind!=='issuer-v2-dispatch')fail('invalid repair marker');
    const proof=()=>reconcile?(this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable'))):this.control.assertEpoch(input.admission);
    await proof();
    const state=this.state();if(!state)fail('not bootstrapped');await this.verify(state);
    const object=await this.archive.get(this.path(0));if(!object || object.size>8192)fail('genesis unavailable');const body=await object.text();let genesis:unknown;
    try{genesis=JSON.parse(body);}catch{return fail('invalid genesis');}
    if(!Array.isArray(genesis) || genesis.length!==7 || JSON.stringify(genesis)!==body || object.size!==enc.encode(body).byteLength || genesis[0]!=='cygnus.v2-vault-history.v1' || genesis[1]!==this.namespace || genesis[2]!==0 || genesis[3]!==null || !tag.test(genesis[4]) || !tag.test(genesis[6]) || await this.sign(genesis.slice(0,6))!==genesis[6])fail('genesis differs');
    const identity=genesis[5] as Record<string,unknown>;
    if(identity?.kind==='migration'){
      const m=input.marker;if(!m || Object.keys(m).sort().join(',')!=='authority_digest,bundle_digest,lease_epoch,lease_id,phase,state_digest,verifier' || m.phase!=='complete' || m.lease_id!==identity.id || m.lease_epoch!==identity.epoch || m.bundle_digest!==identity.bundleDigest || m.state_digest!==genesis[4] || m.authority_digest!==genesis[6] || !tag.test(m.verifier))fail('migration marker differs');
      const fields=['cygnus.v2-vault-migration-marker.v1',this.namespace,m],expected=JSON.stringify([...fields,await this.sign(fields)]);
      if(!await this.exact(`v2-vault-migration-markers/${this.namespace}/marker.json`,expected))fail('migration marker not attested');
    } else if(identity?.kind!=='vault-v2-mutation' || input.marker!==null)fail('genesis marker differs');
    await proof();this.same(state);
    if(!await this.exact(this.path(0),body))fail('genesis changed');
    await proof();this.same(state);
  }
  assertRepairMarker(input:{admission:VaultAdmission;marker:VaultMigrationMarker|null}){return this.#assertMarker(input,true);}
  assertSuccessorMarker(input:{admission:VaultAdmission;marker:VaultMigrationMarker|null}){return this.#assertMarker(input,false);}
  /** Verify the exact retained prior event, including a lost-next-ack case. */
  async assertRepairPrior(input:{revision:number;digest:string;stateDigest:string;nextStateDigest:string;admission:VaultAdmission}):Promise<void> {
    if(!input || !Number.isSafeInteger(input.revision) || input.revision<0 || input.revision>Number.MAX_SAFE_INTEGER-2 || !tag.test(input.digest) || !tag.test(input.stateDigest) || !tag.test(input.nextStateDigest) || input.admission?.kind!=='issuer-v2-dispatch')fail('invalid repair prior');
    await (this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')));
    const state=this.state();if(!state)fail('not bootstrapped');
    const verifier=await this.admissionVerifier(input.admission);
    // A pending lost-ack repair may coexist with its exact journal successor,
    // but never a terminal marker or a different retained event. This remains
    // an observation: a successor can appear after the last check.
    const checkPendingSlot=async()=>{
      const object=await this.archive.get(this.path(input.revision+1));
      if(!object)return;
      if(!state.pending)fail('journal rollback');
      const fields=['cygnus.v2-vault-history.v1',this.namespace,input.revision+1,input.digest,input.nextStateDigest,verifier];
      const expected=JSON.stringify([...fields,await this.sign(fields)]);
      if(object.size!==enc.encode(expected).byteLength||object.size>8192||await object.text()!==expected)fail('repair successor differs');
    };
    if(state.revision===input.revision){
      if(state.digest!==input.digest || state.stateDigest!==input.stateDigest)fail('repair prior differs');
      await this.verify(state);
      if(state.pending && JSON.stringify(state.pending)!==JSON.stringify({revision:input.revision+1,stateDigest:input.nextStateDigest,admission:verifier}))fail('repair pending differs');
      await checkPendingSlot();
      if(await this.archive.head(this.path(input.revision+2)))fail('journal rollback');
    } else if(state.revision===input.revision+1){
      await this.stable(state);let event:unknown;try{event=JSON.parse(state.body);}catch{return fail('invalid repair event');}
      if(!Array.isArray(event) || event[3]!==input.digest || event[4]!==input.nextStateDigest || JSON.stringify(event[5])!==JSON.stringify(verifier))fail('repair successor differs');
    } else fail('repair revision differs');
    const object=await this.archive.get(this.path(input.revision));if(!object || object.size>8192)fail('repair prior unavailable');
    const body=await object.text();let fields:unknown;try{fields=JSON.parse(body);}catch{return fail('invalid repair prior');}
    if(!Array.isArray(fields) || fields.length!==7 || JSON.stringify(fields)!==body || object.size!==enc.encode(body).byteLength || fields[0]!=='cygnus.v2-vault-history.v1' || fields[1]!==this.namespace || fields[2]!==input.revision || fields[4]!==input.stateDigest || fields[6]!==input.digest || await this.sign(fields.slice(0,6))!==input.digest)fail('repair prior differs');
    await (this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')));this.same(state);
    if(!await this.exact(this.path(input.revision),body))fail('repair prior changed');
    await (this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')));this.same(state);
    if(state.revision===input.revision){await checkPendingSlot();this.same(state);}
  }
  async record(input: { revision:number; previousDigest:string; stateDigest:string; admission:VaultAdmission }): Promise<{revision:number;digest:string;stateDigest:string}> {
    return this.recordInner(input,false);
  }
  async recordReconcile(input: { revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission;proof:string }): Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input?.admission) fail('invalid reconciliation proof');
    await this.verifyProof(['cygnus.v2-vault-dirty-proof.v1',this.namespace,input.revision,input.previousDigest,input.stateDigest,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability],input.proof);
    return this.recordInner(input,true);
  }
  private async recordInner(input: {revision:number;previousDigest:string;stateDigest:string;admission:VaultAdmission}, recovery:boolean): Promise<{revision:number;digest:string;stateDigest:string}> {
    if (!input || !Number.isSafeInteger(input.revision) || input.revision < 1 || !tag.test(input.previousDigest) || !tag.test(input.stateDigest) || !['vault-v2-mutation','issuer-v2-dispatch'].includes(input.admission?.kind)) fail('invalid record');
    await (recovery ? this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')) : this.control.assertEpoch(input.admission));
    let s=this.state(); if (!s) fail('not bootstrapped');
    if (!s.pending && s.revision === input.revision) {
      await this.stable(s);
      let fields: unknown; try { fields=JSON.parse(s.body); } catch { return fail('invalid journal event'); }
      if (!Array.isArray(fields) || fields[3] !== input.previousDigest || fields[4] !== input.stateDigest || JSON.stringify(fields[5]) !== JSON.stringify(await this.admissionVerifier(input.admission))) fail('record differs');
      await (recovery ? this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')) : this.control.assertEpoch(input.admission));
      return {revision:s.revision,digest:s.digest,stateDigest:s.stateDigest};
    }
    const verifier=await this.admissionVerifier(input.admission);
    const pending={revision:input.revision,stateDigest:input.stateDigest,admission:verifier};
    if (!s.pending) {
      await this.stable(s);
      if (input.revision !== s.revision+1 || input.previousDigest !== s.digest) fail('head differs');
      const before=s;
      this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE v2_vault_authority SET state=? WHERE singleton=1',JSON.stringify({...before,pending})); });
      s=this.state()!;
    } else if (JSON.stringify(s.pending) !== JSON.stringify(pending) || input.previousDigest !== s.digest) fail('pending event differs');
    await this.verify(s);
    if (await this.archive.head(this.path(s.revision+2))) fail('journal rollback');
    const fields=['cygnus.v2-vault-history.v1',this.namespace,input.revision,s.digest,input.stateDigest,verifier];
    const digest=await this.sign(fields), body=JSON.stringify([...fields,digest]);
    await this.createExact(input.revision,body);
    await (recovery ? this.control.assertReconcile?.(input.admission) ?? Promise.reject(new Error('reconciliation proof unavailable')) : this.control.assertEpoch(input.admission));
    if (await this.archive.head(this.path(input.revision+1))) fail('journal rollback');
    const before=s;
    const next: State={revision:input.revision,digest,stateDigest:input.stateDigest,body,pending:null};
    this.storage.transactionSync(() => { this.same(before); this.storage.sql.exec('UPDATE v2_vault_authority SET state=? WHERE singleton=1',JSON.stringify(next)); });
    return {revision:next.revision,digest:next.digest,stateDigest:next.stateDigest};
  }
}
