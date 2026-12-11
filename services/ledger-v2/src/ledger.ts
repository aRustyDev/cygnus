import { planLegacyLedgerImport, planRetiredLedgerProjection, validateTargetIdentifiers } from './reconcile-source';
import { migrationBundleDigest, assertGenesisPrefix, type BoundMigrationProof, type MigrationInput } from '../../shared/v2-migration-target';

/** Isolated publication/issuer metadata; user-controlled text remains sensitive. */
export type Admission = { id: string; kind: string; epoch: number; capability: string };
type Publication = { operationId: string; path: string; version: number; itemId: string; digest: string };
type Deletion = { operationId: string; path: string; version: number; deletedAt: string };
type Attempt = { jobId: string; path: string; version: number; accountId: string; serviceTokenId: string };
type WithAdmission<T> = T & { admission: Admission };
type Head = { revision: number; digest: string; state_digest: string; dirty: number };
type Action = {step:string;intentDigest:string};
interface Storage { sql: SqlStorage; transactionSync<T>(f: () => T): T; list(options: {limit:number}): Promise<Map<string, unknown>>; getAlarm(): Promise<number | null> }
interface Authority {
  assertBootstrapReady(input:{admission:Admission;proof:string}):Promise<void>;
  current(): Promise<{revision: number; digest: string; stateDigest: string}>;
  bootstrap(input: {stateDigest: string; admission: Admission}): Promise<{revision: number; digest: string; stateDigest: string}>;
  bootstrapReconcile(input: {stateDigest: string; admission: Admission; proof: string}): Promise<{revision: number; digest: string; stateDigest: string}>;
  record(input: {revision: number; previousDigest: string; stateDigest: string; admission: Admission}): Promise<{revision: number; digest: string; stateDigest: string}>;
  recordReconcile(input: {revision: number; previousDigest: string; stateDigest: string; admission: Admission; proof: string}): Promise<{revision: number; digest: string; stateDigest: string}>;
  assertMigrationReady?(input:MigrationInput & {proof:string;stateDigest:string|null}):Promise<void>;
  bootstrapMigration?(input:MigrationInput & {stateDigest:string;proof:string}):Promise<{revision:number;digest:string;stateDigest:string}>;
}
interface MigrationDeps {proof:BoundMigrationProof;actualTargetIdentity():Promise<string>}
export type RetiredLedgerLease = {id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string};
export type RetiredLedgerInput = {lease:RetiredLedgerLease;retirementId:string};
export type RetiredLedgerObservation = {
  operationsSnapshot:string;operationsArchive:string;vaultSnapshot:string;retirementId:string;
  sourceNamespace:string;controlNamespace:string;captureCommitment:string;
  unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>;
  sourceAuthenticated:false;currentSourceVerified:false;quiescenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false;
};
interface RetiredMigrationDeps {
  sourceNamespace:string;controlNamespace:string;
  actualTargetIdentity():Promise<string>;
  read(input:RetiredLedgerInput,targetNamespace:string):Promise<RetiredLedgerObservation>;
  assertBound(input:RetiredLedgerInput, observation:RetiredLedgerObservation,targetNamespace:string):Promise<{matched:true;targetNamespace:string;sourceNamespace:string;controlNamespace:string;retirementId:string;captureCommitment:string;currentSourceVerified:false;quiescenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false}>;
}
interface Gate { assertEpoch(admission: Admission): Promise<void>; assertReconcile(admission: Admission): Promise<void> }
interface Archive {
  put(key: string, body: string, options: {onlyIf: Headers}): Promise<unknown | null>;
  get(key: string): Promise<{size: number; text(): Promise<string>} | null>;
  head(key: string): Promise<unknown | null>;
  list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>;
}
const tag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const enc = new TextEncoder();
function fail(reason: string): never { throw new Error(`v2 ledger: ${reason}`); }
function name(x: unknown): x is string { return typeof x === 'string' && x.length > 0 && x.length <= 512; }
function version(x: unknown): x is number { return Number.isSafeInteger(x) && (x as number) > 0; }
function validatePublication(x: Publication): void { if (!x || !name(x.operationId) || !name(x.path) || !version(x.version) || !name(x.itemId) || !tag.test(x.digest)) fail('invalid publication'); }
function validateDeletion(x: Deletion): void { if (!x || !name(x.operationId) || !name(x.path) || !version(x.version) || !name(x.deletedAt) || !Number.isFinite(Date.parse(x.deletedAt))) fail('invalid deletion'); }

/** This class is not an RPC entrypoint. Only expose narrow wrapper methods. */
export class V2Ledger {
  #busy = false;
  constructor(private storage: Storage, private gate: Gate, private history: Authority, private archive: Archive, private namespace: string, private key: string, private proofPrivateKey: string, private migration?: MigrationDeps, private retiredMigration?: RetiredMigrationDeps) {
    if (!/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length !== 32 || btoa(atob(key)) !== key) fail('invalid state key');
    if (!/^sha256:[0-9a-f]{64}$/.test(namespace)) fail('invalid namespace');
    try { if (typeof proofPrivateKey !== 'string' || proofPrivateKey.length > 4096 || !atob(proofPrivateKey) || btoa(atob(proofPrivateKey)) !== proofPrivateKey) fail('invalid private proof key'); } catch { fail('invalid private proof key'); }
  }
  #initPromise: Promise<void> | null = null;
  #schema(): Array<[string,string,string]> {
    return [
      ['table','ledger_identity','CREATE TABLE ledger_identity (id INTEGER PRIMARY KEY CHECK(id=1), namespace TEXT NOT NULL)'],
      ['table','ledger_head','CREATE TABLE ledger_head (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, digest TEXT NOT NULL, state_digest TEXT NOT NULL, dirty INTEGER NOT NULL)'],
      ['table','ledger_dirty_admission','CREATE TABLE ledger_dirty_admission (id INTEGER PRIMARY KEY CHECK(id=1), admission_id TEXT NOT NULL, kind TEXT NOT NULL, epoch INTEGER NOT NULL, verifier TEXT NOT NULL, action_step TEXT, intent_digest TEXT, action_phase TEXT NOT NULL)'],
      ['table','ledger_genesis_intent','CREATE TABLE ledger_genesis_intent (id INTEGER PRIMARY KEY CHECK(id=1), admission_id TEXT NOT NULL, kind TEXT NOT NULL, epoch INTEGER NOT NULL, verifier TEXT NOT NULL, state_digest TEXT NOT NULL)'],
      ['table','ledger_migration_intent','CREATE TABLE ledger_migration_intent (id INTEGER PRIMARY KEY CHECK(id=1), lease_id TEXT NOT NULL, lease_epoch INTEGER NOT NULL, verifier TEXT NOT NULL, bundle_digest TEXT NOT NULL, phase TEXT NOT NULL, state_digest TEXT, authority_digest TEXT)'],
      ['table','ledger_completed_receipts','CREATE TABLE ledger_completed_receipts (admission_id TEXT NOT NULL, kind TEXT NOT NULL, epoch INTEGER NOT NULL, verifier TEXT NOT NULL, revision INTEGER NOT NULL, digest TEXT NOT NULL, state_digest TEXT NOT NULL, phase TEXT NOT NULL, action_step TEXT, intent_digest TEXT, PRIMARY KEY(admission_id,revision))'],
      ['table','ledger_operation_intents','CREATE TABLE ledger_operation_intents (admission_id TEXT NOT NULL, revision INTEGER NOT NULL, action_step TEXT NOT NULL, intent_digest TEXT NOT NULL, PRIMARY KEY(admission_id,revision))'],
      ['table','ledger_absence_fences','CREATE TABLE ledger_absence_fences (admission_id TEXT NOT NULL, revision INTEGER NOT NULL, job_id TEXT NOT NULL, action_step TEXT NOT NULL, intent_digest TEXT NOT NULL, PRIMARY KEY(admission_id,revision))'],
      ['table','ledger_publications','CREATE TABLE ledger_publications (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, item_id TEXT NOT NULL, digest TEXT NOT NULL, completed INTEGER NOT NULL, UNIQUE(path,version))'],
      ['index','ledger_one_pending_publication','CREATE UNIQUE INDEX ledger_one_pending_publication ON ledger_publications(path) WHERE completed=0'],
      ['table','ledger_deletions','CREATE TABLE ledger_deletions (operation_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, deleted_at TEXT NOT NULL, completed INTEGER NOT NULL, UNIQUE(path,version))'],
      ['table','ledger_attempts','CREATE TABLE ledger_attempts (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, account_id TEXT NOT NULL, token_id TEXT NOT NULL, admission_id TEXT NOT NULL, receipt TEXT, settled INTEGER NOT NULL)'],
      ['index','ledger_one_unsettled_target','CREATE UNIQUE INDEX ledger_one_unsettled_target ON ledger_attempts(account_id,token_id) WHERE settled=0'],
      ['table','ledger_quarantines','CREATE TABLE ledger_quarantines (path TEXT PRIMARY KEY, job_id TEXT NOT NULL UNIQUE, account_id TEXT NOT NULL, token_id TEXT NOT NULL, UNIQUE(account_id,token_id))'],
      ['table','ledger_issuance_fences','CREATE TABLE ledger_issuance_fences (path TEXT NOT NULL, job_id TEXT NOT NULL UNIQUE, version INTEGER NOT NULL, PRIMARY KEY(path,version))'],
      ['table','ledger_capacity_reservations','CREATE TABLE ledger_capacity_reservations (job_id TEXT PRIMARY KEY, path TEXT NOT NULL, version INTEGER NOT NULL, admission_id TEXT NOT NULL, remaining INTEGER NOT NULL, attempt_slot INTEGER NOT NULL, publication_slot INTEGER NOT NULL, receipt_slots INTEGER NOT NULL, UNIQUE(path,version))'],
    ];
  }
  async #initialize(): Promise<void> {
    const existing=()=>this.storage.sql.exec<{type:string;name:string;sql:string}>("SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND NOT (type='table' AND name='_cf_KV') ORDER BY type,name").toArray();
    // Validate the private key before creating any metadata in a new namespace.
    await this.#proofKey();
    if (await this.storage.getAlarm() !== null || (await this.storage.list({limit:1})).size !== 0) fail('namespace contains preexisting KV or alarm');
    const prior=existing(), schema=this.#schema();
    if (!prior.length) {
      this.storage.transactionSync(()=>{
        if (existing().length) fail('namespace changed');
        for(const [, , sql] of schema) this.storage.sql.exec(sql);
        this.storage.sql.exec('INSERT INTO ledger_identity VALUES (1,?)',this.namespace);
      });
    } else {
      const expected=[...schema].sort((a,b)=>a[0].localeCompare(b[0]) || a[1].localeCompare(b[1]));
      if (prior.length!==expected.length || prior.some((row,index)=>row.type!==expected[index][0] || row.name!==expected[index][1] || row.sql!==expected[index][2])) fail('partial or incompatible namespace');
      const identity=this.storage.sql.exec<{namespace:string}>('SELECT namespace FROM ledger_identity WHERE id=1').toArray();
      if (identity.length!==1 || identity[0].namespace!==this.namespace || this.storage.sql.exec('SELECT id FROM ledger_identity WHERE id!=1').toArray().length) fail('namespace identity differs');
    }
  }
  async #ensureInitialized(): Promise<void> {
    if (!this.#initPromise) this.#initPromise=this.#initialize();
    await this.#initPromise;
  }

  #head(): Head | null {
    const r = this.storage.sql.exec<Head>('SELECT revision,digest,state_digest,dirty FROM ledger_head WHERE id=1').toArray();
    if (!r.length) return null;
    const h = r[0]; if (r.length !== 1 || !Number.isSafeInteger(h.revision) || h.revision < 0 || !tag.test(h.digest) || !tag.test(h.state_digest) || ![0, 1].includes(h.dirty)) fail('invalid head');
    return h;
  }
  #snapshot(): string {
    const tables = [['ledger_publications','operation_id'],['ledger_deletions','operation_id'],['ledger_attempts','job_id'],['ledger_quarantines','path'],['ledger_issuance_fences','path,version'],['ledger_capacity_reservations','job_id'],['ledger_operation_intents','admission_id,revision'],['ledger_absence_fences','admission_id,revision']];
    const data = tables.map(([table, order]) => { const rows = this.storage.sql.exec(`SELECT * FROM ${table} ORDER BY ${order} LIMIT 1001`).toArray(); if (rows.length > 1000) fail('inventory exceeds bound'); return [table, rows]; });
    const body = JSON.stringify(['cygnus.v2-ledger-state.v1', data]);
    if (enc.encode(body).byteLength > 2_000_000) fail('inventory exceeds bound');
    return body;
  }
  #checkCapacity(extraReceipt: number): void {
    const sql=this.storage.sql;
    const budget=sql.exec<{bytes:number;attempts:number;publications:number;receipts:number}>('SELECT COALESCE(SUM(remaining),0) AS bytes, COALESCE(SUM(attempt_slot),0) AS attempts, COALESCE(SUM(publication_slot),0) AS publications, COALESCE(SUM(receipt_slots),0) AS receipts FROM ledger_capacity_reservations').one();
    if (sql.exec('SELECT job_id FROM ledger_capacity_reservations WHERE remaining<0 OR attempt_slot NOT IN (0,1) OR publication_slot NOT IN (0,1) OR receipt_slots<0 LIMIT 1').toArray().length) fail('invalid capacity reservation');
    const count=(table:string)=>sql.exec<{n:number}>(`SELECT COUNT(*) AS n FROM ${table}`).one().n;
    if (enc.encode(this.#snapshot()).byteLength+budget.bytes>2_000_000 || count('ledger_attempts')+budget.attempts>1000 || count('ledger_publications')+budget.publications>1000 || count('ledger_operation_intents')+budget.receipts>1000 || count('ledger_completed_receipts')+budget.receipts+extraReceipt>1000) fail('reserved capacity unavailable');
  }
  async #intent(step: string, jobId: string, fields: unknown[], supplied: string): Promise<Action> {
    const bytes=await crypto.subtle.digest('SHA-256',enc.encode(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,jobId,...fields])));
    const actual='sha256:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
    if (supplied!==actual) fail('issuer intent differs');
    return {step,intentDigest:actual};
  }
  async #digest(): Promise<string> {
    const body = this.#snapshot(), raw = Uint8Array.from(atob(this.key), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey('raw', raw, {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
    const result = await crypto.subtle.sign('HMAC', key, enc.encode(body));
    if (body !== this.#snapshot()) fail('inventory changed');
    return 'hmac-sha256:v2:' + Array.from(new Uint8Array(result), x => x.toString(16).padStart(2,'0')).join('');
  }
  async #assert(admission: Admission): Promise<void> {
    if (!admission || !['vault-v2-mutation','issuer-v2-dispatch'].includes(admission.kind)) fail('invalid admission');
    await this.gate.assertEpoch(admission);
  }
  async #admissionVerifier(admission: Admission): Promise<string> {
    const raw = Uint8Array.from(atob(this.key), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const value = await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(['cygnus.v2-ledger-admission.v1',this.namespace,admission.id,admission.kind,admission.epoch,admission.capability])));
    return 'hmac-sha256:v2:' + Array.from(new Uint8Array(value), x => x.toString(16).padStart(2,'0')).join('');
  }
  async #proofKey(): Promise<CryptoKey> {
    return crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(this.proofPrivateKey),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
  }
  async #proof(fields: unknown[]): Promise<string> {
    const result=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},await this.#proofKey(),enc.encode(JSON.stringify(fields)));
    return 'ecdsa-p256-sha256:' + Array.from(new Uint8Array(result),x=>x.toString(16).padStart(2,'0')).join('');
  }
  async #dirtyProof(revision: number, previousDigest: string, stateDigest: string, admission: Admission): Promise<string> {
    return this.#proof(['cygnus.v2-ledger-dirty-proof.v1',this.namespace,revision,previousDigest,stateDigest,admission.id,admission.kind,admission.epoch,admission.capability]);
  }
  #archiveKey(revision: number): string { return `v2-ledger-snapshots/${this.namespace}/${String(revision).padStart(16,'0')}.json`; }
  #archiveBody(revision: number, digest: string): string {
    return JSON.stringify(['cygnus.v2-ledger-snapshot.v1',this.namespace,revision,digest,this.#snapshot()]);
  }
  async #exact(revision: number, body: string): Promise<boolean> {
    const object=await this.archive.get(this.#archiveKey(revision));
    return !!object && object.size===enc.encode(body).byteLength && object.size<=2_100_000 && await object.text()===body;
  }
  async #archive(revision: number, digest: string): Promise<void> {
    const body=this.#archiveBody(revision,digest);
    // A thrown PUT can still be in flight even if a matching object appears.
    // Leave the caller's writer registered rather than declaring it drained.
    try { await this.archive.put(this.#archiveKey(revision),body,{onlyIf:new Headers({'If-None-Match':'*'})}); } catch { fail('snapshot archive write outcome unknown'); }
    if (!await this.#exact(revision,body)) fail('snapshot archive unavailable or differs');
  }
  #retiredArchiveKey():string { return `v2-ledger-retired-staging/${this.namespace}/stage.json`; }
  #retiredIntentKey():string { return `v2-ledger-retired-staging/${this.namespace}/intent.json`; }
  async #assertNoRetiredArchive():Promise<void> { if(await this.archive.head(this.#retiredIntentKey()) || await this.archive.head(this.#retiredArchiveKey()))fail('retired staging exists'); }
  async #retiredMac(fields:unknown[]):Promise<string> {
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const mac=await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)));
    return 'hmac-sha256:v2:'+Array.from(new Uint8Array(mac),x=>x.toString(16).padStart(2,'0')).join('');
  }
  #retiredRowsMatch(plan:ReturnType<typeof planRetiredLedgerProjection>['projection']):boolean {
    const snapshot=JSON.parse(this.#snapshot()) as [string,Array<[string,Array<Record<string,unknown>>]>];
    const expected:Record<string,Array<Record<string,unknown>>>={ledger_publications:plan.publications,ledger_deletions:plan.deletions,ledger_attempts:plan.attempts,ledger_quarantines:plan.quarantines,ledger_issuance_fences:[],ledger_capacity_reservations:[],ledger_operation_intents:[],ledger_absence_fences:[]};
    const sorted=(values:Array<Record<string,unknown>>)=>values.map(value=>JSON.stringify(value)).sort();
    return snapshot[1].length===Object.keys(expected).length && snapshot[1].every(([table,rows])=>Object.hasOwn(expected,table) && JSON.stringify(sorted(rows))===JSON.stringify(sorted(expected[table])));
  }
  /**
   * Install only an inert historical projection. There is no Ledger head or
   * authority genesis; the ordinary Ledger APIs and bootstrap remain closed.
   */
  async #retiredStage(input:RetiredLedgerInput,mode:'prepare'|'commit'|'verify'):Promise<{sourceAuthenticated:false;currentSourceVerified:false;quiescenceVerified:false;identityImported:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    if(this.#busy)fail('operation in flight');this.#busy=true;
    try {
      const dep=this.retiredMigration, lease=input?.lease;
      if(!dep || !/^sha256:[0-9a-f]{64}$/.test(dep.sourceNamespace) || !/^sha256:[0-9a-f]{64}$/.test(dep.controlNamespace) || new Set([dep.sourceNamespace,dep.controlNamespace,this.namespace]).size!==3 || !lease || typeof input.retirementId!=='string' || !/^[0-9a-f-]{36}$/i.test(input.retirementId) || !name(lease.id) || !Number.isSafeInteger(lease.epoch) || lease.epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(lease.capability) || !tag.test(lease.contextDigest) || !tag.test(lease.evidenceDigest) || await dep.actualTargetIdentity()!==this.namespace) fail('retired staging unavailable');
      const observation=structuredClone(await dep.read(input,this.namespace));
      if(!observation || observation.retirementId!==input.retirementId || observation.sourceNamespace!==dep.sourceNamespace || observation.controlNamespace!==dep.controlNamespace || !tag.test(observation.captureCommitment) || observation.sourceAuthenticated!==false || observation.currentSourceVerified!==false || observation.quiescenceVerified!==false || observation.importAuthorized!==false || observation.restoreAuthorized!==false || observation.activationAuthorized!==false) fail('retired observation differs');
      const assertBound=async()=>{const proof=await dep.assertBound(input,observation,this.namespace);if(!proof || proof.matched!==true || proof.targetNamespace!==this.namespace || proof.sourceNamespace!==dep.sourceNamespace || proof.controlNamespace!==dep.controlNamespace || proof.retirementId!==input.retirementId || proof.captureCommitment!==observation.captureCommitment || proof.currentSourceVerified!==false || proof.quiescenceVerified!==false || proof.importAuthorized!==false || proof.restoreAuthorized!==false || proof.activationAuthorized!==false)fail('retired proof unavailable');};
      if(mode==='prepare')await assertBound();
      const result=planRetiredLedgerProjection(observation), plan=result.projection;
      if(result.sourceAuthenticated!==false || result.importAuthorized!==false || result.activationAuthorized!==false || plan.quarantines.length || plan.attempts.some(row=>row.settled!==1)) fail('retired projection unavailable');
      const bundleDigest=await this.#retiredMac(['cygnus.v2-ledger-retired-bundle.v1',this.namespace,observation]);
      const verifier=await this.#retiredMac(['cygnus.v2-ledger-retired-lease.v1',this.namespace,lease.id,lease.epoch,lease.capability,lease.contextDigest,lease.evidenceDigest,bundleDigest]);
      const readArchive=async(key=this.#retiredArchiveKey())=>{const object=await this.archive.get(key);if(!object)return null;if(!Number.isSafeInteger(object.size)||object.size<1||object.size>4096)fail('retired archive differs');const body=await object.text();if(enc.encode(body).byteLength!==object.size)fail('retired archive differs');return body;};
      const archived=await readArchive(), intent=await readArchive(this.#retiredIntentKey());
      const intentFields=['cygnus.v2-ledger-retired-intent.v1',this.namespace,bundleDigest,verifier], intentBody=JSON.stringify([...intentFields,await this.#retiredMac(intentFields)]);
      if(intent!==null && intent!==intentBody)fail('retired intent differs');
      await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,null,true);
      if(mode!=='prepare' && !this.storage.sql.exec("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='ledger_migration_intent'").toArray().length)fail('retired staging unavailable');
      await this.#ensureInitialized();
      const sql=this.storage.sql, marker=()=>sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM ledger_migration_intent WHERE id=1').toArray()[0];
      const noOtherState=()=>!this.#head() && ['ledger_genesis_intent','ledger_dirty_admission','ledger_completed_receipts'].every(table=>!sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length);
      let current=marker();
      if(!current){
        if(mode!=='prepare')fail('retired staging unavailable');
        if(archived || intent || !noOtherState())fail('retired target not fresh');
        const initial=JSON.parse(this.#snapshot()) as [string,Array<[string,unknown[]]>];
        if(initial[1].some(([,rows])=>rows.length))fail('retired target not fresh');
        try{await this.archive.put(this.#retiredIntentKey(),intentBody,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{fail('retired intent write outcome unknown');}
        if(await readArchive(this.#retiredIntentKey())!==intentBody || await dep.actualTargetIdentity()!==this.namespace)fail('retired intent differs');
        this.storage.transactionSync(()=>{
          if(marker() || !noOtherState() || (JSON.parse(this.#snapshot()) as [string,Array<[string,unknown[]]>])[1].some(([,rows])=>rows.length))fail('retired target changed');
          const insert=(table:string,columns:string[],rows:Array<Record<string,unknown>>)=>{for(const row of rows)sql.exec(`INSERT INTO ${table} (${columns.join(',')}) VALUES (${columns.map(()=>'?').join(',')})`,...columns.map(column=>row[column] as SqlStorageValue));};
          insert('ledger_publications',['operation_id','path','version','item_id','digest','completed'],plan.publications);
          insert('ledger_deletions',['operation_id','path','version','deleted_at','completed'],plan.deletions);
          insert('ledger_attempts',['job_id','path','version','account_id','token_id','admission_id','receipt','settled'],plan.attempts);
          insert('ledger_quarantines',['path','job_id','account_id','token_id'],plan.quarantines);
          this.#checkCapacity(0);
          sql.exec("INSERT INTO ledger_migration_intent VALUES (1,?,?,?,?, 'retired_pending',NULL,NULL)",lease.id,lease.epoch,verifier,bundleDigest);
        });
        current=marker();
      }
      if(await readArchive(this.#retiredIntentKey())!==intentBody)fail('retired intent missing or differs');
      if(!current || current.lease_id!==lease.id || current.lease_epoch!==lease.epoch || current.verifier!==verifier || current.bundle_digest!==bundleDigest || !['retired_pending','retired_staged'].includes(current.phase) || current.authority_digest!==null || !noOtherState() || !this.#retiredRowsMatch(plan)) fail('retired staging differs');
      if(mode==='verify' && current.phase!=='retired_staged')fail('retired staging unavailable');
      if(current.phase==='retired_staged' && current.state_digest===null)fail('retired staging differs');
      if(current.phase==='retired_staged' && archived===null)fail('retired archive missing');
      const stateDigest=await this.#digest();
      if(current.state_digest!==null && current.state_digest!==stateDigest)fail('retired staging differs');
      if(current.state_digest===null){if(mode!=='prepare')fail('retired staging unavailable');sql.exec("UPDATE ledger_migration_intent SET state_digest=? WHERE id=1 AND phase='retired_pending' AND state_digest IS NULL",stateDigest);current=marker();if(!current || current.state_digest!==stateDigest)fail('retired staging changed');}
      const fields=['cygnus.v2-ledger-retired-stage.v1',this.namespace,bundleDigest,verifier,stateDigest], body=JSON.stringify([...fields,await this.#retiredMac(fields)]);
      if(archived!==null && archived!==body)fail('retired archive differs');
      if(mode==='prepare'){
        if(await dep.actualTargetIdentity()!==this.namespace || !noOtherState() || !this.#retiredRowsMatch(plan) || await this.#digest()!==stateDigest || JSON.stringify(marker())!==JSON.stringify(current))fail('retired staging changed');
        return {sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,identityImported:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
      }
      if(archived===null){if(mode==='verify')fail('retired archive missing');try{await this.archive.put(this.#retiredArchiveKey(),body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{fail('retired archive write outcome unknown');}}
      if(await readArchive()!==body)fail('retired archive differs');
      await assertBound();
      if(await dep.actualTargetIdentity()!==this.namespace || !noOtherState() || !this.#retiredRowsMatch(plan) || await this.#digest()!==stateDigest || JSON.stringify(marker())!==JSON.stringify(current))fail('retired staging changed');
      this.storage.transactionSync(()=>{
        if(JSON.stringify(marker())!==JSON.stringify(current) || !noOtherState() || !this.#retiredRowsMatch(plan))fail('retired staging changed');
        if(mode==='commit' && current!.phase==='retired_pending')sql.exec("UPDATE ledger_migration_intent SET phase='retired_staged' WHERE id=1 AND phase='retired_pending'");
      });
      return {sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,identityImported:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
    } finally {this.#busy=false;}
  }
  async prepareRetired(input:RetiredLedgerInput) { return {prepared:true as const,...await this.#retiredStage(input,'prepare')}; }
  async commitRetired(input:RetiredLedgerInput) { return {staged:true as const,...await this.#retiredStage(input,'commit')}; }
  /** Verify an already committed retired stage; never create or resume one. */
  async verifyRetiredStage(input:RetiredLedgerInput) { return {matched:true as const,...await this.#retiredStage(input,'verify')}; }
  /** Diagnose a retired stage without writing, retrying, or authorizing a restore. */
  async inspectRetiredStage(input:RetiredLedgerInput):Promise<{phase:'empty'|'intent_only'|'local_missing'|'pending'|'pending_with_stage'|'staged';sourceAuthenticated:false;currentSourceVerified:false;quiescenceVerified:false;identityImported:false;safeToRetry:false;restoreAuthorized:false;activationAuthorized:false}> {
    input=structuredClone(input);
    if(this.#busy)fail('operation in flight');this.#busy=true;
    try {
      const dep=this.retiredMigration,lease=input?.lease;
      if(!dep || !/^sha256:[0-9a-f]{64}$/.test(dep.sourceNamespace) || !/^sha256:[0-9a-f]{64}$/.test(dep.controlNamespace) || new Set([dep.sourceNamespace,dep.controlNamespace,this.namespace]).size!==3 || !lease || typeof input.retirementId!=='string' || !/^[0-9a-f-]{36}$/i.test(input.retirementId) || !name(lease.id) || !Number.isSafeInteger(lease.epoch) || lease.epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(lease.capability) || !tag.test(lease.contextDigest) || !tag.test(lease.evidenceDigest) || await dep.actualTargetIdentity()!==this.namespace)fail('retired inspection unavailable');
      const observation=structuredClone(await dep.read(input,this.namespace));
      if(!observation || observation.retirementId!==input.retirementId || observation.sourceNamespace!==dep.sourceNamespace || observation.controlNamespace!==dep.controlNamespace || !tag.test(observation.captureCommitment) || observation.sourceAuthenticated!==false || observation.currentSourceVerified!==false || observation.quiescenceVerified!==false || observation.importAuthorized!==false || observation.restoreAuthorized!==false || observation.activationAuthorized!==false)fail('retired observation differs');
      const projection=planRetiredLedgerProjection(observation);
      if(projection.sourceAuthenticated!==false || projection.importAuthorized!==false || projection.activationAuthorized!==false || projection.projection.quarantines.length || projection.projection.attempts.some(row=>row.settled!==1))fail('retired projection unavailable');
      const bundleDigest=await this.#retiredMac(['cygnus.v2-ledger-retired-bundle.v1',this.namespace,observation]);
      const verifier=await this.#retiredMac(['cygnus.v2-ledger-retired-lease.v1',this.namespace,lease.id,lease.epoch,lease.capability,lease.contextDigest,lease.evidenceDigest,bundleDigest]);
      const fields=['cygnus.v2-ledger-retired-intent.v1',this.namespace,bundleDigest,verifier],expectedIntent=JSON.stringify([...fields,await this.#retiredMac(fields)]);
      const read=async(key:string)=>{const object=await this.archive.get(key);if(!object)return null;if(!Number.isSafeInteger(object.size)||object.size<1||object.size>4096)fail('retired archive differs');const body=await object.text();if(enc.encode(body).byteLength!==object.size)fail('retired archive differs');return body;};
      const inspect=async()=>{
        const intent=await read(this.#retiredIntentKey()),stage=await read(this.#retiredArchiveKey());
        if((intent!==null && intent!==expectedIntent) || (stage!==null && intent===null))fail('retired inspection differs');
        let stageDigest:string|null=null;
        if(stage!==null){let value:unknown;try{value=JSON.parse(stage);}catch{return fail('retired archive differs');}
          if(!Array.isArray(value)||value.length!==6||JSON.stringify(value)!==stage||value[0]!=='cygnus.v2-ledger-retired-stage.v1'||value[1]!==this.namespace||value[2]!==bundleDigest||value[3]!==verifier||typeof value[4]!=='string'||!tag.test(value[4])||value[5]!==await this.#retiredMac(value.slice(0,5)))fail('retired archive differs');stageDigest=value[4];}
        await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,null,true);
        if(await this.storage.getAlarm()!==null || (await this.storage.list({limit:1})).size!==0)fail('retired inspection unavailable');
        const sql=this.storage.sql,objects=sql.exec<{type:string;name:string;sql:string}>("SELECT type,name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' AND NOT (type='table' AND name='_cf_KV') ORDER BY type,name").toArray();
        if(!objects.length)return {phase:intent===null?'empty':stage===null?'intent_only':'local_missing',intent,stage,marker:null,digest:null,objects:JSON.stringify(objects)} as const;
        const expected=[...this.#schema()].sort((a,b)=>a[0].localeCompare(b[0])||a[1].localeCompare(b[1]));
        if(objects.length!==expected.length || objects.some((row,index)=>row.type!==expected[index][0]||row.name!==expected[index][1]||row.sql!==expected[index][2]))fail('retired inspection unavailable');
        const identities=sql.exec<{namespace:string}>('SELECT namespace FROM ledger_identity WHERE id=1').toArray();
        if(identities.length!==1 || identities[0].namespace!==this.namespace || this.#head() || ['ledger_genesis_intent','ledger_dirty_admission','ledger_completed_receipts'].some(table=>sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length))fail('retired inspection unavailable');
        const markers=sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM ledger_migration_intent WHERE id=1').toArray();
        if(markers.length>1)fail('retired inspection unavailable');const marker=markers[0]??null;
        if(!marker){const empty=(JSON.parse(this.#snapshot()) as [string,Array<[string,unknown[]]>])[1].every(([,rows])=>rows.length===0);if(!empty)fail('retired inspection unavailable');return {phase:intent===null?'empty':stage===null?'intent_only':'local_missing',intent,stage,marker,digest:null,objects:JSON.stringify(objects)} as const;}
        if(intent!==expectedIntent || marker.lease_id!==lease.id || marker.lease_epoch!==lease.epoch || marker.verifier!==verifier || marker.bundle_digest!==bundleDigest || !['retired_pending','retired_staged'].includes(marker.phase) || marker.authority_digest!==null || !this.#retiredRowsMatch(projection.projection))fail('retired inspection differs');
        const digest=await this.#digest();if((marker.state_digest!==null && marker.state_digest!==digest)||(stageDigest!==null && stageDigest!==digest)||(stage!==null && marker.state_digest===null)||(marker.phase==='retired_staged' && (stage===null||marker.state_digest===null)))fail('retired inspection differs');
        return {phase:marker.phase==='retired_staged'?'staged':stage===null?'pending':'pending_with_stage',intent,stage,marker,digest,objects:JSON.stringify(objects)} as const;
      };
      const before=await inspect(),proof=await dep.assertBound(input,observation,this.namespace),after=await inspect();
      if(!proof || proof.matched!==true || proof.targetNamespace!==this.namespace || proof.sourceNamespace!==dep.sourceNamespace || proof.controlNamespace!==dep.controlNamespace || proof.retirementId!==input.retirementId || proof.captureCommitment!==observation.captureCommitment || proof.currentSourceVerified!==false || proof.quiescenceVerified!==false || proof.importAuthorized!==false || proof.restoreAuthorized!==false || proof.activationAuthorized!==false || await dep.actualTargetIdentity()!==this.namespace || JSON.stringify(after)!==JSON.stringify(before))fail('retired inspection changed');
      return {phase:before.phase,sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,identityImported:false,safeToRetry:false,restoreAuthorized:false,activationAuthorized:false};
    } finally {this.#busy=false;}
  }
  async #stable(admission: Admission): Promise<Head> {
    await this.#assert(admission);
    const h = this.#head(); if (!h || h.dirty || this.storage.sql.exec('SELECT id FROM ledger_dirty_admission LIMIT 1').toArray().length || this.storage.sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length) fail('history requires reconciliation');
    const digest = await this.#digest(), remote = await this.history.current();
    const body=this.#archiveBody(h.revision,digest);
    if (!await this.#exact(h.revision,body) || await this.archive.head(this.#archiveKey(h.revision+1))) fail('snapshot archive diverged');
    await this.#assert(admission);
    if (JSON.stringify(h) !== JSON.stringify(this.#head()) || h.state_digest !== digest || remote.revision !== h.revision || remote.digest !== h.digest || remote.stateDigest !== digest || await this.#digest() !== digest) fail('history diverged');
    return h;
  }
  /** Import only a bound, independently verified bundle; does not release the lease. */
  async bootstrapMigration(input:MigrationInput):Promise<{imported:true;activationAuthorized:false}> {
    input=structuredClone(input);
    if (this.#busy) fail('operation in flight');this.#busy=true;
    try {
      if (!this.migration || !this.history.assertMigrationReady || !this.history.bootstrapMigration || !input?.lease || !input.bundle || input.bundle.fields?.names?.targetLedgerNamespace!==this.namespace || await this.migration.actualTargetIdentity()!==this.namespace) fail('migration unavailable');
      await this.#assertNoRetiredArchive();
      const proofService=this.migration.proof,bundleDigest=await migrationBundleDigest(input.bundle), lease=input.lease;
      await proofService.assertBound(input);
      const plan=planLegacyLedgerImport(input.bundle);
      validateTargetIdentifiers(input.bundle);
      if (plan.quarantines.length || plan.attempts.some(row=>row.settled!==1)) fail('unresolved migration state');
      const fields=['cygnus.v2-ledger-migration-lease.v1',this.namespace,lease.id,lease.epoch,lease.capability,bundleDigest];
      const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const signed=await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(fields)));
      const verifier='hmac-sha256:v2:'+Array.from(new Uint8Array(signed),x=>x.toString(16).padStart(2,'0')).join('');
      const sql=this.storage.sql;
      const marker=()=>sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM ledger_migration_intent WHERE id=1').toArray()[0];
      const hasSchema=sql.exec("SELECT name FROM sqlite_schema WHERE type='table' AND name='ledger_migration_intent'").toArray().length!==0;
      if (hasSchema) await this.#ensureInitialized();
      let current=hasSchema?marker():undefined;
      if (current && (current.lease_id!==lease.id || current.lease_epoch!==lease.epoch || current.verifier!==verifier || current.bundle_digest!==bundleDigest || !['installed','complete'].includes(current.phase))) fail('migration intent differs');
      const expectedDigest=current ? await this.#digest() : null;
      if (current?.state_digest!==null && current?.state_digest!==undefined && current.state_digest!==expectedDigest) fail('migration state differs');
      const prefix=`v2-ledger-snapshots/${this.namespace}/`;
      await assertGenesisPrefix(this.archive,prefix,expectedDigest?{key:this.#archiveKey(0),body:this.#archiveBody(0,expectedDigest)}:null,true);
      const ready=await this.#proof(['cygnus.v2-ledger-migration-ready.v1',this.namespace,lease.id,lease.epoch,lease.capability,bundleDigest,expectedDigest]);
      await this.history.assertMigrationReady({...input,proof:ready,stateDigest:expectedDigest});
      await this.#assertNoRetiredArchive();
      await this.#ensureInitialized();
      if (!current) {
        const snapshot=JSON.parse(this.#snapshot()) as [string,Array<[string,unknown[]]>];
        if (this.#head() || snapshot[1].some(([,rows])=>rows.length) || sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length || sql.exec('SELECT id FROM ledger_dirty_admission LIMIT 1').toArray().length || sql.exec('SELECT admission_id FROM ledger_completed_receipts LIMIT 1').toArray().length) fail('migration requires fresh target');
        await proofService.assertBound(input);
        await assertGenesisPrefix(this.archive,prefix,null,true);
        this.storage.transactionSync(()=>{
          const fresh=JSON.parse(this.#snapshot()) as [string,Array<[string,unknown[]]>];
          if (marker() || this.#head() || fresh[1].some(([,rows])=>rows.length) || sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length || sql.exec('SELECT id FROM ledger_dirty_admission LIMIT 1').toArray().length || sql.exec('SELECT admission_id FROM ledger_completed_receipts LIMIT 1').toArray().length) fail('migration target changed');
          const insert=(table:string,columns:string[],rows:Array<Record<string,unknown>>)=>{
            for(const row of rows) sql.exec(`INSERT INTO ${table} (${columns.join(',')}) VALUES (${columns.map(()=>'?').join(',')})`,...columns.map(column=>row[column] as SqlStorageValue));
          };
          insert('ledger_publications',['operation_id','path','version','item_id','digest','completed'],plan.publications);
          insert('ledger_deletions',['operation_id','path','version','deleted_at','completed'],plan.deletions);
          insert('ledger_attempts',['job_id','path','version','account_id','token_id','admission_id','receipt','settled'],plan.attempts);
          insert('ledger_quarantines',['path','job_id','account_id','token_id'],plan.quarantines);
          this.#checkCapacity(0);
          sql.exec("INSERT INTO ledger_migration_intent VALUES (1,?,?,?,?, 'installed',NULL,NULL)",lease.id,lease.epoch,verifier,bundleDigest);
        });
        current=marker();
      }
      if (!current || current.lease_id!==lease.id || current.lease_epoch!==lease.epoch || current.verifier!==verifier || current.bundle_digest!==bundleDigest || !['installed','complete'].includes(current.phase)) fail('migration intent differs');
      const digest=await this.#digest();
      if (current.state_digest!==null && current.state_digest!==digest) fail('migration state differs');
      if (current.phase==='complete') {
        const h=this.#head(), remote=await this.history.current();
        if (!h || h.dirty || h.revision!==0 || h.state_digest!==digest || h.digest!==current.authority_digest || !remote || remote.revision!==0 || remote.digest!==h.digest || remote.stateDigest!==digest || !await this.#exact(0,this.#archiveBody(0,digest))) fail('migration genesis differs');
        await proofService.assertBound(input);
        return {imported:true,activationAuthorized:false};
      }
      if (this.#head()) fail('migration head already exists');
      sql.exec("UPDATE ledger_migration_intent SET state_digest=? WHERE id=1 AND phase='installed' AND (state_digest IS NULL OR state_digest=?)",digest,digest);
      const signature=await this.#proof(['cygnus.v2-ledger-migration-genesis.v1',this.namespace,lease.id,lease.epoch,lease.capability,bundleDigest,digest]);
      await this.#archive(0,digest);
      await assertGenesisPrefix(this.archive,prefix,{key:this.#archiveKey(0),body:this.#archiveBody(0,digest)},false);
      const genesis=await this.history.bootstrapMigration({...input,stateDigest:digest,proof:signature});
      await proofService.assertBound(input);
      await assertGenesisPrefix(this.archive,prefix,{key:this.#archiveKey(0),body:this.#archiveBody(0,digest)},false);
      if (!genesis || genesis.revision!==0 || genesis.stateDigest!==digest || !tag.test(genesis.digest) || digest!==await this.#digest()) fail('migration authority differs');
      this.storage.transactionSync(()=>{
        const m=marker();if (!m || m.phase!=='installed' || m.state_digest!==digest || m.bundle_digest!==bundleDigest || m.verifier!==verifier || this.#head()) fail('migration intent changed');
        sql.exec('INSERT INTO ledger_head VALUES (1,0,?,?,0)',genesis.digest,digest);
        sql.exec("UPDATE ledger_migration_intent SET phase='complete',authority_digest=? WHERE id=1",genesis.digest);
      });
      return {imported:true,activationAuthorized:false};
    } finally {this.#busy=false;}
  }
  /** Read-only, bundle-bound observation while the migration gate is held. */
  async observeMigrationGenesis(input:MigrationInput & {nonce:string}):Promise<{kind:'ledger'|'vault';namespace:string;bundleDigest:string;leaseId:string;leaseEpoch:number;revision:0;digest:string;stateDigest:string;nonce:string;signature:string}> {
    input=structuredClone(input);
    if(this.#busy) fail('operation in flight'); this.#busy=true;
    try {
      if(!this.migration || !this.history.assertMigrationReady || !input?.lease || !input.bundle || typeof input.nonce!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.nonce) || input.bundle.fields?.names?.targetLedgerNamespace!==this.namespace || await this.migration.actualTargetIdentity()!==this.namespace) fail('migration observation unavailable');
      await this.migration.proof.assertBound(input);
      const plan=planLegacyLedgerImport(input.bundle); validateTargetIdentifiers(input.bundle);
      const snapshot=JSON.parse(this.#snapshot()) as [string,Array<[string,Array<Record<string,unknown>>]>];
      const expected:Record<string,Array<Record<string,unknown>>>={ledger_publications:plan.publications,ledger_deletions:plan.deletions,ledger_attempts:plan.attempts,ledger_quarantines:plan.quarantines,ledger_issuance_fences:[],ledger_capacity_reservations:[],ledger_operation_intents:[],ledger_absence_fences:[]};
      for(const [table,rows] of snapshot[1]) {const ordered=(values:Array<Record<string,unknown>>)=>values.map(value=>JSON.stringify(value)).sort(); if(!Object.hasOwn(expected,table) || JSON.stringify(ordered(rows))!==JSON.stringify(ordered(expected[table]))) fail('migration observation inventory differs');}
      const sql=this.storage.sql,bundleDigest=await migrationBundleDigest(input.bundle), lease=input.lease;
      const noExtraState=()=>['ledger_genesis_intent','ledger_dirty_admission','ledger_completed_receipts'].every(table=>!sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length);
      if(!noExtraState()) fail('migration observation internal state differs');
      const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.key),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const mac=await crypto.subtle.sign('HMAC',key,enc.encode(JSON.stringify(['cygnus.v2-ledger-migration-lease.v1',this.namespace,lease.id,lease.epoch,lease.capability,bundleDigest])));
      const verifier='hmac-sha256:v2:'+Array.from(new Uint8Array(mac),x=>x.toString(16).padStart(2,'0')).join('');
      const marker=()=>sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM ledger_migration_intent WHERE id=1').toArray()[0];
      const first=marker(), head=this.#head(), digest=await this.#digest(), remote=await this.history.current();
      if(!first || first.phase!=='complete' || first.lease_id!==lease.id || first.lease_epoch!==lease.epoch || first.verifier!==verifier || first.bundle_digest!==bundleDigest || first.state_digest!==digest || !head || head.dirty || head.revision!==0 || head.state_digest!==digest || head.digest!==first.authority_digest || remote.revision!==0 || remote.digest!==head.digest || remote.stateDigest!==digest) fail('migration observation head differs');
      await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,{key:this.#archiveKey(0),body:this.#archiveBody(0,digest)},false);
      const ready=await this.#proof(['cygnus.v2-ledger-migration-ready.v1',this.namespace,lease.id,lease.epoch,lease.capability,bundleDigest,digest]);
      await this.history.assertMigrationReady({...input,proof:ready,stateDigest:digest});
      const observation={kind:'ledger' as const,namespace:this.namespace,bundleDigest,leaseId:lease.id,leaseEpoch:lease.epoch,revision:0 as const,digest:head.digest,stateDigest:digest,nonce:input.nonce};
      const signature=await this.#proof(['cygnus.v2-migration.genesis-observation.v1',observation.kind,observation.namespace,observation.bundleDigest,observation.leaseId,observation.leaseEpoch,observation.revision,observation.digest,observation.stateDigest,observation.nonce]);
      await this.migration.proof.assertBound(input);
      if(await this.migration.actualTargetIdentity()!==this.namespace || JSON.stringify(marker())!==JSON.stringify(first) || JSON.stringify(this.#head())!==JSON.stringify(head) || await this.#digest()!==digest || JSON.stringify(await this.history.current())!==JSON.stringify(remote) || !noExtraState()) fail('migration observation changed');
      return {...observation,signature};
    } finally {this.#busy=false;}
  }

  async #stablePaused(admission: Admission): Promise<Head> {
    await this.gate.assertReconcile(admission);
    const h=this.#head();
    if (!h || h.dirty || this.storage.sql.exec('SELECT id FROM ledger_dirty_admission LIMIT 1').toArray().length || this.storage.sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length) fail('history requires reconciliation');
    const digest=await this.#digest(), remote=await this.history.current(), body=this.#archiveBody(h.revision,digest);
    if (!await this.#exact(h.revision,body) || await this.archive.head(this.#archiveKey(h.revision+1))) fail('snapshot archive diverged');
    await this.gate.assertReconcile(admission);
    if (JSON.stringify(h)!==JSON.stringify(this.#head()) || h.state_digest!==digest || remote.revision!==h.revision || remote.digest!==h.digest || remote.stateDigest!==digest || digest!==await this.#digest()) fail('history diverged');
    return h;
  }
  async #run<T>(admission: Admission, write: boolean, f: () => T, expectedRevision?: number, chargeJob?: string, releaseJob = false, action?: Action): Promise<T> {
    if (this.#busy) fail('operation in flight');
    this.#busy = true;
    try {
      await this.#ensureInitialized();
      const h = await this.#stable(admission);
      if (!write) { const value = f(); await this.#stable(admission); return value; }
      if (!Number.isSafeInteger(h.revision + 1)) fail('revision exhausted');
      if (expectedRevision !== undefined && expectedRevision !== h.revision+1) fail('expected revision differs');
      await this.#proofKey();
      const verifier = await this.#admissionVerifier(admission);
      await this.#assert(admission);
      // Persist dirty and the mutation in one transaction; a failed validation
      // aborts both. A failed external archive leaves this state fenced.
      const result = this.storage.transactionSync(() => {
        if (JSON.stringify(this.#head()) !== JSON.stringify(h)) fail('head changed');
        const prior=this.#snapshot(), priorSize=enc.encode(prior).byteLength;
        this.storage.sql.exec("INSERT INTO ledger_dirty_admission VALUES (1,?,?,?,?,?,?,'mutation')",admission.id,admission.kind,admission.epoch,verifier,action?.step ?? null,action?.intentDigest ?? null);
        this.storage.sql.exec('UPDATE ledger_head SET dirty=1 WHERE id=1');
        const result = f();
        let after=this.#snapshot();
        if (after===prior && !action) {
          this.storage.sql.exec('UPDATE ledger_head SET dirty=0 WHERE id=1');
          this.storage.sql.exec('DELETE FROM ledger_dirty_admission WHERE id=1');
          return {value:result,changed:false};
        }
        if (action) {
          this.storage.sql.exec('INSERT INTO ledger_operation_intents VALUES (?,?,?,?)',admission.id,h.revision+1,action.step,action.intentDigest);
          after=this.#snapshot();
        }
        if (chargeJob) {
          const reservation=this.storage.sql.exec<{remaining:number;receipt_slots:number}>('SELECT remaining,receipt_slots FROM ledger_capacity_reservations WHERE job_id=?',chargeJob).toArray()[0];
          if (reservation) {
            const delta=Math.max(0,enc.encode(after).byteLength-priorSize);
            if (reservation.remaining<delta || reservation.receipt_slots<1) fail('issuer capacity exhausted');
            this.storage.sql.exec('UPDATE ledger_capacity_reservations SET remaining=remaining-?,receipt_slots=receipt_slots-1 WHERE job_id=?',delta,chargeJob);
          }
        }
        if (releaseJob && chargeJob) this.storage.sql.exec('DELETE FROM ledger_capacity_reservations WHERE job_id=?',chargeJob);
        // Capacity failure rolls back the mutation, receipt slot and dirty marker.
        this.#checkCapacity(1);
        return {value:result,changed:true};
      });
      if (!result.changed) return result.value;
      await this.#finishDirty(h,admission,verifier,false,action);
      return result.value;
    } finally { this.#busy = false; }
  }
  async #finishDirty(h: Head, admission: Admission, verifier: string, maintenance = false, action?: Action, phase: 'mutation'|'absence' = 'mutation'): Promise<void> {
    const matches=()=>this.storage.sql.exec('SELECT id FROM ledger_dirty_admission WHERE id=1 AND admission_id=? AND kind=? AND epoch=? AND verifier=? AND action_step IS ? AND intent_digest IS ? AND action_phase=?',admission.id,admission.kind,admission.epoch,verifier,action?.step ?? null,action?.intentDigest ?? null,phase).toArray().length===1;
    if (!matches()) fail('dirty admission differs');
    const digest = await this.#digest();
    const proof=maintenance ? await this.#dirtyProof(h.revision+1,h.digest,digest,admission) : undefined;
    await this.#archive(h.revision+1,digest);
    const record={revision:h.revision+1,previousDigest:h.digest,stateDigest:digest,admission};
    const next = maintenance ? await this.history.recordReconcile({...record,proof:proof!}) : await this.history.record(record);
    if (maintenance) await this.gate.assertReconcile(admission); else await this.#assert(admission);
    if (!next || next.revision!==h.revision+1 || next.stateDigest!==digest || !tag.test(next.digest) || await this.#digest()!==digest || !matches()) fail('journal acknowledgement differs');
    this.storage.transactionSync(() => {
      const current=this.#head();
      if (!current || current.revision!==h.revision || current.digest!==h.digest || current.state_digest!==h.state_digest || current.dirty!==1 || !matches()) fail('head changed');
      this.storage.sql.exec('UPDATE ledger_head SET revision=?,digest=?,state_digest=?,dirty=0 WHERE id=1',next.revision,next.digest,digest);
      this.storage.sql.exec('INSERT INTO ledger_completed_receipts VALUES (?,?,?,?,?,?,?,?,?,?)',admission.id,admission.kind,admission.epoch,verifier,next.revision,next.digest,digest,phase,action?.step ?? null,action?.intentDigest ?? null);
      this.storage.sql.exec('DELETE FROM ledger_dirty_admission WHERE id=1');
    });
  }
  /** Finish the exact journal write; never repeat the original mutation or provider call. */
  async reconcile(input: Admission | {admission:Admission;expectedRevision:number;step:string;intentDigest:string}, expectedRevision?: number): Promise<void> {
    input=structuredClone(input);
    if (this.#busy) fail('operation in flight'); this.#busy=true;
    try {
      const admission='admission' in input ? input.admission : input;
      const action='admission' in input ? {step:input.step,intentDigest:input.intentDigest} : undefined;
      if ('admission' in input) expectedRevision=input.expectedRevision;
      await this.#ensureInitialized();
      await this.gate.assertReconcile(admission);
      const h=this.#head(); if (!h) fail('no dirty operation');
      const verifier=await this.#admissionVerifier(admission);
      await this.gate.assertReconcile(admission);
      if (!h.dirty) {
        if (!Number.isSafeInteger(expectedRevision) || expectedRevision! < 1) fail('completed revision required');
        await this.#verifyCompleted(admission,verifier,expectedRevision!,'mutation',action);
        return;
      }
      if (expectedRevision !== undefined && expectedRevision !== h.revision+1) fail('dirty revision differs');
      await this.#finishDirty(h,admission,verifier,true,action);
    } finally { this.#busy=false; }
  }
  /**
   * Burn an undelivered issuer revision while the original admission remains
   * held in maintenance. This proves only ledger-step absence, never the
   * outcome of an issuer/provider request.
   */
  async fenceAbsent(input: {admission:Admission;expectedRevision:number;step:string;intentDigest:string;jobId:string}): Promise<void> {
    input=structuredClone(input);
    const allowed = input?.admission?.kind==='issuer-v2-dispatch' ? ['capacity','claim','receipt','complete'] : input?.admission?.kind==='vault-v2-mutation' ? ['vault-prepare-publication','vault-complete-publication','vault-prepare-deletion','vault-complete-deletion','vault-fence-never-issued'] : [];
    if (!input || !allowed.includes(input.step) || !version(input.expectedRevision) || !/^sha256:[0-9a-f]{64}$/.test(input.intentDigest) || !name(input.jobId)) fail('invalid absence fence');
    if (this.#busy) fail('operation in flight');this.#busy=true;
    try {
      await this.#ensureInitialized();await this.gate.assertReconcile(input.admission);
      const verifier=await this.#admissionVerifier(input.admission), action={step:input.step,intentDigest:input.intentDigest};
      const h=this.#head(); if (!h) fail('history unavailable');
      const fence=()=>this.storage.sql.exec('SELECT admission_id FROM ledger_absence_fences WHERE admission_id=? AND revision=? AND job_id=? AND action_step=? AND intent_digest=?',input.admission.id,input.expectedRevision,input.jobId,input.step,input.intentDigest).toArray().length===1;
      if (h.dirty) {
        if (h.revision+1!==input.expectedRevision || !fence()) fail('prior mutation requires reconciliation');
        await this.#finishDirty(h,input.admission,verifier,true,action,'absence');
        return;
      }
      if (h.revision===input.expectedRevision) {
        if (!fence()) fail('revision was not fenced absent');
        await this.#verifyCompleted(input.admission,verifier,input.expectedRevision,'absence',action,input.jobId);
        return;
      }
      if (h.revision+1!==input.expectedRevision) fail('absence revision differs');
      const prior=await this.#stablePaused(input.admission);
      await this.gate.assertReconcile(input.admission);
      this.storage.transactionSync(()=>{
        const sql=this.storage.sql;
        if (JSON.stringify(this.#head())!==JSON.stringify(prior) || sql.exec('SELECT admission_id FROM ledger_operation_intents WHERE admission_id=? AND revision=?',input.admission.id,input.expectedRevision).toArray().length) fail('absence state changed');
        const before=enc.encode(this.#snapshot()).byteLength;
        sql.exec("INSERT INTO ledger_dirty_admission VALUES (1,?,?,?,?,?,?,'absence')",input.admission.id,input.admission.kind,input.admission.epoch,verifier,input.step,input.intentDigest);
        sql.exec('UPDATE ledger_head SET dirty=1 WHERE id=1');
        sql.exec('INSERT INTO ledger_absence_fences VALUES (?,?,?,?,?)',input.admission.id,input.expectedRevision,input.jobId,input.step,input.intentDigest);
        const after=enc.encode(this.#snapshot()).byteLength;
        const reservation=sql.exec<{remaining:number;receipt_slots:number;admission_id:string}>('SELECT remaining,receipt_slots,admission_id FROM ledger_capacity_reservations WHERE job_id=?',input.jobId).toArray()[0];
        if (reservation) {
          const delta=Math.max(0,after-before);
          if ((reservation.admission_id!==input.admission.id && !(input.admission.kind==='vault-v2-mutation' && ['vault-prepare-publication','vault-complete-publication'].includes(input.step))) || reservation.remaining<delta || reservation.receipt_slots<1) fail('issuer capacity exhausted');
          sql.exec('UPDATE ledger_capacity_reservations SET remaining=remaining-?,receipt_slots=receipt_slots-1 WHERE job_id=?',delta,input.jobId);
        }
        this.#checkCapacity(1);
      });
      await this.#finishDirty(prior,input.admission,verifier,true,action,'absence');
    } finally {this.#busy=false;}
  }
  /** Only fresh empty namespace; nonempty migration needs separately verified source. */
  async bootstrapEmpty(admission: Admission): Promise<void> {
    admission=structuredClone(admission);
    if (this.#busy) fail('operation in flight'); this.#busy = true;
    try {
      await this.#assert(admission);
      await this.#assertNoRetiredArchive();
      if (admission.kind !== 'vault-v2-mutation') fail('bootstrap unavailable');
      // Inspect independent archive history before initializing the namespace.
      // Interrupted or completed genesis must use reconcileGenesis instead.
      await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,null,true);
      await this.#assert(admission);
      const proof=await this.#proof(['cygnus.v2-ledger-empty-ready.v1',this.namespace,admission.id,admission.kind,admission.epoch,admission.capability]);
      await this.history.assertBootstrapReady({admission,proof});
      await this.#assert(admission);
      await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,null,true);
      await this.#assertNoRetiredArchive();
      await this.#ensureInitialized();
      await this.#assert(admission); if (admission.kind !== 'vault-v2-mutation' || this.#head() || this.storage.sql.exec('SELECT id FROM ledger_migration_intent LIMIT 1').toArray().length) fail('bootstrap unavailable');
      const data = JSON.parse(this.#snapshot()) as [string, Array<[string, unknown[]]>];
      if (data[1].some(([,rows])=>rows.length)) fail('bootstrap requires empty ledger');
      await this.#proofKey();
      const digest = await this.#digest();
      const verifier=await this.#admissionVerifier(admission);
      await this.#assert(admission);
      await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,null,true);
      await this.#assert(admission);
      this.storage.transactionSync(()=>{
        if (this.#head() || this.storage.sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length) fail('bootstrap already in progress');
        this.storage.sql.exec('INSERT INTO ledger_genesis_intent VALUES (1,?,?,?,?,?)',admission.id,admission.kind,admission.epoch,verifier,digest);
      });
      await this.#finishGenesis(admission,verifier,digest,false);
    } finally { this.#busy = false; }
  }
  async #finishGenesis(admission: Admission, verifier: string, digest: string, maintenance: boolean): Promise<void> {
    const matches=()=>this.storage.sql.exec('SELECT id FROM ledger_genesis_intent WHERE id=1 AND admission_id=? AND kind=? AND epoch=? AND verifier=? AND state_digest=?',admission.id,admission.kind,admission.epoch,verifier,digest).toArray().length===1;
    if (!matches() || this.#head() || digest!==await this.#digest()) fail('genesis intent differs');
    const data=JSON.parse(this.#snapshot()) as [string, Array<[string, unknown[]]>];
    if (data[1].some(([,rows])=>rows.length)) fail('genesis inventory changed');
    const proof=maintenance ? await this.#proof(['cygnus.v2-ledger-genesis-proof.v1',this.namespace,digest,admission.id,admission.kind,admission.epoch,admission.capability]) : undefined;
    const prefix=`v2-ledger-snapshots/${this.namespace}/`,expected={key:this.#archiveKey(0),body:this.#archiveBody(0,digest)};
    await assertGenesisPrefix(this.archive,prefix,expected,true);
    await this.#archive(0,digest);
    await assertGenesisPrefix(this.archive,prefix,expected,false);
    const genesis=maintenance ? await this.history.bootstrapReconcile({stateDigest:digest,admission,proof:proof!}) : await this.history.bootstrap({stateDigest:digest,admission});
    if (maintenance) await this.gate.assertReconcile(admission); else await this.#assert(admission);
    await assertGenesisPrefix(this.archive,prefix,expected,false);
    if (!genesis || genesis.revision!==0 || genesis.stateDigest!==digest || !tag.test(genesis.digest) || digest!==await this.#digest() || !matches()) fail('genesis differs');
    this.storage.transactionSync(()=>{
      if (this.#head() || !matches()) fail('genesis changed');
      this.storage.sql.exec('INSERT INTO ledger_head VALUES (1,?,?,?,0)',0,genesis.digest,digest);
      this.storage.sql.exec("INSERT INTO ledger_completed_receipts VALUES (?,?,?,?,?,?,?,'genesis',NULL,NULL)",admission.id,admission.kind,admission.epoch,verifier,0,genesis.digest,digest);
      this.storage.sql.exec('DELETE FROM ledger_genesis_intent WHERE id=1');
    });
  }
  /** Only completes the existing empty genesis while maintenance holds the admission. */
  async reconcileGenesis(admission: Admission): Promise<void> {
    admission=structuredClone(admission);
    if (this.#busy) fail('operation in flight');this.#busy=true;
    try {
      await this.#ensureInitialized();
      await this.gate.assertReconcile(admission);
      const verifier=await this.#admissionVerifier(admission);
      const intent=this.storage.sql.exec<{state_digest:string}>('SELECT state_digest FROM ledger_genesis_intent WHERE id=1 AND admission_id=? AND kind=? AND epoch=? AND verifier=?',admission.id,admission.kind,admission.epoch,verifier).toArray()[0];
      if (!intent) { await this.#verifyCompleted(admission,verifier,0,'genesis'); return; }
      if (!tag.test(intent.state_digest)) fail('genesis intent differs');
      await this.gate.assertReconcile(admission);
      await this.#finishGenesis(admission,verifier,intent.state_digest,true);
    } finally { this.#busy=false; }
  }
  /** Verify all caller-persisted actions against one authenticated current
   * snapshot. Older receipt rows alone are not independent high-water proof. */
  async verifyCommittedBatch(input: {admission:Admission;intents:Array<{revision:number;step:string;intentDigest:string}>}): Promise<void> {
    input=structuredClone(input);
    if (this.#busy) fail('operation in flight'); this.#busy=true;
    try {
      if (!input || !Array.isArray(input.intents) || !input.intents.length || input.intents.length>100 || input.intents.some((x,i,a)=>!version(x.revision) || typeof x.step!=='string' || !/^sha256:[0-9a-f]{64}$/.test(x.intentDigest) || (i>0 && x.revision!==a[i-1].revision+1))) fail('invalid completed batch');
      await this.#ensureInitialized(); await this.gate.assertReconcile(input.admission);
      const verifier=await this.#admissionVerifier(input.admission), last=input.intents[input.intents.length-1];
      await this.#verifyCompleted(input.admission,verifier,last.revision,'mutation',{step:last.step,intentDigest:last.intentDigest});
      const head=this.#head(), digest=await this.#digest();
      for (const action of input.intents) {
        if (this.storage.sql.exec('SELECT admission_id FROM ledger_operation_intents WHERE admission_id=? AND revision=? AND action_step=? AND intent_digest=?',input.admission.id,action.revision,action.step,action.intentDigest).toArray().length!==1) fail('completed batch differs');
      }
      await this.gate.assertReconcile(input.admission);
      if (JSON.stringify(head)!==JSON.stringify(this.#head()) || digest!==await this.#digest()) fail('completed batch changed');
    } finally { this.#busy=false; }
  }

  /** Acknowledges only the exact previously committed head under its live paused admission. */
  async #verifyCompleted(admission: Admission, verifier: string, revision: number, phase: 'genesis'|'mutation'|'absence', action?: Action, jobId?: string): Promise<void> {
    const sql=this.storage.sql;
    const get=()=>sql.exec<{digest:string;state_digest:string}>('SELECT digest,state_digest FROM ledger_completed_receipts WHERE admission_id=? AND kind=? AND epoch=? AND verifier=? AND revision=? AND phase=? AND action_step IS ? AND intent_digest IS ?',admission.id,admission.kind,admission.epoch,verifier,revision,phase,action?.step ?? null,action?.intentDigest ?? null).toArray()[0];
    const receipt=get(), head=this.#head();
    if (!receipt || !head || head.dirty || head.revision!==revision || head.digest!==receipt.digest || head.state_digest!==receipt.state_digest ||
        sql.exec('SELECT id FROM ledger_dirty_admission LIMIT 1').toArray().length || sql.exec('SELECT id FROM ledger_genesis_intent LIMIT 1').toArray().length) fail('completed receipt differs');
    if (action && phase==='mutation' && !sql.exec('SELECT admission_id FROM ledger_operation_intents WHERE admission_id=? AND revision=? AND action_step=? AND intent_digest=?',admission.id,revision,action.step,action.intentDigest).toArray().length) fail('completed intent differs');
    if (action && phase==='absence' && !sql.exec('SELECT admission_id FROM ledger_absence_fences WHERE admission_id=? AND revision=? AND job_id=? AND action_step=? AND intent_digest=?',admission.id,revision,jobId ?? null,action.step,action.intentDigest).toArray().length) fail('absence intent differs');
    const digest=await this.#digest(), body=this.#archiveBody(revision,digest);
    if (digest!==receipt.state_digest || !await this.#exact(revision,body) || await this.archive.head(this.#archiveKey(revision+1))) fail('completed archive differs');
    if (phase==='genesis') await assertGenesisPrefix(this.archive,`v2-ledger-snapshots/${this.namespace}/`,{key:this.#archiveKey(0),body},false);
    // A completed genesis retry must also revalidate the authority's entire
    // genesis prefix, not only its ordinary current-head/next-key check.
    const remote=phase==='genesis' ? await this.history.bootstrapReconcile({stateDigest:digest,admission,proof:await this.#proof(['cygnus.v2-ledger-genesis-proof.v1',this.namespace,digest,admission.id,admission.kind,admission.epoch,admission.capability])}) : await this.history.current();
    await this.gate.assertReconcile(admission);
    if (!remote || remote.revision!==revision || remote.digest!==receipt.digest || remote.stateDigest!==digest || JSON.stringify(head)!==JSON.stringify(this.#head()) || JSON.stringify(receipt)!==JSON.stringify(get()) || digest!==await this.#digest()) fail('completed authority differs');
  }
  /** Caller may persist this under the same exclusive admission before dispatch. */
  nextRevision(input: {admission: Admission}): Promise<number> {
    input=structuredClone(input);
    if (this.#busy) return Promise.reject(new Error('v2 ledger: operation in flight'));
    this.#busy=true;
    return (async()=>{
      try {
        await this.#ensureInitialized();
        const head=await this.#stable(input.admission);
        if (!Number.isSafeInteger(head.revision+1)) fail('revision exhausted');
        return head.revision+1;
      } finally { this.#busy=false; }
    })();
  }
  /** Caller must hold this exclusive admission through the cancellation commit. */
  assertNeverIssued(input: WithAdmission<{path:string;jobId:string;version:number}>): Promise<void> {
    input=structuredClone(input);
    if (input?.admission?.kind!=='vault-v2-mutation' || !name(input.path) || !name(input.jobId) || !version(input.version)) fail('invalid never-issued proof');
    return this.#run(input.admission,false,()=>{
      const sql=this.storage.sql;
      if (sql.exec('SELECT job_id FROM ledger_attempts WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.jobId,input.path,input.version).toArray().length ||
          sql.exec('SELECT path FROM ledger_publications WHERE path=? AND version>=? LIMIT 1',input.path,input.version).toArray().length ||
          sql.exec('SELECT path FROM ledger_quarantines WHERE path=? LIMIT 1',input.path).toArray().length) fail('issuer attempt, publication or quarantine exists');
    });
  }
  /** Persist a permanent denial before acknowledging a never-issued cancellation. */
  async fenceNeverIssued(input: WithAdmission<{path:string;jobId:string;version:number;expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    if (input?.admission?.kind!=='vault-v2-mutation' || !name(input.path) || !name(input.jobId) || !version(input.version)) fail('invalid never-issued fence');
    if (!version(input.expectedRevision)) fail('invalid expected revision');
    const action=await this.#intent('vault-fence-never-issued',input.jobId,[input.path,input.version],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql;
      const existing=sql.exec<{path:string;job_id:string;version:number}>('SELECT path,job_id,version FROM ledger_issuance_fences WHERE job_id=? OR (path=? AND version=?)',input.jobId,input.path,input.version).toArray();
      if (existing.length) {
        if (existing.length!==1 || existing[0].path!==input.path || existing[0].job_id!==input.jobId || existing[0].version!==input.version) fail('issuance fence differs');
        return;
      }
      if (sql.exec('SELECT job_id FROM ledger_attempts WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.jobId,input.path,input.version).toArray().length ||
          sql.exec('SELECT path FROM ledger_publications WHERE path=? AND version>=? LIMIT 1',input.path,input.version).toArray().length ||
          sql.exec('SELECT path FROM ledger_quarantines WHERE path=? LIMIT 1',input.path).toArray().length) fail('issuer attempt, publication or quarantine exists');
      sql.exec('INSERT INTO ledger_issuance_fences VALUES (?,?,?)',input.path,input.jobId,input.version);
    },input.expectedRevision,undefined,false,action);
  }
  publicationHighWater(input: WithAdmission<{path:string}>): Promise<number> {
    input=structuredClone(input);
    if (!name(input?.path)) fail('invalid path');
    return this.#run(input.admission,false,()=>this.storage.sql.exec<{version:number}>('SELECT COALESCE(MAX(version),0) AS version FROM ledger_publications WHERE path=?',input.path).one().version);
  }
  publicationRecord(input: WithAdmission<{operationId:string}>): Promise<{path:string;version:number}|null> {
    input=structuredClone(input);
    if (!name(input?.operationId)) fail('invalid operation');
    return this.#run(input.admission,false,()=>this.storage.sql.exec<{path:string;version:number}>('SELECT path,version FROM ledger_publications WHERE operation_id=?',input.operationId).toArray()[0] ?? null);
  }
  /** Current publication and both attempts under the next issuer admission. */
  async assertSuccessorPublication(input:WithAdmission<{path:string;previousJobId:string;previousVersion:number;nextJobId:string;nextVersion:number;accountId:string;serviceTokenId:string;itemId:string;itemDigest:string;receiptDigest:string}>):Promise<void>{
    const x=structuredClone(input),uuid=(v:unknown)=>typeof v==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
    if(!x || x.admission?.kind!=='issuer-v2-dispatch' || x.admission.id!==`issuer:${x.nextJobId}` || !uuid(x.previousJobId) || !uuid(x.nextJobId) || x.previousJobId===x.nextJobId || !name(x.path) || !version(x.previousVersion) || !version(x.nextVersion) || x.nextVersion!==x.previousVersion+1 || typeof x.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(x.accountId) || typeof x.serviceTokenId!=='string' || !uuid(x.serviceTokenId.toLowerCase()) || !name(x.itemId) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x.itemDigest) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x.receiptDigest))fail('invalid successor publication');
    return this.#run(x.admission,false,()=>{
      const sql=this.storage.sql,account=x.accountId.toLowerCase(),token=x.serviceTokenId.toLowerCase();
      const prior=sql.exec<{path:string;version:number;item_id:string;digest:string;completed:number}>('SELECT path,version,item_id,digest,completed FROM ledger_publications WHERE operation_id=?',x.previousJobId).toArray();
      const attempts=sql.exec<{job_id:string;path:string;version:number;account_id:string;token_id:string;admission_id:string;receipt:string|null;settled:number}>('SELECT job_id,path,version,account_id,token_id,admission_id,receipt,settled FROM ledger_attempts WHERE job_id IN (?,?) ORDER BY job_id',x.previousJobId,x.nextJobId).toArray();
      const old=attempts.find(row=>row.job_id===x.previousJobId),next=attempts.find(row=>row.job_id===x.nextJobId),capacity=sql.exec<{path:string;version:number;admission_id:string;attempt_slot:number}>('SELECT path,version,admission_id,attempt_slot FROM ledger_capacity_reservations WHERE job_id=?',x.nextJobId).toArray();
      if(prior.length!==1 || prior[0].path!==x.path || prior[0].version!==x.previousVersion || prior[0].item_id!==x.itemId || prior[0].digest!==x.itemDigest || prior[0].completed!==1 || attempts.length!==2 || !old || old.path!==x.path || old.version!==x.previousVersion || old.account_id!==account || old.token_id!==token || old.receipt!==x.receiptDigest || old.settled!==1 || !next || next.path!==x.path || next.version!==x.nextVersion || next.account_id!==account || next.token_id!==token || next.admission_id!==x.admission.id || next.receipt!==null || next.settled!==0 || capacity.length!==1 || capacity[0].path!==x.path || capacity[0].version!==x.nextVersion || capacity[0].admission_id!==x.admission.id || capacity[0].attempt_slot!==0)fail('successor publication differs');
      if(sql.exec('SELECT path FROM ledger_quarantines WHERE path=? OR (account_id=? AND token_id=?) LIMIT 1',x.path,account,token).toArray().length || sql.exec('SELECT operation_id FROM ledger_deletions WHERE path=? AND version=? LIMIT 1',x.path,x.previousVersion).toArray().length || sql.exec('SELECT operation_id FROM ledger_publications WHERE path=? AND (version>? OR completed=0) LIMIT 1',x.path,x.previousVersion).toArray().length || sql.exec('SELECT job_id FROM ledger_attempts WHERE settled=0 AND job_id!=? AND (path=? OR (account_id=? AND token_id=?)) LIMIT 1',x.nextJobId,x.path,account,token).toArray().length)fail('successor publication fenced');
    });
  }
  async preparePublication(input: WithAdmission<Publication & {expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    validatePublication(input); if (input.admission?.kind !== 'vault-v2-mutation') fail('invalid admission');
    if (!version(input.expectedRevision)) fail('invalid expected revision');
    const action=await this.#intent('vault-prepare-publication',input.operationId,[input.path,input.version,input.itemId,input.digest],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql;
      const row=sql.exec<{path:string;version:number;item_id:string;digest:string}>('SELECT path,version,item_id,digest FROM ledger_publications WHERE operation_id=?',input.operationId).toArray()[0];
      if (row) { if (row.path!==input.path || row.version!==input.version || row.item_id!==input.itemId || row.digest!==input.digest) fail('publication differs'); return; }
      const reservation=sql.exec<{path:string;version:number;publication_slot:number}>('SELECT path,version,publication_slot FROM ledger_capacity_reservations WHERE job_id=?',input.operationId).toArray()[0];
      const issuer=sql.exec<{path:string;version:number;settled:number}>('SELECT path,version,settled FROM ledger_attempts WHERE job_id=?',input.operationId).toArray()[0];
      if (reservation && (!issuer || issuer.settled!==1 || reservation.path!==input.path || reservation.version!==input.version || reservation.publication_slot!==1)) fail('issuer publication reservation differs');
      if (issuer && (!reservation || issuer.path!==input.path || issuer.version!==input.version || issuer.settled!==1)) fail('issuer publication capacity missing');
      if (sql.exec('SELECT path FROM ledger_quarantines WHERE path=?',input.path).toArray().length || sql.exec('SELECT path FROM ledger_publications WHERE path=? AND completed=0',input.path).toArray().length) fail('publication fenced');
      if (sql.exec('SELECT job_id FROM ledger_attempts WHERE path=? AND settled=0 AND (job_id!=? OR version!=?)',input.path,input.operationId,input.version).toArray().length) fail('issuer attempt unresolved');
      const high=sql.exec<{version:number}>('SELECT COALESCE(MAX(version),0) AS version FROM ledger_publications WHERE path=?',input.path).one().version;
      if (input.version<=high) fail('publication below high-water');
      sql.exec('INSERT INTO ledger_publications VALUES (?,?,?,?,?,0)',input.operationId,input.path,input.version,input.itemId,input.digest);
      if (reservation) sql.exec('UPDATE ledger_capacity_reservations SET publication_slot=0 WHERE job_id=?',input.operationId);
    },input.expectedRevision,input.operationId,false,action);
  }
  async completePublication(input: WithAdmission<Publication & {expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    validatePublication(input); if (input.admission?.kind !== 'vault-v2-mutation') fail('invalid admission');
    if (!version(input.expectedRevision)) fail('invalid expected revision');
    const action=await this.#intent('vault-complete-publication',input.operationId,[input.path,input.version,input.itemId,input.digest],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql;
      const reservation=sql.exec<{path:string;version:number;publication_slot:number}>('SELECT path,version,publication_slot FROM ledger_capacity_reservations WHERE job_id=?',input.operationId).toArray()[0];
      if (reservation && (reservation.path!==input.path || reservation.version!==input.version || reservation.publication_slot!==0)) fail('issuer publication reservation differs');
      const rows=sql.exec('UPDATE ledger_publications SET completed=1 WHERE operation_id=? AND path=? AND version=? AND item_id=? AND digest=? RETURNING operation_id',input.operationId,input.path,input.version,input.itemId,input.digest).toArray();
      if (rows.length!==1) fail('publication differs');
    },input.expectedRevision,input.operationId,true,action);
  }
  deletionStatus(input: WithAdmission<{path:string;version:number}>): Promise<(Deletion & {completed:boolean})|null> {
    input=structuredClone(input);
    if (!name(input?.path) || !version(input.version)) fail('invalid deletion lookup');
    return this.#run(input.admission,false,()=>{
      const r=this.storage.sql.exec<{operation_id:string;path:string;version:number;deleted_at:string;completed:number}>('SELECT * FROM ledger_deletions WHERE path=? AND version=?',input.path,input.version).toArray()[0];
      return r ? {operationId:r.operation_id,path:r.path,version:r.version,deletedAt:r.deleted_at,completed:!!r.completed} : null;
    });
  }
  deletionStatuses(input: WithAdmission<{path:string;versions:number[]}>): Promise<Array<Deletion & {completed:boolean}>> {
    input=structuredClone(input);
    if (!name(input?.path) || !Array.isArray(input.versions) || input.versions.length>100 || input.versions.some(v=>!version(v))) fail('invalid deletion lookup');
    return this.#run(input.admission,false,()=>{
      const wanted=new Set(input.versions);
      return this.storage.sql.exec<{operation_id:string;path:string;version:number;deleted_at:string;completed:number}>('SELECT * FROM ledger_deletions WHERE path=? ORDER BY version',input.path).toArray().filter(r=>wanted.has(r.version)).map(r=>({operationId:r.operation_id,path:r.path,version:r.version,deletedAt:r.deleted_at,completed:!!r.completed}));
    });
  }
  async prepareDeletion(input: WithAdmission<Deletion & {expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    validateDeletion(input); if (input.admission?.kind !== 'vault-v2-mutation') fail('invalid admission');
    if (!version(input.expectedRevision)) fail('invalid expected revision');
    const action=await this.#intent('vault-prepare-deletion',input.operationId,[input.path,input.version,input.deletedAt],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql, old=sql.exec<{operation_id:string;deleted_at:string}>('SELECT operation_id,deleted_at FROM ledger_deletions WHERE path=? AND version=?',input.path,input.version).toArray()[0];
      if (old) { if (old.operation_id!==input.operationId || old.deleted_at!==input.deletedAt) fail('deletion differs'); return; }
      sql.exec('INSERT INTO ledger_deletions VALUES (?,?,?,?,0)',input.operationId,input.path,input.version,input.deletedAt);
    },input.expectedRevision,undefined,false,action);
  }
  async completeDeletion(input: WithAdmission<Deletion & {expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    validateDeletion(input); if (input.admission?.kind !== 'vault-v2-mutation') fail('invalid admission');
    if (!version(input.expectedRevision)) fail('invalid expected revision');
    const action=await this.#intent('vault-complete-deletion',input.operationId,[input.path,input.version,input.deletedAt],input.intentDigest);
    return this.#run(input.admission,true,()=>{ if (this.storage.sql.exec('UPDATE ledger_deletions SET completed=1 WHERE operation_id=? AND path=? AND version=? AND deleted_at=? RETURNING operation_id',input.operationId,input.path,input.version,input.deletedAt).toArray().length!==1) fail('deletion differs'); },input.expectedRevision,undefined,false,action);
  }
  async reserveIssuerCapacity(input: WithAdmission<{jobId:string;path:string;version:number;expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    if (!input || input.admission?.kind!=='issuer-v2-dispatch' || !name(input.jobId) || !name(input.path) || !version(input.version) || !version(input.expectedRevision)) fail('invalid capacity reservation');
    const action=await this.#intent('capacity',input.jobId,[input.path,input.version],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql;
      const old=sql.exec<{path:string;version:number;admission_id:string}>('SELECT path,version,admission_id FROM ledger_capacity_reservations WHERE job_id=?',input.jobId).toArray()[0];
      if (old) { if(old.path!==input.path || old.version!==input.version || old.admission_id!==input.admission.id) fail('capacity reservation differs');return; }
      if (sql.exec('SELECT job_id FROM ledger_attempts WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.jobId,input.path,input.version).toArray().length ||
          sql.exec('SELECT job_id FROM ledger_issuance_fences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.jobId,input.path,input.version).toArray().length ||
          sql.exec('SELECT path FROM ledger_quarantines WHERE path=? LIMIT 1',input.path).toArray().length ||
          sql.exec('SELECT path FROM ledger_publications WHERE path=? AND version>=? LIMIT 1',input.path,input.version).toArray().length) fail('capacity target fenced');
      sql.exec('INSERT INTO ledger_capacity_reservations VALUES (?,?,?,?,32768,1,1,5)',input.jobId,input.path,input.version,input.admission.id);
    },input.expectedRevision,undefined,false,action);
  }
  async claimIssue(input: WithAdmission<Attempt & {expectedRevision:number;intentDigest:string}>): Promise<boolean> {
    input=structuredClone(input);
    if (!input || input.admission?.kind !== 'issuer-v2-dispatch' || !name(input.jobId) || !name(input.path) || !version(input.version) || !version(input.expectedRevision) || typeof input.accountId !== 'string' || !/^[0-9a-f]{32}$/i.test(input.accountId) || typeof input.serviceTokenId !== 'string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(input.serviceTokenId)) fail('invalid issue claim');
    const action=await this.#intent('claim',input.jobId,[input.path,input.version,input.accountId.toLowerCase(),input.serviceTokenId.toLowerCase()],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql, account=input.accountId.toLowerCase(), token=input.serviceTokenId.toLowerCase();
      if (sql.exec('SELECT job_id FROM ledger_attempts WHERE job_id=?',input.jobId).toArray().length) return false;
      if (sql.exec('SELECT job_id FROM ledger_issuance_fences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.jobId,input.path,input.version).toArray().length) fail('issuance was fenced');
      const capacity=sql.exec<{path:string;version:number;admission_id:string;attempt_slot:number}>('SELECT path,version,admission_id,attempt_slot FROM ledger_capacity_reservations WHERE job_id=?',input.jobId).toArray()[0];
      if (!capacity || capacity.path!==input.path || capacity.version!==input.version || capacity.admission_id!==input.admission.id || capacity.attempt_slot!==1) fail('issuer capacity reservation missing');
      if (sql.exec('SELECT path FROM ledger_quarantines WHERE path=? OR (account_id=? AND token_id=?)',input.path,account,token).toArray().length || sql.exec('SELECT job_id FROM ledger_attempts WHERE settled=0 AND (path=? OR (account_id=? AND token_id=?))',input.path,account,token).toArray().length) fail('target fenced');
      const high=sql.exec<{version:number}>('SELECT COALESCE(MAX(version),0) AS version FROM ledger_publications WHERE path=?',input.path).one().version;
      if (input.version<=high) fail('issuer version below high-water');
      sql.exec('INSERT INTO ledger_attempts VALUES (?,?,?,?,?,?,NULL,0)',input.jobId,input.path,input.version,account,token,input.admission.id);
      sql.exec('UPDATE ledger_capacity_reservations SET attempt_slot=0 WHERE job_id=?',input.jobId);
      return true;
    },input.expectedRevision,input.jobId,false,action);
  }
  /** Proof-only: the exact uncompleted attempt and its capacity remain held. */
  async assertIssuerClaim(input: WithAdmission<Attempt>): Promise<void> {
    const captured = structuredClone(input);
    if (!captured || captured.admission?.kind !== 'issuer-v2-dispatch' || captured.admission.id !== `issuer:${captured.jobId}` ||
        !name(captured.jobId) || !name(captured.path) || !version(captured.version) || !/^[0-9a-f]{32}$/i.test(captured.accountId) ||
        !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(captured.serviceTokenId)) fail('invalid issuer claim proof');
    return this.#run(captured.admission,false,()=>{
      const attempt=this.storage.sql.exec<{path:string;version:number;account_id:string;token_id:string;admission_id:string;receipt:string|null;settled:number}>('SELECT path,version,account_id,token_id,admission_id,receipt,settled FROM ledger_attempts WHERE job_id=?',captured.jobId).toArray();
      const capacity=this.storage.sql.exec<{path:string;version:number;admission_id:string;attempt_slot:number}>('SELECT path,version,admission_id,attempt_slot FROM ledger_capacity_reservations WHERE job_id=?',captured.jobId).toArray();
      if (attempt.length!==1 || capacity.length!==1 || attempt[0].path!==captured.path || attempt[0].version!==captured.version ||
          attempt[0].account_id!==captured.accountId.toLowerCase() || attempt[0].token_id!==captured.serviceTokenId.toLowerCase() ||
          attempt[0].admission_id!==captured.admission.id || attempt[0].receipt!==null || attempt[0].settled!==0 ||
          capacity[0].path!==captured.path || capacity[0].version!==captured.version || capacity[0].admission_id!==captured.admission.id || capacity[0].attempt_slot!==0) fail('issuer claim differs');
    });
  }
  /** Maintenance proof only; never changes a claim or authorizes reissuance. */
  async assertIssuerClaimReconcile(input: WithAdmission<Attempt>): Promise<void> {
    const x=structuredClone(input);
    if (!x || x.admission?.kind!=='issuer-v2-dispatch' || x.admission.id!==`issuer:${x.jobId}` || !name(x.jobId) || !name(x.path) || !version(x.version) || !/^[0-9a-f]{32}$/i.test(x.accountId) || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(x.serviceTokenId)) fail('invalid issuer claim proof');
    if(this.#busy) fail('operation in flight');this.#busy=true;
    try {
      await this.#ensureInitialized();const before=await this.#stablePaused(x.admission);
      const rows=this.storage.sql.exec<{path:string;version:number;account_id:string;token_id:string;admission_id:string;receipt:string|null;settled:number}>('SELECT path,version,account_id,token_id,admission_id,receipt,settled FROM ledger_attempts WHERE job_id=?',x.jobId).toArray();
      const capacity=this.storage.sql.exec<{path:string;version:number;admission_id:string;attempt_slot:number}>('SELECT path,version,admission_id,attempt_slot FROM ledger_capacity_reservations WHERE job_id=?',x.jobId).toArray();
      if(rows.length!==1 || capacity.length!==1 || rows[0].path!==x.path || rows[0].version!==x.version || rows[0].account_id!==x.accountId.toLowerCase() || rows[0].token_id!==x.serviceTokenId.toLowerCase() || rows[0].admission_id!==x.admission.id || rows[0].receipt!==null || rows[0].settled!==0 || capacity[0].path!==x.path || capacity[0].version!==x.version || capacity[0].admission_id!==x.admission.id || capacity[0].attempt_slot!==0) fail('issuer claim differs');
      const after=await this.#stablePaused(x.admission);if(JSON.stringify(after)!==JSON.stringify(before))fail('issuer claim changed');
    } finally {this.#busy=false;}
  }
  async recordReceipt(input: WithAdmission<{jobId:string;digest:string;expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    if (input?.admission?.kind!=='issuer-v2-dispatch' || !name(input.jobId) || !version(input.expectedRevision) || !tag.test(input.digest)) fail('invalid receipt');
    const action=await this.#intent('receipt',input.jobId,[input.digest],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      const sql=this.storage.sql, old=sql.exec<{receipt:string|null;settled:number}>('SELECT receipt,settled FROM ledger_attempts WHERE job_id=? AND admission_id=?',input.jobId,input.admission.id).toArray()[0];
      if (!old || old.settled || (old.receipt!==null && old.receipt!==input.digest) || !sql.exec('SELECT job_id FROM ledger_capacity_reservations WHERE job_id=? AND admission_id=?',input.jobId,input.admission.id).toArray().length) fail('receipt differs');
      sql.exec('UPDATE ledger_attempts SET receipt=? WHERE job_id=?',input.digest,input.jobId);
    },input.expectedRevision,input.jobId,false,action);
  }
  async completeIssue(input: WithAdmission<{jobId:string;expectedRevision:number;intentDigest:string}>): Promise<void> {
    input=structuredClone(input);
    if (input?.admission?.kind!=='issuer-v2-dispatch' || !name(input.jobId) || !version(input.expectedRevision)) fail('invalid issue completion');
    const action=await this.#intent('complete',input.jobId,[],input.intentDigest);
    return this.#run(input.admission,true,()=>{
      if (!this.storage.sql.exec('SELECT job_id FROM ledger_capacity_reservations WHERE job_id=? AND admission_id=?',input.jobId,input.admission.id).toArray().length || this.storage.sql.exec('UPDATE ledger_attempts SET settled=1 WHERE job_id=? AND admission_id=? AND receipt IS NOT NULL RETURNING job_id',input.jobId,input.admission.id).toArray().length!==1) fail('issue differs');
    },input.expectedRevision,input.jobId,false,action);
  }
}
