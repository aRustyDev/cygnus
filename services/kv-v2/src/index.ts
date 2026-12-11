import { retainRetiredVaultInventory, redactTables, type CaptureScope } from '../../shared/v2-retired-vault-capture';
import { WorkerEntrypoint } from 'cloudflare:workers';
import { Vault, VAULT_SCHEMA } from '../../kv/src/index';
import { signSecret, verifySecret } from '../../shared/integrity';
import { targetIdentity, migrationBundleDigest, assertGenesisPrefix, type MigrationInput, type BoundMigrationProof } from '../../shared/v2-migration-target';
import { captureMigrationRows, vaultMigrationSchema, validateMigrationRows } from '../../shared/migration-inventory-schema';
import { reconcileLegacySource, validateTargetIdentifiers } from '../../ledger-v2/src/reconcile-source';
import type { Issuance } from '../../v2-issuer/src/index';
import type { VaultMigrationMarker } from '../../shared/v2-vault-authority';
import type { DrainInput, DrainedTerminalProof } from '../../v2-generation-authority/src/journal';

type Admission = { id: string; kind: string; epoch: number; capability: string };
type IssuerRepair={issuance:Issuance;admission:Admission;gateProof:{gate:{jobId:string;generation:number;epoch:number};signature:string}};
type Identity = Omit<Admission, 'epoch'>;
type VaultAdmissions = {
  runningEpoch():Promise<{epoch:number}>;
  fencedAbsent(input:Identity & {expectedEpoch:number}):Promise<{state:'fenced_absent';epoch:number}>;
  begin(input: Identity & {expectedEpoch:number}): Promise<Admission>;
  assertEpoch(input: Admission): Promise<void>;
  finish(input: Admission): Promise<void>;
  reconcile(input: Identity & { restoreId?: string; restoreEpoch?: number }): Promise<{ state: 'absent' | 'active' | 'completed' | 'cancelled'; epoch?: number }>;
  cancel(input: Identity): Promise<{ state: 'cancelled'; epoch: number }>;
  cancelUnderRestore(input: Identity & { restoreId: string; restoreEpoch: number }): Promise<{ state: 'cancelled'; epoch: number }>;
};
type LegacyLedger = ConstructorParameters<typeof Vault>[1]['OPERATIONS'];
type MutationKind = 'preparePublication'|'completePublication'|'prepareDeletion'|'completeDeletion';
type LedgerFn<K extends keyof LegacyLedger> = LegacyLedger[K] extends (input: infer I) => infer R ? (input: I & {admission: Admission} & (K extends MutationKind ? {expectedRevision:number;intentDigest:string} : object)) => R : never;
type V2Ledger = { [K in Exclude<keyof LegacyLedger,'begin'|'finish'|'status'>]: LedgerFn<K> } & { assertNeverIssued(input: {admission:Admission;path:string;jobId:string;version:number}): Promise<void>; nextRevision(input: {admission:Admission}): Promise<number>; verifyCommittedBatch(input: {admission:Admission;intents:Array<{revision:number;step:string;intentDigest:string}>}): Promise<void>; fenceNeverIssued(input: {admission:Admission;path:string;jobId:string;version:number;expectedRevision:number;intentDigest:string}): Promise<void>; reconcile(input: {admission:Admission;expectedRevision:number;step:string;intentDigest:string}): Promise<void>; fenceAbsent(input: {admission:Admission;expectedRevision:number;step:string;intentDigest:string;jobId:string}): Promise<void> };
type ExtraEnv = { V2_VAULT_DRAIN_REPAIR_ENABLED:string; V2_VAULT_DRAIN_CONTROL_EPOCH:string; V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY:string; V2_VAULT_DRAIN_STOP_PUBLIC_KEY:string; V2_VAULT_DRAIN_STAGE_KEY_ID:string; V2_VAULT_DRAIN_BRIDGE_RECEIPT_KEY_ID:string; V2_VAULT_DRAIN_PROOF:{proveDrained(input:DrainInput):Promise<DrainedTerminalProof>}; V2_RETIRED_CAPTURE_ENABLED:string; V2_RETIRED_CAPTURE_ID:string; V2_RETIRED_CAPTURE_TARGET_CLAIM:string; V2_RETIRED_CAPTURE_COMMIT_KEY:string; V2_RETIRED_CAPTURE_ENCRYPTION_KEY:string; V2_RETIRED_CAPTURE_ARCHIVE:R2Bucket; V2_VAULT_RETIREMENT_REPAIR_ENABLED:string; V2_GENERATION_SOURCE_ROOT:string; V2_VAULT_RETIREMENT_OBSERVER:{observe(input:{authorityId:string;sourceRoot:string;generation:number;vaultObjectId:string;controlId:string;targetNamespace:string}):Promise<{authorityId:string;sourceRoot:string;generation:number;vaultObjectId:string;controlId:string;targetNamespace:string;controlEpoch:number;vaultStopPublicKey:string;sealSequence:number;sealHead:string;retired:true;activationAuthorized:false}>}; V2_VAULT_STOP_ENABLED:string; V2_VAULT_STOP_CONTROL_ID:string; V2_VAULT_STOP_TARGET_NAMESPACE:string; V2_VAULT_STOP_PRIVATE_KEY:string; V2_STAGE_PROOF_SIGNING_ENABLED:string; V2_GENERATION_AUTHORITY_ID:string; V2_GENERATION:string; V2_BRIDGE_OBJECT_ID:string; V2_PROVIDER_VAULT_ID:string; V2_STAGE_COMMIT_KEY:string; V2_STAGE_SIGNING_PRIVATE_KEY:string; ISSUER_WRITER_FENCE:{begin(input:{admission:Admission;writerId:string;writerCapability:string;method:string}):Promise<void>;complete(input:{admission:Admission;writerId:string;writerCapability:string;method:string}):Promise<void>}; V2_VAULT_RECEIPT_SIGNING_KEY: string; V2_ISSUER_RECONCILE_PROOF: {assertReconcile(input:Admission):Promise<void>}; V2_VAULT_RECONCILE_PROOF: {assertReconcile(input:Admission):Promise<void>}; V2_LEDGER: V2Ledger; V2_ISSUER_LEDGER: Pick<V2Ledger,'publicationHighWater'>; V2_STAGE:{stage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}):Promise<{itemId:string}>}; V2_STAGE_RECEIPT:{assertIssuerReceipt(input:{admission:Admission;operationId:string;path:string;version:number;itemId:string;data:Record<string,unknown>}):Promise<void>}; V2_LEDGER_RECOVERY: Pick<V2Ledger,'reconcile'|'fenceAbsent'|'verifyCommittedBatch'>; V2_VAULT_NAMESPACE: string; V2_VAULT_STATE_KEY: string; V2_VAULT_ADMISSIONS: VaultAdmissions; V2_ISSUER_PROOF: { assertEpoch(input: Admission): Promise<void> };
  V2_RECEIPT_REPAIR_ENABLED:string; V2_GATE_RECOVERY:{assertConsumedReconcile(input:IssuerRepair):Promise<void>};
  V2_SUCCESSOR_OBSERVATION_ENABLED:string;
  V2_SUCCESSOR_LEDGER:{assertSuccessorPublication(input:{admission:Admission;path:string;previousJobId:string;previousVersion:number;nextJobId:string;nextVersion:number;accountId:string;serviceTokenId:string;itemId:string;itemDigest:string;receiptDigest:string}):Promise<void>};
  V2_CLAIM_RECOVERY:{assertIssuerClaimReconcile(input:{admission:Admission;jobId:string;path:string;version:number;accountId:string;serviceTokenId:string}):Promise<void>};
  V2_STAGE_RECOVERY:{observe(input:{admission:Admission;operationId:string;path:string;version:number}):Promise<{itemId:string;receiptDigest:string;itemDigest:string;quiescenceProven:false;promotionAuthorized:false}>};
  V2_MIGRATION_PROOF?:BoundMigrationProof; V2_VAULT_MIGRATION_ARCHIVE?:R2Bucket;
  V2_VAULT_HISTORY: {
    assertEmptyReady(input:{proof:string}):Promise<void>;
    current(): Promise<{ revision:number; digest:string; stateDigest:string }>;
    assertRecoveryReady(input:{admission:Admission;proof:string}):Promise<void>;
    bootstrap(input: { stateDigest:string; admission:Admission;proof:string }): Promise<{revision:number;digest:string;stateDigest:string}>;
    bootstrapReconcile(input: {stateDigest:string;admission:Admission;proof:string}): Promise<{revision:number;digest:string;stateDigest:string}>;
    record(input: { revision:number; previousDigest:string; stateDigest:string; admission:Admission }): Promise<{revision:number;digest:string;stateDigest:string}>;
    recordReconcile(input: {revision:number;previousDigest:string;stateDigest:string;admission:Admission;proof:string}): Promise<{revision:number;digest:string;stateDigest:string}>;
    assertRepairPrior(input:{revision:number;digest:string;stateDigest:string;nextStateDigest:string;admission:Admission}):Promise<void>;
    assertRepairMarker(input:{admission:Admission;marker:VaultMigrationMarker|null}):Promise<void>;
    assertSuccessorMarker(input:{admission:Admission;marker:VaultMigrationMarker|null}):Promise<void>;
    bindMigrationMarker(input:MigrationInput & {marker:VaultMigrationMarker;proof:string}):Promise<void>;
    assertMigrationMarkerBound(input:MigrationInput & {marker:VaultMigrationMarker}):Promise<void>;
    assertMigrationReady?(input:MigrationInput & {proof:string;stateDigest:string|null}):Promise<void>;
    bootstrapMigration?(input:MigrationInput & {stateDigest:string;proof:string}):Promise<{revision:number;digest:string;stateDigest:string}>;
  };
};
type LocalAdmission = Identity & { epoch: number | null; phase: 'beginning' | 'active' | 'finishing' };
const VAULT_V2_SCHEMA=[
        'CREATE TABLE v2_vault_genesis_intent (singleton INTEGER PRIMARY KEY CHECK(singleton=1), admission_id TEXT NOT NULL, admission_epoch INTEGER NOT NULL, state_digest TEXT NOT NULL, proof TEXT NOT NULL)',
        'CREATE TABLE v2_vault_identity (singleton INTEGER PRIMARY KEY CHECK(singleton=1), namespace TEXT NOT NULL)',
        'CREATE TABLE v2_vault_admission (singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL, kind TEXT NOT NULL, capability TEXT NOT NULL, epoch INTEGER, phase TEXT NOT NULL)',
        'CREATE TABLE v2_write_intents (singleton INTEGER PRIMARY KEY CHECK(singleton=1), admission_id TEXT NOT NULL, path TEXT NOT NULL, operation_id TEXT NOT NULL, cas INTEGER, digest TEXT NOT NULL, previous_revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, tag TEXT NOT NULL)',
        'CREATE TABLE v2_vault_head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), revision INTEGER NOT NULL, digest TEXT NOT NULL, state_digest TEXT NOT NULL, dirty INTEGER NOT NULL)',
        'CREATE TABLE v2_vault_commit_intents (singleton INTEGER PRIMARY KEY CHECK(singleton=1), admission_id TEXT NOT NULL, previous_revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, state_digest TEXT NOT NULL, intents_commitment TEXT NOT NULL)',
        'CREATE TABLE v2_migration_intent (singleton INTEGER PRIMARY KEY CHECK(singleton=1), lease_id TEXT NOT NULL, lease_epoch INTEGER NOT NULL, verifier TEXT NOT NULL, bundle_digest TEXT NOT NULL, phase TEXT NOT NULL, state_digest TEXT, authority_digest TEXT)',
        'CREATE TABLE v2_capacity_reservations (path TEXT PRIMARY KEY, job_id TEXT UNIQUE NOT NULL, version INTEGER NOT NULL, remaining INTEGER NOT NULL)',
        'CREATE TABLE v2_cancel_intents (singleton INTEGER PRIMARY KEY CHECK(singleton=1), path TEXT NOT NULL, job_id TEXT NOT NULL, version INTEGER NOT NULL, ledger_revision INTEGER NOT NULL)',
        'CREATE TABLE v2_ledger_intents (admission_id TEXT NOT NULL, revision INTEGER NOT NULL, step TEXT NOT NULL, operation_id TEXT NOT NULL, intent_digest TEXT NOT NULL, phase TEXT NOT NULL, PRIMARY KEY(admission_id,revision))',
        'CREATE TABLE v2_issuer_receipt_absences (path TEXT PRIMARY KEY, job_id TEXT UNIQUE NOT NULL, version INTEGER NOT NULL, admission_id TEXT NOT NULL, admission_epoch INTEGER NOT NULL, digest TEXT NOT NULL)',
        'CREATE TABLE v2_issuer_receipt_intents (singleton INTEGER PRIMARY KEY CHECK(singleton=1), admission_id TEXT NOT NULL, admission_epoch INTEGER NOT NULL, admission_capability TEXT NOT NULL, path TEXT NOT NULL, job_id TEXT NOT NULL, version INTEGER NOT NULL, digest TEXT NOT NULL, previous_revision INTEGER NOT NULL, previous_digest TEXT NOT NULL, mode TEXT NOT NULL)',
      ];
const VAULT_STOP_TABLES=[...VAULT_SCHEMA.map(statement=>statement.match(/^CREATE TABLE IF NOT EXISTS ([A-Za-z0-9_]+)/)![1]),...VAULT_V2_SCHEMA.map(statement=>statement.match(/^CREATE TABLE ([A-Za-z0-9_]+)/)![1])];
const VAULT_STOP_MARKER='CREATE TABLE v2_vault_local_stop (id INTEGER PRIMARY KEY CHECK(id=1))';
const vaultStopTriggers=()=>VAULT_STOP_TABLES.flatMap(table=>['INSERT','UPDATE','DELETE'].map(op=>`CREATE TRIGGER v2_stop_${table}_${op.toLowerCase()} BEFORE ${op} ON ${table} BEGIN SELECT RAISE(ABORT,'vault local stop held'); END`));
const KIND = 'vault-v2-mutation';
function capability(): string {
  return 'cap:v1:' + Array.from(crypto.getRandomValues(new Uint8Array(32)), byte => byte.toString(16).padStart(2, '0')).join('');
}
function fail(reason: string): never { throw new Error(`conflict: v2 vault ${reason}`); }

/** A v5 terminal is only positive retirement evidence, never a running grant. */
async function verifyDrainedRetirement(proof:DrainedTerminalProof,expected:DrainInput,authorityText:string,stopText:string,stageKeyId:string,bridgeReceiptKeyId:string):Promise<void> {
  const id=/^sha256:[0-9a-f]{64}$/,tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,sig=/^ecdsa-p256-sha256:[0-9a-f]{128}$/;
  if(!proof||typeof proof!=='object'||Array.isArray(proof)||Object.keys(proof).sort().join(',')!=='activationAuthorized,authorityId,bridgeObjectId,bridgeReceiptKeyId,controlEpoch,controlId,drainHead,drainSequence,generation,quiescenceVerified,recordedClaimsCompleted,sealHead,sealSequence,signature,sourceRoot,stageKeyId,targetNamespace,vaultId,vaultObjectId,vaultStopKeyId,vaultStopSignature'||
    Object.entries(expected).some(([k,v])=>proof[k as keyof DrainInput]!==v)||proof.stageKeyId!==stageKeyId||proof.bridgeReceiptKeyId!==bridgeReceiptKeyId||!id.test(stageKeyId)||!id.test(bridgeReceiptKeyId)||!id.test(proof.vaultStopKeyId)||
    !Number.isSafeInteger(proof.drainSequence)||proof.drainSequence<1||!Number.isSafeInteger(proof.sealSequence)||proof.sealSequence<=proof.drainSequence||!tag.test(proof.drainHead)||!tag.test(proof.sealHead)||proof.drainHead===proof.sealHead||!sig.test(proof.signature)||!sig.test(proof.vaultStopSignature)||proof.recordedClaimsCompleted!==true||proof.quiescenceVerified!==false||proof.activationAuthorized!==false)fail('drained retirement proof unavailable');
  try {
    const importKey=async(text:string)=>{if(typeof text!=='string'||!text||text.length>2048)fail('drained retirement key unavailable');const raw=atob(text);if(btoa(raw)!==text)fail('drained retirement key unavailable');return crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);};
    const [authority,stop]=await Promise.all([importKey(authorityText),importKey(stopText)]);
    const keyId=async(key:CryptoKey)=>'sha256:'+Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',await crypto.subtle.exportKey('spki',key))),v=>v.toString(16).padStart(2,'0')).join('');
    const [authorityId,stopId]=await Promise.all([keyId(authority),keyId(stop)]);
    if(stopId!==proof.vaultStopKeyId||new Set([authorityId,stopId,stageKeyId,bridgeReceiptKeyId]).size!==4)fail('drained retirement keys differ');
    const signature=(text:string)=>Uint8Array.from(text.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    const terminal=['cygnus.generation.seal-proof.v5-drained-claims',proof.authorityId,proof.sourceRoot,proof.generation,proof.bridgeObjectId,proof.vaultObjectId,proof.vaultId,proof.controlId,proof.targetNamespace,proof.controlEpoch,proof.stageKeyId,proof.bridgeReceiptKeyId,proof.vaultStopKeyId,proof.drainSequence,proof.drainHead,proof.sealSequence,proof.sealHead,proof.vaultStopSignature,proof.recordedClaimsCompleted,proof.quiescenceVerified,proof.activationAuthorized];
    const stopFields=['cygnus.v2-vault.local-stop.v1',proof.controlId,proof.targetNamespace,proof.vaultObjectId,proof.controlEpoch],enc=new TextEncoder();
    if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},authority,signature(proof.signature),enc.encode(JSON.stringify(terminal)))||!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},stop,signature(proof.vaultStopSignature),enc.encode(JSON.stringify(stopFields))))fail('drained retirement signatures unavailable');
  } catch { fail('drained retirement proof unavailable'); }
}
class LocalRejection extends Error {}

/**
 * Isolated namespace only. All clients of the migrated vault must bind this
 * class and the exclusive v2 authority; old Vault versions, v1 recovery and
 * Cloudflare control-plane PITR must have no access to this namespace.
 */
export class VaultV2 extends Vault {
  // Legacy alarms are not safe in the isolated v2 namespace. Manual recovery
  // remains required until a v2-admitted alarm implementation is available.
  protected override scheduleRecovery = async (_deadline:number): Promise<void> => {};
  #inFlight = false;
  #flightToken: object | null = null;
  #beginning: {id:string;token:object} | null = null;
  #settling: Promise<void> | null = null;
  #issuerInFlight = false;
  #activeAdmission: Admission | null = null;
  #localStopped():boolean { return this.ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE name='v2_vault_local_stop'").toArray().length!==0; }
  // SQL triggers protect local rows, not external calls that precede them.
  // This check cannot revoke a call already dispatched or fence an old binary.
  #assertNotStopped():void { if(this.#localStopped())fail('vault local stop held'); }
  #assertStopSchema(stopped:boolean):void {
    const expected=[...VAULT_SCHEMA.map(statement=>statement.replace(' IF NOT EXISTS','')),...VAULT_V2_SCHEMA,...(stopped?[VAULT_STOP_MARKER,...vaultStopTriggers()]:[])];
    const names=expected.map(statement=>statement.match(/^CREATE (?:TABLE|TRIGGER) ([A-Za-z0-9_]+)/)![1]).sort();
    const objects=this.ctx.storage.sql.exec<{name:string;type:string;sql:string}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name <> '_cf_METADATA' ORDER BY name").toArray();
    if(objects.length!==names.length||objects.some((o,i)=>o.name!==names[i]||!['table','trigger'].includes(o.type)))fail('vault stop schema differs');
    for(const statement of expected){const name=statement.match(/^CREATE (?:TABLE|TRIGGER) ([A-Za-z0-9_]+)/)![1],object=objects.find(o=>o.name===name);if(!object||object.sql!==statement)fail('vault stop schema differs');}
  }
  protected override assertPublicationCommit = ():void => { if(this.#localStopped())fail('vault local stop held'); };
  /** Stop compliant publication locally before Operations seals the generation. */
  async stopLocalPublications(input:{epoch:number}) {
    const env=this.#env();if(env.V2_VAULT_STOP_ENABLED!=='true')fail('vault local stop disabled');
    input=structuredClone(input);const objectId=this.ctx.id.toString(),controlId=env.V2_VAULT_STOP_CONTROL_ID,targetNamespace=env.V2_VAULT_STOP_TARGET_NAMESPACE,keyText=env.V2_VAULT_STOP_PRIVATE_KEY;
    if(!input||!Number.isSafeInteger(input.epoch)||input.epoch<1||!/^[0-9a-f]{64}$/.test(objectId)||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(controlId)||!/^sha256:[0-9a-f]{64}$/.test(targetNamespace)||typeof keyText!=='string'||!keyText||keyText.length>2048)fail('invalid vault stop identity');
    let stopKey:CryptoKey;try{const decode=(text:string)=>{const raw=atob(text);if(!text||text.length>2048||btoa(raw)!==text)fail('invalid vault stop key');return Uint8Array.from(raw,c=>c.charCodeAt(0));};stopKey=await crypto.subtle.importKey('pkcs8',decode(keyText),{name:'ECDSA',namedCurve:'P-256'},true,['sign']);const own=await crypto.subtle.exportKey('jwk',stopKey);if(!own.x||!own.y)fail('invalid vault stop key');for(const other of [env.V2_VAULT_RECEIPT_SIGNING_KEY,env.V2_STAGE_SIGNING_PRIVATE_KEY]){if(!other)continue;const key=await crypto.subtle.importKey('pkcs8',decode(other),{name:'ECDSA',namedCurve:'P-256'},true,['sign']),jwk=await crypto.subtle.exportKey('jwk',key);if(own.x===jwk.x&&own.y===jwk.y)fail('vault stop key must differ');}}catch{return fail('vault stop signing key unavailable');}
    if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)fail('vault stop unsupported KV or alarm');
    this.ctx.storage.transactionSync(()=>{
      // Within this instance, an active compliant operation owns the right to
      // finish its downstream calls. Retry the stop after it has settled.
      if(this.#inFlight || this.#issuerInFlight || this.#beginning || this.#settling)fail('vault operation in flight');
      const sql=this.ctx.storage.sql,exists=this.#localStopped(),triggers=vaultStopTriggers();
      this.#assertStopSchema(exists);
      if(!exists){sql.exec(VAULT_STOP_MARKER);sql.exec('INSERT INTO v2_vault_local_stop VALUES(1)');for(const trigger of triggers)sql.exec(trigger);}
      this.#assertStopSchema(true);
    });
    let signature:string;try{const fields=['cygnus.v2-vault.local-stop.v1',controlId,targetNamespace,objectId,input.epoch];signature='ecdsa-p256-sha256:'+Array.from(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},stopKey,new TextEncoder().encode(JSON.stringify(fields)))),v=>v.toString(16).padStart(2,'0')).join('');}catch{return fail('vault stop signing unavailable');}
    if((await this.ctx.storage.list({limit:1})).size || await this.ctx.storage.getAlarm()!==null)fail('vault stop unsupported KV or alarm');
    this.#assertStopSchema(true);
    if(!this.#localStopped()||env.V2_VAULT_STOP_ENABLED!=='true'||env.V2_VAULT_STOP_CONTROL_ID!==controlId||env.V2_VAULT_STOP_TARGET_NAMESPACE!==targetNamespace||env.V2_VAULT_STOP_PRIVATE_KEY!==keyText||this.ctx.id.toString()!==objectId)fail('vault stop changed');
    return {controlId,targetNamespace,vaultObjectId:objectId,epoch:input.epoch,signature};
  }
  protected override operationLedger = (): LegacyLedger => {
    const admission=this.#activeAdmission;
    if (!admission) return fail('ledger admission unavailable');
    const ledger=this.#env().V2_LEDGER;
    return {
      begin: async () => fail('nested legacy admission disabled'),
      finish: async () => fail('nested legacy admission disabled'),
      status: async () => fail('legacy status disabled'),
      publicationHighWater: input => ledger.publicationHighWater({...input,admission}),
      publicationRecord: input => ledger.publicationRecord({...input,admission}),
      preparePublication: input => this.#ledgerMutation('vault-prepare-publication',input.operationId,[input.path,input.version,input.itemId,input.digest], (expectedRevision,intentDigest) => ledger.preparePublication({...input,admission,expectedRevision,intentDigest})),
      completePublication: input => this.#ledgerMutation('vault-complete-publication',input.operationId,[input.path,input.version,input.itemId,input.digest], (expectedRevision,intentDigest) => ledger.completePublication({...input,admission,expectedRevision,intentDigest})),
      deletionStatus: input => ledger.deletionStatus({...input,admission}),
      deletionStatuses: input => ledger.deletionStatuses({...input,admission}),
      prepareDeletion: input => this.#ledgerMutation('vault-prepare-deletion',input.operationId,[input.path,input.version,input.deletedAt], (expectedRevision,intentDigest) => ledger.prepareDeletion({...input,admission,expectedRevision,intentDigest})),
      completeDeletion: input => this.#ledgerMutation('vault-complete-deletion',input.operationId,[input.path,input.version,input.deletedAt], (expectedRevision,intentDigest) => ledger.completeDeletion({...input,admission,expectedRevision,intentDigest})),
    };
  };

  constructor(ctx: DurableObjectState, env: ConstructorParameters<typeof Vault>[1] & ExtraEnv) {
    super(ctx, env, true);
    ctx.blockConcurrencyWhile(async () => {
      // This mode is quarantine-only. A missing or merely active journal
      // prefix never authorizes startup, even if its suffix was deleted.
      let retirement: {controlEpoch:number;vaultStopPublicKey:string;sealHead:string;sealSequence:number;observation:unknown} | undefined;
      let drainedConfigUnchanged: (()=>boolean) | undefined;
      let confirmDrained: (()=>Promise<void>) | undefined;
      if(env.V2_VAULT_RETIREMENT_REPAIR_ENABLED!==undefined && env.V2_VAULT_RETIREMENT_REPAIR_ENABLED!=='' && env.V2_VAULT_RETIREMENT_REPAIR_ENABLED!=='true')fail('retirement startup mode invalid');
      if(env.V2_VAULT_DRAIN_REPAIR_ENABLED!==undefined && env.V2_VAULT_DRAIN_REPAIR_ENABLED!=='' && env.V2_VAULT_DRAIN_REPAIR_ENABLED!=='true')fail('drained retirement startup mode invalid');
      if(env.V2_VAULT_DRAIN_REPAIR_ENABLED==='true') {
        if(env.V2_VAULT_RETIREMENT_REPAIR_ENABLED==='true'||env.V2_RETIRED_CAPTURE_ENABLED==='true')fail('drained retirement modes differ');
        const authorityId=env.V2_GENERATION_AUTHORITY_ID,sourceRoot=env.V2_GENERATION_SOURCE_ROOT,generationText=env.V2_GENERATION,epochText=env.V2_VAULT_DRAIN_CONTROL_EPOCH,generation=Number(generationText),controlEpoch=Number(epochText),vaultObjectId=ctx.id.toString(),controlId=env.V2_VAULT_STOP_CONTROL_ID,targetNamespace=env.V2_VAULT_STOP_TARGET_NAMESPACE,bridgeObjectId=env.V2_BRIDGE_OBJECT_ID,vaultId=env.V2_PROVIDER_VAULT_ID,authorityKey=env.V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY,stopKey=env.V2_VAULT_DRAIN_STOP_PUBLIC_KEY,stageKeyId=env.V2_VAULT_DRAIN_STAGE_KEY_ID,bridgeReceiptKeyId=env.V2_VAULT_DRAIN_BRIDGE_RECEIPT_KEY_ID,proofService=env.V2_VAULT_DRAIN_PROOF,privateStopKey=env.V2_VAULT_STOP_PRIVATE_KEY,legacyMode=env.V2_VAULT_RETIREMENT_REPAIR_ENABLED,captureMode=env.V2_RETIRED_CAPTURE_ENABLED,vaultNamespace=env.V2_VAULT_NAMESPACE,stateKey=env.V2_VAULT_STATE_KEY,integrityKey=env.INTEGRITY_KEY;
        if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(authorityId)||!/^sha256:[0-9a-f]{64}$/.test(sourceRoot)||!/^[1-9][0-9]*$/.test(generationText)||!Number.isSafeInteger(generation)||!/^[1-9][0-9]*$/.test(epochText)||!Number.isSafeInteger(controlEpoch)||!/^[0-9a-f]{64}$/.test(vaultObjectId)||!/^[0-9a-f]{64}$/.test(bridgeObjectId)||!/^[a-z0-9]{26}$/.test(vaultId)||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(controlId)||!/^sha256:[0-9a-f]{64}$/.test(targetNamespace)||env.V2_VAULT_STOP_ENABLED!=='true'||!proofService)fail('drained retirement startup unavailable');
        const request:DrainInput={authorityId,sourceRoot,generation,bridgeObjectId,vaultObjectId,vaultId,controlId,targetNamespace,controlEpoch};
        drainedConfigUnchanged=()=>env.V2_VAULT_DRAIN_REPAIR_ENABLED==='true'&&env.V2_VAULT_RETIREMENT_REPAIR_ENABLED===legacyMode&&env.V2_RETIRED_CAPTURE_ENABLED===captureMode&&env.V2_VAULT_STOP_ENABLED==='true'&&env.V2_GENERATION_AUTHORITY_ID===authorityId&&env.V2_GENERATION_SOURCE_ROOT===sourceRoot&&env.V2_GENERATION===generationText&&env.V2_VAULT_DRAIN_CONTROL_EPOCH===epochText&&env.V2_BRIDGE_OBJECT_ID===bridgeObjectId&&env.V2_PROVIDER_VAULT_ID===vaultId&&env.V2_VAULT_STOP_CONTROL_ID===controlId&&env.V2_VAULT_STOP_TARGET_NAMESPACE===targetNamespace&&env.V2_VAULT_DRAIN_AUTHORITY_PUBLIC_KEY===authorityKey&&env.V2_VAULT_DRAIN_STOP_PUBLIC_KEY===stopKey&&env.V2_VAULT_DRAIN_STAGE_KEY_ID===stageKeyId&&env.V2_VAULT_DRAIN_BRIDGE_RECEIPT_KEY_ID===bridgeReceiptKeyId&&env.V2_VAULT_DRAIN_PROOF===proofService&&env.V2_VAULT_STOP_PRIVATE_KEY===privateStopKey&&env.V2_VAULT_NAMESPACE===vaultNamespace&&env.V2_VAULT_STATE_KEY===stateKey&&env.INTEGRITY_KEY===integrityKey&&ctx.id.toString()===vaultObjectId;
        const observed=structuredClone(await proofService.proveDrained(structuredClone(request)));
        await verifyDrainedRetirement(observed,request,authorityKey,stopKey,stageKeyId,bridgeReceiptKeyId);
        if(!drainedConfigUnchanged())fail('drained retirement startup changed');
        confirmDrained=async()=>{
          if(!drainedConfigUnchanged!())fail('drained retirement startup changed');
          const again=structuredClone(await proofService.proveDrained(structuredClone(request)));
          await verifyDrainedRetirement(again,request,authorityKey,stopKey,stageKeyId,bridgeReceiptKeyId);
          const {signature:priorSignature,...prior}=observed,{signature:nextSignature,...next}=again;
          if(!priorSignature||!nextSignature||JSON.stringify(prior)!==JSON.stringify(next)||!drainedConfigUnchanged!())fail('drained retirement proof changed');
        };
        retirement={controlEpoch,vaultStopPublicKey:stopKey,sealHead:observed.sealHead,sealSequence:observed.sealSequence,observation:observed};
      }
      if(env.V2_VAULT_RETIREMENT_REPAIR_ENABLED==='true') {
        const authorityId=env.V2_GENERATION_AUTHORITY_ID,sourceRoot=env.V2_GENERATION_SOURCE_ROOT,generationText=env.V2_GENERATION,generation=Number(generationText),vaultObjectId=ctx.id.toString(),controlId=env.V2_VAULT_STOP_CONTROL_ID,targetNamespace=env.V2_VAULT_STOP_TARGET_NAMESPACE;
        if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(authorityId)||!/^sha256:[0-9a-f]{64}$/.test(sourceRoot)||!/^[1-9][0-9]*$/.test(generationText)||!Number.isSafeInteger(generation)||!/^[0-9a-f]{64}$/.test(vaultObjectId)||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(controlId)||!/^sha256:[0-9a-f]{64}$/.test(targetNamespace)||env.V2_VAULT_STOP_ENABLED!=='true'||!env.V2_VAULT_RETIREMENT_OBSERVER)fail('retirement startup unavailable');
        const request={authorityId,sourceRoot,generation,vaultObjectId,controlId,targetNamespace}, observed=await env.V2_VAULT_RETIREMENT_OBSERVER.observe(request);
        if(!observed||Object.keys(observed).sort().join(',')!=='activationAuthorized,authorityId,controlEpoch,controlId,generation,retired,sealHead,sealSequence,sourceRoot,targetNamespace,vaultObjectId,vaultStopPublicKey'||observed.retired!==true||observed.activationAuthorized!==false||observed.authorityId!==authorityId||observed.sourceRoot!==sourceRoot||observed.generation!==generation||observed.vaultObjectId!==vaultObjectId||observed.controlId!==controlId||observed.targetNamespace!==targetNamespace||typeof observed.vaultStopPublicKey!=='string'||!observed.vaultStopPublicKey||observed.vaultStopPublicKey.length>2048||!Number.isSafeInteger(observed.controlEpoch)||observed.controlEpoch<1||!Number.isSafeInteger(observed.sealSequence)||observed.sealSequence<1||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(observed.sealHead)||env.V2_VAULT_RETIREMENT_REPAIR_ENABLED!=='true'||env.V2_VAULT_STOP_ENABLED!=='true'||env.V2_GENERATION_AUTHORITY_ID!==authorityId||env.V2_GENERATION_SOURCE_ROOT!==sourceRoot||env.V2_GENERATION!==generationText||env.V2_VAULT_STOP_CONTROL_ID!==controlId||env.V2_VAULT_STOP_TARGET_NAMESPACE!==targetNamespace||ctx.id.toString()!==vaultObjectId)fail('retirement startup unavailable');
        retirement={controlEpoch:observed.controlEpoch,vaultStopPublicKey:observed.vaultStopPublicKey,sealHead:observed.sealHead,sealSequence:observed.sealSequence,observation:structuredClone(observed)};
      }
      if(env.V2_RETIRED_CAPTURE_ENABLED && env.V2_RETIRED_CAPTURE_ENABLED!=='true')fail('retired capture mode invalid');
      if(env.V2_RETIRED_CAPTURE_ENABLED==='true' && !retirement)fail('retired capture requires quarantine');
      const sql = ctx.storage.sql;
      if (typeof env.V2_VAULT_NAMESPACE !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(env.V2_VAULT_NAMESPACE)) fail('namespace identity unavailable');
      if (typeof env.V2_VAULT_STATE_KEY !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(env.V2_VAULT_STATE_KEY) ||
          atob(env.V2_VAULT_STATE_KEY).length !== 32 || btoa(atob(env.V2_VAULT_STATE_KEY)) !== env.V2_VAULT_STATE_KEY || env.V2_VAULT_STATE_KEY === env.INTEGRITY_KEY) fail('state key unavailable');
      // Inspect the entire namespace before creating anything. Legacy tables,
      // arbitrary schema objects, Durable Object KV and alarms all require an
      // explicit authenticated migration, including an apparently empty v1 DB.
      const objects=sql.exec<{name:string;type:string;sql:string | null}>("SELECT name,type,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' AND name <> '_cf_METADATA' ORDER BY name").toArray();
      if ((await ctx.storage.list({limit:1})).size || await ctx.storage.getAlarm() !== null) fail('legacy storage requires an authenticated migration');

      const expected=[...VAULT_SCHEMA.map(statement => statement.replace(' IF NOT EXISTS','')),...VAULT_V2_SCHEMA];
      const stopped=objects.some(object=>object.name==='v2_vault_local_stop');
      if(stopped)expected.push(VAULT_STOP_MARKER,...vaultStopTriggers());
      if (!objects.length) {
        ctx.storage.transactionSync(() => {
          for (const statement of expected) sql.exec(statement);
          sql.exec('INSERT INTO v2_vault_identity VALUES (1, ?)', env.V2_VAULT_NAMESPACE);
        });
      } else {
        const expectedNames=expected.map(statement => statement.match(/^CREATE (?:TABLE|TRIGGER) ([A-Za-z0-9_]+)/)![1]).sort();
        if (objects.length!==expectedNames.length || objects.some((object,index) => !['table','trigger'].includes(object.type) || object.name!==expectedNames[index])) fail('legacy or partial schema requires an authenticated migration');
        for (const statement of expected) {
          const name=statement.match(/^CREATE (?:TABLE|TRIGGER) ([A-Za-z0-9_]+)/)![1], found=objects.find(object => object.name===name);
          if (!found || found.sql!==statement) fail('schema differs');
        }
        const rows = sql.exec<{ namespace: string }>('SELECT namespace FROM v2_vault_identity WHERE singleton=1').toArray();
        if (rows.length !== 1 || rows[0].namespace !== env.V2_VAULT_NAMESPACE) fail('namespace identity differs');
      }
      if(retirement){
        if(drainedConfigUnchanged&&!drainedConfigUnchanged())fail('drained retirement startup changed');
        const stop=await this.stopLocalPublications({epoch:retirement.controlEpoch});
        // A mismatched local signing key must not roll back an installed stop.
        await ctx.storage.sync();
        try {const raw=atob(retirement.vaultStopPublicKey);if(btoa(raw)!==retirement.vaultStopPublicKey)fail('retirement stop key invalid');const key=await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']),signature=Uint8Array.from(stop.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16)),fields=['cygnus.v2-vault.local-stop.v1',stop.controlId,stop.targetNamespace,stop.vaultObjectId,stop.epoch];if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,new TextEncoder().encode(JSON.stringify(fields))))fail('retirement stop key differs');}catch{return fail('retirement stop key differs');}
        // Persist the local stop, then deny all RPCs: some methods may cause
        // external effects without mutating one of the guarded SQLite tables.
        await ctx.storage.sync();
        if(drainedConfigUnchanged&&!drainedConfigUnchanged())fail('drained retirement startup changed');
        if(confirmDrained)await confirmDrained();
        if(env.V2_RETIRED_CAPTURE_ENABLED==='true')await this.#captureRetiredInventory(retirement);
        fail('retired Vault remains quarantined');
      }
    });
  }

  /** Captures metadata only; source currentness, Operations inventory and import remain unverified. */
  async #captureRetiredInventory(retirement:{controlEpoch:number;vaultStopPublicKey:string;sealHead:string;sealSequence:number;observation:unknown}):Promise<void> {
    const env=this.#env(),sourceObjectId=this.ctx.id.toString(),generation=Number(env.V2_GENERATION),scope:CaptureScope={sourceNamespace:env.V2_VAULT_NAMESPACE,sourceObjectId,authorityId:env.V2_GENERATION_AUTHORITY_ID,sourceRoot:env.V2_GENERATION_SOURCE_ROOT,generation,sealHead:retirement.sealHead,sealSequence:retirement.sealSequence,targetClaim:env.V2_RETIRED_CAPTURE_TARGET_CLAIM,captureId:env.V2_RETIRED_CAPTURE_ID},keys={commit:env.V2_RETIRED_CAPTURE_COMMIT_KEY,encryption:env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY};
    if(!env.V2_RETIRED_CAPTURE_ARCHIVE||keys.commit===this.env.INTEGRITY_KEY||keys.commit===env.V2_VAULT_STATE_KEY||keys.encryption===this.env.INTEGRITY_KEY||keys.encryption===env.V2_VAULT_STATE_KEY||keys.commit===env.V2_STAGE_COMMIT_KEY||keys.encryption===env.V2_STAGE_COMMIT_KEY)fail('retired capture configuration unavailable');
    const integrityKey=this.env.INTEGRITY_KEY,stateKey=env.V2_VAULT_STATE_KEY,stageKey=env.V2_STAGE_COMMIT_KEY,archive=env.V2_RETIRED_CAPTURE_ARCHIVE,observer=env.V2_VAULT_RETIREMENT_OBSERVER,historyService=env.V2_VAULT_HISTORY,controlId=env.V2_VAULT_STOP_CONTROL_ID,targetNamespace=env.V2_VAULT_STOP_TARGET_NAMESPACE,stopKey=env.V2_VAULT_STOP_PRIVATE_KEY;
    const snapshot=():Array<[string,Record<string,unknown>[]]>=>{
      if(this.ctx.storage.sql.exec("SELECT name FROM sqlite_schema WHERE name='_cf_METADATA' LIMIT 1").toArray().length)fail('retired capture runtime metadata unavailable');
      this.#assertStopSchema(true);if(!this.#localStopped())fail('retired capture stop unavailable');
      const sql=this.ctx.storage.sql;let count=0,total=0;return [...VAULT_STOP_TABLES].sort().map(table=>{
        if(!/^[A-Za-z_][A-Za-z0-9_]*$/.test(table))fail('retired capture table invalid');
        const cols=sql.exec<{name:string;type:string;pk:number;hidden:number}>(`PRAGMA table_xinfo("${table}")`).toArray();
        if(!cols.length||cols.some(c=>!/^[A-Za-z_][A-Za-z0-9_]*$/.test(c.name)||c.hidden!==0||!['TEXT','INTEGER'].includes(c.type)))fail('retired capture schema unavailable');
        const pk=cols.filter(c=>c.pk>0).sort((a,b)=>a.pk-b.pk).map(c=>`"${c.name}"`);if(!pk.length)fail('retired capture key unavailable');
        const fields=cols.flatMap((c,i)=>[`"${c.name}"`,`typeof("${c.name}") AS "__type${i}"`,`CASE WHEN typeof("${c.name}")='text' THEN hex(CAST("${c.name}" AS BLOB)) ELSE NULL END AS "__raw${i}"`]);
        const rows=sql.exec<Record<string,SqlStorageValue>>(`SELECT ${fields.join(',')} FROM "${table}" ORDER BY ${pk.join(',')} LIMIT 4097`).toArray();if((count+=rows.length)>4096)fail('retired capture capacity exceeded');
        return [table,rows.map(row=>{const out:Record<string,unknown>={};for(let i=0;i<cols.length;i++){const c=cols[i],v=row[c.name],t=row[`__type${i}`],h=row[`__raw${i}`];if(v===null){if(t!=='null'||h!==null)fail('retired capture cell invalid');}else if(c.type==='INTEGER'){if(t!=='integer'||!Number.isSafeInteger(v)||h!==null)fail('retired capture cell invalid');}else {if(t!=='text'||typeof v!=='string'||typeof h!=='string'||Array.from(new TextEncoder().encode(v),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase()!==h)fail('retired capture text invalid');}out[c.name]=v;}const bytes=new TextEncoder().encode(JSON.stringify(out)).length;if(bytes>16384||(total+=bytes)>1_000_000)fail('retired capture capacity exceeded');return out;})];
      });
    };
    const head=this.#head();if(!head||head.dirty!==0)fail('retired capture requires clean history');const rawTables=snapshot(),original=JSON.stringify(rawTables),history=await env.V2_VAULT_HISTORY.current();if(!history||history.revision!==head.revision||history.digest!==head.digest||history.stateDigest!==head.state_digest||await this.#stateDigest()!==head.state_digest)fail('retired capture history differs');
    const byName=new Map(rawTables),known=new Set<string>();for(const table of ['pending','audit_outbox','publication_outbox','deletion_outbox','quarantined_paths','v2_capacity_reservations','v2_cancel_intents','v2_issuer_receipt_absences','v2_issuer_receipt_intents','v2_write_intents'])for(const row of byName.get(table)??[]){if(typeof row.path!=='string'||!row.path)fail('retired capture path invalid');known.add(row.path);}
    const ops=new Set((byName.get('operations')??[]).map(row=>row.operation_id)),pending=new Set((byName.get('pending')??[]).map(row=>row.operation_id));const orphanStages=(byName.get('stage_attempts')??[]).some(row=>!ops.has(row.operation_id)&&!pending.has(row.operation_id));
    const unknown=['audit_outbox','v2_vault_genesis_intent','v2_vault_admission','v2_vault_commit_intents','v2_write_intents','v2_ledger_intents','v2_issuer_receipt_intents'].some(table=>(byName.get(table)?.length??0)>0)||orphanStages||(byName.get('v2_migration_intent')??[]).some(row=>row.phase!=='complete');
    const tables=await redactTables(rawTables,keys.commit);
    const configured=()=>env.V2_RETIRED_CAPTURE_ENABLED==='true'&&env.V2_VAULT_RETIREMENT_REPAIR_ENABLED==='true'&&env.V2_RETIRED_CAPTURE_ARCHIVE===archive&&env.V2_VAULT_RETIREMENT_OBSERVER===observer&&env.V2_VAULT_HISTORY===historyService&&env.V2_VAULT_NAMESPACE===scope.sourceNamespace&&env.V2_GENERATION_AUTHORITY_ID===scope.authorityId&&env.V2_GENERATION_SOURCE_ROOT===scope.sourceRoot&&env.V2_GENERATION===String(scope.generation)&&env.V2_VAULT_STOP_ENABLED==='true'&&env.V2_VAULT_STOP_CONTROL_ID===controlId&&env.V2_VAULT_STOP_TARGET_NAMESPACE===targetNamespace&&env.V2_VAULT_STOP_PRIVATE_KEY===stopKey&&this.env.INTEGRITY_KEY===integrityKey&&env.V2_VAULT_STATE_KEY===stateKey&&env.V2_STAGE_COMMIT_KEY===stageKey&&env.V2_RETIRED_CAPTURE_COMMIT_KEY===keys.commit&&env.V2_RETIRED_CAPTURE_ENCRYPTION_KEY===keys.encryption&&env.V2_RETIRED_CAPTURE_ID===scope.captureId&&env.V2_RETIRED_CAPTURE_TARGET_CLAIM===scope.targetClaim&&this.ctx.id.toString()===sourceObjectId;
    const localSame=()=>JSON.stringify(snapshot())===original&&JSON.stringify(this.#head())===JSON.stringify(head);
    const check=async()=>{
      if(!configured()||(await this.ctx.storage.list({limit:1})).size||await this.ctx.storage.getAlarm()!==null||!localSame()||await this.#stateDigest()!==head.state_digest||JSON.stringify(await env.V2_VAULT_HISTORY.current())!==JSON.stringify(history)||JSON.stringify(await observer.observe({authorityId:scope.authorityId,sourceRoot:scope.sourceRoot,generation:scope.generation,vaultObjectId:scope.sourceObjectId,controlId,targetNamespace}))!==JSON.stringify(retirement.observation))fail('retired capture changed');
      if((await this.ctx.storage.list({limit:1})).size||await this.ctx.storage.getAlarm()!==null||!configured()||!localSame())fail('retired capture changed');
    };
    await retainRetiredVaultInventory({scope,head,history,tables,quarantine:{knownPaths:[...known].sort(),unknownLocal:unknown,vaultWide:true,operationsInventoryVerified:false}},env.V2_RETIRED_CAPTURE_ARCHIVE,keys,check);
  }

  #env(): ExtraEnv { return this.env as typeof this.env & ExtraEnv; }
  #head(): {revision:number;digest:string;state_digest:string;dirty:number} | null {
    const rows=this.ctx.storage.sql.exec<{revision:number;digest:string;state_digest:string;dirty:number}>('SELECT revision,digest,state_digest,dirty FROM v2_vault_head WHERE singleton=1').toArray();
    if (!rows.length) return null;
    const x=rows[0];
    if (rows.length!==1 || !Number.isSafeInteger(x.revision) || x.revision<0 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x.digest) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(x.state_digest) || ![0,1].includes(x.dirty)) fail('head invalid');
    return x;
  }
  // Incremental authenticated chain avoids a lifetime row-count cliff or an
  // unbounded whole-vault serialization. Keyset pagination has stable order.
  async #signRecoveryProof(fields:unknown[]): Promise<string> {
    let key:CryptoKey;
    try { key=await crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(this.#env().V2_VAULT_RECEIPT_SIGNING_KEY),c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['sign']); } catch { return fail('receipt reconciliation key unavailable'); }
    const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,new TextEncoder().encode(JSON.stringify(fields)));
    return 'ecdsa-p256-sha256:'+Array.from(new Uint8Array(signature),x=>x.toString(16).padStart(2,'0')).join('');
  }
  async #stateDigest(undo?:{path:string;jobId:string;version:number;digest:string}): Promise<string> {
    const raw=Uint8Array.from(atob(this.#env().V2_VAULT_STATE_KEY), c => c.charCodeAt(0));
    const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const sign=async (value: unknown) => {
      const body=new TextEncoder().encode(JSON.stringify(value));
      if (body.byteLength>1_000_000) fail('metadata page exceeds capacity');
      const bytes=await crypto.subtle.sign('HMAC',key,body);
      return Array.from(new Uint8Array(bytes), x => x.toString(16).padStart(2,'0')).join('');
    };
    let chain=await sign(['cygnus.v2-vault-state.v2',this.#env().V2_VAULT_NAMESPACE]);
    const tables: Array<[string,string[]]>=[['paths',['path']],['versions',['path','version']],['pending',['path']],['audit_outbox',['id']],['operations',['operation_id']],['stage_attempts',['operation_id']],['rotation_receipts',['operation_id']],['publication_outbox',['operation_id']],['deletion_outbox',['operation_id']],['quarantined_paths',['path']],['v2_capacity_reservations',['path']],['v2_cancel_intents',['singleton']],['v2_issuer_receipt_absences',['path']]];
    let removed=0,restored=0;
    for (const [table,keys] of tables) {
      let cursor: Array<string | number> | null=null, count=0;
      let page:Record<string,unknown>[]=[];
      while (true) {
        const where=cursor ? (keys.length===1 ? `WHERE ${keys[0]} > ?` : `WHERE (${keys[0]} > ? OR (${keys[0]} = ? AND ${keys[1]} > ?))`) : '';
        const args=cursor ? (keys.length===1 ? [cursor[0]] : [cursor[0],cursor[0],cursor[1]]) : [];
        const rows=this.ctx.storage.sql.exec(`SELECT * FROM ${table} ${where} ORDER BY ${keys.join(',')} LIMIT 32`,...args).toArray();
        if (!rows.length) break;
        for (const row of rows) {
          const values=keys.map(k => row[k]);
          if (values.some(v => typeof v!=='string' && !(typeof v==='number' && Number.isSafeInteger(v)))) fail('invalid snapshot key');
          if (new TextEncoder().encode(JSON.stringify(row)).byteLength>16_384) fail('metadata row exceeds capacity');
          cursor=values as Array<string | number>;
          if(undo && table==='rotation_receipts' && row.operation_id===undo.jobId){
            if(row.path!==undo.path || row.version!==undo.version || row.digest!==undo.digest)fail('repair receipt differs');removed++;continue;
          }
          let projected=row;
          if(undo && table==='v2_capacity_reservations' && row.path===undo.path){
            if(row.job_id!==undo.jobId || row.version!==undo.version || row.remaining!==6)fail('repair capacity differs');restored++;projected={...row,remaining:8};
          }
          count++;page.push(projected);
          if(page.length===32){chain=await sign(['cygnus.v2-vault-state-page.v2',chain,table,page]);page=[];}
        }
      }
      if(page.length)chain=await sign(['cygnus.v2-vault-state-page.v2',chain,table,page]);
      chain=await sign(['cygnus.v2-vault-state-table.v2',chain,table,count]);
    }
    if(undo && (removed!==1 || restored!==1))fail('repair projection incomplete');
    return 'hmac-sha256:v2:' + chain;
  }
  async #writeIntentTag(admission:Admission, value:{path:string;operationId:string;cas:number|null;digest:string}, head:{revision:number;digest:string}):Promise<string> {
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.#env().V2_VAULT_STATE_KEY),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const payload=JSON.stringify(['cygnus.v2-vault-write-intent.v1',this.#env().V2_VAULT_NAMESPACE,admission.id,admission.kind,admission.epoch,head.revision,head.digest,value.path,value.operationId,value.cas,value.digest]);
    const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(payload));
    return 'hmac-sha256:v2:'+Array.from(new Uint8Array(sig),x=>x.toString(16).padStart(2,'0')).join('');
  }
  #ledgerIntents(): Array<{admission_id:string;revision:number;step:string;operation_id:string;intent_digest:string;phase:string}> {
    return this.ctx.storage.sql.exec<{admission_id:string;revision:number;step:string;operation_id:string;intent_digest:string;phase:string}>('SELECT admission_id,revision,step,operation_id,intent_digest,phase FROM v2_ledger_intents ORDER BY admission_id,revision').toArray();
  }
  async #commitment(admission:Admission, previous:{revision:number;digest:string}, stateDigest:string, intents:Array<{admission_id:string;revision:number;step:string;operation_id:string;intent_digest:string;phase:string}>):Promise<string> {
    const key=await crypto.subtle.importKey('raw',Uint8Array.from(atob(this.#env().V2_VAULT_STATE_KEY),c=>c.charCodeAt(0)),{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const payload=JSON.stringify(['cygnus.v2-vault-completed-boundary.v1',this.#env().V2_VAULT_NAMESPACE,admission.id,admission.kind,admission.epoch,previous.revision,previous.digest,stateDigest,intents.length,intents.map(x=>[x.admission_id,x.revision,x.step,x.operation_id,x.intent_digest,x.phase])]);
    const sig=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(payload));
    return 'hmac-sha256:v2:'+Array.from(new Uint8Array(sig),x=>x.toString(16).padStart(2,'0')).join('');
  }
  #empty(allowGenesisIntent=false): boolean {
    if (!allowGenesisIntent && this.ctx.storage.sql.exec('SELECT 1 FROM v2_vault_genesis_intent LIMIT 1').toArray().length) return false;
    for (const table of ['paths','versions','pending','audit_outbox','operations','stage_attempts','rotation_receipts','publication_outbox','deletion_outbox','quarantined_paths','v2_capacity_reservations','v2_cancel_intents','v2_ledger_intents','v2_issuer_receipt_intents','v2_issuer_receipt_absences','v2_vault_commit_intents','v2_write_intents','v2_migration_intent']) {
      if (this.ctx.storage.sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length) return false;
    }
    return true;
  }
  async #assertHistory(assertAdmission: () => Promise<void>): Promise<{revision:number;digest:string;state_digest:string;dirty:number}> {
    const before=this.#head();
    if (!before || before.dirty) fail('history requires reconciliation');
    const stateDigest=await this.#stateDigest();
    await assertAdmission();
    const remote=await this.#env().V2_VAULT_HISTORY.current();
    await assertAdmission();
    if (JSON.stringify(before)!==JSON.stringify(this.#head()) || stateDigest!==before.state_digest || !remote || remote.revision!==before.revision || remote.digest!==before.digest || remote.stateDigest!==before.state_digest || stateDigest!==await this.#stateDigest()) fail('history diverged');
    return before;
  }
  /** Initializing nonempty legacy state requires a separate authenticated migration. */
  async bootstrapEmpty(): Promise<void> {
    this.#assertNotStopped();
    if (this.#issuerInFlight || this.#inFlight || this.#local()) fail('admission requires reconciliation');
    const proof=await this.#signRecoveryProof(['cygnus.v2-vault-empty-ready.v1',this.#env().V2_VAULT_NAMESPACE]);
    await this.#env().V2_VAULT_HISTORY.assertEmptyReady({proof});
    await this.guardMutation('v2-bootstrap', async () => {});
  }
  /** Private maintenance-only import. It never releases the migration lease. */
  async bootstrapMigration(input:MigrationInput):Promise<{imported:true;activationAuthorized:false}> {
    this.#assertNotStopped();
    if (this.#inFlight || this.#issuerInFlight || this.#settling || this.#local()) fail('migration requires a drained target');
    this.#inFlight=true;
    try {
      const env=this.#env(), proofService=env.V2_MIGRATION_PROOF, archive=env.V2_VAULT_MIGRATION_ARCHIVE, history=env.V2_VAULT_HISTORY;
      if (!proofService || !archive || !history.assertMigrationReady || !history.bootstrapMigration || !input?.lease || !input.bundle || input.bundle.fields?.names?.targetVaultNamespace!==env.V2_VAULT_NAMESPACE || await targetIdentity('vault',this.ctx.id.toString())!==env.V2_VAULT_NAMESPACE) fail('migration unavailable');
      const bundleDigest=await migrationBundleDigest(input.bundle), lease=input.lease;
      await proofService.assertBound(input);
      const reconciled=reconcileLegacySource(input.bundle);
      validateTargetIdentifiers(input.bundle);
      if (reconciled.unresolvedAttempts || reconciled.quarantines) fail('unresolved migration state');
      let parsed:unknown;try{parsed=JSON.parse(input.bundle.vaultSnapshot);}catch{return fail('invalid migration inventory');}
      if (!Array.isArray(parsed) || parsed.length!==2 || parsed[0]!=='cygnus.v2-vault-state.v1') fail('invalid migration inventory');
      validateMigrationRows(parsed[1],vaultMigrationSchema);
      const data=parsed[1] as Array<[string,Array<Record<string,unknown>>]>;
      if (data.some(([name,rows])=>['pending','audit_outbox','publication_outbox','deletion_outbox','quarantined_paths'].includes(name) && rows.length)) fail('unresolved migration state');
      const count=data.reduce((sum,[,rows])=>sum+rows.length,0);
      if (!Number.isSafeInteger(count) || count>10_000 || data.some(([,rows])=>rows.some(row=>new TextEncoder().encode(JSON.stringify(row)).byteLength>16_384))) fail('migration exceeds vault capacity');
      const table=(name:string)=>data.find(([key])=>key===name)?.[1] ?? [];
      // Check the destination integrity key and currently visible 1Password
      // items before changing local state. Values never enter the snapshot.
      for (const row of table('versions')) {
        const item=await this.env.ADAPTER.readVersion({itemId:row.item_id as string});
        if (!await verifySecret(this.env.INTEGRITY_KEY,row.path as string,item.data,row.digest as string,row.version as number,row.item_id as string)) fail('migration item integrity differs');
        const op=table('operations').find(x=>x.path===row.path && x.version===row.version);
        const receipt=op && table('rotation_receipts').find(x=>x.operation_id===op.operation_id && x.path===row.path && x.version===row.version);
        if (receipt && !await verifySecret(this.env.INTEGRITY_KEY,row.path as string,item.data,receipt.digest as string,row.version as number,`rotation-receipt:${receipt.operation_id}`)) fail('migration receipt integrity differs');
      }
      const raw=Uint8Array.from(atob(env.V2_VAULT_STATE_KEY),c=>c.charCodeAt(0));
      const key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const ver=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.v2-vault-migration-lease.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,bundleDigest])));
      const verifier='hmac-sha256:v2:'+Array.from(new Uint8Array(ver),x=>x.toString(16).padStart(2,'0')).join('');
      const sql=this.ctx.storage.sql;
      const marker=()=>sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM v2_migration_intent WHERE singleton=1').toArray()[0];
      const attest=async()=>{const m=marker();if(!m || m.phase!=='complete')fail('migration marker unavailable');const before=JSON.stringify(m),signature=await this.#signRecoveryProof(['cygnus.v2-vault-migration-marker-proof.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,m]);await history.bindMigrationMarker({...input,marker:m,proof:signature});await proofService.assertBound(input);if(JSON.stringify(marker())!==before)fail('migration marker changed');};
      let current=marker();
      if (current && (current.lease_id!==lease.id || current.lease_epoch!==lease.epoch || current.verifier!==verifier || current.bundle_digest!==bundleDigest || !['installed','complete'].includes(current.phase))) fail('migration intent differs');
      const expectedDigest=current ? await this.#stateDigest() : null;
      if (current?.state_digest!==null && current?.state_digest!==undefined && current.state_digest!==expectedDigest) fail('migration state differs');
      const archiveKey=`v2-vault-migration/${encodeURIComponent(input.bundle.fields.names.migrationId)}/source.json`;
      const body=JSON.stringify(['cygnus.v2-vault-migration-source.v1',env.V2_VAULT_NAMESPACE,bundleDigest,input.bundle.vaultSnapshot]);
      const exact=async()=>{const object=await archive.get(archiveKey);return !!object && object.size===new TextEncoder().encode(body).byteLength && await object.text()===body;};
      const archivePrefix=`v2-vault-migration/${encodeURIComponent(input.bundle.fields.names.migrationId)}/`;
      await assertGenesisPrefix(archive,archivePrefix,current?{key:archiveKey,body}:null,true);
      const ready=await this.#signRecoveryProof(['cygnus.v2-vault-migration-ready.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,bundleDigest,expectedDigest]);
      await history.assertMigrationReady({...input,proof:ready,stateDigest:expectedDigest});
      if (!current) {
        if (this.#head() || !this.#empty()) fail('migration requires fresh target');
        await proofService.assertBound(input);
        await assertGenesisPrefix(archive,archivePrefix,null,true);
        this.ctx.storage.transactionSync(()=>{
          if (this.#head() || !this.#empty()) fail('migration target changed');
          for (let i=0;i<vaultMigrationSchema.length;i++) {
            const spec=vaultMigrationSchema[i],rows=data[i][1],columns=spec.columns.map(column=>column.name);
            for (const row of rows) sql.exec(`INSERT INTO ${spec.name} (${columns.join(',')}) VALUES (${columns.map(()=>'?').join(',')})`,...columns.map(column=>row[column] as SqlStorageValue));
          }
          sql.exec("INSERT INTO v2_migration_intent VALUES (1,?,?,?,?, 'installed',NULL,NULL)",lease.id,lease.epoch,verifier,bundleDigest);
        });
        current=marker();
      }
      if (!current || current.lease_id!==lease.id || current.lease_epoch!==lease.epoch || current.verifier!==verifier || current.bundle_digest!==bundleDigest || !['installed','complete'].includes(current.phase)) fail('migration intent differs');
      const digest=await this.#stateDigest();
      if (current.state_digest!==null && current.state_digest!==digest) fail('migration state differs');
      if (current.phase==='complete') {
        const h=this.#head(),remote=await history.current();
        if (!h || h.dirty || h.revision!==0 || h.state_digest!==digest || h.digest!==current.authority_digest || !remote || remote.revision!==0 || remote.digest!==h.digest || remote.stateDigest!==digest || !await exact()) fail('migration genesis differs');
        await attest();await proofService.assertBound(input);return {imported:true,activationAuthorized:false};
      }
      if (this.#head()) fail('migration head already exists');
      sql.exec("UPDATE v2_migration_intent SET state_digest=? WHERE singleton=1 AND phase='installed' AND (state_digest IS NULL OR state_digest=?)",digest,digest);
      try {await archive.put(archiveKey,body,{onlyIf:new Headers({'If-None-Match':'*'})});} catch { /* Require exact readback. */ }
      if (!await exact()) fail('migration archive unavailable or differs');
      await assertGenesisPrefix(archive,archivePrefix,{key:archiveKey,body},false);
      const signature=await this.#signRecoveryProof(['cygnus.v2-vault-migration-genesis.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,bundleDigest,digest]);
      const genesis=await history.bootstrapMigration({...input,stateDigest:digest,proof:signature});
      await proofService.assertBound(input);
      await assertGenesisPrefix(archive,archivePrefix,{key:archiveKey,body},false);
      if (!genesis || genesis.revision!==0 || genesis.stateDigest!==digest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(genesis.digest) || digest!==await this.#stateDigest()) fail('migration authority differs');
      this.ctx.storage.transactionSync(()=>{
        const m=marker();if (!m || m.phase!=='installed' || m.state_digest!==digest || m.bundle_digest!==bundleDigest || m.verifier!==verifier || this.#head()) fail('migration intent changed');
        sql.exec('INSERT INTO v2_vault_head VALUES (1,0,?,?,0)',genesis.digest,digest);
        sql.exec("UPDATE v2_migration_intent SET phase='complete',authority_digest=? WHERE singleton=1",genesis.digest);
      });
      await attest();
      return {imported:true,activationAuthorized:false};
    } finally {this.#inFlight=false;}
  }
  // Count all metadata before starting any external mutation. Each supported
  // operation reserves a conservative worst-case number of additional rows;
  // cleanup operations remain available when the namespace is at capacity.
  #capacity(kind: string, input?: {path:string;jobId:string;version?:number}): void {
    const growth: Record<string,number>={reserve:2,commit:6,delete:4,processDeletion:3,markManaged:2,quarantine:2,cancelRotation:1,recordRotationReceipt:2,beginStage:1,
      'v2-write':10,'v2-recover':6,'v2-promote':6,'v2-reserveRotation':11,'v2-cancelRotation':1};
    const allowedWithoutGrowth=new Set(['ackPublication','cancelUnstarted','ackAudit','rearm']);
    if (!(kind in growth) && !allowedWithoutGrowth.has(kind)) throw new LocalRejection('conflict: unsupported v2 mutation');
    if (!(kind in growth)) return;
    const tables=['paths','versions','pending','audit_outbox','operations','stage_attempts','rotation_receipts','publication_outbox','deletion_outbox','quarantined_paths','v2_capacity_reservations','v2_cancel_intents','v2_ledger_intents','v2_issuer_receipt_intents','v2_issuer_receipt_absences','v2_write_intents'];
    const rows=tables.map(table => this.ctx.storage.sql.exec<{n:number}>(`SELECT COUNT(*) AS n FROM ${table}`).toArray()[0]);
    const total=rows.reduce((sum,row) => sum+row.n,0);
    const reserves=this.ctx.storage.sql.exec<{n:number}>('SELECT COALESCE(SUM(remaining),0) AS n FROM v2_capacity_reservations').toArray()[0]?.n;
    let needed=growth[kind];
    if (input) {
      const reservation=this.ctx.storage.sql.exec<{job_id:string;version:number;remaining:number}>('SELECT job_id,version,remaining FROM v2_capacity_reservations WHERE path=?',input.path).toArray()[0];
      if (kind==='v2-reserveRotation' && (reservation?.job_id===input.jobId || super.completed({operationId:input.jobId})?.path===input.path)) needed=0;
      else if (kind==='v2-promote' || kind==='recordRotationReceipt') {
        const completed=super.completed({operationId:input.jobId});
        if (kind==='v2-promote' && !reservation && completed?.path===input.path) needed=0;
        else {
          if (!reservation || reservation.job_id!==input.jobId || (input.version!==undefined && reservation.version!==input.version) || !Number.isSafeInteger(reservation.remaining) || reservation.remaining<needed) throw new LocalRejection('conflict: rotation capacity reservation unavailable');
          needed=0;
        }
      }
    } else if (kind==='v2-promote' || kind==='recordRotationReceipt') throw new LocalRejection('conflict: rotation capacity reservation unavailable');
    if (rows.length!==tables.length || !Number.isSafeInteger(total) || total<0 || !Number.isSafeInteger(reserves) || reserves<0 || total+reserves+needed>10_000) throw new LocalRejection('conflict: vault metadata capacity exceeded');
  }
  // All checks here are synchronous and precede dirty state, external writes,
  // and provider calls. Only these failures release the admission immediately.
  #preflight(kind:string, input:unknown): void {
    if (!input || typeof input!=='object') throw new LocalRejection('invalid: request');
    const value=input as Record<string,unknown>, sql=this.ctx.storage.sql;
    if (kind==='ackAudit') {
      if (!Array.isArray(value.ids) || value.ids.length>100 || value.ids.some(id => typeof id!=='string' || !id || id.length>512 || /[\x00-\x1f\x7f]/.test(id))) throw new LocalRejection('invalid: audit IDs');
    }
    for (const [name,field] of Object.entries(value)) {
      if (typeof field==='string' && (field.length>512 || !field) && name!=='path') throw new LocalRejection(`invalid: ${name} exceeds metadata capacity or is empty`);
    }
    for (const name of ['requestId','operationId','jobId']) {
      if (value[name]!==undefined && (typeof value[name]!=='string' || !/^[A-Za-z0-9-]{1,128}$/.test(value[name] as string))) throw new LocalRejection(`invalid: ${name} must be 1–128 letters, digits or hyphens`);
    }
    if ('itemId' in value && (typeof value.itemId!=='string' || !value.itemId || value.itemId.length>512)) throw new LocalRejection('invalid: itemId exceeds metadata capacity or is empty');
    if (['reserve','v2-reserveRotation','commit','beginStage','cancelUnstarted','ackPublication'].includes(kind) && typeof value.operationId!=='string') throw new LocalRejection('invalid: operationId');
    if (['v2-promote','v2-cancelRotation','cancelRotation','quarantine'].includes(kind) && typeof value.jobId!=='string') throw new LocalRejection('invalid: jobId');
    if (typeof value.path!=='string' || value.path.length>512 || !value.path) {
      if (['ackPublication','ackAudit','rearm'].includes(kind) && !('path' in value)) return;
      throw new LocalRejection('invalid: path exceeds metadata capacity or is empty');
    }
    if (kind==='v2-write') {
      if (!value.data || typeof value.data!=='object' || Array.isArray(value.data)) throw new LocalRejection('invalid: secret data');
      try { JSON.stringify(value.data); } catch { throw new LocalRejection('invalid: secret data'); }
    }
    if (kind==='v2-reserveRotation' && (typeof value.operationId!=='string' || !/^[A-Za-z0-9-]{1,121}$/.test(value.operationId))) throw new LocalRejection('invalid: rotation operationId');
    if (kind==='reserve' && !['write','rotation'].includes(String(value.kind))) throw new LocalRejection('invalid: reservation kind');
    const path=value.path;
    const current=sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',path).toArray()[0];
    const pending=super.pending({path});
    const quarantine=super.recoveryQuarantine({path});
    const operationId=typeof value.operationId==='string' ? value.operationId : typeof value.requestId==='string' ? value.requestId : undefined;
    const completed=operationId ? super.completed({operationId}) : null;
    if (kind==='reserve' || kind==='v2-reserveRotation' || kind==='v2-write') {
      if (completed && completed.path!==path) throw new LocalRejection('conflict: operation ID reused');
      if (!completed && quarantine!==null) throw new LocalRejection('conflict: path is quarantined');
      if (!completed && sql.exec('SELECT path FROM deletion_outbox WHERE path=?',path).toArray().length) throw new LocalRejection('conflict: deletion is pending');
      if (!completed && (kind==='reserve' || kind==='v2-reserveRotation') && pending && (pending.operation_id!==operationId || pending.digest!==value.digest || pending.kind!==value.kind)) throw new LocalRejection('conflict: a write is pending');
      if (!completed && kind==='v2-write' && pending && pending.operation_id!==operationId && (pending.kind!=='write' || sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id=?',pending.operation_id).toArray().length)) throw new LocalRejection('conflict: a write is pending');
      if (!completed && (!pending || (kind==='v2-write' && pending.operation_id!==operationId))) {
        if ((kind==='v2-write' || value.kind==='write') && current?.managed) throw new LocalRejection('forbidden: managed credential');
        if ((kind==='reserve' || kind==='v2-reserveRotation') && value.kind==='rotation' && !current?.managed) throw new LocalRejection('forbidden: credential is not managed');
        if (value.cas!==undefined && (!Number.isSafeInteger(value.cas) || (value.cas as number)<0 || value.cas!==(current?.current_version ?? 0))) throw new LocalRejection('conflict: check-and-set failed');
      }
    }
    if (kind==='commit') {
      const prior=operationId ? super.completed({operationId}) : null;
      if (prior) {
        const row=sql.exec<{item_id:string;digest:string}>('SELECT item_id,digest FROM versions WHERE path=? AND version=?',prior.path,prior.version).toArray()[0];
        if (prior.path!==path || prior.digest!==value.digest || !row || row.item_id!==value.itemId) throw new LocalRejection('conflict: operation ID reused');
      } else {
        if (!pending || pending.operation_id!==operationId) throw new LocalRejection('conflict: reservation not found');
        if (pending.digest!==null && pending.digest!==value.pendingDigest) throw new LocalRejection('conflict: content changed');
        if (pending.kind==='rotation') {
          const receipt=super.rotationReceipt({path,jobId:pending.operation_id,version:pending.version});
          if (!receipt || receipt!==value.rotationReceipt) throw new LocalRejection('integrity: rotation receipt missing or changed');
        }
      }
    }
    if (kind==='quarantine') {
      const previous=super.recoveryQuarantine({path});
      if (previous!==null && previous!==value.jobId) throw new LocalRejection('conflict: path is quarantined by another job');
    }
    if (kind==='delete' && current?.current_version) {
      if (current.managed) throw new LocalRejection('forbidden: managed credential');
      if (pending) throw new LocalRejection('conflict: a write is pending');
    }
    if (kind==='markManaged' && (quarantine!==null || pending)) throw new LocalRejection('conflict: path has unresolved work');
    if (kind==='beginStage' && (!pending || pending.operation_id!==operationId)) throw new LocalRejection('conflict: reservation not found');
    if (kind==='cancelRotation' || kind==='v2-cancelRotation') {
      if (typeof value.jobId==='string' && super.completed({operationId:value.jobId})) throw new LocalRejection('conflict: rotation already committed');
      if (pending && (pending.operation_id!==value.jobId || pending.kind!=='rotation')) throw new LocalRejection('conflict: another operation is pending');
      if (pending && super.rotationReceipt({path,jobId:pending.operation_id,version:pending.version})) throw new LocalRejection('conflict: issued rotation requires recovery');
      if (!pending && sql.exec('SELECT path FROM v2_capacity_reservations WHERE path=?',path).toArray().length) throw new LocalRejection('conflict: orphaned rotation capacity requires recovery');
    }
    if (kind==='v2-recover' && (!pending || pending.kind!=='write' || !pending.digest)) throw new LocalRejection('not_found: pending write');
    if (kind==='v2-promote') {
      const completedRotation=typeof value.jobId==='string' ? super.completed({operationId:value.jobId}) : null;
      const version=pending && pending.operation_id===value.jobId ? pending.version : completedRotation?.path===path ? completedRotation.version : undefined;
      if (!version || typeof value.jobId!=='string' || !super.rotationReceipt({path,jobId:value.jobId,version})) throw new LocalRejection('conflict: rotation receipt or reservation missing');
    }
  }
  async #ledgerMutation(step:string, operationId:string, fields:unknown[], run:(revision:number,intentDigest:string)=>Promise<void>, pinnedRevision?:number): Promise<void> {
    const admission=this.#activeAdmission;
    if (!admission) fail('ledger admission unavailable');
    const revision=pinnedRevision ?? await this.#env().V2_LEDGER.nextRevision({admission});
    if (!Number.isSafeInteger(revision) || revision<1) fail('ledger revision unavailable');
    const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1',step,operationId,...fields])));
    const intentDigest='sha256:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
    this.ctx.storage.sql.exec("INSERT INTO v2_ledger_intents VALUES (?,?,?,?,?,'pending')",admission.id,revision,step,operationId,intentDigest);
    await run(revision,intentDigest);
    if (!this.ctx.storage.sql.exec("UPDATE v2_ledger_intents SET phase='acknowledged' WHERE admission_id=? AND revision=? AND phase='pending' RETURNING revision",admission.id,revision).toArray().length) fail('ledger intent changed');
  }
  #local(): LocalAdmission | null {
    const rows = this.ctx.storage.sql.exec<LocalAdmission>('SELECT id,kind,capability,epoch,phase FROM v2_vault_admission WHERE singleton=1').toArray();
    if (!rows.length) return null;
    const r = rows[0];
    if (rows.length !== 1 || !r.id || r.kind !== KIND || !/^cap:v1:[0-9a-f]{64}$/.test(r.capability) ||
        !['beginning','active','finishing'].includes(r.phase) ||
        (r.epoch !== null && (!Number.isSafeInteger(r.epoch) || r.epoch < 1)) || (r.phase !== 'beginning' && r.epoch === null)) fail('admission invalid');
    return r;
  }
  #assertRepairAuxiliaryEmpty():void {
    for(const table of ['v2_vault_genesis_intent','v2_vault_commit_intents','v2_write_intents','v2_ledger_intents'])
      if(this.ctx.storage.sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length)fail('issuer repair auxiliary state requires reconciliation');
  }
  #repairMarker():VaultMigrationMarker|null {
    const rows=this.ctx.storage.sql.exec<VaultMigrationMarker>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM v2_migration_intent WHERE singleton=1').toArray();
    if(rows.length>1)fail('migration marker invalid');return rows[0]??null;
  }
  async #assertRepairMarker(admission:Admission):Promise<string>{
    const marker=this.#repairMarker(),before=JSON.stringify(marker);
    await this.#env().V2_VAULT_HISTORY.assertRepairMarker({admission,marker});
    if(JSON.stringify(this.#repairMarker())!==before)fail('migration marker changed');return before;
  }
  #delete(input: Identity): void {
    this.ctx.storage.sql.exec('DELETE FROM v2_vault_admission WHERE singleton=1 AND id=? AND capability=?', input.id, input.capability);
  }
  async #finish(input: Admission): Promise<void> {
    this.#assertNotStopped();
    const row = this.#local();
    if (!row || row.id !== input.id || row.capability !== input.capability || row.kind !== input.kind || row.epoch !== input.epoch || !['active','finishing'].includes(row.phase)) fail('admission differs');
    this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET phase='finishing' WHERE singleton=1");
    await this.#env().V2_VAULT_ADMISSIONS.finish(input);
    this.#delete(input);
  }

  /** A journalled tombstone fences a late begin before this intent is removed. */
  async #settleBeginning(): Promise<void> {
    this.#assertNotStopped();
    if (this.#settling) return this.#settling;
    const row=this.#local();
    if (!row || row.phase!=='beginning') fail('beginning admission unavailable');
    const identity={id:row.id,kind:row.kind,capability:row.capability};
    const task=(async () => {
      let fenced=false;
      if(row.epoch!==null) {try {const proof=await this.#env().V2_VAULT_ADMISSIONS.fencedAbsent({...identity,expectedEpoch:row.epoch});if(proof.state!=='fenced_absent'||proof.epoch<=row.epoch) fail('epoch proof invalid');fenced=true;}catch{/* retry cancellation or preserve the uncertain intent */}}
      if(!fenced) {const cancelled=await this.#env().V2_VAULT_ADMISSIONS.cancel(identity);if (!cancelled || cancelled.state!=='cancelled' || !Number.isSafeInteger(cancelled.epoch) || cancelled.epoch<1) fail('cancellation unavailable');}
      this.#delete(identity);
      if (this.#beginning?.id===identity.id) {
        if (this.#flightToken===this.#beginning.token) { this.#flightToken=null; this.#inFlight=false; }
        this.#beginning=null;
      }
    })();
    this.#settling=task;
    try { await task; } finally { if (this.#settling===task) this.#settling=null; }
  }
  protected override guardMutation = async <T>(kind: string, operation: () => Promise<T>, input?: unknown): Promise<T> => {
    this.#assertNotStopped();
    if (this.#issuerInFlight || this.#inFlight || this.#local()) fail('admission requires reconciliation');
    this.#inFlight = true;
    const token={}; this.#flightToken=token;
    try {
      const identity = { id: crypto.randomUUID(), kind: KIND, capability: capability() };
      const observed=await this.#env().V2_VAULT_ADMISSIONS.runningEpoch();
      if(!observed||!Number.isSafeInteger(observed.epoch)||observed.epoch<1) fail('running epoch unavailable');const expectedEpoch=observed.epoch;
      this.ctx.storage.sql.exec("INSERT INTO v2_vault_admission VALUES (1,?,?,?,?,'beginning')", identity.id, identity.kind, identity.capability,expectedEpoch);
      this.#beginning={id:identity.id,token};
      let admission: Admission;
      try { admission = await this.#env().V2_VAULT_ADMISSIONS.begin({...identity,expectedEpoch}); }
      catch (error) { try { await this.#settleBeginning(); } catch { /* Keep uncertain intent fenced. */ } throw error; }
      this.#assertNotStopped();
      const current=this.#local();
      if(this.#settling || this.#flightToken!==token || this.#beginning?.id!==identity.id || this.#beginning.token!==token || !current || current.id!==identity.id || current.kind!==identity.kind || current.capability!==identity.capability || current.epoch!==expectedEpoch || current.phase!=='beginning') fail('beginning admission changed');
      if (this.#beginning?.id===identity.id) this.#beginning=null;
      if (!admission || admission.id !== identity.id || admission.kind !== KIND || admission.capability !== identity.capability || !Number.isSafeInteger(admission.epoch) || admission.epoch !== expectedEpoch) fail('admission differs');
      this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET epoch=?,phase='active' WHERE singleton=1", admission.epoch);
      this.#activeAdmission=admission;
      await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
      const history=this.#env().V2_VAULT_HISTORY;
      if (kind==='v2-bootstrap') {
        let stateDigest:string;
        try {
          if (this.#head()) fail('already bootstrapped');
          if (!this.#empty()) fail('bootstrap requires empty vault');
          const proof=await this.#signRecoveryProof(['cygnus.v2-vault-empty-ready.v1',this.#env().V2_VAULT_NAMESPACE]);
          await history.assertEmptyReady({proof});
          await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
          stateDigest=await this.#stateDigest();
        } catch (error) { await this.#finish(admission); throw error; }
        let genesisProof:string;
        try {
          genesisProof=await this.#signRecoveryProof(['cygnus.v2-vault-empty-genesis.v1',this.#env().V2_VAULT_NAMESPACE,admission.id,admission.kind,admission.epoch,admission.capability,stateDigest]);
          await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
        } catch (error) { await this.#finish(admission); throw error; }
        this.ctx.storage.transactionSync(()=>{
          if (this.#head() || !this.#empty() || this.#local()?.id!==admission.id) fail('bootstrap changed');
          this.ctx.storage.sql.exec('INSERT INTO v2_vault_genesis_intent VALUES (1,?,?,?,?)',admission.id,admission.epoch,stateDigest,genesisProof);
        });
        const genesis=await history.bootstrap({stateDigest,admission,proof:genesisProof});
        if (!genesis || genesis.revision!==0 || genesis.stateDigest!==stateDigest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(genesis.digest)) fail('genesis differs');
        await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
        if (stateDigest!==await this.#stateDigest()) fail('bootstrap changed');
        this.ctx.storage.transactionSync(()=>{
          const intent=this.ctx.storage.sql.exec<{admission_id:string;admission_epoch:number;state_digest:string;proof:string}>('SELECT admission_id,admission_epoch,state_digest,proof FROM v2_vault_genesis_intent').toArray();
          if (this.#head() || !this.#empty(true) || this.#local()?.id!==admission.id || intent.length!==1 || intent[0].admission_id!==admission.id || intent[0].admission_epoch!==admission.epoch || intent[0].state_digest!==stateDigest || intent[0].proof!==genesisProof) fail('bootstrap changed');
          this.ctx.storage.sql.exec('INSERT INTO v2_vault_head VALUES (1,?,?,?,0)',genesis.revision,genesis.digest,stateDigest);
          this.ctx.storage.sql.exec('DELETE FROM v2_vault_genesis_intent WHERE singleton=1 AND admission_id=?',admission.id);
          this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET phase='finishing' WHERE singleton=1");
        });
        await this.#finish(admission);
        return undefined as T;
      }
      if (kind==='v2-read') {
        try {
          await this.#assertHistory(() => this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission));
          const result=await operation();
          await this.#assertHistory(() => this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission));
          return result;
        } finally { await this.#finish(admission); }
      }
      let previous: {revision:number;digest:string;state_digest:string;dirty:number};
      let cancelIntent: {path:string;jobId:string;version:number;ledgerRevision:number} | null=null;
      let writeIntent: {path:string;operationId:string;cas:number|null;digest:string;tag:string} | null=null;
      try {
        previous=await this.#assertHistory(() => this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission));
        this.#preflight(kind,input);
        const capacityInput = input && typeof input==='object' && 'path' in input && ('jobId' in input || 'operationId' in input) ? {path:String(input.path),jobId:String('jobId' in input ? input.jobId : input.operationId)} : undefined;
        this.#capacity(kind,capacityInput);
        if (kind==='v2-write') {
          const value=input as {path:string;requestId:string;cas?:number;contentDigest:string};
          if (!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(value.contentDigest) || !value.requestId) throw new LocalRejection('invalid: write intent');
          const intent={path:value.path,operationId:value.requestId,cas:value.cas ?? null,digest:value.contentDigest};
          writeIntent={...intent,tag:await this.#writeIntentTag(admission,intent,previous)};
          await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
          if (JSON.stringify(this.#head())!==JSON.stringify(previous)) fail('write intent changed');
        }
        if (kind==='v2-cancelRotation') {
          const target=input as {path:string;jobId:string};
          const pending=super.pending({path:target.path});
          if (pending) {
            const reservation=this.ctx.storage.sql.exec<{job_id:string;version:number;remaining:number}>('SELECT job_id,version,remaining FROM v2_capacity_reservations WHERE path=?',target.path).toArray()[0];
            if (!reservation || reservation.job_id!==target.jobId || reservation.version!==pending.version || reservation.remaining!==8) throw new LocalRejection('conflict: rotation capacity requires recovery');
            // The independent current ledger rejects any issuer attempt and
            // quarantine. The exclusive Vault admission remains held through
            // local cancellation and the authenticated Vault history commit.
            await this.#env().V2_LEDGER.assertNeverIssued({admission,path:target.path,jobId:target.jobId,version:pending.version});
            const ledgerRevision=await this.#env().V2_LEDGER.nextRevision({admission});
            if (!Number.isSafeInteger(ledgerRevision) || ledgerRevision<1) throw new LocalRejection('conflict: ledger revision unavailable');
            cancelIntent={path:target.path,jobId:target.jobId,version:pending.version,ledgerRevision};
            await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
            if (JSON.stringify(super.pending({path:target.path}))!==JSON.stringify(pending) || JSON.stringify(this.#head())!==JSON.stringify(previous)) throw new LocalRejection('conflict: rotation reservation changed');
          }
        }
        if (!Number.isSafeInteger(previous.revision+1)) throw new LocalRejection('conflict: revision exhausted');
      } catch (error) { await this.#finish(admission); throw error; }
      this.ctx.storage.transactionSync(() => {
        if (JSON.stringify(this.#head())!==JSON.stringify(previous)) fail('head changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET dirty=1 WHERE singleton=1');
        if (writeIntent) this.ctx.storage.sql.exec('INSERT INTO v2_write_intents VALUES (1,?,?,?,?,?,?,?,?)',admission.id,writeIntent.path,writeIntent.operationId,writeIntent.cas,writeIntent.digest,previous.revision,previous.digest,writeIntent.tag);
        if (cancelIntent) this.ctx.storage.sql.exec('INSERT INTO v2_cancel_intents VALUES (1,?,?,?,?)',cancelIntent.path,cancelIntent.jobId,cancelIntent.version,cancelIntent.ledgerRevision);
      });
      // The persisted dirty marker precedes all state mutations and external
      // effects. Any exception retains the exclusive admission and blocks use.
      let result!: T, rejection: LocalRejection | undefined;
      try { result = await operation(); }
      catch (error) { if (!(error instanceof LocalRejection)) throw error; rejection=error; }
      if (this.ctx.storage.sql.exec("SELECT revision FROM v2_ledger_intents WHERE admission_id=? AND phase!='acknowledged' LIMIT 1",admission.id).toArray().length) fail('ledger intent unresolved');
      const stateDigest=await this.#stateDigest();
      const intents=this.#ledgerIntents();
      if (intents.some(x=>x.admission_id!==admission.id || x.phase!=='acknowledged')) fail('ledger intent unresolved');
      const intentsCommitment=await this.#commitment(admission,previous,stateDigest,intents);
      // Only a returned operation with every ledger call acknowledged reaches
      // this durable boundary. It is safe to archive, never to replay.
      this.ctx.storage.transactionSync(() => {
        if (JSON.stringify(this.#head())!==JSON.stringify({...previous,dirty:1}) || this.#local()?.id!==admission.id || JSON.stringify(this.#ledgerIntents())!==JSON.stringify(intents)) fail('commit boundary changed');
        this.ctx.storage.sql.exec('INSERT INTO v2_vault_commit_intents VALUES (1,?,?,?,?,?)',admission.id,previous.revision,previous.digest,stateDigest,intentsCommitment);
      });
      const next=await history.record({revision:previous.revision+1,previousDigest:previous.digest,stateDigest,admission});
      if (!next || next.revision!==previous.revision+1 || next.stateDigest!==stateDigest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(next.digest)) fail('history acknowledgement differs');
      await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
      if (stateDigest!==await this.#stateDigest() || JSON.stringify(intents)!==JSON.stringify(this.#ledgerIntents())) fail('snapshot changed');
      this.ctx.storage.transactionSync(() => {
        const head=this.#head();
        if (!head || head.revision!==previous.revision || head.digest!==previous.digest || head.state_digest!==previous.state_digest || head.dirty!==1) fail('head changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET revision=?,digest=?,state_digest=?,dirty=0 WHERE singleton=1',next.revision,next.digest,stateDigest);
        this.ctx.storage.sql.exec("DELETE FROM v2_ledger_intents WHERE admission_id=? AND phase='acknowledged'",admission.id);
        this.ctx.storage.sql.exec('DELETE FROM v2_write_intents WHERE singleton=1 AND admission_id=?',admission.id);
        this.ctx.storage.sql.exec('DELETE FROM v2_vault_commit_intents WHERE singleton=1 AND admission_id=?',admission.id);
        this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET phase='finishing' WHERE singleton=1");
      });
      await this.#finish(admission);
      if (rejection) throw rejection;
      return result;
    } finally { if (this.#flightToken===token) { this.#activeAdmission=null; this.#flightToken=null; this.#inFlight=false; } }
  };

  /** Complete only the exact previously signed empty genesis while paused.
   * This never calls a provider or releases any other admission. */
  async reconcileEmptyGenesis():Promise<{revision:0}> {
    this.#assertNotStopped();
    if (this.#inFlight || this.#issuerInFlight) fail('admission in flight');
    this.#inFlight=true;
    try {
      const local=this.#local();
      const rows=this.ctx.storage.sql.exec<{admission_id:string;admission_epoch:number;state_digest:string;proof:string}>('SELECT admission_id,admission_epoch,state_digest,proof FROM v2_vault_genesis_intent').toArray();
      const row=rows[0];
      if (!local || local.phase!=='active' || !local.epoch || this.#head() || !this.#empty(true) || rows.length!==1 || row.admission_id!==local.id || row.admission_epoch!==local.epoch || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(row.state_digest)) fail('empty genesis intent unavailable');
      const admission:Admission={id:local.id,kind:local.kind,epoch:local.epoch,capability:local.capability}, proof=this.#env().V2_VAULT_RECONCILE_PROOF;
      await proof.assertReconcile(admission);
      if (await this.#stateDigest()!==row.state_digest) fail('empty genesis state differs');
      const genesis=await this.#env().V2_VAULT_HISTORY.bootstrapReconcile({stateDigest:row.state_digest,admission,proof:row.proof});
      await proof.assertReconcile(admission);
      if (!genesis || genesis.revision!==0 || genesis.stateDigest!==row.state_digest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(genesis.digest) || await this.#stateDigest()!==row.state_digest) fail('genesis acknowledgement differs');
      this.ctx.storage.transactionSync(()=>{
        if (this.#head() || !this.#empty(true) || JSON.stringify(this.#local())!==JSON.stringify(local) || JSON.stringify(this.ctx.storage.sql.exec('SELECT admission_id,admission_epoch,state_digest,proof FROM v2_vault_genesis_intent').toArray())!==JSON.stringify(rows)) fail('empty genesis changed');
        this.ctx.storage.sql.exec('INSERT INTO v2_vault_head VALUES (1,?,?,?,0)',0,genesis.digest,row.state_digest);
        this.ctx.storage.sql.exec('DELETE FROM v2_vault_genesis_intent WHERE singleton=1');
        this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET phase='finishing' WHERE singleton=1");
      });
      await this.#finish(admission);
      return {revision:0};
    } finally {this.#inFlight=false;}
  }

  /** No replay or automatic release of an uncertain active mutation. */
  async reconcileV2Admission(restore?: { restoreId: string; restoreEpoch: number }): Promise<void> {
    this.#assertNotStopped();
    if (this.#inFlight) fail('admission in flight');
    this.#inFlight = true;
    try {
      const row = this.#local();
      if (!row) return;
      const identity = { id: row.id, kind: row.kind, capability: row.capability };
      const gate = this.#env().V2_VAULT_ADMISSIONS;
      const status = await gate.reconcile({ ...identity, ...restore });
      if (status.state === 'absent') {
        if (row.phase !== 'beginning') fail('admission disappeared');
        if(row.epoch!==null) {try {const proof=await gate.fencedAbsent({...identity,expectedEpoch:row.epoch});if(proof.state!=='fenced_absent'||proof.epoch<=row.epoch)fail('epoch proof invalid');this.#delete(identity);return;}catch{/* unresolved unless exact cancellation succeeds */}}
        const cancelled = restore ? await gate.cancelUnderRestore({ ...identity, ...restore }) : await gate.cancel(identity);
        if (cancelled?.state !== 'cancelled') fail('cancellation unavailable');
        this.#delete(identity);
        return;
      }
      if (!Number.isSafeInteger(status.epoch) || status.epoch! < 1 || (row.epoch !== null && row.epoch !== status.epoch)) fail('admission epoch differs');
      if (status.state === 'completed' || status.state === 'cancelled') { this.#delete(identity); return; }
      if (status.state !== 'active' || row.phase !== 'finishing') fail('active admission requires independent reconciliation');
      await this.#finish({ ...identity, epoch: status.epoch! });
    } finally { this.#inFlight = false; }
  }

  /** Reconciles only the exact last pending ledger action during maintenance.
   * This does not clear the dirty Vault or release the admission. Provider and
   * adapter outcomes remain separate and require independent reconciliation.
   */
  async reconcileV2LedgerIntent(): Promise<{outcome:'committed'|'absent';revision:number}> {
    this.#assertNotStopped();
    if (this.#inFlight || this.#issuerInFlight) fail('admission in flight');
    const local=this.#local(),head=this.#head();
    if (!local || local.phase!=='active' || !local.epoch || !head?.dirty) fail('dirty admission unavailable');
    const admission:Admission={id:local.id,kind:local.kind,epoch:local.epoch,capability:local.capability};
    const rows=this.ctx.storage.sql.exec<{admission_id:string;revision:number;step:string;operation_id:string;intent_digest:string;phase:string}>("SELECT * FROM v2_ledger_intents WHERE admission_id=? AND phase IN ('pending','committed','absent') ORDER BY revision",admission.id).toArray();
    if (rows.length!==1 || !Number.isSafeInteger(rows[0].revision) || rows[0].revision<1 || !/^sha256:[0-9a-f]{64}$/.test(rows[0].intent_digest)) fail('ledger intent unavailable');
    const row=rows[0], proof=this.#env().V2_VAULT_RECONCILE_PROOF;
    this.#inFlight=true;
    try {
      await proof.assertReconcile(admission);
      let outcome:'committed'|'absent';
      if (row.phase==='absent') {
        await this.#env().V2_LEDGER_RECOVERY.fenceAbsent({admission,expectedRevision:row.revision,step:row.step,intentDigest:row.intent_digest,jobId:row.operation_id});
        outcome='absent';
      } else {
        try {
          await this.#env().V2_LEDGER_RECOVERY.reconcile({admission,expectedRevision:row.revision,step:row.step,intentDigest:row.intent_digest});
          outcome='committed';
        } catch (error) {
          if (row.phase==='committed') throw error;
          // Only an independently authenticated tombstone establishes absence
          // and fences any delayed request for this exact revision.
          await this.#env().V2_LEDGER_RECOVERY.fenceAbsent({admission,expectedRevision:row.revision,step:row.step,intentDigest:row.intent_digest,jobId:row.operation_id});
          outcome='absent';
        }
      }
      await proof.assertReconcile(admission);
      if (JSON.stringify(this.#local())!==JSON.stringify(local) || JSON.stringify(this.#head())!==JSON.stringify(head)) fail('dirty admission changed');
      if (row.phase==='pending' && !this.ctx.storage.sql.exec("UPDATE v2_ledger_intents SET phase=? WHERE admission_id=? AND revision=? AND step=? AND operation_id=? AND intent_digest=? AND phase='pending' RETURNING revision",outcome,admission.id,row.revision,row.step,row.operation_id,row.intent_digest).toArray().length) fail('ledger intent changed');
      return {outcome,revision:row.revision};
    } finally { this.#inFlight=false; }
  }

  /** Drain only a mutation that persisted its completed boundary. No provider
   * or adapter RPC is issued here; all earlier interruptions remain fenced. */
  async reconcileCompletedV2Mutation(): Promise<{revision:number}> {
    this.#assertNotStopped();
    if (this.#inFlight || this.#issuerInFlight) fail('admission in flight');
    this.#inFlight=true;
    try {
      const local=this.#local(), head=this.#head();
      const rows=this.ctx.storage.sql.exec<{admission_id:string;previous_revision:number;previous_digest:string;state_digest:string;intents_commitment:string}>('SELECT admission_id,previous_revision,previous_digest,state_digest,intents_commitment FROM v2_vault_commit_intents').toArray();
      const row=rows[0];
      if (!local || local.phase!=='active' || !local.epoch || !head?.dirty || rows.length!==1 || row.admission_id!==local.id || row.previous_revision!==head.revision || row.previous_digest!==head.digest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(row.state_digest)) fail('completed mutation boundary unavailable');
      const admission:Admission={id:local.id,kind:local.kind,epoch:local.epoch,capability:local.capability};
      const proof=this.#env().V2_VAULT_RECONCILE_PROOF;
      const intents=this.#ledgerIntents();
      if (intents.some(intent=>intent.admission_id!==admission.id || intent.phase!=='acknowledged') || row.intents_commitment!==await this.#commitment(admission,head,row.state_digest,intents)) fail('ledger intent commitment differs');
      await proof.assertReconcile(admission);
      if (intents.length) await this.#env().V2_LEDGER_RECOVERY.verifyCommittedBatch({admission,intents:intents.map(intent=>({revision:intent.revision,step:intent.step,intentDigest:intent.intent_digest}))});
      if (await this.#stateDigest()!==row.state_digest) fail('completed mutation state differs');
      const revision=head.revision+1;
      if (!Number.isSafeInteger(revision)) fail('revision exhausted');
      const signature=await this.#signRecoveryProof(['cygnus.v2-vault-dirty-proof.v1',this.#env().V2_VAULT_NAMESPACE,revision,head.digest,row.state_digest,admission.id,admission.kind,admission.epoch,admission.capability]);
      const next=await this.#env().V2_VAULT_HISTORY.recordReconcile({revision,previousDigest:head.digest,stateDigest:row.state_digest,admission,proof:signature});
      await proof.assertReconcile(admission);
      if (!next || next.revision!==revision || next.stateDigest!==row.state_digest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(next.digest) || await this.#stateDigest()!==row.state_digest || JSON.stringify(intents)!==JSON.stringify(this.#ledgerIntents())) fail('recovered history differs');
      this.ctx.storage.transactionSync(() => {
        if (JSON.stringify(this.#head())!==JSON.stringify(head) || JSON.stringify(this.#local())!==JSON.stringify(local) || JSON.stringify(this.ctx.storage.sql.exec('SELECT admission_id,previous_revision,previous_digest,state_digest,intents_commitment FROM v2_vault_commit_intents').toArray())!==JSON.stringify(rows) || JSON.stringify(this.#ledgerIntents())!==JSON.stringify(intents)) fail('completed mutation changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET revision=?,digest=?,state_digest=?,dirty=0 WHERE singleton=1',revision,next.digest,row.state_digest);
        this.ctx.storage.sql.exec('DELETE FROM v2_ledger_intents WHERE admission_id=?',admission.id);
        this.ctx.storage.sql.exec('DELETE FROM v2_write_intents WHERE singleton=1 AND admission_id=?',admission.id);
        this.ctx.storage.sql.exec('DELETE FROM v2_vault_commit_intents WHERE singleton=1 AND admission_id=?',admission.id);
        this.ctx.storage.sql.exec("UPDATE v2_vault_admission SET phase='finishing' WHERE singleton=1");
      });
      await this.#finish(admission);
      return {revision};
    } finally { this.#inFlight=false; }
  }

  /** Read-only staging evidence. An observed item does not prove that a
   * delayed bridge create is quiescent and therefore does not authorize
   * publication or release. Missing and ambiguous results remain fenced. */
  async inspectInterruptedWrite():Promise<{outcome:'found'|'unconfirmed';path:string;operationId:string;version:number}> {
    this.#assertNotStopped();
    if (this.#inFlight || this.#issuerInFlight) fail('admission in flight');
    this.#inFlight=true;
    try {
      const local=this.#local(),head=this.#head();
      const rows=this.ctx.storage.sql.exec<{admission_id:string;path:string;operation_id:string;cas:number|null;digest:string;previous_revision:number;previous_digest:string;tag:string}>('SELECT admission_id,path,operation_id,cas,digest,previous_revision,previous_digest,tag FROM v2_write_intents').toArray();
      const row=rows[0];
      if (!local || local.phase!=='active' || !local.epoch || !head?.dirty || rows.length!==1 || row.admission_id!==local.id || row.previous_revision!==head.revision || row.previous_digest!==head.digest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(row.digest)) fail('write intent unavailable');
      const admission:Admission={id:local.id,kind:local.kind,epoch:local.epoch,capability:local.capability};
      if (row.tag!==await this.#writeIntentTag(admission,{path:row.path,operationId:row.operation_id,cas:row.cas,digest:row.digest},head)) fail('write intent differs');
      const pending=super.pending({path:row.path});
      const current=this.ctx.storage.sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',row.path).toArray()[0];
      if (!pending || pending.operation_id!==row.operation_id || pending.kind!=='write' || pending.digest!==row.digest || current?.managed || pending.version!==(current?.current_version ?? 0)+1 || (row.cas!==null && row.cas!==(current?.current_version ?? 0))) fail('write reservation differs');
      const proof=this.#env().V2_VAULT_RECONCILE_PROOF;
      const check=async()=>{
        await proof.assertReconcile(admission);
        const remote=await this.#env().V2_VAULT_HISTORY.current();
        if (!remote || remote.revision!==head.revision || remote.digest!==head.digest || remote.stateDigest!==head.state_digest || JSON.stringify(this.#head())!==JSON.stringify(head) || JSON.stringify(this.#local())!==JSON.stringify(local) || JSON.stringify(super.pending({path:row.path}))!==JSON.stringify(pending) || JSON.stringify(this.ctx.storage.sql.exec('SELECT admission_id,path,operation_id,cas,digest,previous_revision,previous_digest,tag FROM v2_write_intents').toArray())!==JSON.stringify(rows)) fail('write evidence changed');
      };
      await check();
      const find=this.env.ADAPTER.findAfterLocalStage?.bind(this.env.ADAPTER);
      if (!find) fail('ordered staging observation unavailable');
      const staged=await find({operationId:row.operation_id});
      if (!staged) { await check();return {outcome:'unconfirmed',path:row.path,operationId:row.operation_id,version:pending.version}; }
      if (typeof staged.itemId!=='string' || !staged.itemId || staged.itemId.length>512) fail('staged item ID exceeds metadata capacity');
      const actual=await this.env.ADAPTER.readVersion({itemId:staged.itemId});
      if (!await verifySecret(this.env.INTEGRITY_KEY,row.path,actual.data,row.digest,0,row.operation_id)) fail('staged content differs');
      const again=await find({operationId:row.operation_id});
      if (!again || again.itemId!==staged.itemId) fail('staged item changed');
      await check();
      return {outcome:'found',path:row.path,operationId:row.operation_id,version:pending.version};
    } finally { this.#inFlight=false; }
  }

  /** Private bridge proof for the currently executing ordinary write only.
   * This authorizes no retry and says nothing about earlier provider calls. */
  async assertStage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}):Promise<void> {
    if (!input || input.admission?.kind!==KIND || typeof input.operationId!=='string' || !/^[A-Za-z0-9-]{1,128}$/.test(input.operationId) || typeof input.path!=='string' || !input.path || input.path.length>512 || !Number.isSafeInteger(input.version) || input.version<1) fail('invalid stage proof');
    if(this.#localStopped())fail('vault local stop held');
    const active=this.#activeAdmission, local=this.#local(),head=this.#head();
    if (!this.#inFlight || !active || JSON.stringify(active)!==JSON.stringify(input.admission) || !local || local.phase!=='active' || local.id!==active.id || local.epoch!==active.epoch || local.capability!==active.capability || !head?.dirty) fail('stage admission unavailable');
    const rows=this.ctx.storage.sql.exec<{admission_id:string;path:string;operation_id:string;cas:number|null;digest:string;previous_revision:number;previous_digest:string;tag:string}>('SELECT admission_id,path,operation_id,cas,digest,previous_revision,previous_digest,tag FROM v2_write_intents').toArray(), row=rows[0];
    const pending=super.pending({path:input.path}),current=this.ctx.storage.sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',input.path).toArray()[0],quarantine=super.recoveryQuarantine({path:input.path}),completed=super.completed({operationId:input.operationId});
    if (rows.length!==1 || row.admission_id!==active.id || row.path!==input.path || row.operation_id!==input.operationId || row.previous_revision!==head.revision || row.previous_digest!==head.digest || !pending || pending.path!==input.path || pending.operation_id!==input.operationId || pending.version!==input.version || pending.kind!=='write' || pending.digest!==row.digest || !current || !Number.isSafeInteger(current.current_version) || current.current_version<0 || current.managed!==0 || pending.version!==current.current_version+1 || (row.cas!==null && row.cas!==current.current_version) || quarantine!==null || completed || this.ctx.storage.sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id=?',input.operationId).toArray().length!==1) fail('stage reservation differs');
    const assert=()=>this.#env().V2_VAULT_ADMISSIONS.assertEpoch(input.admission);
    await assert();
    if (row.tag!==await this.#writeIntentTag(active,{path:row.path,operationId:row.operation_id,cas:row.cas,digest:row.digest},head) || !input.data || typeof input.data!=='object' || Array.isArray(input.data) || !await verifySecret(this.env.INTEGRITY_KEY,input.path,input.data,row.digest,0,input.operationId)) fail('stage intent differs');
    const remote=await this.#env().V2_VAULT_HISTORY.current();await assert();
    if (this.#localStopped() || !this.#inFlight || JSON.stringify(this.#activeAdmission)!==JSON.stringify(active) || JSON.stringify(this.#local())!==JSON.stringify(local) || JSON.stringify(this.#head())!==JSON.stringify(head) || JSON.stringify(super.pending({path:input.path}))!==JSON.stringify(pending) || JSON.stringify(this.ctx.storage.sql.exec('SELECT current_version,managed FROM paths WHERE path=?',input.path).toArray()[0])!==JSON.stringify(current) || super.recoveryQuarantine({path:input.path})!==quarantine || JSON.stringify(super.completed({operationId:input.operationId}))!==JSON.stringify(completed) || this.ctx.storage.sql.exec('SELECT operation_id FROM stage_attempts WHERE operation_id=?',input.operationId).toArray().length!==1 || JSON.stringify(this.ctx.storage.sql.exec('SELECT admission_id,path,operation_id,cas,digest,previous_revision,previous_digest,tag FROM v2_write_intents').toArray())!==JSON.stringify(rows) || !remote || remote.revision!==head.revision || remote.digest!==head.digest || remote.stateDigest!==head.state_digest) fail('stage proof changed');
  }

  /** Sign the exact currently admitted ordinary stage. This is a one-use
   * authority input, not provider dispatch or evidence that old writers drained. */
  async signOrdinaryStage(source:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}) {
    const env=this.#env();if(env.V2_STAGE_PROOF_SIGNING_ENABLED!=='true')fail('stage signing disabled');
    const input=structuredClone(source), authorityId=env.V2_GENERATION_AUTHORITY_ID, generationText=env.V2_GENERATION,
      generation=Number(generationText),bridgeObjectId=env.V2_BRIDGE_OBJECT_ID,vaultObjectId=this.ctx.id.toString(),vaultId=env.V2_PROVIDER_VAULT_ID,commitText=env.V2_STAGE_COMMIT_KEY,signingText=env.V2_STAGE_SIGNING_PRIVATE_KEY,receiptText=env.V2_VAULT_RECEIPT_SIGNING_KEY;
    if(typeof authorityId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(authorityId)||typeof generationText!=='string'||!/^[1-9][0-9]*$/.test(generationText)||!Number.isSafeInteger(generation)||generation<1||typeof bridgeObjectId!=='string'||!/^[0-9a-f]{64}$/.test(bridgeObjectId)||!/^[0-9a-f]{64}$/.test(vaultObjectId)||typeof vaultId!=='string'||!/^[a-z0-9]{26}$/.test(vaultId))fail('stage signing identity unavailable');
    let data:string;try{data=JSON.stringify(input.data);}catch{return fail('stage signing payload invalid');}
    if(typeof data!=='string'||new TextEncoder().encode(data).byteLength>1_000_000)fail('stage signing payload invalid');
    const decode=(s:string)=>{try{if(typeof s!=='string'||!s||s.length>2048)fail('stage signing key invalid');const x=atob(s);if(btoa(x)!==s)fail('stage signing key invalid');return Uint8Array.from(x,c=>c.charCodeAt(0));}catch{return fail('stage signing key invalid');}};
    const commitKey=decode(commitText);if(commitKey.length!==32||commitText===this.env.INTEGRITY_KEY||commitText===env.V2_VAULT_STATE_KEY)fail('stage signing key invalid');
    await this.assertStage(input);
    const hmac=await crypto.subtle.importKey('raw',commitKey,{name:'HMAC',hash:'SHA-256'},false,['sign']);
    const payloadFields=['cygnus.generation.payload.v1',authorityId,generation,bridgeObjectId,vaultObjectId,vaultId,input.operationId,input.path,input.version,data];
    const commitment='hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',hmac,new TextEncoder().encode(JSON.stringify(payloadFields)))),v=>v.toString(16).padStart(2,'0')).join('');
    const admission={id:input.admission.id,kind:input.admission.kind,epoch:input.admission.epoch};
    const fields=['cygnus.generation.stage-proof.v1',authorityId,generation,bridgeObjectId,vaultObjectId,vaultId,input.operationId,input.path,input.version,commitment,admission.id,admission.kind,admission.epoch];
    let signature:string;try{const key=await crypto.subtle.importKey('pkcs8',decode(signingText),{name:'ECDSA',namedCurve:'P-256'},true,['sign']),receiptKey=await crypto.subtle.importKey('pkcs8',decode(receiptText),{name:'ECDSA',namedCurve:'P-256'},true,['sign']);const [stagePublic,receiptPublic]=await Promise.all([crypto.subtle.exportKey('jwk',key),crypto.subtle.exportKey('jwk',receiptKey)]);if(!stagePublic.x||!stagePublic.y||!receiptPublic.x||!receiptPublic.y||(stagePublic.x===receiptPublic.x&&stagePublic.y===receiptPublic.y))fail('stage signing key invalid');signature='ecdsa-p256-sha256:'+Array.from(new Uint8Array(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,new TextEncoder().encode(JSON.stringify(fields)))),v=>v.toString(16).padStart(2,'0')).join('');}catch{return fail('stage signing unavailable');}
    await this.assertStage(input);
    if(env.V2_STAGE_PROOF_SIGNING_ENABLED!=='true'||env.V2_GENERATION_AUTHORITY_ID!==authorityId||env.V2_GENERATION!==generationText||env.V2_BRIDGE_OBJECT_ID!==bridgeObjectId||env.V2_PROVIDER_VAULT_ID!==vaultId||env.V2_STAGE_COMMIT_KEY!==commitText||env.V2_STAGE_SIGNING_PRIVATE_KEY!==signingText||env.V2_VAULT_RECEIPT_SIGNING_KEY!==receiptText||this.ctx.id.toString()!==vaultObjectId)fail('stage signing identity changed');
    return {authorityId,generation,bridgeObjectId,vaultObjectId,vaultId,operationId:input.operationId,path:input.path,version:input.version,commitment,admission,signature};
  }

  async #assertIssuerReservation(input: { admission: Admission; path: string; operationId: string; version: number }): Promise<void> {
    this.#assertNotStopped();
    if (!input || input.admission?.kind !== 'issuer-v2-dispatch' || typeof input.path !== 'string' || !input.path ||
        input.path.length > 512 || typeof input.operationId !== 'string' || !/^[A-Za-z0-9-]{1,121}$/.test(input.operationId) || input.admission.id!==`issuer:${input.operationId}` || !Number.isSafeInteger(input.version) || input.version < 1) fail('invalid issuer reservation');
    await this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
    if (this.#beginning) await this.#settleBeginning();
    if (this.#inFlight || this.#local() || this.ctx.storage.sql.exec('SELECT singleton FROM v2_issuer_receipt_intents LIMIT 1').toArray().length) fail('admission requires reconciliation');
    const check = () => {
      const row = super.pending({ path: input.path });
      if (this.ctx.storage.sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',input.operationId,input.path,input.version).toArray().length) fail('issuer receipt was fenced absent');
      if (!row || row.path !== input.path || row.operation_id !== input.operationId || row.version !== input.version || row.kind !== 'rotation' || row.digest !== null) fail('reservation differs');
      const path = this.ctx.storage.sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',input.path).toArray()[0];
      if (!path || !path.managed || path.current_version + 1 !== row.version || super.recoveryQuarantine({ path: input.path })!==null || super.completed({ operationId: input.operationId })) fail('reservation unavailable');
      return JSON.stringify([row, path.current_version, path.managed]);
    };
    await this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
    // Confirm that a durable receipt can be reconciled with the independently
    // configured authority before any one-shot provider call.
    const readyProof=await this.#signRecoveryProof(['cygnus.v2-vault-recovery-ready.v1',this.#env().V2_VAULT_NAMESPACE,input.admission.id,input.admission.kind,input.admission.epoch,input.admission.capability]);
    await this.#env().V2_VAULT_HISTORY.assertRecoveryReady({admission:input.admission,proof:readyProof});
    await this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
    // Reserve space for the issuer receipt before a one-shot provider call.
    this.#capacity('recordRotationReceipt',{path:input.path,jobId:input.operationId,version:input.version});
    const before = check();
    const highWater = await this.#env().V2_ISSUER_LEDGER.publicationHighWater({ path: input.path, admission: input.admission });
    if (!Number.isSafeInteger(highWater) || highWater < 0 || highWater >= input.version) fail('publication high-water differs');
    await this.#assertHistory(() => this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission));
    await this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
    if (this.#inFlight || this.#local() || before !== check()) fail('reservation changed');
  }

  async assertIssuerReservation(input: { admission: Admission; path: string; operationId: string; version: number }): Promise<void> {
    this.#assertNotStopped();
    if (this.#issuerInFlight) fail('issuer proof in flight');
    this.#issuerInFlight=true;
    try { await this.#assertIssuerReservation(input); }
    finally { this.#issuerInFlight=false; }
  }

  /** Observe the exact active prior credential while the next issuer holds Ops. */
  async observeSuccessor(source:{admission:Admission;issuance:Issuance;previousJobId:string;previousVersion:number}):Promise<{itemId:string;itemDigest:string;receiptDigest:string;historyVerified:true;providerCurrentVerified:false;quiescenceProven:false;successorAuthorized:false}> {
    this.#assertNotStopped();
    const env=this.#env();if(env.V2_SUCCESSOR_OBSERVATION_ENABLED!=='true')fail('successor observation disabled');
    const x=structuredClone(source),a=x?.admission,i=x?.issuance,uuid=(v:unknown)=>typeof v==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(v);
    if(!a || a.kind!=='issuer-v2-dispatch' || !i || !uuid(i.jobId) || a.id!==`issuer:${i.jobId}` || !uuid(x.previousJobId) || x.previousJobId===i.jobId || typeof i.path!=='string' || !i.path || i.path.length>512 || !Number.isSafeInteger(x.previousVersion) || x.previousVersion<1 || !Number.isSafeInteger(i.version) || i.version!==x.previousVersion+1 || typeof i.accountId!=='string' || !/^[0-9a-f]{32}$/i.test(i.accountId) || typeof i.serviceTokenId!=='string' || !uuid(i.serviceTokenId.toLowerCase()))fail('invalid successor observation');
    if(this.#inFlight || this.#issuerInFlight || this.#local())fail('admission in flight');this.#issuerInFlight=true;
    try {
      const ops=()=>env.V2_ISSUER_PROOF.assertEpoch(a);
      const auxiliary=()=>{this.#assertRepairAuxiliaryEmpty();if(this.ctx.storage.sql.exec('SELECT 1 FROM v2_issuer_receipt_intents LIMIT 1').toArray().length || this.ctx.storage.sql.exec('SELECT 1 FROM v2_cancel_intents LIMIT 1').toArray().length)fail('successor auxiliary state requires reconciliation');};
      const capture=()=>{
        const sql=this.ctx.storage.sql,path=sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',i.path).toArray(),versions=sql.exec<{version:number;item_id:string;digest:string;deleted_at:string|null}>('SELECT version,item_id,digest,deleted_at FROM versions WHERE path=? AND version=?',i.path,x.previousVersion).toArray(),operations=sql.exec<{path:string;version:number;digest:string}>('SELECT path,version,digest FROM operations WHERE operation_id=?',x.previousJobId).toArray(),receipt=super.rotationReceipt({path:i.path,jobId:x.previousJobId,version:x.previousVersion}),pending=super.pending({path:i.path}),capacity=sql.exec<{job_id:string;version:number;remaining:number}>('SELECT job_id,version,remaining FROM v2_capacity_reservations WHERE path=?',i.path).toArray();
        if(path.length!==1 || path[0].managed!==1 || path[0].current_version!==x.previousVersion || versions.length!==1 || versions[0].deleted_at!==null || typeof versions[0].item_id!=='string' || !versions[0].item_id || versions[0].item_id.length>512 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(versions[0].digest) || operations.length!==1 || operations[0].path!==i.path || operations[0].version!==x.previousVersion || operations[0].digest!==versions[0].digest || !receipt || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(receipt) || !pending || pending.kind!=='rotation' || pending.operation_id!==i.jobId || pending.version!==i.version || pending.digest!==null || capacity.length!==1 || capacity[0].job_id!==i.jobId || capacity[0].version!==i.version || capacity[0].remaining!==8 || super.recoveryQuarantine({path:i.path})!==null || super.completed({operationId:i.jobId}) || sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',i.jobId,i.path,i.version).toArray().length)fail('successor Vault state differs');
        return {path:path[0],version:versions[0],operation:operations[0],receipt,pending,capacity:capacity[0]};
      };
      await ops();auxiliary();const marker=this.#repairMarker(),markerSnapshot=JSON.stringify(marker);await env.V2_VAULT_HISTORY.assertSuccessorMarker({admission:a,marker});if(JSON.stringify(this.#repairMarker())!==markerSnapshot)fail('successor migration marker changed');
      const head=await this.#assertHistory(ops),before=capture(),actual=await this.env.ADAPTER.readVersion({itemId:before.version.item_id});
      if(!actual || !actual.data || !await verifySecret(this.env.INTEGRITY_KEY,i.path,actual.data,before.version.digest,x.previousVersion,before.version.item_id) || !await verifySecret(this.env.INTEGRITY_KEY,i.path,actual.data,before.receipt,x.previousVersion,`rotation-receipt:${x.previousJobId}`))fail('successor item integrity differs');
      await env.V2_SUCCESSOR_LEDGER.assertSuccessorPublication({admission:a,path:i.path,previousJobId:x.previousJobId,previousVersion:x.previousVersion,nextJobId:i.jobId,nextVersion:i.version,accountId:i.accountId,serviceTokenId:i.serviceTokenId,itemId:before.version.item_id,itemDigest:before.version.digest,receiptDigest:before.receipt});
      const after=await this.#assertHistory(ops);await ops();
      auxiliary();if(JSON.stringify(this.#repairMarker())!==markerSnapshot || JSON.stringify(after)!==JSON.stringify(head) || JSON.stringify(capture())!==JSON.stringify(before))fail('successor Vault observation changed');
      return {itemId:before.version.item_id,itemDigest:before.version.digest,receiptDigest:before.receipt,historyVerified:true,providerCurrentVerified:false,quiescenceProven:false,successorAuthorized:false};
    } finally {this.#issuerInFlight=false;}
  }

  /** Stage only the issuer payload bound to the committed receipt. */
  async assertIssuerStage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}):Promise<void> {
    this.#assertNotStopped();
    if(this.#issuerInFlight) fail('issuer proof in flight');this.#issuerInFlight=true;
    try {
      await this.#assertIssuerReservation(input);
      const receipt=super.rotationReceipt({path:input.path,jobId:input.operationId,version:input.version});
      if(!receipt || !input.data || typeof input.data!=='object' || Array.isArray(input.data) || !await verifySecret(this.env.INTEGRITY_KEY,input.path,input.data,receipt,input.version,`rotation-receipt:${input.operationId}`)) fail('issuer stage receipt differs');
      await this.#assertHistory(()=>this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission));
      if(receipt!==super.rotationReceipt({path:input.path,jobId:input.operationId,version:input.version})) fail('issuer receipt changed');
      await this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
    } finally {this.#issuerInFlight=false;}
  }

  override async reserve(input: Parameters<Vault['reserve']>[0]): Promise<Awaited<ReturnType<Vault['reserve']>>> {
    if (input.kind!=='rotation') return fail('legacy raw write reservation disabled');
    return this.guardMutation('v2-reserveRotation', async () => {
      const row=await this.reserveAdmitted(input);
      if (super.completed({operationId:input.operationId})) return row;
      const existing=this.ctx.storage.sql.exec<{job_id:string;version:number;remaining:number}>('SELECT job_id,version,remaining FROM v2_capacity_reservations WHERE path=?',input.path).toArray()[0];
      if (existing && (existing.job_id!==input.operationId || existing.version!==row.version || ![6,8].includes(existing.remaining))) fail('rotation capacity reservation differs');
      if (!existing) this.ctx.storage.sql.exec('INSERT INTO v2_capacity_reservations VALUES (?,?,?,8)',input.path,input.operationId,row.version);
      return row;
    },input);
  }
  // Public raw v1 staging RPCs cannot bypass the v2 fenced write path.
  // writeValue/promoteManaged invoke the protected admitted helpers internally.
  override async commit(_input:Parameters<Vault['commit']>[0]):Promise<Awaited<ReturnType<Vault['commit']>>> { return fail('legacy raw commit disabled'); }
  override async beginStage(_input:Parameters<Vault['beginStage']>[0]):Promise<boolean> { return fail('legacy raw staging disabled'); }
  override async cancelUnstarted(_input:Parameters<Vault['cancelUnstarted']>[0]):Promise<boolean> { return fail('legacy raw staging disabled'); }

  override async cancelRotation(input: {path:string;jobId:string}): Promise<void> {
    return this.guardMutation('v2-cancelRotation', async () => {
      const pending=super.pending({path:input.path});
      if (pending) {
        const admission=this.#activeAdmission;
        if (!admission) fail('ledger admission unavailable');
        const intent=this.ctx.storage.sql.exec<{path:string;job_id:string;version:number;ledger_revision:number}>('SELECT path,job_id,version,ledger_revision FROM v2_cancel_intents WHERE singleton=1').toArray()[0];
        if (!intent || intent.path!==input.path || intent.job_id!==input.jobId || intent.version!==pending.version || !Number.isSafeInteger(intent.ledger_revision) || intent.ledger_revision<1) fail('cancellation intent differs');
        await this.#ledgerMutation('vault-fence-never-issued',input.jobId,[input.path,pending.version],(expectedRevision,intentDigest) => this.#env().V2_LEDGER.fenceNeverIssued({admission,path:input.path,jobId:input.jobId,version:pending.version,expectedRevision,intentDigest}),intent.ledger_revision);
        await this.#env().V2_VAULT_ADMISSIONS.assertEpoch(admission);
        if (JSON.stringify(super.pending({path:input.path}))!==JSON.stringify(pending)) fail('rotation reservation changed');
      }
      await this.cancelRotationAdmitted(input);
      if (pending) {
        // The ledger permanently burns this path/version. Until an allocator
        // can advance above the fence, keep this path quarantined.
        const existing=super.recoveryQuarantine({path:input.path});
        if (existing!==null && existing!==input.jobId) fail('path quarantined by another job');
        if (existing===null) this.ctx.storage.sql.exec('INSERT INTO quarantined_paths VALUES (?,?)',input.path,input.jobId);
      }
      this.ctx.storage.sql.exec('DELETE FROM v2_capacity_reservations WHERE path=? AND job_id=?',input.path,input.jobId);
      this.ctx.storage.sql.exec('DELETE FROM v2_cancel_intents WHERE singleton=1');
    },input);
  }


  async writeValue(input: {path:string;data:Record<string,unknown>;cas?:number;requestId?:string}) {
    const operationId=input.requestId ?? crypto.randomUUID();
    const contentDigest=await signSecret(this.env.INTEGRITY_KEY,input.path,input.data,0,operationId);
    return this.guardMutation('v2-write', async () => {
      // This check is inside the exclusive admission and precedes all provider
      // side effects, so a CAS rejection can be safely journaled and released.
      const completedBefore=super.completed({operationId});
      const pendingBefore=super.pending({path:input.path});
      const current=this.ctx.storage.sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',input.path).toArray()[0];
      if (!completedBefore && !pendingBefore) {
        if (current?.managed) throw new LocalRejection('forbidden: managed credential');
        if (input.cas!==undefined && (!Number.isSafeInteger(input.cas) || input.cas<0 || input.cas!==(current?.current_version ?? 0))) throw new LocalRejection('conflict: check-and-set failed');
      }
      const completed=super.completed({operationId});
      if (completed) {
        if (completed.path!==input.path) throw new LocalRejection('conflict: operation ID reused');
        let row: ReturnType<Vault['get']>;
        try { row=super.get({path:input.path,version:completed.version}); } catch { throw new LocalRejection('not_found: secret version'); }
        if (await this.operationLedger().deletionStatus({path:row.path,version:row.version})) throw new LocalRejection('not_found: secret version');
        if (!await verifySecret(this.env.INTEGRITY_KEY,row.path,input.data,row.digest,row.version,row.item_id)) throw new LocalRejection('conflict: operation ID reused');
        await this.commitAdmitted({path:input.path,operationId,itemId:row.item_id,digest:row.digest});
        return {created_time:row.created_at,deletion_time:row.deleted_at ?? '',destroyed:false,version:row.version};
      }
      const previous=super.pending({path:input.path});
      if (previous?.kind==='write' && previous.operation_id!==operationId) {
        if (!await this.cancelUnstartedAdmitted({path:input.path,operationId:previous.operation_id})) fail('pending write requires recovery');
      }
      const reservation=await this.reserveAdmitted({path:input.path,operationId,digest:contentDigest,kind:'write',cas:input.cas});
      if (!await this.beginStageAdmitted({path:input.path,operationId})) fail('staged item not yet confirmed');
      const admission=this.#activeAdmission;
      if (!admission) fail('stage admission unavailable');
      // Every create goes through the one-use fence; never infer safety from
      // an eventually consistent provider lookup or repeat an uncertain call.
      const staged=await this.#env().V2_STAGE.stage({admission,operationId,path:input.path,version:reservation.version,data:input.data});
      if (typeof staged.itemId!=='string' || !staged.itemId || staged.itemId.length>512) fail('staged item ID exceeds metadata capacity');
      const actual=await this.env.ADAPTER.readVersion({itemId:staged.itemId});
      if (!await verifySecret(this.env.INTEGRITY_KEY,input.path,actual.data,contentDigest,0,operationId)) fail('staged content differs');
      const digest=await signSecret(this.env.INTEGRITY_KEY,input.path,actual.data,reservation.version,staged.itemId);
      const row=await this.commitAdmitted({path:input.path,operationId,itemId:staged.itemId,digest,pendingDigest:contentDigest});
      return {created_time:row.created_at,deletion_time:row.deleted_at ?? '',destroyed:false,version:row.version};
    }, {...input,requestId:operationId,contentDigest});
  }
  // An eventually consistent provider lookup cannot prove a fenced stage.
  // Recovery remains disabled until a separate proof-driven protocol exists.
  async recoverValue(_input: {path:string}):Promise<never> { return fail('legacy staged recovery disabled'); }
  async promoteManaged(input: {path:string;jobId:string;itemId:string;digest:string}) {
    return this.guardMutation('v2-promote', async () => {
      const actual=await this.env.ADAPTER.readVersion({itemId:input.itemId});
      const pending=super.pending({path:input.path}), completed=super.completed({operationId:input.jobId});
      const version=pending?.operation_id===input.jobId ? pending.version : completed?.path===input.path ? completed.version : undefined;
      if (!version || !await verifySecret(this.env.INTEGRITY_KEY,input.path,actual.data,input.digest,version,input.itemId)) throw new LocalRejection('integrity: staged rotation content differs');
      const receipt=super.rotationReceipt({path:input.path,jobId:input.jobId,version});
      if (!receipt || !await verifySecret(this.env.INTEGRITY_KEY,input.path,actual.data,receipt,version,`rotation-receipt:${input.jobId}`)) throw new LocalRejection('integrity: rotation receipt missing or differs');
      const admission=this.#activeAdmission;if(!admission) fail('stage receipt admission unavailable');
      await this.#env().V2_STAGE_RECEIPT.assertIssuerReceipt({admission,operationId:input.jobId,path:input.path,version,itemId:input.itemId,data:actual.data});
      const row=await this.commitAdmitted({path:input.path,operationId:input.jobId,itemId:input.itemId,digest:input.digest,rotationReceipt:receipt});
      this.ctx.storage.sql.exec('DELETE FROM v2_capacity_reservations WHERE path=? AND job_id=?',input.path,input.jobId);
      return row;
    }, input);
  }
  /** Issuer owns the existing admission throughout provider issuance. */
  async recordIssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<void> {
    this.#assertNotStopped();
    input=structuredClone(input);
    if (!input || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) fail('invalid receipt');
    if (this.#issuerInFlight) fail('issuer proof in flight');
    this.#issuerInFlight=true;
    let ownsFlight=false;
    try {
      const writer={admission:input.admission,writerId:crypto.randomUUID(),writerCapability:capability(),method:'recordIssuerReceipt'};
      // Registration precedes all Vault/history side effects. Any uncertain
      // result stays outstanding; only a fully returned mutation closes it.
      await this.#env().ISSUER_WRITER_FENCE.begin(writer);
      await this.#assertIssuerReservation({admission:input.admission,path:input.path,operationId:input.jobId,version:input.version});
      this.#capacity('recordRotationReceipt',{path:input.path,jobId:input.jobId,version:input.version});
      if (this.#inFlight || this.#local()) fail('admission requires reconciliation');
      this.#inFlight=true; ownsFlight=true;
      const assertIssuer=() => this.#env().V2_ISSUER_PROOF.assertEpoch(input.admission);
      const previous=await this.#assertHistory(assertIssuer);
      if (!Number.isSafeInteger(previous.revision+1)) fail('revision exhausted');
      this.ctx.storage.transactionSync(() => {
        const pending=super.pending({path:input.path});
        if (!pending || pending.kind!=='rotation' || pending.operation_id!==input.jobId || pending.version!==input.version || pending.digest!==null || JSON.stringify(this.#head())!==JSON.stringify(previous)) fail('reservation changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET dirty=1 WHERE singleton=1');
        this.ctx.storage.sql.exec("INSERT INTO v2_issuer_receipt_intents VALUES (1,?,?,?,?,?,?,?,?,?,'receipt')",input.admission.id,input.admission.epoch,input.admission.capability,input.path,input.jobId,input.version,input.digest,previous.revision,previous.digest);
        const row=this.ctx.storage.sql.exec<{path:string;version:number;digest:string}>('SELECT path,version,digest FROM rotation_receipts WHERE operation_id=?',input.jobId).toArray()[0];
        if (row && (row.path!==input.path || row.version!==input.version || row.digest!==input.digest)) fail('receipt differs');
        if (!row) {
          this.ctx.storage.sql.exec('INSERT INTO rotation_receipts VALUES (?,?,?,?)',input.jobId,input.path,input.version,input.digest);
          if (!this.ctx.storage.sql.exec('UPDATE v2_capacity_reservations SET remaining=remaining-2 WHERE path=? AND job_id=? AND version=? AND remaining=8 RETURNING path',input.path,input.jobId,input.version).toArray().length) fail('receipt capacity reservation changed');
        }
      });
      const stateDigest=await this.#stateDigest();
      const next=await this.#env().V2_VAULT_HISTORY.record({revision:previous.revision+1,previousDigest:previous.digest,stateDigest,admission:input.admission});
      if (!next || next.revision!==previous.revision+1 || next.stateDigest!==stateDigest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(next.digest)) fail('history acknowledgement differs');
      await assertIssuer();
      if (stateDigest!==await this.#stateDigest()) fail('snapshot changed');
      this.ctx.storage.transactionSync(() => {
        const head=this.#head();
        if (!head || head.revision!==previous.revision || head.digest!==previous.digest || head.state_digest!==previous.state_digest || head.dirty!==1) fail('head changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET revision=?,digest=?,state_digest=?,dirty=0 WHERE singleton=1',next.revision,next.digest,stateDigest);
        this.ctx.storage.sql.exec('DELETE FROM v2_issuer_receipt_intents WHERE singleton=1 AND admission_id=?',input.admission.id);
      });
      await this.#env().ISSUER_WRITER_FENCE.complete(writer);
    } finally { if (ownsFlight) this.#inFlight=false; this.#issuerInFlight=false; }
  }
  /** Prepare an exact positive readback receipt during maintenance only.
   * This does not archive the intent, establish drain, or permit promotion. */
  async prepareRecoveredIssuerReceipt(source:IssuerRepair):Promise<{itemId:string;digest:string;itemDigest:string;archiveRequired:boolean;quiescenceProven:false;promotionAuthorized:false}> {
    this.#assertNotStopped();
    const env=this.#env();if(env.V2_RECEIPT_REPAIR_ENABLED!=='true')fail('issuer receipt repair disabled');
    const input=structuredClone(source),i=input?.issuance,a=input?.admission;
    if(!i || !a || a.kind!=='issuer-v2-dispatch' || a.id!==`issuer:${i.jobId}` || typeof i.jobId!=='string' || !/^[A-Za-z0-9-]{1,121}$/.test(i.jobId) || typeof i.path!=='string' || !i.path || i.path.length>512 || !Number.isSafeInteger(i.version) || i.version<1)fail('invalid issuer receipt repair');
    if(this.#inFlight || this.#issuerInFlight || this.#local())fail('admission in flight');this.#issuerInFlight=true;
    try {
      this.#assertRepairAuxiliaryEmpty();
      const ops=()=>env.V2_ISSUER_RECONCILE_PROOF.assertReconcile(a);
      await ops();const marker=await this.#assertRepairMarker(a);await env.V2_GATE_RECOVERY.assertConsumedReconcile(input);
      await env.V2_CLAIM_RECOVERY.assertIssuerClaimReconcile({admission:a,jobId:i.jobId,path:i.path,version:i.version,accountId:i.accountId,serviceTokenId:i.serviceTokenId});
      const observed=await env.V2_STAGE_RECOVERY.observe({admission:a,operationId:i.jobId,path:i.path,version:i.version});
      if(!observed || observed.quiescenceProven!==false || observed.promotionAuthorized!==false || typeof observed.itemId!=='string' || !observed.itemId || observed.itemId.length>512 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(observed.receiptDigest) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(observed.itemDigest))fail('issuer stage observation differs');
      const actual=await this.env.ADAPTER.readVersion({itemId:observed.itemId});
      if(!actual || !actual.data || !await verifySecret(this.env.INTEGRITY_KEY,i.path,actual.data,observed.receiptDigest,i.version,`rotation-receipt:${i.jobId}`) || !await verifySecret(this.env.INTEGRITY_KEY,i.path,actual.data,observed.itemDigest,i.version,observed.itemId))fail('issuer stage integrity differs');
      await ops();await env.V2_GATE_RECOVERY.assertConsumedReconcile(input);await ops();
      const pending=super.pending({path:i.path});
      if(!pending || pending.kind!=='rotation' || pending.operation_id!==i.jobId || pending.version!==i.version || pending.digest!==null || this.ctx.storage.sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',i.jobId,i.path,i.version).toArray().length)fail('issuer reservation differs');
      const path=this.ctx.storage.sql.exec<{current_version:number;managed:number}>('SELECT current_version,managed FROM paths WHERE path=?',i.path).toArray()[0];
      if(!path || path.managed!==1 || path.current_version+1!==i.version || super.recoveryQuarantine({path:i.path})!==null || super.completed({operationId:i.jobId}))fail('issuer reservation unavailable');
      const rows=this.ctx.storage.sql.exec<{admission_id:string;admission_epoch:number;admission_capability:string;path:string;job_id:string;version:number;digest:string;previous_revision:number;previous_digest:string;mode:string}>('SELECT * FROM v2_issuer_receipt_intents WHERE singleton=1').toArray();
      const receipt=super.rotationReceipt({path:i.path,jobId:i.jobId,version:i.version}),head=this.#head();
      let archiveRequired=rows.length!==0;
      if(rows.length) {
        const row=rows[0];if(rows.length!==1 || !head?.dirty || row.mode!=='repair' || row.admission_id!==a.id || row.admission_epoch!==a.epoch || row.admission_capability!==a.capability || row.path!==i.path || row.job_id!==i.jobId || row.version!==i.version || row.digest!==observed.receiptDigest || receipt!==row.digest || head.revision!==row.previous_revision || head.digest!==row.previous_digest)fail('issuer receipt intent differs');
        const undo={path:i.path,jobId:i.jobId,version:i.version,digest:row.digest},prior=await this.#stateDigest(undo),current=await this.#stateDigest();
        if(prior!==head.state_digest)fail('issuer repair pre-state differs');
        await env.V2_VAULT_HISTORY.assertRepairPrior({revision:head.revision,digest:head.digest,stateDigest:prior,nextStateDigest:current,admission:a});
        await ops();this.#assertRepairAuxiliaryEmpty();if(JSON.stringify(this.#repairMarker())!==marker || JSON.stringify(this.#head())!==JSON.stringify(head) || prior!==await this.#stateDigest(undo) || current!==await this.#stateDigest())fail('issuer repair changed');
      } else {
        const previous=await this.#assertHistory(ops);
        if(receipt && receipt!==observed.receiptDigest)fail('issuer receipt differs');
        if(!receipt){
          this.#capacity('recordRotationReceipt',{path:i.path,jobId:i.jobId,version:i.version});
          await env.V2_GATE_RECOVERY.assertConsumedReconcile(input);await ops();
          this.ctx.storage.transactionSync(()=>{
            this.#assertRepairAuxiliaryEmpty();
            if(JSON.stringify(this.#repairMarker())!==marker || JSON.stringify(this.#head())!==JSON.stringify(previous) || JSON.stringify(super.pending({path:i.path}))!==JSON.stringify(pending) || JSON.stringify(this.ctx.storage.sql.exec('SELECT current_version,managed FROM paths WHERE path=?',i.path).toArray()[0])!==JSON.stringify(path) || super.recoveryQuarantine({path:i.path})!==null || super.completed({operationId:i.jobId}) || super.rotationReceipt({path:i.path,jobId:i.jobId,version:i.version}) || this.ctx.storage.sql.exec('SELECT singleton FROM v2_issuer_receipt_intents LIMIT 1').toArray().length || this.ctx.storage.sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE job_id=? OR (path=? AND version=?) LIMIT 1',i.jobId,i.path,i.version).toArray().length)fail('issuer receipt repair changed');
            this.ctx.storage.sql.exec('UPDATE v2_vault_head SET dirty=1 WHERE singleton=1');
            this.ctx.storage.sql.exec("INSERT INTO v2_issuer_receipt_intents VALUES (1,?,?,?,?,?,?,?,?,?,'repair')",a.id,a.epoch,a.capability,i.path,i.jobId,i.version,observed.receiptDigest,previous.revision,previous.digest);
            this.ctx.storage.sql.exec('INSERT INTO rotation_receipts VALUES (?,?,?,?)',i.jobId,i.path,i.version,observed.receiptDigest);
            if(!this.ctx.storage.sql.exec('UPDATE v2_capacity_reservations SET remaining=remaining-2 WHERE path=? AND job_id=? AND version=? AND remaining=8 RETURNING path',i.path,i.jobId,i.version).toArray().length)fail('receipt capacity reservation changed');
          });
          archiveRequired=true;
        }
      }
      return {itemId:observed.itemId,digest:observed.receiptDigest,itemDigest:observed.itemDigest,archiveRequired,quiescenceProven:false,promotionAuthorized:false};
    } finally {this.#issuerInFlight=false;}
  }
  /** Burn an absent receipt before any delayed receipt RPC can complete. */
  async fenceAbsentIssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<{revision:number}> {
    this.#assertNotStopped();
    if (!input || input.admission?.kind!=='issuer-v2-dispatch' || typeof input.path!=='string' || !input.path || input.path.length>512 || typeof input.jobId!=='string' || !/^[A-Za-z0-9-]{1,121}$/.test(input.jobId) || input.admission.id!==`issuer:${input.jobId}` || !Number.isSafeInteger(input.version) || input.version<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) fail('invalid issuer receipt absence');
    if (this.#inFlight || this.#issuerInFlight || this.#local()) fail('admission in flight');
    this.#issuerInFlight=true;
    try {
      const proof=this.#env().V2_ISSUER_RECONCILE_PROOF;
      await proof.assertReconcile(input.admission);
      const existing=this.ctx.storage.sql.exec<{admission_id:string;admission_epoch:number;admission_capability:string;path:string;job_id:string;version:number;digest:string;mode:string}>('SELECT * FROM v2_issuer_receipt_intents WHERE singleton=1').toArray()[0];
      if (existing) {
        if (existing.mode!=='absence' || existing.admission_id!==input.admission.id || existing.admission_epoch!==input.admission.epoch || existing.admission_capability!==input.admission.capability || existing.path!==input.path || existing.job_id!==input.jobId || existing.version!==input.version || existing.digest!==input.digest) fail('issuer receipt intent differs');
      } else {
        const pending=super.pending({path:input.path});
        if (!pending || pending.kind!=='rotation' || pending.operation_id!==input.jobId || pending.version!==input.version || super.rotationReceipt({path:input.path,jobId:input.jobId,version:input.version})) fail('issuer receipt not absent');
        const priorFence=this.ctx.storage.sql.exec<{path:string;job_id:string;version:number;admission_id:string;admission_epoch:number;digest:string}>('SELECT * FROM v2_issuer_receipt_absences WHERE path=?',input.path).toArray()[0];
        if (priorFence) {
          if (priorFence.job_id!==input.jobId || priorFence.version!==input.version || priorFence.admission_id!==input.admission.id || priorFence.admission_epoch!==input.admission.epoch || priorFence.digest!==input.digest) fail('issuer receipt absence differs');
          const head=await this.#assertHistory(() => proof.assertReconcile(input.admission));
          return {revision:head.revision};
        }
        const previous=await this.#assertHistory(() => proof.assertReconcile(input.admission));
        this.#capacity('recordRotationReceipt',{path:input.path,jobId:input.jobId,version:input.version});
        this.ctx.storage.transactionSync(()=>{
          if (JSON.stringify(this.#head())!==JSON.stringify(previous) || JSON.stringify(super.pending({path:input.path}))!==JSON.stringify(pending)) fail('reservation changed');
          this.ctx.storage.sql.exec('UPDATE v2_vault_head SET dirty=1 WHERE singleton=1');
          this.ctx.storage.sql.exec("INSERT INTO v2_issuer_receipt_intents VALUES (1,?,?,?,?,?,?,?,?,?,'absence')",input.admission.id,input.admission.epoch,input.admission.capability,input.path,input.jobId,input.version,input.digest,previous.revision,previous.digest);
          this.ctx.storage.sql.exec('INSERT INTO v2_issuer_receipt_absences VALUES (?,?,?,?,?,?)',input.path,input.jobId,input.version,input.admission.id,input.admission.epoch,input.digest);
          if (!this.ctx.storage.sql.exec('UPDATE v2_capacity_reservations SET remaining=remaining-2 WHERE path=? AND job_id=? AND version=? AND remaining=8 RETURNING path',input.path,input.jobId,input.version).toArray().length) fail('receipt capacity reservation changed');
        });
      }
    } finally { this.#issuerInFlight=false; }
    return this.reconcileV2IssuerReceipt(input);
  }
  /** Reconcile the exact already-written receipt; never reissue or release. */
  async reconcileV2IssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<{revision:number}> {
    this.#assertNotStopped();
    if (!input || input.admission?.kind!=='issuer-v2-dispatch' || input.admission.id!==`issuer:${input.jobId}` || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) fail('invalid issuer receipt recovery');
    if (this.#inFlight || this.#issuerInFlight || this.#local()) fail('admission in flight');
    const rows=this.ctx.storage.sql.exec<{admission_id:string;admission_epoch:number;admission_capability:string;path:string;job_id:string;version:number;digest:string;previous_revision:number;previous_digest:string;mode:string}>('SELECT * FROM v2_issuer_receipt_intents WHERE singleton=1').toArray();
    const row=rows[0],head=this.#head();
    if (rows.length!==1 || !row || !head?.dirty || head.revision!==row.previous_revision || head.digest!==row.previous_digest || !Number.isSafeInteger(row.admission_epoch) || row.admission_epoch<1 || !/^cap:v1:[0-9a-f]{64}$/.test(row.admission_capability) || row.admission_id!==`issuer:${row.job_id}` || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(row.digest) || !['receipt','absence','repair'].includes(row.mode)) fail('issuer receipt intent unavailable');
    const admission:Admission={id:row.admission_id,kind:'issuer-v2-dispatch',epoch:row.admission_epoch,capability:row.admission_capability};
    if (admission.id!==input.admission.id || admission.kind!==input.admission.kind || admission.epoch!==input.admission.epoch || admission.capability!==input.admission.capability || row.path!==input.path || row.job_id!==input.jobId || row.version!==input.version || row.digest!==input.digest) fail('issuer receipt recovery differs');
    this.#issuerInFlight=true;
    try {
      const proof=this.#env().V2_ISSUER_RECONCILE_PROOF;
      await proof.assertReconcile(admission);
      const pending=super.pending({path:row.path}),receipt=super.rotationReceipt({path:row.path,jobId:row.job_id,version:row.version});
      if (!pending || pending.kind!=='rotation' || pending.operation_id!==row.job_id || pending.version!==row.version) fail('issuer receipt intent differs');
      if (['receipt','repair'].includes(row.mode) && receipt!==row.digest) fail('issuer receipt intent differs');
      if (row.mode==='absence' && (receipt || !this.ctx.storage.sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE path=? AND job_id=? AND version=? AND admission_id=? AND admission_epoch=? AND digest=?',row.path,row.job_id,row.version,row.admission_id,row.admission_epoch,row.digest).toArray().length)) fail('issuer receipt absence differs');
      const stateDigest=await this.#stateDigest(),revision=row.previous_revision+1;
      if (!Number.isSafeInteger(revision)) fail('revision exhausted');
      let marker:string|null=null;
      if(row.mode==='repair') {
        this.#assertRepairAuxiliaryEmpty();
        marker=await this.#assertRepairMarker(admission);
        const prior=await this.#stateDigest({path:row.path,jobId:row.job_id,version:row.version,digest:row.digest});
        if(prior!==head.state_digest)fail('issuer repair pre-state differs');
        await this.#env().V2_VAULT_HISTORY.assertRepairPrior({revision:head.revision,digest:head.digest,stateDigest:prior,nextStateDigest:stateDigest,admission});
        await proof.assertReconcile(admission);
        this.#assertRepairAuxiliaryEmpty();if(JSON.stringify(this.#repairMarker())!==marker || JSON.stringify(this.#head())!==JSON.stringify(head) || prior!==await this.#stateDigest({path:row.path,jobId:row.job_id,version:row.version,digest:row.digest}) || stateDigest!==await this.#stateDigest())fail('issuer repair changed');
      }
      const fields=['cygnus.v2-vault-dirty-proof.v1',this.#env().V2_VAULT_NAMESPACE,revision,row.previous_digest,stateDigest,admission.id,admission.kind,admission.epoch,admission.capability];
      const signed=await this.#signRecoveryProof(fields);
      const next=await this.#env().V2_VAULT_HISTORY.recordReconcile({revision,previousDigest:row.previous_digest,stateDigest,admission,proof:signed});
      await proof.assertReconcile(admission);
      if (!next || next.revision!==revision || next.stateDigest!==stateDigest || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(next.digest) || stateDigest!==await this.#stateDigest()) fail('issuer receipt history differs');
      this.ctx.storage.transactionSync(()=>{
        if(row.mode==='repair'){this.#assertRepairAuxiliaryEmpty();if(JSON.stringify(this.#repairMarker())!==marker)fail('migration marker changed');}
        if (JSON.stringify(this.#head())!==JSON.stringify(head) || !this.ctx.storage.sql.exec('SELECT singleton FROM v2_issuer_receipt_intents WHERE singleton=1 AND admission_id=? AND admission_epoch=? AND admission_capability=? AND path=? AND job_id=? AND version=? AND digest=? AND previous_revision=? AND previous_digest=? AND mode=?',row.admission_id,row.admission_epoch,row.admission_capability,row.path,row.job_id,row.version,row.digest,row.previous_revision,row.previous_digest,row.mode).toArray().length) fail('issuer receipt intent changed');
        this.ctx.storage.sql.exec('UPDATE v2_vault_head SET revision=?,digest=?,state_digest=?,dirty=0 WHERE singleton=1',revision,next.digest,stateDigest);
        this.ctx.storage.sql.exec('DELETE FROM v2_issuer_receipt_intents WHERE singleton=1');
      });
      return {revision};
    } finally { this.#issuerInFlight=false; }
  }
  /** Inspect the exact completed receipt outcome after a lost recovery reply. */
  async inspectIssuerReceiptRecovery(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}): Promise<{outcome:'committed'|'absent';revision:number}> {
    this.#assertNotStopped();
    if (!input || input.admission?.kind!=='issuer-v2-dispatch' || typeof input.path!=='string' || !input.path || typeof input.jobId!=='string' || !/^[A-Za-z0-9-]{1,121}$/.test(input.jobId) || input.admission.id!==`issuer:${input.jobId}` || !Number.isSafeInteger(input.version) || input.version<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(input.digest)) fail('invalid issuer receipt inspection');
    if (this.#inFlight || this.#issuerInFlight || this.#local()) fail('admission in flight');
    this.#issuerInFlight=true;
    try {
      const proof=this.#env().V2_ISSUER_RECONCILE_PROOF;
      const head=await this.#assertHistory(() => proof.assertReconcile(input.admission));
      const pending=super.pending({path:input.path});
      if (!pending || pending.kind!=='rotation' || pending.operation_id!==input.jobId || pending.version!==input.version) fail('reservation differs');
      const receipt=super.rotationReceipt({path:input.path,jobId:input.jobId,version:input.version});
      const absent=this.ctx.storage.sql.exec('SELECT path FROM v2_issuer_receipt_absences WHERE path=? AND job_id=? AND version=? AND admission_id=? AND admission_epoch=? AND digest=?',input.path,input.jobId,input.version,input.admission.id,input.admission.epoch,input.digest).toArray().length;
      if (!!absent === !!receipt || (receipt && receipt!==input.digest)) fail('receipt outcome differs');
      await proof.assertReconcile(input.admission);
      if (JSON.stringify(head)!==JSON.stringify(this.#head())) fail('history changed');
      return {outcome:absent?'absent':'committed',revision:head.revision};
    } finally { this.#issuerInFlight=false; }
  }
  async readReceipt(input: {path:string;jobId:string;version:number}): Promise<string | null> {
    return this.guardMutation('v2-read', async () => super.rotationReceipt(input), input);
  }
  async readAuditEvents(): Promise<ReturnType<Vault['auditEvents']>> {
    return this.guardMutation('v2-read', async () => super.auditEvents());
  }
  async readPending(input: {path:string}): Promise<ReturnType<Vault['pending']>> {
    return this.guardMutation('v2-read', async () => super.pending(input), input);
  }

  /** Keep the exclusive admission through the 1Password read and integrity check. */
  async readValue(input: { path:string; version?:number }) {
    if (!input || typeof input.path!=='string' || !input.path || input.path.length>512) throw new Error('invalid: path');
    return this.guardMutation('v2-read', async () => {
      const row=super.get(input);
      if (await this.operationLedger().deletionStatus({path:row.path,version:row.version})) fail('secret version deleted');
      const result=await this.env.ADAPTER.readVersion({itemId:row.item_id});
      if (!await verifySecret(this.env.INTEGRITY_KEY,row.path,result.data,row.digest,row.version,row.item_id)) fail('secret integrity differs');
      return {data:result.data,metadata:{created_time:row.created_at,deletion_time:row.deleted_at ?? '',destroyed:false,version:row.version}};
    }, input);
  }
  async listKeys(input: {path:string}): Promise<{keys:string[]}> {
    if (!input || typeof input.path!=='string' || input.path.length>512) throw new Error('invalid: path');
    return this.guardMutation('v2-read', async () => ({keys:super.list(input)}), input);
  }

  // Synchronous legacy reads cannot await the independent history authority.
  // They must not serve restored stale credentials; a v2 async read API is
  // required before this namespace can be exposed to consumers.
  override pending(_input: {path:string}): ReturnType<Vault['pending']> { return fail('legacy reads disabled'); }
  override completed(_input: {operationId:string}): ReturnType<Vault['completed']> { return fail('legacy reads disabled'); }
  override rotationReceipt(_input: {path:string;jobId:string;version:number}): ReturnType<Vault['rotationReceipt']> { return fail('legacy reads disabled'); }
  override recoveryPaths(_input: {after?:string;limit:number}): ReturnType<Vault['recoveryPaths']> { return fail('legacy reads disabled'); }
  override recoveryPath(_input: {path:string}): ReturnType<Vault['recoveryPath']> { return fail('legacy reads disabled'); }
  override recoveryVersions(_input: {path:string;afterVersion?:number;limit:number}): ReturnType<Vault['recoveryVersions']> { return fail('legacy reads disabled'); }
  override recoveryQuarantine(_input: {path:string}): ReturnType<Vault['recoveryQuarantine']> { return fail('legacy reads disabled'); }
  override retirementTargetClear(_input: {path:string}): ReturnType<Vault['retirementTargetClear']> { return fail('legacy reads disabled'); }
  override bootstrapSnapshot(_input: {path:string}): ReturnType<Vault['bootstrapSnapshot']> { return fail('legacy reads disabled'); }
  override bridgeCutoverSnapshot(): ReturnType<Vault['bridgeCutoverSnapshot']> { return fail('legacy reads disabled'); }
  override auditEvents(): ReturnType<Vault['auditEvents']> { return fail('legacy reads disabled'); }
  override get(_input: { path: string; version?: number }): ReturnType<Vault['get']> { return fail('legacy reads disabled'); }
  override list(_input: { path: string }): string[] { return fail('legacy reads disabled'); }

  // The old alarm performs publication-ledger I/O outside guardMutation. It
  // must be replaced with a v2-admitted recovery loop before activation.
  override async alarm(): Promise<void> { fail('legacy alarm disabled'); }
  override async ensureRecoveryAlarm(): Promise<void> { fail('legacy alarm disabled'); }

  // The legacy recovery APIs use a distinct authority and must not bypass v2.
  override async recordRotationReceipt(_input: {path:string;jobId:string;version:number;digest:string}): Promise<void> { fail('legacy receipt disabled'); }
  async migrationSnapshot(_input: {id:string;epoch:number;operationsBookmark:string}): Promise<{bookmark:string;snapshot:string}> { return fail('legacy migration source disabled'); }
  override async observeMigrationState(_input:{id:string;epoch:number;operationsBookmark:string;expectedSourceIdentity:string}):Promise<never> { return fail('legacy migration source disabled'); }
  /** Read-only, source-bundle-bound genesis observation under the held lease. */
  async observeMigrationGenesis(input:MigrationInput & {nonce:string}):Promise<{kind:'ledger'|'vault';namespace:string;bundleDigest:string;leaseId:string;leaseEpoch:number;revision:0;digest:string;stateDigest:string;nonce:string;signature:string}> {
    this.#assertNotStopped();
    if(this.#inFlight || this.#issuerInFlight || this.#settling || this.#local()) fail('migration observation unavailable');
    this.#inFlight=true;
    try {
      const env=this.#env(),proof=env.V2_MIGRATION_PROOF,archive=env.V2_VAULT_MIGRATION_ARCHIVE,history=env.V2_VAULT_HISTORY;
      if(!proof || !archive || !history.assertMigrationReady || !input?.lease || !input.bundle || typeof input.nonce!=='string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.nonce) || input.bundle.fields?.names?.targetVaultNamespace!==env.V2_VAULT_NAMESPACE || await targetIdentity('vault',this.ctx.id.toString())!==env.V2_VAULT_NAMESPACE) fail('migration observation unavailable');
      await proof.assertBound(input); reconcileLegacySource(input.bundle);validateTargetIdentifiers(input.bundle);
      const actual=JSON.stringify(['cygnus.v2-vault-state.v1',captureMigrationRows(this.ctx.storage.sql,vaultMigrationSchema)]);
      if(actual!==input.bundle.vaultSnapshot) fail('migration observation inventory differs');
      const data=JSON.parse(input.bundle.vaultSnapshot) as [string,Array<[string,Array<Record<string,unknown>>]>], table=(name:string)=>data[1].find(([key])=>key===name)?.[1] ?? [];
      if(table('versions').length>128) fail('migration observation item limit exceeded');
      for(const row of table('versions')) {
        const item=await this.env.ADAPTER.readVersion({itemId:row.item_id as string});
        if(!await verifySecret(this.env.INTEGRITY_KEY,row.path as string,item.data,row.digest as string,row.version as number,row.item_id as string)) fail('migration item integrity differs');
        const operation=table('operations').find(value=>value.path===row.path && value.version===row.version);
        const receipt=operation && table('rotation_receipts').find(value=>value.operation_id===operation.operation_id && value.path===row.path && value.version===row.version);
        if(receipt && !await verifySecret(this.env.INTEGRITY_KEY,row.path as string,item.data,receipt.digest as string,row.version as number,`rotation-receipt:${receipt.operation_id}`)) fail('migration receipt integrity differs');
      }
      const sql=this.ctx.storage.sql,bundleDigest=await migrationBundleDigest(input.bundle),lease=input.lease;
      const noExtraState=()=>['v2_vault_genesis_intent','v2_vault_commit_intents','v2_write_intents','v2_ledger_intents','v2_issuer_receipt_intents'].every(table=>!sql.exec(`SELECT 1 FROM ${table} LIMIT 1`).toArray().length);
      if(!noExtraState()) fail('migration observation internal state differs');
      const raw=Uint8Array.from(atob(env.V2_VAULT_STATE_KEY),c=>c.charCodeAt(0)),key=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
      const mac=await crypto.subtle.sign('HMAC',key,new TextEncoder().encode(JSON.stringify(['cygnus.v2-vault-migration-lease.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,bundleDigest])));
      const verifier='hmac-sha256:v2:'+Array.from(new Uint8Array(mac),x=>x.toString(16).padStart(2,'0')).join('');
      const marker=()=>sql.exec<{lease_id:string;lease_epoch:number;verifier:string;bundle_digest:string;phase:string;state_digest:string|null;authority_digest:string|null}>('SELECT lease_id,lease_epoch,verifier,bundle_digest,phase,state_digest,authority_digest FROM v2_migration_intent WHERE singleton=1').toArray()[0];
      const first=marker(),head=this.#head(),digest=await this.#stateDigest(),remote=await history.current();
      if(!first || first.phase!=='complete' || first.lease_id!==lease.id || first.lease_epoch!==lease.epoch || first.verifier!==verifier || first.bundle_digest!==bundleDigest || first.state_digest!==digest || !head || head.dirty || head.revision!==0 || head.state_digest!==digest || head.digest!==first.authority_digest || remote.revision!==0 || remote.digest!==head.digest || remote.stateDigest!==digest) fail('migration observation head differs');
      await history.assertMigrationMarkerBound({...input,marker:first});
      const archiveKey=`v2-vault-migration/${encodeURIComponent(input.bundle.fields.names.migrationId)}/source.json`,body=JSON.stringify(['cygnus.v2-vault-migration-source.v1',env.V2_VAULT_NAMESPACE,bundleDigest,input.bundle.vaultSnapshot]);
      await assertGenesisPrefix(archive,`v2-vault-migration/${encodeURIComponent(input.bundle.fields.names.migrationId)}/`,{key:archiveKey,body},false);
      const ready=await this.#signRecoveryProof(['cygnus.v2-vault-migration-ready.v1',env.V2_VAULT_NAMESPACE,lease.id,lease.epoch,lease.capability,bundleDigest,digest]);
      await history.assertMigrationReady({...input,proof:ready,stateDigest:digest});
      const observation={kind:'vault' as const,namespace:env.V2_VAULT_NAMESPACE,bundleDigest,leaseId:lease.id,leaseEpoch:lease.epoch,revision:0 as const,digest:head.digest,stateDigest:digest,nonce:input.nonce};
      const signature=await this.#signRecoveryProof(['cygnus.v2-migration.genesis-observation.v1',observation.kind,observation.namespace,observation.bundleDigest,observation.leaseId,observation.leaseEpoch,observation.revision,observation.digest,observation.stateDigest,observation.nonce]);
      await proof.assertBound(input);
      await history.assertMigrationMarkerBound({...input,marker:first});
      if(await targetIdentity('vault',this.ctx.id.toString())!==env.V2_VAULT_NAMESPACE || JSON.stringify(marker())!==JSON.stringify(first) || JSON.stringify(this.#head())!==JSON.stringify(head) || await this.#stateDigest()!==digest || JSON.stringify(await history.current())!==JSON.stringify(remote) || this.#local() || !noExtraState()) fail('migration observation changed');
      return {...observation,signature};
    } finally {this.#inFlight=false;}
  }

  override async applyRestore(_input: { id: string }): Promise<void> { fail('legacy restore disabled'); }
  override async verifyRestore(_input: { id: string; operator: string; requestId: string }): Promise<void> { fail('legacy restore disabled'); }
  override async reapplyQuarantine(_input: { path: string; jobId: string; requestId: string; admissionId: string; epoch: number }): Promise<void> { fail('legacy recovery disabled'); }
}

type ProofEnv = { VAULT: DurableObjectNamespace<VaultV2> };
/** These entrypoints must be bound exclusively to the private migration services. */
export class VaultIdentityV2 extends WorkerEntrypoint<ProofEnv> {
  targetIdentity() { return targetIdentity('vault',this.env.VAULT.idFromName('default').toString()); }
}
export class VaultMigrationTargetV2 extends WorkerEntrypoint<ProofEnv> {
  bootstrapMigration(input:MigrationInput) { return this.env.VAULT.getByName('default').bootstrapMigration(input); }
  observeMigrationGenesis(input:MigrationInput & {nonce:string}) { return this.env.VAULT.getByName('default').observeMigrationGenesis(input); }
}
/** Private local stop; disabling the flag also fences raw namespace calls. */
export class VaultV2LocalFence extends WorkerEntrypoint<ProofEnv> { stop(input:{epoch:number}) { return this.env.VAULT.getByName('default').stopLocalPublications(input); } }
/** Bind only to the private adapter's ordinary stage gate. */
export class OrdinaryStageProof extends WorkerEntrypoint<ProofEnv> {
  assertStage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}) { return this.env.VAULT.getByName('default').assertStage(input); }
  signStage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}) { return this.env.VAULT.getByName('default').signOrdinaryStage(input); }
}
/** Bind only to the issuer adapter's stage gate. */
export class IssuerStageProof extends WorkerEntrypoint<ProofEnv> {
  assertStage(input:{admission:Admission;operationId:string;path:string;version:number;data:Record<string,unknown>}) { return this.env.VAULT.getByName('default').assertIssuerStage(input); }
}
/** Bind only to the issuer Scheduler proof path, never to clients. */
export class IssuerReservationProof extends WorkerEntrypoint<ProofEnv> {
  assertReservation(input: { admission: Admission; path: string; operationId: string; version: number }): Promise<void> {
    return this.env.VAULT.getByName('default').assertIssuerReservation(input);
  }
}

/** Isolated v2 Bao KV entrypoint. */
export default class KVWorkerV2 extends WorkerEntrypoint<ProofEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  read(input: {path:string;version?:number}) { return this.#vault().readValue(input); }
  list(input: {path:string}) { return this.#vault().listKeys(input); }
  write(input: {path:string;data:Record<string,unknown>;cas?:number;requestId?:string}) { return this.#vault().writeValue(input); }
  delete(input: {path:string;requestId?:string}) { return this.#vault().delete({path:input.path,requestId:input.requestId ?? crypto.randomUUID()}); }
  recover(input: {path:string}) { return this.#vault().recoverValue(input); }
}
export class KVReadV2 extends WorkerEntrypoint<ProofEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  read(input: {path:string;version?:number}) { return this.#vault().readValue(input); }
  list(input: {path:string}) { return this.#vault().listKeys(input); }
}
export class RotationKVV2 extends WorkerEntrypoint<ProofEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  markManaged(input: {path:string;requestId?:string}) { return this.#vault().markManaged({path:input.path,requestId:input.requestId ?? crypto.randomUUID()}); }
  quarantineRotation(input: {path:string;jobId:string;requestId:string}) { return this.#vault().quarantineRotation(input); }
  reserveRotation(input: {path:string;jobId:string}) { return this.#vault().reserve({path:input.path,operationId:input.jobId,digest:null,kind:'rotation'}); }
  getReceipt(input: {path:string;jobId:string;version:number}) { return this.#vault().readReceipt(input); }
  promoteRotation(input: {path:string;jobId:string;itemId:string;digest:string}) { return this.#vault().promoteManaged(input); }
  pending(input: {path:string}) { return this.#vault().readPending(input); }
  cancelRotation(input: {path:string;jobId:string}) { return this.#vault().cancelRotation(input); }
}
export class IssuerKVV2 extends WorkerEntrypoint<ProofEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  recordIssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}) { return this.#vault().recordIssuerReceipt(input); }
  getReceipt(input: {path:string;jobId:string;version:number}) { return this.#vault().readReceipt(input); }
}
/** Private current-value observation; it never releases or promotes. */
export class VaultSuccessorObservation extends WorkerEntrypoint<ProofEnv> {
  observe(input:Parameters<VaultV2['observeSuccessor']>[0]){return this.env.VAULT.getByName('default').observeSuccessor(input);}
}

export class AuditKVV2 extends WorkerEntrypoint<ProofEnv> {
  #vault() { return this.env.VAULT.getByName('default'); }
  auditEvents() { return this.#vault().readAuditEvents(); }
  ackAudit(input: {ids:string[]}) { return this.#vault().ackAudit(input); }
}

/** Bind only to the maintenance recovery coordinator. */
export class VaultLedgerRecovery extends WorkerEntrypoint<ProofEnv> {
  reconcileLedgerIntent() { return this.env.VAULT.getByName('default').reconcileV2LedgerIntent(); }
  reconcileEmptyGenesis() { return this.env.VAULT.getByName('default').reconcileEmptyGenesis(); }
  inspectInterruptedWrite() { return this.env.VAULT.getByName('default').inspectInterruptedWrite(); }
  reconcileCompletedMutation() { return this.env.VAULT.getByName('default').reconcileCompletedV2Mutation(); }
  reconcileIssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}) { return this.env.VAULT.getByName('default').reconcileV2IssuerReceipt(input); }
  fenceAbsentIssuerReceipt(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}) { return this.env.VAULT.getByName('default').fenceAbsentIssuerReceipt(input); }
  inspectIssuerReceiptRecovery(input: {admission:Admission;path:string;jobId:string;version:number;digest:string}) { return this.env.VAULT.getByName('default').inspectIssuerReceiptRecovery(input); }
}
/** Only the isolated maintenance coordinator may prepare missing receipts. */
export class VaultIssuerReceiptRepair extends WorkerEntrypoint<ProofEnv> {
  prepare(input:IssuerRepair){return this.env.VAULT.getByName('default').prepareRecoveredIssuerReceipt(input);}
}

/** Pins observer reads to one separately configured replacement and job. */
export class ReplacementVaultReader extends WorkerEntrypoint<ProofEnv & {REPLACEMENT_PATH:string;REPLACEMENT_JOB_ID:string}> {
  read(input: {path:string}) {
    if (!input || !this.env.REPLACEMENT_PATH || input.path!==this.env.REPLACEMENT_PATH) throw new Error('forbidden: replacement path differs');
    return this.env.VAULT.getByName('default').readValue(input);
  }
  getReceipt(input: {path:string;jobId:string;version:number}) {
    if (!input || !this.env.REPLACEMENT_PATH || !this.env.REPLACEMENT_JOB_ID || input.path!==this.env.REPLACEMENT_PATH || input.jobId!==this.env.REPLACEMENT_JOB_ID) throw new Error('forbidden: replacement receipt differs');
    return this.env.VAULT.getByName('default').readReceipt(input);
  }
}
