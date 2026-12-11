export type GenerationSealProof = {authorityId:string;sourceRoot:string;controlId:string;targetNamespace:string;controlEpoch:number;generation:number;sealSequence:number;sealHead:string;signature:string};
export type GuardedGenerationSealProof = GenerationSealProof & {vaultObjectId:string;vaultStopKeyId:string};
export type DrainedGenerationSealProof = {authorityId:string;sourceRoot:string;generation:number;bridgeObjectId:string;vaultObjectId:string;vaultId:string;controlId:string;targetNamespace:string;controlEpoch:number;stageKeyId:string;bridgeReceiptKeyId:string;vaultStopKeyId:string;drainSequence:number;drainHead:string;sealSequence:number;sealHead:string;vaultStopSignature:string;recordedClaimsCompleted:true;quiescenceVerified:false;activationAuthorized:false;signature:string};
export type VaultStopProof = {controlId:string; targetNamespace:string; vaultObjectId:string; epoch:number; signature:string};
export type LocalStopProof = {controlId:string; targetNamespace:string; schedulerObjectId:string; epoch:number; signature:string};
const id = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
const objectId = /^[0-9a-f]{64}$/;
const namespace = /^sha256:[0-9a-f]{64}$/;
const sig = /^ecdsa-p256-sha256:[0-9a-f]{128}$/;
const stopEncoder=new TextEncoder();
const stopDomain='cygnus.v2-scheduler.local-stop.v1';
const triggerStopDomain='cygnus.v2-scheduler.local-stop.v2-triggers';
const fields = (p: Omit<LocalStopProof,'signature'>,domain:string) => [domain,p.controlId,p.targetNamespace,p.schedulerObjectId,p.epoch];
function valid(p: Omit<LocalStopProof,'signature'>): boolean {return !!p && id.test(p.controlId) && namespace.test(p.targetNamespace) && objectId.test(p.schedulerObjectId) && Number.isSafeInteger(p.epoch) && p.epoch>0;}
function decode(s:string):Uint8Array<ArrayBuffer> {if(typeof s!=='string'||s.length>2048||!s)throw new Error('invalid Scheduler stop key');const v=atob(s);if(btoa(v)!==s)throw new Error('invalid Scheduler stop key');return Uint8Array.from(v,c=>c.charCodeAt(0));}
async function verifyLocalStop(p:LocalStopProof,publicKey:string,domain:string=stopDomain):Promise<boolean> {
 try {if(!valid(p)||!sig.test(p.signature))return false;const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const signature=Uint8Array.from(p.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,stopEncoder.encode(JSON.stringify(fields(p,domain))));}catch{return false;}
}

async function verifyVaultStop(p:VaultStopProof,publicKey:string):Promise<boolean> {
 try {if(!p||Object.keys(p).sort().join(',')!=='controlId,epoch,signature,targetNamespace,vaultObjectId'||!id.test(p.controlId)||!namespace.test(p.targetNamespace)||!objectId.test(p.vaultObjectId)||!Number.isSafeInteger(p.epoch)||p.epoch<1||!sig.test(p.signature))return false;const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const signature=Uint8Array.from(p.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,stopEncoder.encode(JSON.stringify(['cygnus.v2-vault.local-stop.v1',p.controlId,p.targetNamespace,p.vaultObjectId,p.epoch])));}catch{return false;}
}
async function verifyGenerationSeal(p:GenerationSealProof,publicKey:string):Promise<boolean> {
 try { if(!p || Object.keys(p).sort().join(',')!=='authorityId,controlEpoch,controlId,generation,sealHead,sealSequence,signature,sourceRoot,targetNamespace' || !id.test(p.authorityId) || !namespace.test(p.sourceRoot) || !id.test(p.controlId) || !namespace.test(p.targetNamespace) || !Number.isSafeInteger(p.controlEpoch) || p.controlEpoch<1 || !Number.isSafeInteger(p.generation) || p.generation<1 || !Number.isSafeInteger(p.sealSequence) || p.sealSequence<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(p.sealHead) || !sig.test(p.signature))return false; const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const bytes=Uint8Array.from(p.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,bytes,stopEncoder.encode(JSON.stringify(['cygnus.generation.seal-proof.v1',p.authorityId,p.sourceRoot,p.controlId,p.targetNamespace,p.controlEpoch,p.generation,p.sealSequence,p.sealHead]))); }catch{return false;}
}


async function canonicalPublicKeyId(publicKey:string):Promise<string> {
  const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
  const canonical=await crypto.subtle.exportKey('spki',key), digest=await crypto.subtle.digest('SHA-256',canonical);
  return 'sha256:'+Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
}
async function verifyGuardedGenerationSeal(p:GuardedGenerationSealProof,publicKey:string,completedClaims=false):Promise<boolean> {
 try {
  if(!p || Object.keys(p).sort().join(',')!=='authorityId,controlEpoch,controlId,generation,sealHead,sealSequence,signature,sourceRoot,targetNamespace,vaultObjectId,vaultStopKeyId' || !id.test(p.authorityId) || !namespace.test(p.sourceRoot) || !id.test(p.controlId) || !namespace.test(p.targetNamespace) || !Number.isSafeInteger(p.controlEpoch) || p.controlEpoch<1 || !Number.isSafeInteger(p.generation) || p.generation<1 || !Number.isSafeInteger(p.sealSequence) || p.sealSequence<1 || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(p.sealHead) || !objectId.test(p.vaultObjectId) || !namespace.test(p.vaultStopKeyId) || !sig.test(p.signature))return false;
  const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const signature=Uint8Array.from(p.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
  return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,stopEncoder.encode(JSON.stringify([completedClaims?'cygnus.generation.seal-proof.v4-completed-claims':'cygnus.generation.seal-proof.v3-vault-stop',p.authorityId,p.sourceRoot,p.controlId,p.targetNamespace,p.controlEpoch,p.generation,p.sealSequence,p.sealHead,p.vaultObjectId,p.vaultStopKeyId])));
 } catch{return false;}
}


/** A v5 proof is a retained historical observation, not a drain or activation grant. */
async function verifyDrainedGenerationSeal(p:DrainedGenerationSealProof,publicKey:string):Promise<boolean> {
 try {
  if(!p || Object.keys(p).sort().join(',')!=='activationAuthorized,authorityId,bridgeObjectId,bridgeReceiptKeyId,controlEpoch,controlId,drainHead,drainSequence,generation,quiescenceVerified,recordedClaimsCompleted,sealHead,sealSequence,signature,sourceRoot,stageKeyId,targetNamespace,vaultId,vaultObjectId,vaultStopKeyId,vaultStopSignature' || !id.test(p.authorityId) || !namespace.test(p.sourceRoot) || !id.test(p.controlId) || !namespace.test(p.targetNamespace) || !objectId.test(p.bridgeObjectId) || !objectId.test(p.vaultObjectId) || !/^[a-z0-9]{26}$/.test(p.vaultId) || !namespace.test(p.stageKeyId) || !namespace.test(p.bridgeReceiptKeyId) || !namespace.test(p.vaultStopKeyId) || !Number.isSafeInteger(p.generation) || p.generation<1 || !Number.isSafeInteger(p.controlEpoch) || p.controlEpoch<1 || !Number.isSafeInteger(p.drainSequence) || p.drainSequence<1 || !Number.isSafeInteger(p.sealSequence) || p.sealSequence<=p.drainSequence || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(p.drainHead) || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(p.sealHead) || p.drainHead===p.sealHead || !sig.test(p.vaultStopSignature) || p.recordedClaimsCompleted!==true || p.quiescenceVerified!==false || p.activationAuthorized!==false || !sig.test(p.signature))return false;
  const key=await crypto.subtle.importKey('spki',decode(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  const signature=Uint8Array.from(p.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
  return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,signature,stopEncoder.encode(JSON.stringify(drainedSealFields(p))));
 }catch{return false;}
}
function drainedSealFields(p:DrainedGenerationSealProof):unknown[] {return ['cygnus.generation.seal-proof.v5-drained-claims',p.authorityId,p.sourceRoot,p.generation,p.bridgeObjectId,p.vaultObjectId,p.vaultId,p.controlId,p.targetNamespace,p.controlEpoch,p.stageKeyId,p.bridgeReceiptKeyId,p.vaultStopKeyId,p.drainSequence,p.drainHead,p.sealSequence,p.sealHead,p.vaultStopSignature,p.recordedClaimsCompleted,p.quiescenceVerified,p.activationAuthorized];}

import type { AuthorityArchive, AuthorityStorage } from './v2-history-authority';
import type { SignedMigrationBundle } from '../ledger-v2/src/migration-signer';

const DOMAIN = 'cygnus.v2-operations.control-event.v2';
const INDEX_DOMAIN = 'cygnus.v2-operations.control-event.v3';
const APPLY_DOMAIN = 'cygnus.v2-operations.control-event.v4';
const COMPLETE_DOMAIN = 'cygnus.v2-operations.control-event.v5';
// Older binaries do not understand non-v2 IDs in legacy quarantine rows.
const RAW_QUARANTINE_DOMAIN = 'cygnus.v2-operations.control-event.v6-raw-quarantine';
const RETIRED_CHECKPOINT_DOMAIN = 'cygnus.v2-operations.control-event.v7-retired-checkpoint';
const QUARANTINE_SEED_DOMAIN = 'cygnus.v2-operations.control-event.v8-quarantine-seed';
const MULTI_SEED_DOMAIN = 'cygnus.v2-operations.control-event.v15-multi-source-quarantine';
const MULTI_CHECKPOINT_DOMAIN = 'cygnus.v2-operations.control-event.v18-multi-checkpoint';
const DRAINED_CLAIMS_SEAL_DOMAIN = 'cygnus.v2-operations.control-event.v19-drained-claims-seal';
const COMPLETED_CLAIMS_SEAL_DOMAIN = 'cygnus.v2-operations.control-event.v17-completed-claims-seal';
const TRIGGER_STOP_DOMAIN = 'cygnus.v2-operations.control-event.v16-scheduler-trigger-stop';
const GUARDED_SEAL_DOMAIN = 'cygnus.v2-operations.control-event.v14-guarded-seal';
const VAULT_RUNNING_DOMAIN = 'cygnus.v2-operations.control-event.v13-vault-running';
const VAULT_STOP_DOMAIN = 'cygnus.v2-operations.control-event.v12-vault-stop';
const GENERATION_SEAL_DOMAIN = 'cygnus.v2-operations.control-event.v11-generation-seal';
const LOCAL_STOP_DOMAIN = 'cygnus.v2-operations.control-event.v10-local-stop';
const RUNNING_FINISH_DOMAIN = 'cygnus.v2-operations.control-event.v9-running-finish';
const MAX_ADMISSION_ROWS = 4096, MAX_ADMISSION_BYTES = 1024 * 1024;
export type AdmissionRow = { id: string; epoch: number; kind: string; owner: string; verifier: string; completed: number };
const encoder = new TextEncoder();
const tag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const tagged=(value:unknown):value is string=>typeof value==='string' && tag.test(value);
export type SchedulerAdmission = { id: string; epoch: number; kind: string; capability: string };
type Lease = { id: string; epoch: number; revision: number; digest: string; anchorId: string; kind?: 'migration'; contextDigest?: string; migrationVerifier?: string; evidenceDigest?: string; indexClaim?:{id:string;guardTag:string;postDigest?:string;claimSeq?:number;claimHead?:string} };
type Action = { kind: 'initialize' | 'begin' | 'finish' | 'cancel' | 'pause' | 'restore' | 'migration' | 'migration-evidence' | 'legacy-import' | 'index-enable' | 'compact' | 'scheduler-index-claim' | 'scheduler-index-complete' | 'retired-prepare' | 'retired-complete' | 'scheduler-running-enable' | 'scheduler-stop-enable' | 'scheduler-trigger-enable' | 'generation-seal-enable' | 'vault-stop-enable' | 'vault-running-enable' | 'guarded-seal-enable' | 'completed-claims-seal-enable' | 'drained-claims-seal-enable'; id?: string; admissionKind?: string; owner?: string; admissionEpoch?: number; verifier?: string; restoreId?: string; restoreEpoch?: number; revision?: number; digest?: string; anchorId?: string; contextDigest?: string; evidenceDigest?: string; legacyRows?:AdmissionRow[]; compactRow?:AdmissionRow; indexRoot?:string; indexKeyId?:string; baseHead?:string; baseSeq?:number; baseRoot?:string|null; indexClaimId?:string; indexGuardTag?:string; indexPostDigest?:string; indexClaimSeq?:number; indexClaimHead?:string; priorIndexClaimId?:string; priorIndexPostDigest?:string; checkpointProof?:string; checkpointAdmissionSet?:string; running?:true; stopKey?:string; stopObject?:string; generationPin?:GenerationPin; sealSequence?:number; sealHead?:string; vaultStopPin?:VaultPin; vaultStopProof?:VaultStopProof; guardedSealProof?:GuardedGenerationSealProof; schedulerStopProof?:LocalStopProof; drainedClaimsPin?:DrainedClaimsPin; drainedSealProof?:DrainedGenerationSealProof };
export type SourceSeedIdentity={controlId:string;targetNamespace:string;objectId:string;pauseSequence:number;pauseHead:string;epoch:number;admissionSet:string;indexPresent:boolean;indexRoot:string|null;indexKeyId:string|null;count:number;rowsCommitment:string;candidateCommitment:string};
export type SeedIdentity={sourceNamespace:string;targetNamespace:string;retirementId:string;commitment:string;count:number;inventory:string;legacyRowsCommitment?:string;v2?:SourceSeedIdentity};
type SeedPin={kind:'quarantine-seed-v1'|'quarantine-seed-v2';digest:string;anchorId:string;identity:SeedIdentity};
type VaultPin={key:string;objectId:string};
type GenerationPin={authorityId:string;sourceRoot:string;generation:number;key:string};
type DrainedClaimsPin={bridgeObjectId:string;vaultObjectId:string;vaultId:string;stageKeyId:string;bridgeReceiptKeyId:string;vaultStopKeyId:string};
type State = { drainedClaimsProtocol?:DrainedClaimsPin; completedClaimsSealProtocol?:1; schedulerTriggerStopKey?:string; guardedSealProtocol?:1; vaultRunningFinishProtocol?:1; vaultStopProtocol?:VaultPin; generationSealProtocol?:GenerationPin; schedulerStopProtocol?:{key:string;objectId:string}; runningFinishProtocol?:1; quarantineSeed?:SeedPin; seq: number; epoch: number; maintenance: boolean; outstanding: number; totalAdmissions: number; admissionSet: string; indexRoot?:string|null; indexKeyId?:string; indexClaimProtocol?:1; indexCompletionProtocol?:1; rawQuarantineProtocol?:1; retiredCheckpoint?:{proof:string;phase:'prepared'|'completed';preparedSeq?:number;preparedHead?:string}; head: string; lastBody: string; pending: Action | null; lease: Lease | null };
type HistoryValue={revision:number;digest:string;anchorId:string;restoreAuthorized:false;seedKind?:'quarantine-v1'|'quarantine-v2';seedIdentity?:SeedIdentity;activationAuthorized?:false};
interface History {current():Promise<HistoryValue | {format:'cygnus.v2-control.quarantine-seed.v1'|'cygnus.v2-control.multi-quarantine-seed.v1';digest:string;anchorId:string;identity:SeedIdentity;activationAuthorized:false}>}
interface Config { drainedClaimsEnabled?:boolean; drainedBridgeObjectId?:string; drainedVaultId?:string; drainedStageKeyId?:string; drainedBridgeReceiptKeyId?:string; vaultStopPublicKey?:string; vaultStopObjectId?:string; generationSealPublicKey?:string; generationAuthorityId?:string; generationSourceRoot?:string; generation?:number; schedulerStopPublicKey?:string; schedulerStopTriggerPublicKey?:string; schedulerStopObjectId?:string; controlId: string; targetNamespace: string; historyKey: string; admissionKey: string; indexKey?: string; multiRowsKey?:string; quarantineSeed?:{sourceNamespace:string;retirementId:string;v2?:{controlId:string;targetNamespace:string;objectId:string;pauseSequence:number;pauseHead:string}} }
type LegacyBundle=SignedMigrationBundle;
type LegacyInput={lease:{id:string;epoch:number;capability:string};bundle:LegacyBundle;retirementId:string;offset:number};
export type QuarantineInput={lease:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string};retirementId:string;offset:number};
type QuarantineObservation={retained:true;provisional:true;sourceNamespace:string;retirementId:string;commitment:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false};
interface QuarantineProof {sourceNamespace:string;read(input:{retirementId:string}):Promise<QuarantineObservation>}
export type MultiQuarantineObservation={identity:SourceSeedIdentity;rows:AdmissionRow[];historical:true;currentSourceVerified:false;quiescenceVerified:false;activationAuthorized:false};
interface MultiQuarantineProof {readV2():Promise<MultiQuarantineObservation>}
interface LegacyProofs {assertRetiredBound(input:{lease:LegacyInput['lease'];bundle:LegacyBundle}):Promise<void>; observe(input:{retirementId:string;bundle:LegacyBundle}):Promise<{observed:true;unresolvedAdmissions:number;topologyVerified:false;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false}>}
export type RetiredExportStart={cursor:string;end:number;sourceNamespace:string;retirementId:string;bookmark:string;epoch:number;quarantineCommitment:string;manifestTag:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>;provisional:true;quiescenceVerified:false;currentSourceVerified:false;topologyVerified:false;archiveInventoryComplete:false;restoreAuthorized:false;activationAuthorized:false};
type RetiredSealObservation={proof:string;objectId:string;exportId:string;projection:string;importHead:string;preparedSeq:number;preparedHead:string;activationAuthorized:false;restoreAuthorized:false};
interface RetiredCheckpointSource {schedulerObjectId():string;readStart(input:{exportId:string}):Promise<RetiredExportStart>;publicKey?():string;observe?(input:{exportId:string}):Promise<RetiredSealObservation>;observeMulti?(input:{exportId:string}):Promise<RetiredSealObservation>}
export type RetiredCheckpointContext={controlId:string;targetNamespace:string;schedulerObjectId:string;leaseId:string;leaseEpoch:number;contextDigest:string;evidenceDigest:string;seq:number;head:string;admissionSet:string;totalAdmissions:number;sourceNamespace:string;retirementId:string;sourceBookmark:string;sourceEpoch:number;quarantineCommitment:string;manifestTag:string;exportId:string;exportEnd:number;quiescenceVerified:false;activationAuthorized:false};
export type RetiredMultiCheckpointContext=RetiredCheckpointContext&{multiSeedDigest:string;multiSeedIdentity:SeedIdentity;sourceCurrentVerified:false;indexEnforced:false;issuerInventoryVerified:false;restoreAuthorized:false};
function fail(message: string): never { throw new Error(`v2 operations control: ${message}`); }
function snapshot<T>(input:T):T { try { return structuredClone(input); } catch { return fail('invalid request'); } }
const ident = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
// Legacy v1 quarantine IDs are SQLite text, not v2 capabilities. Preserve
// their exact, round-trippable identity without extending the v2 ID grammar.
const quarantineId = (value:unknown):value is string => typeof value==='string' && value.length>0 && value.length<=256 && new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(encoder.encode(value))===value;
// Match SQLite's BINARY collation over UTF-8 rather than JavaScript UTF-16.
function binaryCompare(a:string,b:string):number {let i=0,j=0;while(i<a.length && j<b.length){const x=a.codePointAt(i)!,y=b.codePointAt(j)!;if(x!==y)return x-y;i+=x>0xffff?2:1;j+=y>0xffff?2:1;}return (a.length-i)-(b.length-j);}
const OWNER = 'scheduler-v2';
const ISSUER_OWNER = 'issuer-v2';
const VAULT_OWNER = 'vault-v2';
const IDENTITY_OWNER = 'identity-reset-v2';
const IDENTITY_KINDS = new Set(['identity-reset-login','identity-reset-lookup','identity-reset-revoke']);
const LEGACY_DONE = 'legacy-v1-completed', LEGACY_UNRESOLVED = 'legacy-v1-unresolved', LEGACY_QUARANTINE = 'legacy-v1-quarantine';
const SOURCE_V2_QUARANTINE = 'source-v2-quarantine';
function validSourceSeed(x:SourceSeedIdentity|undefined,pin:NonNullable<NonNullable<Config['quarantineSeed']>['v2']>|undefined):boolean {
 return !!x&&!!pin&&Object.keys(x).sort().join(',')==='admissionSet,candidateCommitment,controlId,count,epoch,indexKeyId,indexPresent,indexRoot,objectId,pauseHead,pauseSequence,rowsCommitment,targetNamespace'&&x.controlId===pin.controlId&&x.targetNamespace===pin.targetNamespace&&x.objectId===pin.objectId&&x.pauseSequence===pin.pauseSequence&&x.pauseHead===pin.pauseHead&&ident(x.controlId)&&namespace.test(x.targetNamespace)&&objectId.test(x.objectId)&&Number.isSafeInteger(x.pauseSequence)&&x.pauseSequence>0&&tagged(x.pauseHead)&&Number.isSafeInteger(x.epoch)&&x.epoch>1&&tagged(x.admissionSet)&&typeof x.indexPresent==='boolean'&&(x.indexPresent?(x.indexRoot===null||tagged(x.indexRoot))&&tagged(x.indexKeyId):x.indexRoot===null&&x.indexKeyId===null)&&Number.isSafeInteger(x.count)&&x.count>=0&&x.count<=256&&tagged(x.rowsCommitment)&&tagged(x.candidateCommitment);
}
function validSeed(pin:SeedPin|undefined,config:Config):boolean {
 if(!pin||!config.quarantineSeed||!tagged(pin.digest)||!ident(pin.anchorId)||!pin.identity)return false;
 const x=pin.identity,multi=pin.kind==='quarantine-seed-v2';
 if(!['quarantine-seed-v1','quarantine-seed-v2'].includes(pin.kind)||Object.keys(x).sort().join(',')!==(multi?'commitment,count,inventory,legacyRowsCommitment,retirementId,sourceNamespace,targetNamespace,v2':'commitment,count,inventory,retirementId,sourceNamespace,targetNamespace')||x.sourceNamespace!==config.quarantineSeed.sourceNamespace||x.targetNamespace!==config.targetNamespace||x.retirementId!==config.quarantineSeed.retirementId||!tagged(x.commitment)||!tagged(x.inventory)||!Number.isSafeInteger(x.count)||x.count<1||x.count>100)return false;
 return multi?tagged(x.legacyRowsCommitment)&&validSourceSeed(x.v2,config.quarantineSeed.v2):config.quarantineSeed.v2===undefined&&x.v2===undefined&&x.legacyRowsCommitment===undefined;
}
const VAULT_KIND = 'vault-v2-mutation';
const ISSUER_KIND = 'issuer-v2-dispatch';
const SCHEDULER_KINDS = new Set(['scheduler-configure', 'scheduler-activate', 'scheduler-acknowledge', 'scheduler-disable', 'scheduler-start', 'scheduler-quarantine',
  'scheduler-v2-read', 'scheduler-beginQuarantine', 'scheduler-enrollLegacy', 'scheduler-claimIssuer', 'scheduler-setState', 'scheduler-ackAudit', 'scheduler-ensureAuditDrain', 'scheduler-v2-history-drain', 'scheduler-v2-audit-drain']);
const ownerKindValid = (owner: string | undefined, kind: string | undefined): boolean =>
  (owner === OWNER && !!kind && SCHEDULER_KINDS.has(kind)) || (owner === ISSUER_OWNER && kind === ISSUER_KIND) || (owner === VAULT_OWNER && kind === VAULT_KIND) || (owner===IDENTITY_OWNER && !!kind && IDENTITY_KINDS.has(kind));
const capabilityPattern = /^cap:v1:[0-9a-f]{64}$/;

function decodeKey(secret: string): Uint8Array<ArrayBuffer> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) fail('invalid key');
  let raw: string;
  try { raw = atob(secret); } catch { return fail('invalid key'); }
  if (raw.length !== 32 || btoa(raw) !== secret) fail('invalid key');
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

async function hmac(secret: string, fields: unknown[]): Promise<string> {
  const key = await crypto.subtle.importKey('raw', decodeKey(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const bytes = await crypto.subtle.sign('HMAC', key, encoder.encode(JSON.stringify(fields)));
  return 'hmac-sha256:v2:' + Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
}

async function verifyHmac(secret:string,fields:unknown[],value:string):Promise<boolean> {
  if(!tagged(value)) return false;
  const key=await crypto.subtle.importKey('raw',decodeKey(secret),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  const bytes=Uint8Array.from(value.slice('hmac-sha256:v2:'.length).match(/../g)!,part=>parseInt(part,16));
  return crypto.subtle.verify('HMAC',key,bytes,encoder.encode(JSON.stringify(fields)));
}

/** A content-addressed Patricia trie. Root references are committed by the
 * independently retained Operations journal, never inferred from listing or
 * absence of an individual R2 object. All writes are exact and create-only. */
type ArchivedAdmission={id:string;epoch:number;kind:string;owner:string;verifier:string;completed:number};
type Leaf={kind:'leaf';key:string;row:ArchivedAdmission};
type Branch={kind:'branch';bit:number;left:string;right:string};
type Node=Leaf|Branch;
const indexTag=/^hmac-sha256:v2:[0-9a-f]{64}$/;
const indexIdPattern=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const indexEncoder=new TextEncoder();
function indexFail(message:string):never {throw new Error(`v2 admission index: ${message}`);}
function indexKeyBytes(value:string):Uint8Array<ArrayBuffer>{if(typeof value!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(value))indexFail('invalid key');let raw:string;try{raw=atob(value);}catch{return indexFail('invalid key');}if(raw.length!==32||btoa(raw)!==value)indexFail('invalid key');return Uint8Array.from(raw,c=>c.charCodeAt(0));}
function validIndexRow(r:ArchivedAdmission):boolean{return !!r&&Object.keys(r).sort().join(',')==='completed,epoch,id,kind,owner,verifier'&&indexIdPattern.test(r.id)&&Number.isSafeInteger(r.epoch)&&r.epoch>0&&ownerKindValid(r.owner,r.kind)&&indexTag.test(r.verifier)&&[1,2].includes(r.completed);}
const bitAt=(hex:string,bit:number)=>((parseInt(hex[bit>>2],16)>>(3-(bit&3)))&1);
function firstDifference(a:string,b:string):number{for(let i=0;i<256;i++)if(bitAt(a,i)!==bitAt(b,i))return i;return -1;}
class V2AdmissionIndex {
 constructor(private archive:AuthorityArchive,private controlId:string,private namespace:string,private secret:string){if(!indexIdPattern.test(controlId)||!/^sha256:[0-9a-f]{64}$/.test(namespace))indexFail('invalid configuration');indexKeyBytes(secret);}
 async #mac(fields:unknown[]):Promise<string>{const key=await crypto.subtle.importKey('raw',indexKeyBytes(this.secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);const bytes=await crypto.subtle.sign('HMAC',key,indexEncoder.encode(JSON.stringify(fields)));return 'hmac-sha256:v2:'+Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');}
 async #idKey(id:string):Promise<string>{if(!indexIdPattern.test(id))indexFail('invalid id');return (await this.#mac(['cygnus.v2-admission-index.key.v1',this.controlId,this.namespace,id])).slice('hmac-sha256:v2:'.length);}
 #path(digest:string):string{if(!indexTag.test(digest))indexFail('invalid reference');return `v2-admission-index/${this.controlId}/${digest.slice('hmac-sha256:v2:'.length)}.json`;}
 #fields(node:Node):unknown[]{return ['cygnus.v2-admission-index.node.v1',this.controlId,this.namespace,node];}
 async #load(digest:string):Promise<Node>{const item=await this.archive.get(this.#path(digest));if(!item||!Number.isSafeInteger(item.size)||item.size<1||item.size>4096)indexFail('node missing');const body=await item.text();if(indexEncoder.encode(body).length!==item.size)indexFail('node size differs');let fields:unknown;try{fields=JSON.parse(body);}catch{return indexFail('node invalid');}if(!Array.isArray(fields)||fields.length!==4||JSON.stringify(fields)!==body||fields[0]!=='cygnus.v2-admission-index.node.v1'||fields[1]!==this.controlId||fields[2]!==this.namespace||!fields[3]||typeof fields[3]!=='object'||Array.isArray(fields[3])||await this.#mac(fields)!==digest)indexFail('node authentication failed');const n=fields[3] as Node;if(n.kind==='leaf'){if(Object.keys(n).sort().join(',')!=='key,kind,row'||!/^\w{64}$/.test(n.key)||!/^[0-9a-f]{64}$/.test(n.key)||!validIndexRow(n.row)||await this.#idKey(n.row.id)!==n.key)indexFail('leaf invalid');}else if(n.kind==='branch'){if(Object.keys(n).sort().join(',')!=='bit,kind,left,right'||!Number.isSafeInteger(n.bit)||n.bit<0||n.bit>255||!indexTag.test(n.left)||!indexTag.test(n.right)||n.left===n.right)indexFail('branch invalid');}else indexFail('node invalid');return n;}
 async #put(n:Node):Promise<string>{const fields=this.#fields(n),body=JSON.stringify(fields),digest=await this.#mac(fields),path=this.#path(digest);if(indexEncoder.encode(body).length>4096)indexFail('node oversized');try{await this.archive.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* exact readback only */}const item=await this.archive.get(path);if(!item||item.size!==indexEncoder.encode(body).length||await item.text()!==body)indexFail('node unavailable or differs');return digest;}
 async assertRoot(root:string|null):Promise<void>{if(root!==null)await this.#load(root);}
 // A MAC authenticates nodes, not their placement. Validate the reached leaf's
 // branch choices before trusting absence or using it as an insertion neighbor.
 // This checks only the visited path, not the availability of other branches.
 async lookup(root:string|null,id:string):Promise<ArchivedAdmission|null>{const wanted=await this.#idKey(id);if(root===null)return null;const seen=new Set<string>(),path:number[]=[];let ref=root,prior=-1;for(let depth=0;depth<=256;depth++){if(seen.has(ref))indexFail('cycle');seen.add(ref);const node=await this.#load(ref);if(node.kind==='leaf'){if(path.some(bit=>bitAt(node.key,bit)!==bitAt(wanted,bit)))indexFail('branch path differs');if(node.key!==wanted)return null;if(node.row.id!==id)indexFail('key collision');return {...node.row};}if(node.bit<=prior)indexFail('branch order');prior=node.bit;path.push(node.bit);ref=bitAt(wanted,node.bit)?node.right:node.left;}return indexFail('depth exceeded');}
 async insert(root:string|null,row:ArchivedAdmission):Promise<string>{row=structuredClone(row);if(!validIndexRow(row))indexFail('row invalid');const wanted=await this.#idKey(row.id);if(root===null)return this.#put({kind:'leaf',key:wanted,row});let ref=root,prior=-1;const path:Array<{ref:string;node:Branch}>=[],seen=new Set<string>();let leaf:Leaf|undefined;for(let depth=0;depth<=256;depth++){if(seen.has(ref))indexFail('cycle');seen.add(ref);const node=await this.#load(ref);if(node.kind==='leaf'){leaf=node;break;}if(node.bit<=prior)indexFail('branch order');prior=node.bit;path.push({ref,node});ref=bitAt(wanted,node.bit)?node.right:node.left;}if(!leaf)indexFail('depth exceeded');if(path.some(entry=>bitAt(leaf!.key,entry.node.bit)!==bitAt(wanted,entry.node.bit)))indexFail('branch path differs');const diff=firstDifference(wanted,leaf.key);if(diff<0)indexFail('duplicate id');let at=path.findIndex(entry=>entry.node.bit>=diff);if(at<0)at=path.length;const oldRef=at<path.length?path[at].ref:ref,newRef=await this.#put({kind:'leaf',key:wanted,row});let current=await this.#put(bitAt(wanted,diff)?{kind:'branch',bit:diff,left:oldRef,right:newRef}:{kind:'branch',bit:diff,left:newRef,right:oldRef});for(let i=at-1;i>=0;i--){const branch=path[i].node;current=await this.#put(bitAt(wanted,branch.bit)?{...branch,right:current}:{...branch,left:current});}return current;}
}

/**
 * Independent v2 control journal. Every admission and restore fence is an
 * immutable event. No method releases a restore lease or activates this gate.
 * Its R2 bucket, binding and signing key must be protected independently.
 */
export class V2OperationsControl {
  constructor(private storage: AuthorityStorage, private archive: AuthorityArchive, private history: History, private config: Config, private legacy?:LegacyProofs, private quarantine?:QuarantineProof, private retiredCheckpoint?:RetiredCheckpointSource, private multi?:MultiQuarantineProof) {
    if (!ident(config.controlId) || typeof config.targetNamespace !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(config.targetNamespace)) fail('invalid configuration');
    const historyBytes = decodeKey(config.historyKey), admissionBytes = decodeKey(config.admissionKey);
    if (historyBytes.every((byte, index) => byte === admissionBytes[index])) fail('admission key must be distinct');
    if(config.quarantineSeed?.v2){const seed=decodeKey(config.multiRowsKey!);if(seed.every((v,i)=>v===historyBytes[i])||seed.every((v,i)=>v===admissionBytes[i])||(config.indexKey!==undefined&&seed.every((v,i)=>v===decodeKey(config.indexKey!)[i])))fail('multi-source key must be distinct');}
    const found = storage.sql.exec("SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('v2_control','v2_control_admissions') ORDER BY name").toArray() as Array<{ name: string }>;
    if (found.length === 0) {
      storage.transactionSync(() => {
        storage.sql.exec('CREATE TABLE v2_control (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)');
        storage.sql.exec('CREATE TABLE v2_control_admissions (id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL, owner TEXT NOT NULL, verifier TEXT NOT NULL, completed INTEGER NOT NULL DEFAULT 0)');
      });
    } else if (found.length !== 2 || found[0].name !== 'v2_control' || found[1].name !== 'v2_control_admissions') fail('partial schema');
  }
  private prefix(): string { return `v2-control/${this.config.controlId}/`; }
  private key(seq: number): string { return `${this.prefix()}${String(seq).padStart(16, '0')}.json`; }
  private read(): State | null {
    const row = this.storage.sql.exec('SELECT state FROM v2_control WHERE id=1').toArray()[0] as { state: string } | undefined;
    if (!row) return null;
    if (typeof row.state !== 'string' || row.state.length > 65536) fail('invalid state');
    let state: State;
    try { state = JSON.parse(row.state) as State; } catch { return fail('invalid state'); }
    if (!state || (state.drainedClaimsProtocol!==undefined && (!state.completedClaimsSealProtocol || state.quarantineSeed!==undefined || !state.vaultStopProtocol || Object.keys(state.drainedClaimsProtocol).sort().join(',')!=='bridgeObjectId,bridgeReceiptKeyId,stageKeyId,vaultId,vaultObjectId,vaultStopKeyId' || state.drainedClaimsProtocol.bridgeObjectId!==this.config.drainedBridgeObjectId || !objectId.test(state.drainedClaimsProtocol.bridgeObjectId) || state.drainedClaimsProtocol.vaultObjectId!==state.vaultStopProtocol.objectId || state.drainedClaimsProtocol.vaultId!==this.config.drainedVaultId || !/^[a-z0-9]{26}$/.test(state.drainedClaimsProtocol.vaultId) || state.drainedClaimsProtocol.stageKeyId!==this.config.drainedStageKeyId || state.drainedClaimsProtocol.bridgeReceiptKeyId!==this.config.drainedBridgeReceiptKeyId || !namespace.test(state.drainedClaimsProtocol.stageKeyId) || !namespace.test(state.drainedClaimsProtocol.bridgeReceiptKeyId) || !namespace.test(state.drainedClaimsProtocol.vaultStopKeyId))) || (state.completedClaimsSealProtocol!==undefined && (state.completedClaimsSealProtocol!==1 || state.guardedSealProtocol!==1 || !state.schedulerTriggerStopKey)) || (state.schedulerTriggerStopKey!==undefined && (state.guardedSealProtocol!==1 || !state.schedulerStopProtocol || state.schedulerTriggerStopKey!==this.config.schedulerStopTriggerPublicKey || !state.schedulerTriggerStopKey)) || (state.guardedSealProtocol!==undefined && (state.guardedSealProtocol!==1 || state.vaultRunningFinishProtocol!==1 || !state.vaultStopProtocol || !state.generationSealProtocol)) || (state.vaultRunningFinishProtocol!==undefined && (state.vaultRunningFinishProtocol!==1 || state.vaultStopProtocol===undefined)) || (state.vaultStopProtocol!==undefined && (!state.generationSealProtocol || state.vaultStopProtocol.key!==this.config.vaultStopPublicKey || state.vaultStopProtocol.objectId!==this.config.vaultStopObjectId || !/^[0-9a-f]{64}$/.test(state.vaultStopProtocol.objectId))) || (state.generationSealProtocol!==undefined && (!state.schedulerStopProtocol || state.generationSealProtocol.key!==this.config.generationSealPublicKey || state.generationSealProtocol.authorityId!==this.config.generationAuthorityId || state.generationSealProtocol.sourceRoot!==this.config.generationSourceRoot || state.generationSealProtocol.generation!==this.config.generation || !id.test(state.generationSealProtocol.authorityId) || !namespace.test(state.generationSealProtocol.sourceRoot) || !Number.isSafeInteger(state.generationSealProtocol.generation) || state.generationSealProtocol.generation<1)) || (state.schedulerStopProtocol!==undefined && (state.runningFinishProtocol!==1 || state.schedulerStopProtocol.key!==this.config.schedulerStopPublicKey || state.schedulerStopProtocol.objectId!==this.config.schedulerStopObjectId || !/^[0-9a-f]{64}$/.test(state.schedulerStopProtocol.objectId))) || (state.runningFinishProtocol!==undefined && (state.runningFinishProtocol!==1 || state.quarantineSeed!==undefined || state.retiredCheckpoint!==undefined || state.rawQuarantineProtocol!==undefined)) || (state.quarantineSeed!==undefined && (!validSeed(state.quarantineSeed,this.config) || !state.maintenance || state.outstanding!==0 || (state.lease!==null && state.lease.kind!=='migration'))) || !Number.isSafeInteger(state.seq) || state.seq < 0 || !Number.isSafeInteger(state.epoch) || state.epoch < 1 ||
        typeof state.maintenance !== 'boolean' || !Number.isSafeInteger(state.outstanding) || state.outstanding < 0 || !Number.isSafeInteger(state.totalAdmissions) || state.totalAdmissions < state.outstanding || !tagged(state.admissionSet) || (state.indexRoot!==undefined && state.indexRoot!==null && !tagged(state.indexRoot)) || (state.indexRoot===undefined ? state.indexKeyId!==undefined : !tagged(state.indexKeyId)) || (state.indexClaimProtocol!==undefined && state.indexClaimProtocol!==1) || (state.indexCompletionProtocol!==undefined && (state.indexCompletionProtocol!==1 || state.indexClaimProtocol!==1)) || (state.rawQuarantineProtocol!==undefined && state.rawQuarantineProtocol!==1) || !tagged(state.head) || typeof state.lastBody !== 'string' || state.lastBody.length > 32768 ||
        (state.retiredCheckpoint!==undefined && (!state.retiredCheckpoint || !['prepared','completed'].includes(state.retiredCheckpoint.phase) || typeof state.retiredCheckpoint.proof!=='string' || state.retiredCheckpoint.proof.length>8192 || (state.retiredCheckpoint.phase==='prepared' ? state.retiredCheckpoint.preparedSeq!==undefined||state.retiredCheckpoint.preparedHead!==undefined : !Number.isSafeInteger(state.retiredCheckpoint.preparedSeq)||!tagged(state.retiredCheckpoint.preparedHead)))) ||
        (state.pending !== null && (!state.pending || !['initialize', 'begin', 'finish', 'cancel', 'pause', 'restore', 'migration', 'migration-evidence', 'legacy-import', 'index-enable', 'compact', 'scheduler-index-claim', 'scheduler-index-complete','retired-prepare','retired-complete','scheduler-running-enable','scheduler-stop-enable','scheduler-trigger-enable','generation-seal-enable','vault-stop-enable','vault-running-enable','guarded-seal-enable','completed-claims-seal-enable','drained-claims-seal-enable'].includes(state.pending.kind))) ||
        (state.lease !== null && (!state.lease || !ident(state.lease.id) || !Number.isSafeInteger(state.lease.epoch) || state.lease.epoch !== state.epoch ||
          !Number.isSafeInteger(state.lease.revision) || state.lease.revision < 1 || !tagged(state.lease.digest) || !ident(state.lease.anchorId) || (state.lease.kind !== undefined && (state.lease.kind !== 'migration' || !tagged(state.lease.contextDigest ?? '') || !tagged(state.lease.migrationVerifier ?? '') || (state.lease.evidenceDigest !== undefined && !tagged(state.lease.evidenceDigest)) || (state.lease.indexClaim!==undefined && (!state.indexClaimProtocol || !ident(state.lease.indexClaim.id) || !tagged(state.lease.indexClaim.guardTag) || (state.lease.indexClaim.postDigest!==undefined && (!state.indexCompletionProtocol || !tagged(state.lease.indexClaim.postDigest) || !Number.isSafeInteger(state.lease.indexClaim.claimSeq) || state.lease.indexClaim.claimSeq!<1 || !tagged(state.lease.indexClaim.claimHead ?? ''))))))) || !state.maintenance || state.outstanding !== 0))) fail('invalid state');
    return state;
  }
  private async currentHistory():Promise<HistoryValue> {
    const raw=await this.history.current();let history:HistoryValue;
    if(raw && 'format' in raw){const multi=!!this.config.quarantineSeed?.v2;if(raw.format!==(multi?'cygnus.v2-control.multi-quarantine-seed.v1':'cygnus.v2-control.quarantine-seed.v1')||raw.activationAuthorized!==false||!this.config.quarantineSeed||Object.keys(raw).sort().join(',')!=='activationAuthorized,anchorId,digest,format,identity')fail('quarantine seed unavailable');history={revision:1,digest:raw.digest,anchorId:raw.anchorId,restoreAuthorized:false,seedKind:multi?'quarantine-v2':'quarantine-v1',seedIdentity:raw.identity,activationAuthorized:false};}
    else {if(!raw||Object.keys(raw).sort().join(',')!=='anchorId,digest,restoreAuthorized,revision'||this.config.quarantineSeed)fail('history unavailable');history=raw as HistoryValue;}
    const state=this.read(),pin=state?.quarantineSeed;
    if(pin && (!history || history.seedKind!==(pin.kind==='quarantine-seed-v2'?'quarantine-v2':'quarantine-v1') || history.activationAuthorized!==false || history.revision!==1 || history.digest!==pin.digest || history.anchorId!==pin.anchorId || JSON.stringify(history.seedIdentity)!==JSON.stringify(pin.identity)))fail('quarantine seed changed');
    return history;
  }
  private same(state: State): void { if (JSON.stringify(this.read()) !== JSON.stringify(state)) fail('state changed'); }
  private async readExact(key: string, expected: string): Promise<boolean> {
    const object = await this.archive.get(key);
    if (!object || !Number.isSafeInteger(object.size) || object.size < 1 || object.size > 32768) return false;
    const body = await object.text(); return encoder.encode(body).byteLength === object.size && body === expected;
  }
  private sameRows(state:State, rows:string):void { this.same(state); if (JSON.stringify(this.admissionRows()) !== rows) fail('admission set changed'); }
  private async verifyCurrent(state: State): Promise<string> {
    const admissions = this.admissionRows();
    if(state.indexRoot!==undefined && state.indexKeyId!==await this.indexKeyId())fail('admission index key changed');
    const expectedSet = await this.admissionCommitment(admissions);
    if (expectedSet !== state.admissionSet || JSON.stringify(this.admissionRows()) !== JSON.stringify(admissions)) fail('admission set differs');
    this.same(state);
    let fields: unknown;
    try { fields = JSON.parse(state.lastBody); } catch { return fail('invalid current event'); }
    if (!Array.isArray(fields) || fields.length !== 9 || JSON.stringify(fields) !== state.lastBody || fields[0] !== (state.drainedClaimsProtocol!==undefined?DRAINED_CLAIMS_SEAL_DOMAIN:state.completedClaimsSealProtocol===1?COMPLETED_CLAIMS_SEAL_DOMAIN:state.schedulerTriggerStopKey!==undefined?TRIGGER_STOP_DOMAIN:state.guardedSealProtocol===1?GUARDED_SEAL_DOMAIN:state.vaultRunningFinishProtocol===1?VAULT_RUNNING_DOMAIN:state.vaultStopProtocol!==undefined?VAULT_STOP_DOMAIN:state.generationSealProtocol!==undefined?GENERATION_SEAL_DOMAIN:state.schedulerStopProtocol!==undefined?LOCAL_STOP_DOMAIN:state.runningFinishProtocol===1?RUNNING_FINISH_DOMAIN:state.quarantineSeed!==undefined?(state.quarantineSeed.kind==='quarantine-seed-v2'?(state.retiredCheckpoint?MULTI_CHECKPOINT_DOMAIN:MULTI_SEED_DOMAIN):QUARANTINE_SEED_DOMAIN):state.retiredCheckpoint?RETIRED_CHECKPOINT_DOMAIN:state.rawQuarantineProtocol===1?RAW_QUARANTINE_DOMAIN:state.indexCompletionProtocol===1?COMPLETE_DOMAIN:state.indexClaimProtocol===1?APPLY_DOMAIN:state.indexRoot===undefined?DOMAIN:INDEX_DOMAIN) || fields[1] !== this.config.controlId ||
        fields[2] !== this.config.targetNamespace || fields[3] !== state.seq || JSON.stringify(fields[7]) !== JSON.stringify(this.summary(state)) ||
        fields[8] !== state.head || await hmac(this.config.historyKey, fields.slice(0, 8)) !== state.head || this.outstanding() !== state.outstanding || this.totalAdmissions() !== state.totalAdmissions) fail('current event differs');
    if (!await this.readExact(this.key(state.seq), state.lastBody)) fail('journal rollback or missing event');
    this.same(state);
    if (JSON.stringify(this.admissionRows()) !== JSON.stringify(admissions)) fail('admission set changed');
    return JSON.stringify(admissions);
  }
  private async stable(state: State): Promise<string> {
    if (state.pending !== null) fail('pending control event');
    const admissions = await this.verifyCurrent(state);
    if (await this.archive.head(this.key(state.seq + 1))) fail('journal rollback or missing event');
    this.sameRows(state, admissions);
    return admissions;
  }
  private outstanding(): number {
    if (this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE completed NOT IN (0,1,2) OR typeof(completed) != \'integer\' OR typeof(epoch) != \'integer\' OR epoch < 1 OR owner NOT IN (?, ?, ?, ?, ?, ?, ?, ?) OR typeof(verifier) != \'text\' LIMIT 1', OWNER, ISSUER_OWNER, VAULT_OWNER, IDENTITY_OWNER, LEGACY_DONE, LEGACY_UNRESOLVED, LEGACY_QUARANTINE, SOURCE_V2_QUARANTINE).toArray().length) fail('invalid admissions');
    const rows = this.storage.sql.exec('SELECT COUNT(*) AS n FROM v2_control_admissions WHERE completed=0').toArray() as Array<{ n: number }>;
    if (rows.length !== 1 || !Number.isSafeInteger(rows[0].n) || rows[0].n < 0) fail('invalid admissions');
    return rows[0].n;
  }
  private totalAdmissions(): number {
    const rows = this.storage.sql.exec('SELECT COUNT(*) AS n FROM v2_control_admissions').toArray() as Array<{ n: number }>;
    if (rows.length !== 1 || !Number.isSafeInteger(rows[0].n) || rows[0].n < 0) fail('invalid admissions');
    return rows[0].n;
  }
  private admissionRows(): AdmissionRow[] {
    const rows = this.storage.sql.exec(`SELECT id,epoch,kind,owner,verifier,completed FROM v2_control_admissions ORDER BY id COLLATE BINARY LIMIT ${MAX_ADMISSION_ROWS + 1}`).toArray() as AdmissionRow[];
    if (rows.length > MAX_ADMISSION_ROWS || rows.some(row => !(row.owner===LEGACY_QUARANTINE ? quarantineId(row.id) : ident(row.id)) || !Number.isSafeInteger(row.epoch) || row.epoch < 1 ||
      (!(row.owner===LEGACY_DONE || row.owner===LEGACY_UNRESOLVED || row.owner===LEGACY_QUARANTINE || row.owner===SOURCE_V2_QUARANTINE) ? !ownerKindValid(row.owner,row.kind) : (row.owner===LEGACY_QUARANTINE ? !quarantineId(row.kind) : row.owner===SOURCE_V2_QUARANTINE ? row.kind!=='source-v2-admission' : typeof row.kind!=='string' || !row.kind || row.kind.length>256) || row.completed!==2) || !tagged(row.verifier) || ![0,1,2].includes(row.completed))) fail('invalid or oversized admissions');
    if (encoder.encode(JSON.stringify(rows)).byteLength > MAX_ADMISSION_BYTES) fail('admission set exceeds bound');
    return rows;
  }
  private admitted(snapshot:string,id:string):AdmissionRow|undefined { return (JSON.parse(snapshot) as AdmissionRow[]).find(row=>row.id===id); }
  private async admissionCommitment(rows: AdmissionRow[]): Promise<string> {
    return hmac(this.config.historyKey, ['cygnus.v2-operations.admission-set.v1', this.config.controlId, this.config.targetNamespace, rows]);
  }
  private index():V2AdmissionIndex { const k=this.config.indexKey;if(typeof k!=='string')fail('admission index key unavailable');const keys=[decodeKey(k),decodeKey(this.config.historyKey),decodeKey(this.config.admissionKey)];if(keys[0].every((v,i)=>v===keys[1][i])||keys[0].every((v,i)=>v===keys[2][i]))fail('admission index key must be distinct');return new V2AdmissionIndex(this.archive,this.config.controlId,this.config.targetNamespace,k); }
  private async indexKeyId():Promise<string> {this.index();return hmac(this.config.indexKey!,['cygnus.v2-admission-index.key-id.v1',this.config.controlId,this.config.targetNamespace]);}
  private async indexed(state:State,id:string):Promise<AdmissionRow|null> {if(state.indexRoot===undefined)return null;return this.index().lookup(state.indexRoot,id);}
  /** These raw bounded views do not verify a closure or establish quiescence.
   * The separate private Worker entrypoints must verify the matching closure. */
  async historicalAdmissionInventory(input:{pauseSequence:number;pauseHead:string}) {return this.historicalInventory(input,false);}
  async historicalDrainedAdmissionInventory(input:{pauseSequence:number;pauseHead:string}) {return this.historicalInventory(input,true);}
  private async historicalInventory(input:{pauseSequence:number;pauseHead:string},drained:boolean) {
    input=snapshot(input);
    if(!input || Object.keys(input).sort().join(',')!=='pauseHead,pauseSequence' || !Number.isSafeInteger(input.pauseSequence) || input.pauseSequence<1 || !tagged(input.pauseHead))fail('historical admission inventory unavailable');
    const state=this.read();
    if(!state || (state.drainedClaimsProtocol!==undefined)!==drained || (drained&&this.config.drainedClaimsEnabled!==true) || state.guardedSealProtocol!==1 || !state.maintenance || state.pending!==null || state.lease!==null || state.seq!==input.pauseSequence || state.head!==input.pauseHead)fail('historical admission inventory unavailable');
    let event:unknown;try{event=JSON.parse(state.lastBody);}catch{return fail('historical admission inventory unavailable');}
    if(!Array.isArray(event) || event[0]!==(drained?DRAINED_CLAIMS_SEAL_DOMAIN:state.completedClaimsSealProtocol===1?COMPLETED_CLAIMS_SEAL_DOMAIN:state.schedulerTriggerStopKey!==undefined?TRIGGER_STOP_DOMAIN:GUARDED_SEAL_DOMAIN) || event[5]!=='pause' || !event[6] || typeof event[6]!=='object' || Array.isArray(event[6]) || event[6].kind!=='pause')fail('historical admission inventory unavailable');
    if(state.schedulerTriggerStopKey!==undefined){
      const stop=event[6].schedulerStopProof as LocalStopProof|undefined;
      if(!stop || Object.keys(stop).sort().join(',')!=='controlId,epoch,schedulerObjectId,signature,targetNamespace' || !state.schedulerStopProtocol || stop.controlId!==this.config.controlId || stop.targetNamespace!==this.config.targetNamespace || stop.schedulerObjectId!==state.schedulerStopProtocol.objectId || stop.epoch!==state.epoch-1 || !await verifyLocalStop(stop,state.schedulerTriggerStopKey,triggerStopDomain))fail('historical Scheduler stop proof unavailable');
    }
    if(drained){
      const action=event[6],vault=action.vaultStopProof as VaultStopProof|undefined,seal=action.drainedSealProof as DrainedGenerationSealProof|undefined,pin=state.generationSealProtocol,vpin=state.vaultStopProtocol,d=state.drainedClaimsProtocol;
      if(Object.keys(action).sort().join(',')!=='admissionEpoch,drainedSealProof,kind,running,schedulerStopProof,sealHead,sealSequence,vaultStopProof'||action.running!==true||action.admissionEpoch!==state.epoch-1||!pin||!vpin||!d||!vault||vault.controlId!==this.config.controlId||vault.targetNamespace!==this.config.targetNamespace||vault.vaultObjectId!==vpin.objectId||vault.epoch!==state.epoch-1||!await verifyVaultStop(vault,vpin.key)||!seal||seal.authorityId!==pin.authorityId||seal.sourceRoot!==pin.sourceRoot||seal.controlId!==this.config.controlId||seal.targetNamespace!==this.config.targetNamespace||seal.controlEpoch!==state.epoch-1||seal.generation!==pin.generation||seal.bridgeObjectId!==d.bridgeObjectId||seal.vaultObjectId!==d.vaultObjectId||seal.vaultId!==d.vaultId||seal.stageKeyId!==d.stageKeyId||seal.bridgeReceiptKeyId!==d.bridgeReceiptKeyId||seal.vaultStopKeyId!==d.vaultStopKeyId||seal.vaultStopKeyId!==await canonicalPublicKeyId(vpin.key)||seal.vaultStopSignature!==vault.signature||seal.sealSequence!==action.sealSequence||seal.sealHead!==action.sealHead||!await verifyDrainedGenerationSeal(seal,pin.key))fail('historical drained-claims seal unavailable');
    }else if(state.completedClaimsSealProtocol===1){
      const action=event[6],vault=action.vaultStopProof as VaultStopProof|undefined,seal=action.guardedSealProof as GuardedGenerationSealProof|undefined,pin=state.generationSealProtocol,vpin=state.vaultStopProtocol;
      if(Object.keys(action).sort().join(',')!=='admissionEpoch,guardedSealProof,kind,running,schedulerStopProof,sealHead,sealSequence,vaultStopProof'||action.running!==true||action.admissionEpoch!==state.epoch-1||!pin||!vpin||!vault||vault.controlId!==this.config.controlId||vault.targetNamespace!==this.config.targetNamespace||vault.vaultObjectId!==vpin.objectId||vault.epoch!==state.epoch-1||!await verifyVaultStop(vault,vpin.key)||!seal||seal.authorityId!==pin.authorityId||seal.sourceRoot!==pin.sourceRoot||seal.controlId!==this.config.controlId||seal.targetNamespace!==this.config.targetNamespace||seal.controlEpoch!==state.epoch-1||seal.generation!==pin.generation||seal.vaultObjectId!==vpin.objectId||seal.sealSequence!==action.sealSequence||seal.sealHead!==action.sealHead||!await verifyGuardedGenerationSeal(seal,pin.key,true)||seal.vaultStopKeyId!==await canonicalPublicKeyId(vpin.key))fail('historical completed-claims seal unavailable');
    }
    const serialized=await this.verifyCurrent(state),rows=JSON.parse(serialized) as AdmissionRow[];
    if(rows.length>256 || encoder.encode(serialized).byteLength>262144)fail('historical admission inventory exceeds bound');
    if(state.indexRoot!==undefined)await this.index().assertRoot(state.indexRoot);
    await this.verifyCurrent(state);this.sameRows(state,serialized);
    const result={controlId:this.config.controlId,targetNamespace:this.config.targetNamespace,pauseSequence:state.seq,pauseHead:state.head,epoch:state.epoch,admissionSet:state.admissionSet,rows,indexPresent:state.indexRoot!==undefined,indexRoot:state.indexRoot??null,indexKeyId:state.indexKeyId??null,historical:true as const,currentSourceVerified:false as const,quiescenceVerified:false as const,activationAuthorized:false as const};
    if(encoder.encode(JSON.stringify(result)).length>261888)fail('historical admission inventory exceeds bound');return result;
  }
  private projectAdmissions(rows: AdmissionRow[], action: Action): AdmissionRow[] {
    const next = rows.map(row => ({...row}));
    if (action.kind === 'begin' || action.kind === 'cancel') next.push({id:action.id!,epoch:action.admissionEpoch!,kind:action.admissionKind!,owner:action.owner!,verifier:action.verifier!,completed:action.kind === 'begin' ? 0 : 2});
    else if (action.kind==='legacy-import') next.push(...action.legacyRows!.map(row=>({...row})));
    else if (action.kind==='compact') {const pos=next.findIndex(row=>row.id===action.compactRow?.id);if(pos<0 || JSON.stringify(next[pos])!==JSON.stringify(action.compactRow))fail('compact row differs');next.splice(pos,1);}
    else if (action.kind === 'finish') {const row=next.find(item => item.id===action.id);if(!row || row.completed!==0) fail('admission unavailable');row.completed=1;}
    next.sort((a,b)=>binaryCompare(a.id,b.id));
    if(next.length>MAX_ADMISSION_ROWS || encoder.encode(JSON.stringify(next)).byteLength>MAX_ADMISSION_BYTES) fail('admission set exceeds bound');
    return next;
  }
  private summary(state: State): unknown[] { return [state.epoch, state.maintenance, state.outstanding, state.totalAdmissions, state.lease, state.admissionSet,...(state.indexRoot===undefined?[]:[state.indexRoot,state.indexKeyId]),...(state.indexClaimProtocol===1?[1]:[]),...(state.indexCompletionProtocol===1?[1]:[]),...(state.rawQuarantineProtocol===1?[1]:[]),...(state.retiredCheckpoint?[state.retiredCheckpoint]:[]),...(state.quarantineSeed!==undefined?[state.quarantineSeed]:[]),...(state.runningFinishProtocol===1?[1]:[]),...(state.schedulerStopProtocol!==undefined?[state.schedulerStopProtocol]:[]),...(state.generationSealProtocol!==undefined?[state.generationSealProtocol]:[]),...(state.vaultStopProtocol!==undefined?[state.vaultStopProtocol]:[]),...(state.vaultRunningFinishProtocol===1?[1]:[]),...(state.guardedSealProtocol===1?[1]:[]),...(state.schedulerTriggerStopKey!==undefined?[state.schedulerTriggerStopKey]:[]),...(state.completedClaimsSealProtocol===1?[1]:[]),...(state.drainedClaimsProtocol!==undefined?[state.drainedClaimsProtocol]:[])]; }
  private async verifier(owner: string, input: SchedulerAdmission): Promise<string> {
    return hmac(this.config.admissionKey, ['cygnus.v2-operations.admission-verifier.v1', this.config.controlId, owner, input.kind, input.id, input.epoch, input.capability]);
  }
  private async validCapability(owner: string, input: SchedulerAdmission, expected: string): Promise<boolean> {
    if (!tagged(expected)) return false;
    const key = await crypto.subtle.importKey('raw', decodeKey(this.config.admissionKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const signature = Uint8Array.from(expected.slice('hmac-sha256:v2:'.length).match(/../g)!, part => parseInt(part, 16));
    return crypto.subtle.verify('HMAC', key, signature, encoder.encode(JSON.stringify(['cygnus.v2-operations.admission-verifier.v1', this.config.controlId, owner, input.kind, input.id, input.epoch, input.capability])));
  }
  private validInput(owner: string, input: SchedulerAdmission): boolean {
    return !!input && ident(input.id) && ownerKindValid(owner, input.kind) && Number.isSafeInteger(input.epoch) && input.epoch > 0 && typeof input.capability === 'string' && capabilityPattern.test(input.capability);
  }
  private project(state: State, action: Action): State {
    const next = { ...state, lease: state.lease && { ...state.lease } };
    if (action.kind === 'begin') { next.outstanding++; next.totalAdmissions++; }
    else if (action.kind === 'finish') next.outstanding--;
    else if (action.kind === 'cancel') next.totalAdmissions++;
    else if (action.kind === 'scheduler-running-enable') next.runningFinishProtocol=1;
    else if (action.kind === 'scheduler-stop-enable') next.schedulerStopProtocol={key:action.stopKey!,objectId:action.stopObject!};
    else if (action.kind === 'scheduler-trigger-enable') next.schedulerTriggerStopKey=action.stopKey!;
    else if (action.kind === 'generation-seal-enable') next.generationSealProtocol=action.generationPin!;
    else if (action.kind === 'vault-stop-enable') next.vaultStopProtocol=action.vaultStopPin!;
    else if (action.kind === 'vault-running-enable') next.vaultRunningFinishProtocol=1;
    else if (action.kind === 'guarded-seal-enable') next.guardedSealProtocol=1;
    else if (action.kind === 'completed-claims-seal-enable') next.completedClaimsSealProtocol=1;
    else if (action.kind === 'drained-claims-seal-enable') next.drainedClaimsProtocol=action.drainedClaimsPin!;
    else if (action.kind === 'legacy-import') {next.totalAdmissions+=action.legacyRows!.length;if(action.legacyRows!.some(row=>row.owner===LEGACY_QUARANTINE && !ident(row.id)))next.rawQuarantineProtocol=1;}
    else if (action.kind === 'index-enable') {next.indexRoot=null;next.indexKeyId=action.indexKeyId!;}
    else if (action.kind === 'compact') {next.totalAdmissions--;next.indexRoot=action.indexRoot!;}
    else if (action.kind === 'pause') { next.maintenance = true; next.epoch++; }
    else if (action.kind === 'restore') next.lease = { id: action.id!, epoch: state.epoch, revision: action.revision!, digest: action.digest!, anchorId: action.anchorId! };
    else if (action.kind === 'migration') next.lease = { id:action.id!, epoch:state.epoch, revision:action.revision!, digest:action.digest!, anchorId:action.anchorId!, kind:'migration', contextDigest:action.contextDigest!, migrationVerifier:action.verifier! };
    else if (action.kind === 'migration-evidence') next.lease = { ...next.lease!, evidenceDigest:action.evidenceDigest! };
    else if(action.kind==='scheduler-index-claim'){next.indexClaimProtocol=1;next.lease={...next.lease!,indexClaim:{id:action.indexClaimId!,guardTag:action.indexGuardTag!}};}
    else if(action.kind==='scheduler-index-complete'){next.indexCompletionProtocol=1;next.lease={...next.lease!,indexClaim:{...next.lease!.indexClaim!,postDigest:action.indexPostDigest!,claimSeq:action.indexClaimSeq!,claimHead:action.indexClaimHead!}};}
    else if(action.kind==='retired-prepare')next.retiredCheckpoint={proof:action.checkpointProof!,phase:'prepared'};
    else if(action.kind==='retired-complete')next.retiredCheckpoint={proof:action.checkpointProof!,phase:'completed',preparedSeq:action.baseSeq!,preparedHead:action.baseHead!};
    return next;
  }
  private async createExact(key: string, body: string): Promise<void> {
    try { await this.archive.put(key, body, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* reconcile by exact read */ }
    if (!await this.readExact(key, body)) fail('journal write unavailable or differs');
  }
  /** Creates a permanently paused genesis using the independently observed history cursor. */
  async bootstrap(): Promise<void> {
    let state = this.read();
    const history = await this.currentHistory();
    if (!history || history.restoreAuthorized !== false || !Number.isSafeInteger(history.revision) || history.revision < 1 || !tagged(history.digest) || !ident(history.anchorId)) fail('history unavailable');
    const seeded=history.seedKind!==undefined,multi=history.seedKind==='quarantine-v2';
    if(seeded){const pin=this.config.quarantineSeed,id=history.seedIdentity,seed:SeedPin={kind:multi?'quarantine-seed-v2':'quarantine-seed-v1',digest:history.digest,anchorId:history.anchorId,identity:id!};if(!pin||!this.quarantine||(multi&&!this.multi)||history.revision!==1||history.activationAuthorized!==false||!validSeed(seed,this.config)||id!.sourceNamespace!==this.quarantine.sourceNamespace)fail('quarantine seed differs');const q=await this.quarantine.read({retirementId:id!.retirementId});if(!q||q.retained!==true||q.provisional!==true||q.sourceNamespace!==id!.sourceNamespace||q.retirementId!==id!.retirementId||q.commitment!==id!.commitment||!Array.isArray(q.unresolvedAdmissions)||q.unresolvedAdmissions.length!==id!.count||q.quiescenceVerified!==false||q.externalWriterFenceVerified!==false||q.credentialFenceVerified!==false||q.currentSourceVerified!==false||q.restoreAuthorized!==false||q.importAuthorized!==false||q.activationAuthorized!==false)fail('quarantine seed differs');}else if(history.seedKind!==undefined||history.seedIdentity!==undefined||history.activationAuthorized!==undefined)fail('history unavailable');
    if(state && (state.quarantineSeed!==undefined)!==seeded)fail('bootstrap mode differs');if(!seeded && this.config.quarantineSeed)fail('quarantine seed required');
    if (state && state.pending === null) { await this.stable(state); return; }
    if (state && (state.pending?.kind !== 'initialize' || state.seq !== 0 || !state.maintenance)) fail('control pending');
    if (state) {
      if (state.admissionSet !== await this.admissionCommitment([])) fail('genesis admission set differs');
      let saved: unknown;
      try { saved = JSON.parse(state.lastBody); } catch { return fail('invalid genesis'); }
      if (!Array.isArray(saved) || saved.length !== 9 || JSON.stringify(saved) !== state.lastBody || saved[0] !== (seeded?(multi?MULTI_SEED_DOMAIN:QUARANTINE_SEED_DOMAIN):DOMAIN) || saved[1] !== this.config.controlId ||
          saved[2] !== this.config.targetNamespace || saved[3] !== 0 || saved[4] !== null || saved[5] !== 'initialize' || JSON.stringify(saved[6]) !== JSON.stringify(history) ||
          JSON.stringify(saved[7]) !== JSON.stringify(this.summary(state)) || saved[8] !== state.head || await hmac(this.config.historyKey, saved.slice(0, 8)) !== state.head || this.outstanding() !== 0 || this.totalAdmissions() !== 0) fail('genesis differs');
      if (await this.archive.head(this.key(1))) fail('control journal rollback');
      this.same(state); await this.createExact(this.key(0), state.lastBody);
      if (JSON.stringify(await this.currentHistory()) !== JSON.stringify(history) || await this.archive.head(this.key(1))) fail('control bootstrap changed');
      this.storage.transactionSync(() => { this.same(state!); this.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', JSON.stringify({ ...state!, pending: null })); });
      return;
    }
    const listed = await this.archive.list({ prefix: this.prefix(), limit: 1 });
    if (!listed || !Array.isArray(listed.objects) || listed.objects.length !== 0 || listed.truncated !== false) fail('control journal already exists');
    const admissionSet = await this.admissionCommitment([]);
    const seedPin:SeedPin|undefined=seeded?{kind:multi?'quarantine-seed-v2':'quarantine-seed-v1',digest:history.digest,anchorId:history.anchorId,identity:history.seedIdentity!}:undefined;
    const fields = [seeded?(multi?MULTI_SEED_DOMAIN:QUARANTINE_SEED_DOMAIN):DOMAIN, this.config.controlId, this.config.targetNamespace, 0, null, 'initialize', history, [1, true, 0, 0, null, admissionSet,...(seedPin?[seedPin]:[])]];
    const digest = await hmac(this.config.historyKey, fields), body = JSON.stringify([...fields, digest]);
    const initial: State = { ...(seedPin?{quarantineSeed:seedPin}:{}), seq: 0, epoch: 1, maintenance: true, outstanding: 0, totalAdmissions: 0, admissionSet, head: digest, lastBody: body, pending: { kind: 'initialize' }, lease: null };
    this.storage.transactionSync(() => {
      if (this.read() || this.storage.sql.exec('SELECT id FROM v2_control_admissions LIMIT 1').toArray().length) fail('control already initialized');
      this.storage.sql.exec('INSERT INTO v2_control VALUES (1, ?)', JSON.stringify(initial));
    });
    state = initial;
    if (JSON.stringify(await this.currentHistory()) !== JSON.stringify(history) || await this.archive.head(this.key(1))) fail('control bootstrap changed');
    await this.createExact(this.key(0), body);
    if (await this.archive.head(this.key(1))) fail('control journal rollback');
    this.storage.transactionSync(() => { this.same(state!); this.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', JSON.stringify({ ...state!, pending: null })); });
  }
  private validateAction(state: State, action: Action): void {
    if(state.quarantineSeed!==undefined && (!['migration','migration-evidence','legacy-import','retired-prepare','retired-complete'].includes(action.kind) || (action.kind==='legacy-import' && (!Array.isArray(action.legacyRows)||action.legacyRows.some(row=>row.owner!==LEGACY_QUARANTINE && !(state.quarantineSeed!.kind==='quarantine-seed-v2' && row.owner===SOURCE_V2_QUARANTINE)))))) fail('maintenance-only seed action denied');
    if(state.retiredCheckpoint && action.kind!=='retired-complete')fail('retired checkpoint fenced');
    if(state.runningFinishProtocol===1 && ['restore','migration','migration-evidence','legacy-import','retired-prepare','retired-complete'].includes(action.kind)) fail('running finish legacy transition unavailable');
    if(action.kind==='drained-claims-seal-enable') {
      const pin=action.drainedClaimsPin;if(state.drainedClaimsProtocol!==undefined || state.completedClaimsSealProtocol!==1 || !state.schedulerTriggerStopKey || !state.vaultStopProtocol || !state.generationSealProtocol || !state.maintenance || state.outstanding!==0 || state.lease!==null || state.quarantineSeed!==undefined || !pin || pin.bridgeObjectId!==this.config.drainedBridgeObjectId || pin.vaultObjectId!==state.vaultStopProtocol.objectId || pin.vaultId!==this.config.drainedVaultId || pin.stageKeyId!==this.config.drainedStageKeyId || pin.bridgeReceiptKeyId!==this.config.drainedBridgeReceiptKeyId || !objectId.test(pin.bridgeObjectId) || !/^[a-z0-9]{26}$/.test(pin.vaultId) || !namespace.test(pin.stageKeyId) || !namespace.test(pin.bridgeReceiptKeyId) || !namespace.test(pin.vaultStopKeyId) || Object.keys(pin).sort().join(',')!=='bridgeObjectId,bridgeReceiptKeyId,stageKeyId,vaultId,vaultObjectId,vaultStopKeyId')fail('drained claims seal upgrade unavailable');
    } else if(action.kind==='completed-claims-seal-enable') {
      if(state.completedClaimsSealProtocol!==undefined || state.guardedSealProtocol!==1 || !state.schedulerTriggerStopKey || !state.maintenance || state.outstanding!==0 || state.lease!==null || state.quarantineSeed!==undefined)fail('completed claims seal upgrade unavailable');
    } else if(action.kind==='scheduler-trigger-enable') {
      if(state.schedulerTriggerStopKey!==undefined || state.guardedSealProtocol!==1 || !state.schedulerStopProtocol || !state.maintenance || state.outstanding!==0 || state.lease!==null || state.quarantineSeed!==undefined || action.stopKey!==this.config.schedulerStopTriggerPublicKey || !action.stopKey)fail('Scheduler trigger-stop upgrade unavailable');
    } else if(action.kind==='guarded-seal-enable') {
      if(state.guardedSealProtocol!==undefined || state.vaultRunningFinishProtocol!==1 || !state.vaultStopProtocol || !state.generationSealProtocol || !state.maintenance || state.outstanding!==0 || state.lease!==null)fail('guarded seal upgrade unavailable');
    } else if(action.kind==='vault-running-enable') {
      if(state.vaultRunningFinishProtocol!==undefined || state.vaultStopProtocol===undefined || !state.maintenance || state.outstanding!==0 || state.lease!==null)fail('vault running upgrade unavailable');
    } else if(action.kind==='vault-stop-enable') {
      const pin=action.vaultStopPin;if(state.vaultStopProtocol!==undefined||!state.generationSealProtocol||!state.maintenance||state.outstanding!==0||state.lease!==null||!pin||pin.key!==this.config.vaultStopPublicKey||pin.objectId!==this.config.vaultStopObjectId||!objectId.test(pin.objectId)||!pin.key)fail('vault stop upgrade unavailable');
    } else if(action.kind==='generation-seal-enable') {
      const pin=action.generationPin;if(state.generationSealProtocol!==undefined || !state.schedulerStopProtocol || !state.maintenance || state.outstanding!==0 || state.lease!==null || !pin || pin.authorityId!==this.config.generationAuthorityId || pin.sourceRoot!==this.config.generationSourceRoot || pin.generation!==this.config.generation || pin.key!==this.config.generationSealPublicKey || !id.test(pin.authorityId) || !namespace.test(pin.sourceRoot) || !Number.isSafeInteger(pin.generation) || pin.generation<1 || !pin.key)fail('generation seal upgrade unavailable');
    } else if(action.kind==='scheduler-stop-enable') {
      if(state.schedulerStopProtocol!==undefined || state.runningFinishProtocol!==1 || !state.maintenance || state.outstanding!==0 || state.lease!==null || state.quarantineSeed!==undefined || state.retiredCheckpoint!==undefined || action.stopKey!==this.config.schedulerStopPublicKey || action.stopObject!==this.config.schedulerStopObjectId || typeof action.stopKey!=='string' || action.stopKey.length>2048 || !action.stopKey || !/^[0-9a-f]{64}$/.test(action.stopObject??'')) fail('Scheduler stop upgrade unavailable');
    } else if(action.kind==='scheduler-running-enable') {
      if(state.runningFinishProtocol!==undefined || state.quarantineSeed!==undefined || state.retiredCheckpoint!==undefined || state.rawQuarantineProtocol!==undefined || !state.maintenance || state.outstanding!==0 || state.lease!==null || this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE owner IN (?,?,?) LIMIT 1',LEGACY_DONE,LEGACY_UNRESOLVED,LEGACY_QUARANTINE).toArray().length)fail('running finish upgrade unavailable');
    } else if(action.kind==='retired-prepare') {
      if(state.retiredCheckpoint || !state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || state.lease.indexClaim!==undefined || state.lease.id!==action.id || state.lease.epoch!==action.admissionEpoch || state.lease.contextDigest!==action.contextDigest || state.lease.evidenceDigest!==action.evidenceDigest || state.seq!==action.baseSeq || state.head!==action.baseHead || state.admissionSet!==action.checkpointAdmissionSet || typeof action.checkpointProof!=='string' || action.checkpointProof.length>8192)fail('retired prepare unavailable');
    } else if(action.kind==='retired-complete') {
      if(state.retiredCheckpoint?.phase!=='prepared' || state.retiredCheckpoint.proof!==action.checkpointProof || !state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || state.lease.id!==action.id || state.lease.epoch!==action.admissionEpoch || state.lease.contextDigest!==action.contextDigest || state.lease.evidenceDigest!==action.evidenceDigest || state.seq!==action.baseSeq || state.head!==action.baseHead || state.admissionSet!==action.checkpointAdmissionSet)fail('retired completion unavailable');
    } else if (action.kind === 'begin') {
      if(action.running!==undefined && (action.running!==true || !((action.owner===OWNER && state.runningFinishProtocol===1)||(action.owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)))) fail('running admission unavailable');
      if(state.runningFinishProtocol===1 && action.owner===OWNER && action.running!==true) fail('legacy scheduler admission unavailable');
      if(state.vaultRunningFinishProtocol===1 && action.owner===VAULT_OWNER && action.running!==true) fail('legacy vault admission unavailable');
      if (state.maintenance || state.lease || state.outstanding !== 0 || this.outstanding() !== 0 || !Number.isSafeInteger(state.outstanding + 1) || !Number.isSafeInteger(state.totalAdmissions + 1) ||
          !ident(action.id) || !ownerKindValid(action.owner, action.admissionKind) || action.admissionEpoch !== state.epoch || !tagged(action.verifier ?? '') ||
          this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE id=?', action.id).toArray().length) fail('admission unavailable');
    } else if (action.kind === 'finish') {
      if (action.running!==undefined && (action.running!==true || !((action.owner===OWNER && state.runningFinishProtocol===1)||(action.owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)) || state.maintenance || state.lease!==null || state.epoch!==action.admissionEpoch)) fail('running admission fenced');
      if(state.vaultRunningFinishProtocol===1 && action.owner===VAULT_OWNER && action.running!==true)fail('legacy vault finish unavailable');
      if (!ident(action.id) || !ownerKindValid(action.owner, action.admissionKind) || !Number.isSafeInteger(action.admissionEpoch) || !tagged(action.verifier ?? '') || state.outstanding < 1 ||
          !this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE id=? AND epoch=? AND kind=? AND owner=? AND verifier=? AND completed=0', action.id, action.admissionEpoch!, action.admissionKind!, action.owner!, action.verifier!).toArray().length) fail('admission unavailable');
    } else if (action.kind === 'cancel') {
      if(state.vaultRunningFinishProtocol===1 && action.owner===VAULT_OWNER)fail('vault cancellation unavailable');
      const leaseMatches = state.lease
        ? state.lease.kind === undefined && action.restoreId === state.lease.id && action.restoreEpoch === state.lease.epoch
        : action.restoreId === undefined && action.restoreEpoch === undefined;
      const runningTombstone = !state.maintenance && !state.lease && (action.owner === VAULT_OWNER || action.owner === OWNER);
      if ((!state.maintenance && !runningTombstone) || !leaseMatches || !ident(action.id) || !ownerKindValid(action.owner, action.admissionKind) || action.admissionEpoch !== state.epoch ||
          !tagged(action.verifier ?? '') || !Number.isSafeInteger(state.totalAdmissions + 1) ||
          this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE id=?', action.id).toArray().length) fail('cancellation unavailable');
    } else if (action.kind === 'pause') {
      const stop=action.schedulerStopProof;
      if(state.schedulerTriggerStopKey!==undefined ? (!stop || stop.controlId!==this.config.controlId || stop.targetNamespace!==this.config.targetNamespace || stop.schedulerObjectId!==state.schedulerStopProtocol?.objectId || stop.epoch!==state.epoch || !sig.test(stop.signature)) : stop!==undefined)fail('Scheduler stop proof unavailable');
      if ((state.drainedClaimsProtocol!==undefined ? (!action.drainedSealProof || action.guardedSealProof!==undefined || action.drainedSealProof.controlEpoch!==state.epoch || action.drainedSealProof.vaultObjectId!==state.vaultStopProtocol?.objectId || action.drainedSealProof.sealSequence!==action.sealSequence || action.drainedSealProof.sealHead!==action.sealHead || action.drainedSealProof.vaultStopSignature!==action.vaultStopProof?.signature || !sig.test(action.drainedSealProof.signature)) : (action.drainedSealProof!==undefined || (state.guardedSealProtocol===1 && (!action.guardedSealProof || action.guardedSealProof.controlEpoch!==state.epoch || action.guardedSealProof.vaultObjectId!==state.vaultStopProtocol?.objectId || action.guardedSealProof.sealSequence!==action.sealSequence || action.guardedSealProof.sealHead!==action.sealHead || !namespace.test(action.guardedSealProof.vaultStopKeyId) || !sig.test(action.guardedSealProof.signature))) || (state.guardedSealProtocol!==1 && action.guardedSealProof!==undefined))) || state.maintenance || !Number.isSafeInteger(state.epoch + 1) || (state.schedulerStopProtocol!==undefined && (action.running!==true || action.admissionEpoch!==state.epoch)) || (state.generationSealProtocol!==undefined && (!Number.isSafeInteger(action.sealSequence) || action.sealSequence!<1 || !tagged(action.sealHead))) || (state.vaultStopProtocol!==undefined && (!action.vaultStopProof || action.vaultStopProof.controlId!==this.config.controlId || action.vaultStopProof.targetNamespace!==this.config.targetNamespace || action.vaultStopProof.vaultObjectId!==state.vaultStopProtocol.objectId || action.vaultStopProof.epoch!==state.epoch || !sig.test(action.vaultStopProof.signature)))) fail('already paused or generation seal proof unavailable');
    } else if (action.kind === 'restore') {
      if (!state.maintenance || state.lease || state.outstanding !== 0 || this.outstanding() !== 0 || !ident(action.id) || !Number.isSafeInteger(action.revision) || !tagged(action.digest ?? '') || !ident(action.anchorId)) fail('restore lease unavailable');
    } else if (action.kind === 'migration') {
      if (!state.maintenance || state.lease || state.outstanding !== 0 || this.outstanding() !== 0 || !ident(action.id) || !Number.isSafeInteger(action.revision) || !tagged(action.digest ?? '') || !ident(action.anchorId) || !tagged(action.contextDigest ?? '') || !tagged(action.verifier ?? '')) fail('migration lease unavailable');
    } else if (action.kind === 'migration-evidence') {
      if (!state.maintenance || state.outstanding !== 0 || state.lease?.kind !== 'migration' || state.lease.id !== action.id || state.lease.evidenceDigest !== undefined || !tagged(action.evidenceDigest ?? '')) fail('migration evidence unavailable');
    } else if (action.kind==='scheduler-index-claim') {
      if(!state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || state.lease.id!==action.id || state.lease.epoch!==action.admissionEpoch || state.lease.contextDigest!==action.contextDigest || !tagged(state.lease.evidenceDigest) || state.lease.evidenceDigest!==action.evidenceDigest || (state.lease.indexClaim && (!state.lease.indexClaim.postDigest || state.lease.indexClaim.id!==action.priorIndexClaimId || state.lease.indexClaim.postDigest!==action.priorIndexPostDigest || state.lease.indexClaim.id===action.indexClaimId)) || (!state.lease.indexClaim && (action.priorIndexClaimId!==undefined || action.priorIndexPostDigest!==undefined)) || !ident(action.indexClaimId) || !tagged(action.indexGuardTag ?? '')) fail('index claim unavailable');
    } else if(action.kind==='scheduler-index-complete') {
      const claim=state.lease?.indexClaim;
      if(!state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || state.lease.id!==action.id || state.lease.epoch!==action.admissionEpoch || state.lease.contextDigest!==action.contextDigest || !tagged(state.lease.evidenceDigest) || state.lease.evidenceDigest!==action.evidenceDigest || !claim || claim.postDigest!==undefined || claim.id!==action.indexClaimId || claim.guardTag!==action.indexGuardTag || !tagged(action.indexPostDigest ?? '') || action.indexClaimSeq!==state.seq || action.indexClaimHead!==state.head)fail('index completion unavailable');
    } else if (action.kind==='index-enable') {
      if(!state.maintenance || state.lease || state.outstanding!==0 || state.indexRoot!==undefined || !tagged(action.indexKeyId))fail('index upgrade unavailable');this.index();
    } else if (action.kind==='compact') {
      const row=action.compactRow;if(!state.maintenance||state.lease||state.outstanding!==0||state.indexRoot===undefined||!row||!ident(row.id)||![1,2].includes(row.completed)||![OWNER,VAULT_OWNER,ISSUER_OWNER,IDENTITY_OWNER].includes(row.owner)||!ownerKindValid(row.owner,row.kind)||!tagged(row.verifier)||!tagged(action.indexRoot)||state.totalAdmissions<1||state.seq!==action.baseSeq||state.head!==action.baseHead||state.indexRoot!==action.baseRoot)fail('compaction unavailable');
      const actual=this.admissionRows().find(candidate=>candidate.id===row.id);if(!actual||JSON.stringify(actual)!==JSON.stringify(row))fail('compaction row changed');
    } else if (action.kind==='legacy-import') {
      const batch=action.legacyRows;
      if(!state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || !state.lease.evidenceDigest || state.lease.indexClaim || state.lease.id!==action.id || !Array.isArray(batch) || !batch.length || batch.length>8 ||
        batch.some(row=>!(row.owner===LEGACY_QUARANTINE?quarantineId(row.id):ident(row.id))||!Number.isSafeInteger(row.epoch)||row.epoch<1||(row.owner===LEGACY_QUARANTINE?!quarantineId(row.kind):row.owner===SOURCE_V2_QUARANTINE?row.kind!=='source-v2-admission':typeof row.kind!=='string'||!row.kind||row.kind.length>256)||![LEGACY_DONE,LEGACY_UNRESOLVED,LEGACY_QUARANTINE,SOURCE_V2_QUARANTINE].includes(row.owner)||row.completed!==2||!tagged(row.verifier)) ||
        new Set(batch.map(row=>row.id)).size!==batch.length || batch.some(row=>this.storage.sql.exec('SELECT id FROM v2_control_admissions WHERE id=?',row.id).toArray().length) || !Number.isSafeInteger(state.totalAdmissions+batch.length)) fail('legacy import unavailable');
    } else fail('invalid control event');
  }
  private async advance(action: Action): Promise<State> {
    let state = this.read();
    if (!state) fail('not bootstrapped');
    if (state.pending === null) {
      const admissions=await this.stable(state);
      if (!Number.isSafeInteger(state.seq + 1)) fail('sequence exhausted');
      this.validateAction(state,action);
      if(action.kind==='index-enable' && await this.indexKeyId()!==action.indexKeyId)fail('admission index key changed');
      if(state.indexRoot!==undefined){
        const ids=action.kind==='begin'||action.kind==='cancel'?[action.id!]:action.kind==='legacy-import'?action.legacyRows!.map(row=>row.id):[];
        // Compacted v2 IDs are restricted to ident(); a non-v2 legacy ID
        // cannot equal an indexed ID and must remain an exact local tombstone.
        for(const id of ids)if(ident(id) && await this.indexed(state,id))fail('admission already compacted');
        if(action.kind==='compact' && await this.index().insert(state.indexRoot,action.compactRow!)!==action.indexRoot)fail('compaction index differs');
        if(await this.indexKeyId()!==state.indexKeyId)fail('admission index key changed');
      }
      this.sameRows(state,admissions);
      const before = state, pending = { ...state, pending: action };
      this.storage.transactionSync(() => { this.sameRows(before, admissions); this.validateAction(before, action); this.projectAdmissions(JSON.parse(admissions) as AdmissionRow[],action); this.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', JSON.stringify(pending)); });
      state = pending;
    } else if (JSON.stringify(state.pending) !== JSON.stringify(action)) fail('pending control event differs');
    const verifiedRows = await this.verifyCurrent(state);
    if (await this.archive.head(this.key(state.seq + 2))) fail('control rollback detected');
    this.sameRows(state, verifiedRows);
    this.validateAction(state, action);
    if(action.kind==='index-enable' && await this.indexKeyId()!==action.indexKeyId)fail('admission index key changed');
    if(state.indexRoot!==undefined){
      const ids=action.kind==='begin'||action.kind==='cancel'?[action.id!]:action.kind==='legacy-import'?action.legacyRows!.map(row=>row.id):[];
      // Compacted v2 IDs are restricted to ident(); a non-v2 legacy ID
        // cannot equal an indexed ID and must remain an exact local tombstone.
        for(const id of ids)if(ident(id) && await this.indexed(state,id))fail('admission already compacted');
      if(action.kind==='compact' && await this.index().insert(state.indexRoot,action.compactRow!)!==action.indexRoot)fail('compaction index differs');
      if(await this.indexKeyId()!==state.indexKeyId)fail('admission index key changed');this.sameRows(state,verifiedRows);
    }
    const rows = this.admissionRows(), nextRows = this.projectAdmissions(rows, action);
    const projected = this.project(state, action);
    projected.admissionSet = await this.admissionCommitment(nextRows);
    this.same(state);
    if (JSON.stringify(this.admissionRows()) !== JSON.stringify(rows)) fail('admission set changed');
    const fields = [projected.drainedClaimsProtocol!==undefined?DRAINED_CLAIMS_SEAL_DOMAIN:projected.completedClaimsSealProtocol===1?COMPLETED_CLAIMS_SEAL_DOMAIN:projected.schedulerTriggerStopKey!==undefined?TRIGGER_STOP_DOMAIN:projected.guardedSealProtocol===1?GUARDED_SEAL_DOMAIN:projected.vaultRunningFinishProtocol===1?VAULT_RUNNING_DOMAIN:projected.vaultStopProtocol!==undefined?VAULT_STOP_DOMAIN:projected.generationSealProtocol!==undefined?GENERATION_SEAL_DOMAIN:projected.schedulerStopProtocol!==undefined?LOCAL_STOP_DOMAIN:projected.runningFinishProtocol===1?RUNNING_FINISH_DOMAIN:projected.quarantineSeed!==undefined?(projected.quarantineSeed.kind==='quarantine-seed-v2'?(projected.retiredCheckpoint?MULTI_CHECKPOINT_DOMAIN:MULTI_SEED_DOMAIN):QUARANTINE_SEED_DOMAIN):projected.retiredCheckpoint?RETIRED_CHECKPOINT_DOMAIN:projected.rawQuarantineProtocol===1?RAW_QUARANTINE_DOMAIN:projected.indexCompletionProtocol===1?COMPLETE_DOMAIN:projected.indexClaimProtocol===1?APPLY_DOMAIN:projected.indexRoot===undefined?DOMAIN:INDEX_DOMAIN, this.config.controlId, this.config.targetNamespace, state.seq + 1, state.head, action.kind, action, this.summary(projected)];
    const digest = await hmac(this.config.historyKey, fields), body = JSON.stringify([...fields, digest]);
    await this.createExact(this.key(state.seq + 1), body);
    if (await this.archive.head(this.key(state.seq + 2))) fail('control rollback detected');
    const before = state;
    return this.storage.transactionSync(() => {
      this.same(before);
      this.validateAction(before, action);
      const next: State = { ...this.project(before, action), admissionSet: projected.admissionSet, seq: before.seq + 1, head: digest, lastBody: body, pending: null };
      if (action.kind === 'begin') {
        this.storage.sql.exec('INSERT INTO v2_control_admissions VALUES (?, ?, ?, ?, ?, 0)', action.id!, before.epoch, action.admissionKind!, action.owner!, action.verifier!);
      } else if (action.kind === 'finish') {
        if (!this.storage.sql.exec('UPDATE v2_control_admissions SET completed=1 WHERE id=? AND epoch=? AND kind=? AND owner=? AND verifier=? AND completed=0 RETURNING id', action.id!, action.admissionEpoch!, action.admissionKind!, action.owner!, action.verifier!).toArray().length) fail('admission unavailable');
      } else if (action.kind === 'cancel') {
        this.storage.sql.exec('INSERT INTO v2_control_admissions VALUES (?, ?, ?, ?, ?, 2)', action.id!, before.epoch, action.admissionKind!, action.owner!, action.verifier!);
      } else if(action.kind==='compact') {
        const result=this.storage.sql.exec('DELETE FROM v2_control_admissions WHERE id=? AND epoch=? AND kind=? AND owner=? AND verifier=? AND completed=? RETURNING id',action.compactRow!.id,action.compactRow!.epoch,action.compactRow!.kind,action.compactRow!.owner,action.compactRow!.verifier,action.compactRow!.completed).toArray();if(result.length!==1)fail('compaction row changed');
      } else if(action.kind==='legacy-import') {
        for(const row of action.legacyRows!) this.storage.sql.exec('INSERT INTO v2_control_admissions VALUES (?, ?, ?, ?, ?, ?)',row.id,row.epoch,row.kind,row.owner,row.verifier,row.completed);
      } else if (action.kind === 'pause') {
        // State projection is committed together with the immutable event.
      } else {
        // Lease is part of the authenticated state projection.
      }
      if (this.outstanding() !== next.outstanding || this.totalAdmissions() !== next.totalAdmissions || JSON.stringify(this.admissionRows()) !== JSON.stringify(nextRows)) fail('admission set differs');
      this.storage.sql.exec('UPDATE v2_control SET state=? WHERE id=1', JSON.stringify(next)); return next;
    });
  }
  async status(): Promise<{ epoch: number; maintenance: boolean; outstanding: number; restoreLease: Lease | null; migrationActive?:true; legacyUnresolved?:number; sourceV2Quarantined?:number; indexEnforced?:false; issuerInventoryVerified?:false; maintenanceOnly?:true; quiescenceVerified?:false }> {
    const state = this.read(); if (!state) fail('not bootstrapped'); await this.stable(state);
    const unresolved=this.admissionRows().filter(row=>(row.owner===LEGACY_UNRESOLVED || row.owner===LEGACY_QUARANTINE)).length;
    return { epoch: state.epoch, maintenance: state.maintenance, outstanding: this.outstanding(), restoreLease: state.lease?.kind === 'migration' ? null : state.lease,...(state.runningFinishProtocol===1?{quiescenceVerified:false as const}:{}),...(state.quarantineSeed?{maintenanceOnly:true as const,quiescenceVerified:false as const}:{}),...(state.quarantineSeed?.kind==='quarantine-seed-v2'?{sourceV2Quarantined:this.admissionRows().filter(row=>row.owner===SOURCE_V2_QUARANTINE).length,indexEnforced:false as const,issuerInventoryVerified:false as const}:{}),...(state.lease?.kind==='migration'?{migrationActive:true as const,legacyUnresolved:unresolved,...(state.lease.indexClaim && !state.lease.indexClaim.postDigest?{indexClaimPending:true as const}:{}),quiescenceVerified:false as const}:unresolved?{legacyUnresolved:unresolved,quiescenceVerified:false as const}:{}) };
  }
  private async begin(owner: string, input: { id: string; kind: string; capability: string; expectedEpoch:number }, runningOnly = false): Promise<SchedulerAdmission> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !ownerKindValid(owner, input.kind) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability) || !Number.isSafeInteger(input.expectedEpoch) || input.expectedEpoch < 1) fail('invalid admission');
    const prior = this.read(); if (!prior||prior.quarantineSeed!==undefined || (owner===OWNER && ((runningOnly && (prior.runningFinishProtocol!==1 || prior.maintenance || prior.lease || prior.epoch!==input.expectedEpoch)) || (!runningOnly && prior.runningFinishProtocol===1))) || (owner===VAULT_OWNER && ((runningOnly && (prior.vaultRunningFinishProtocol!==1 || prior.maintenance || prior.lease || prior.epoch!==input.expectedEpoch)) || (!runningOnly && prior.vaultRunningFinishProtocol===1)))) fail('admission unavailable');
    const existing = this.storage.sql.exec('SELECT epoch, kind, owner, verifier, completed FROM v2_control_admissions WHERE id=?', input.id).toArray()[0] as { epoch: number; kind: string; owner: string; verifier: string; completed: number } | undefined;
    if (existing) {
      const admissions=await this.stable(prior);
      const verifiedRow=this.admitted(admissions,input.id);
      if (!verifiedRow || JSON.stringify({epoch:verifiedRow.epoch,kind:verifiedRow.kind,owner:verifiedRow.owner,verifier:verifiedRow.verifier,completed:verifiedRow.completed})!==JSON.stringify(existing)) fail('admission set changed');
      // A pause advances the epoch but must not strand a committed admission
      // whose begin acknowledgement was lost. Recovery is proof-only: no new
      // admission is made and assert remains fenced until the original drains.
      const recoverableEpoch = prior.maintenance ? existing.epoch + 1 === prior.epoch : existing.epoch === prior.epoch;
      if (prior.lease || existing.completed !== 0 || existing.epoch!==input.expectedEpoch || !recoverableEpoch || existing.kind !== input.kind || existing.owner !== owner) fail('admission unavailable');
      const admission = { id: input.id, kind: input.kind, epoch: existing.epoch, capability: input.capability };
      if (!await this.validCapability(owner, admission, existing.verifier)) fail('admission unavailable');
      await this.stable(prior);this.sameRows(prior,admissions); return admission;
    }
    if (prior.maintenance || prior.lease || prior.epoch!==input.expectedEpoch) fail('admission unavailable');
    if(!prior.pending){const rows=await this.stable(prior);if(await this.indexed(prior,input.id))fail('admission unavailable');this.sameRows(prior,rows);}
    const admission = { id: input.id, kind: input.kind, epoch: prior.epoch, capability: input.capability };
    const verifier = await this.verifier(owner, admission);
    const state = await this.advance({ kind: 'begin', id: input.id, admissionKind: input.kind, owner, admissionEpoch: prior.epoch, verifier, ...(runningOnly ? {running:true as const} : {}) });
    if (state.epoch !== admission.epoch) fail('admission epoch changed');
    return admission;
  }
  /** Proof before any begin dispatch. The caller must persist this exact epoch with its intent. */
  async runningEpoch():Promise<{epoch:number}> {
    const state=this.read();if(!state) fail('not bootstrapped'); const rows=await this.stable(state);
    if(state.maintenance||state.lease) fail('admission fenced');this.sameRows(state,rows);return {epoch:state.epoch};
  }
  /** No tombstone is needed once the authenticated epoch has advanced past an epoch-bound request. */
  private async fencedAbsent(owner:string,input:{id:string;kind:string;capability:string;expectedEpoch:number}):Promise<{state:'fenced_absent';epoch:number}> {
    input=snapshot(input);
    if(!input || !ident(input.id)||!ownerKindValid(owner,input.kind)||typeof input.capability!=='string'||!capabilityPattern.test(input.capability)||!Number.isSafeInteger(input.expectedEpoch)||input.expectedEpoch<1) fail('invalid admission');
    const state=this.read();if(!state||state.quarantineSeed!==undefined) fail('not bootstrapped');if(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)fail('vault running admission recovery unavailable');const rows=await this.stable(state);
    if(!state.maintenance || state.epoch<=input.expectedEpoch || this.admitted(rows,input.id) || await this.indexed(state,input.id)) fail('epoch absence unavailable');
    await this.stable(state);this.sameRows(state,rows);return {state:'fenced_absent',epoch:state.epoch};
  }
  fencedAbsentScheduler(input:{id:string;kind:string;capability:string;expectedEpoch:number}) {return this.fencedAbsent(OWNER,input);}
  fencedAbsentVault(input:{id:string;kind:string;capability:string;expectedEpoch:number}) {return this.fencedAbsent(VAULT_OWNER,input);}
  fencedAbsentIssuer(input:{id:string;kind:string;capability:string;expectedEpoch:number}) {return this.fencedAbsent(ISSUER_OWNER,input);}
  private async assert(owner: string, input: SchedulerAdmission): Promise<void> {
    input=snapshot(input);
    if (!this.validInput(owner, input)) fail('invalid admission');
    // Help only an already persisted running cancellation. This preserves the
    // same epoch and outstanding admission while allowing an issuer holding
    // a one-shot response to prove itself during an unrelated tombstone write.
    for (let attempts=0; attempts<32; attempts++) {
      const state=this.read(); if (!state) fail('not bootstrapped');
      if (state.maintenance || state.lease) fail('admission fenced');
      try {
        if (state.pending) {
          if (state.pending.kind!=='cancel' || state.pending.restoreId!==undefined || state.pending.restoreEpoch!==undefined) fail('pending control event');
          await this.advance(state.pending);
          continue;
        }
        const admissions=await this.stable(state);
        const row = this.admitted(admissions,input.id);
        if (!row || row.completed !== 0 || row.owner !== owner || row.kind !== input.kind || row.epoch !== state.epoch || row.epoch !== input.epoch || !await this.validCapability(owner, input, row.verifier)) fail('admission fenced');
        await this.stable(state);this.sameRows(state,admissions);
        return;
      } catch (error) {
        const after=this.read();
        // Retry only if the independently journaled state actually changed;
        // pause, restore leases, missing objects and tampering never become a
        // successful proof merely because an error string is transient.
        if (after && !after.maintenance && !after.lease && JSON.stringify(after)!==JSON.stringify(state)) continue;
        throw error;
      }
    }
    fail('admission proof contention');
  }
  /** Proof-only drain after pause; does not authorize new work or restore. */
  private async assertReconcile(owner: string, input: SchedulerAdmission): Promise<void> {
    input=snapshot(input);
    if (!this.validInput(owner,input)) fail('invalid admission');
    const state=this.read(); if (!state||state.quarantineSeed!==undefined) fail('not bootstrapped');
    if(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)fail('vault running admission recovery unavailable');
    const admissions=await this.stable(state);
    const row=this.admitted(admissions,input.id);
    if (!state.maintenance || state.lease || !row || row.completed!==0 || row.owner!==owner || row.kind!==input.kind || row.epoch!==input.epoch || row.epoch+1!==state.epoch || !await this.validCapability(owner,input,row.verifier)) fail('reconciliation admission fenced');
    await this.stable(state);this.sameRows(state,admissions);
  }
  assertSchedulerReconcile(input: SchedulerAdmission) { input=snapshot(input); if (!input || input.kind !== 'scheduler-v2-history-drain') fail('history reconciliation unavailable'); return this.assertReconcile(OWNER,input); }
  assertVaultReconcile(input: SchedulerAdmission) { return this.assertReconcile(VAULT_OWNER,input); }
  assertIssuerReconcile(input: SchedulerAdmission) { return this.assertReconcile(ISSUER_OWNER,input); }
  private async lookup(owner: string, input: { id: string; kind: string; capability: string }): Promise<{state: 'absent'} | {state: 'active' | 'completed' | 'cancelled'; epoch: number}> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !ownerKindValid(owner, input.kind) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability)) fail('invalid admission');
    const state = this.read(); if (!state||state.quarantineSeed!==undefined) fail('not bootstrapped'); if(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)fail('vault running admission recovery unavailable'); const admissions=await this.stable(state);
    const row = this.admitted(admissions,input.id) ?? await this.indexed(state,input.id);
    if (!row) { await this.stable(state);this.sameRows(state,admissions); return {state:'absent'}; }
    if (row.owner !== owner || row.kind !== input.kind || !await this.validCapability(owner, {...input, epoch:row.epoch}, row.verifier)) fail('admission unavailable');
    await this.stable(state);this.sameRows(state,admissions);
    if (row.completed === 0) return {state:'active', epoch:row.epoch};
    if (row.completed === 1) return {state:'completed', epoch:row.epoch};
    if (row.completed === 2) return {state:'cancelled', epoch:row.epoch};
    return fail('invalid admission');
  }
  private async cancel(owner: string, input: { id: string; kind: string; capability: string }, restore?: {id:string;epoch:number}): Promise<{state:'cancelled'; epoch:number}> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !ownerKindValid(owner, input.kind) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability)) fail('invalid admission');
    const before = this.read(); if (!before || before.quarantineSeed!==undefined || (!before.maintenance && owner !== VAULT_OWNER && owner !== OWNER)) fail('cancellation unavailable');
    if(owner===VAULT_OWNER && before.vaultRunningFinishProtocol===1)fail('vault running admission recovery unavailable');
    if (before.pending && (before.pending.kind !== 'cancel' || before.pending.id !== input.id || before.pending.owner !== owner || before.pending.admissionKind !== input.kind)) fail('cancellation unavailable');
    if (restore) {
      if (!ident(restore.id) || !Number.isSafeInteger(restore.epoch) || !before.lease || before.lease.kind !== undefined || before.lease.id !== restore.id || before.lease.epoch !== restore.epoch) fail('cancellation unavailable');
    } else if (before.lease) fail('cancellation unavailable');
    const row = this.storage.sql.exec('SELECT epoch, kind, owner, verifier, completed FROM v2_control_admissions WHERE id=?', input.id).toArray()[0] as {epoch:number; kind:string; owner:string; verifier:string; completed:number} | undefined;
    if (row) {
      const admissions=await this.stable(before);
      const verifiedRow=this.admitted(admissions,input.id);
      if (!verifiedRow || JSON.stringify({epoch:verifiedRow.epoch,kind:verifiedRow.kind,owner:verifiedRow.owner,verifier:verifiedRow.verifier,completed:verifiedRow.completed})!==JSON.stringify(row)) fail('admission set changed');
      if (row.completed !== 2 || row.owner !== owner || row.kind !== input.kind || !await this.validCapability(owner, {...input,epoch:row.epoch}, row.verifier)) fail('cancellation unavailable');
      await this.stable(before);this.sameRows(before,admissions); return {state:'cancelled',epoch:row.epoch};
    }
    const verified=before.pending?await this.verifyCurrent(before):await this.stable(before);const archived=await this.indexed(before,input.id);this.sameRows(before,verified);
    if(archived){if(before.pending||archived.completed!==2||archived.owner!==owner||archived.kind!==input.kind||!await this.validCapability(owner,{...input,epoch:archived.epoch},archived.verifier))fail('cancellation unavailable');await this.stable(before);this.sameRows(before,verified);return {state:'cancelled',epoch:archived.epoch};}
    const admission = {...input,epoch:before.epoch};
    const verifier = await this.verifier(owner, admission);
    const after = await this.advance({kind:'cancel',id:input.id,admissionKind:input.kind,owner,admissionEpoch:before.epoch,verifier,...(restore ? {restoreId:restore.id,restoreEpoch:restore.epoch} : {})});
    if (after.epoch !== admission.epoch) fail('cancellation epoch changed');
    return {state:'cancelled',epoch:admission.epoch};
  }
  /** Reconcile only the caller's already-journaled admission event; never begin new work. */
  private async reconcile(owner:string, input:{id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}): Promise<{state:'absent'} | {state:'active'|'completed'|'cancelled';epoch:number}> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !ownerKindValid(owner,input.kind) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability)) fail('invalid admission');
    const state=this.read(); if (!state||state.quarantineSeed!==undefined) fail('not bootstrapped');
    if(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)fail('vault running admission recovery unavailable');
    if (input.restoreId !== undefined || input.restoreEpoch !== undefined) {
      if (!ident(input.restoreId) || !Number.isSafeInteger(input.restoreEpoch) || !state.maintenance || !state.lease || state.lease.id !== input.restoreId || state.lease.epoch !== input.restoreEpoch) fail('reconciliation lease differs');
    }
    const pending=state.pending;
    if (!pending) return this.lookup(owner,input);
    if(owner===OWNER && state.runningFinishProtocol===1 && ['begin','finish','cancel'].includes(pending.kind) && pending.running!==true) fail('legacy scheduler admission requires reconciliation');
    if(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1 && ['begin','finish','cancel'].includes(pending.kind) && pending.running!==true) fail('legacy vault admission requires reconciliation');
    if (!['begin','finish','cancel'].includes(pending.kind) || pending.owner !== owner || pending.id !== input.id || pending.admissionKind !== input.kind ||
        !Number.isSafeInteger(pending.admissionEpoch) || !tagged(pending.verifier ?? '') || pending.restoreId !== input.restoreId || pending.restoreEpoch !== input.restoreEpoch ||
        !await this.validCapability(owner,{id:input.id,kind:input.kind,capability:input.capability,epoch:pending.admissionEpoch!},pending.verifier!)) fail('pending admission differs');
    this.same(state);
    await this.advance(pending);
    return this.lookup(owner,input);
  }
  reconcileVault(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.reconcile(VAULT_OWNER,input); }
  reconcileScheduler(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.reconcile(OWNER,input); }
  reconcileIssuer(input: {id:string;kind:string;capability:string;restoreId?:string;restoreEpoch?:number}) { return this.reconcile(ISSUER_OWNER,input); }
  lookupVault(input: {id:string;kind:string;capability:string}) { return this.lookup(VAULT_OWNER, input); }
  cancelVault(input: {id:string;kind:string;capability:string}) { return this.cancel(VAULT_OWNER, input); }
  cancelVaultUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { input=snapshot(input); return this.cancel(VAULT_OWNER, input, {id:input.restoreId,epoch:input.restoreEpoch}); }
  lookupScheduler(input: {id:string;kind:string;capability:string}) { return this.lookup(OWNER, input); }
  cancelScheduler(input: {id:string;kind:string;capability:string}) { return this.cancel(OWNER, input); }
  cancelSchedulerUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { input=snapshot(input); return this.cancel(OWNER, input, {id:input.restoreId,epoch:input.restoreEpoch}); }
  cancelIssuerUnderRestore(input: {id:string;kind:string;capability:string;restoreId:string;restoreEpoch:number}) { input=snapshot(input); return this.cancel(ISSUER_OWNER, input, {id:input.restoreId,epoch:input.restoreEpoch}); }
  lookupIssuer(input: {id:string;kind:string;capability:string}) { return this.lookup(ISSUER_OWNER, input); }
  cancelIssuer(input: {id:string;kind:string;capability:string}) { return this.cancel(ISSUER_OWNER, input); }
  beginScheduler(input: { id: string; kind: string; capability: string; expectedEpoch:number }): Promise<SchedulerAdmission> { return this.begin(OWNER, input); }
  beginSchedulerRunning(input: { id: string; kind: string; capability: string; expectedEpoch:number }): Promise<SchedulerAdmission> { return this.begin(OWNER, input, true); }
  private async requireSchedulerRunningProtocol():Promise<void> { const state=this.read();if(!state || state.runningFinishProtocol!==1)fail('running finish protocol unavailable');await this.stable(state);this.same(state); }
  async runningSchedulerEpoch():Promise<{epoch:number}> { await this.requireSchedulerRunningProtocol();return this.runningEpoch(); }
  async assertSchedulerRunning(input:SchedulerAdmission):Promise<void> { await this.requireSchedulerRunningProtocol();return this.assert(OWNER,input); }
  assertScheduler(input: SchedulerAdmission): Promise<void> { return this.assert(OWNER, input); }
  finishScheduler(input: SchedulerAdmission): Promise<void> { if(this.read()?.runningFinishProtocol===1)fail('legacy scheduler finish unavailable');return this.finish(OWNER, input); }
  finishSchedulerRunning(input: SchedulerAdmission): Promise<void> { return this.finish(OWNER,input,true); }
  async enableSchedulerRunningFinish():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state || state.quarantineSeed!==undefined || state.retiredCheckpoint!==undefined || state.rawQuarantineProtocol!==undefined || state.pending)fail('running finish upgrade unavailable');
    if(state.runningFinishProtocol===1){await this.stable(state);return {enabled:true,quiescenceVerified:false,activationAuthorized:false};}
    await this.advance({kind:'scheduler-running-enable'});return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  beginVault(input: { id: string; kind: string; capability: string; expectedEpoch:number }): Promise<SchedulerAdmission> { return this.begin(VAULT_OWNER, input); }
  beginVaultRunning(input:{id:string;kind:string;capability:string;expectedEpoch:number}):Promise<SchedulerAdmission>{return this.begin(VAULT_OWNER,input,true);}
  private async requireVaultRunningProtocol():Promise<void>{const state=this.read();if(!state || state.vaultRunningFinishProtocol!==1)fail('vault running finish unavailable');await this.stable(state);this.same(state);}
  async runningVaultEpoch():Promise<{epoch:number}>{await this.requireVaultRunningProtocol();return this.runningEpoch();}
  async assertVaultRunning(input:SchedulerAdmission):Promise<void>{await this.requireVaultRunningProtocol();return this.assert(VAULT_OWNER,input);}
  assertVault(input: SchedulerAdmission): Promise<void> { return this.assert(VAULT_OWNER, input); }
  finishVault(input: SchedulerAdmission): Promise<void> {if(this.read()?.vaultRunningFinishProtocol===1)fail('legacy vault finish unavailable');return this.finish(VAULT_OWNER, input); }
  finishVaultRunning(input:SchedulerAdmission):Promise<void>{return this.finish(VAULT_OWNER,input,true);}
  async enableVaultRunningFinish():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}>{const state=this.read();if(!state || state.vaultStopProtocol===undefined || (state.pending!==null&&state.pending.kind!=='vault-running-enable'))fail('vault running upgrade unavailable');if(state.vaultRunningFinishProtocol===1){await this.stable(state);return {enabled:true,quiescenceVerified:false,activationAuthorized:false};}await this.advance({kind:'vault-running-enable'});return {enabled:true,quiescenceVerified:false,activationAuthorized:false};}

  beginIdentity(input: { id:string;kind:string;capability:string;expectedEpoch:number }): Promise<SchedulerAdmission> { return this.begin(IDENTITY_OWNER,input); }
  assertIdentity(input:SchedulerAdmission):Promise<void> {return this.assert(IDENTITY_OWNER,input);}
  finishIdentity(input:SchedulerAdmission):Promise<void> {return this.finish(IDENTITY_OWNER,input);}
  lookupIdentity(input:{id:string;kind:string;capability:string}) {return this.lookup(IDENTITY_OWNER,input);}
  reconcileIdentity(input:{id:string;kind:string;capability:string}) {return this.reconcile(IDENTITY_OWNER,input);}
  beginIssuer(input: { id: string; kind: string; capability: string; expectedEpoch:number }): Promise<SchedulerAdmission> { return this.begin(ISSUER_OWNER, input); }
  assertIssuer(input: SchedulerAdmission): Promise<void> { return this.assert(ISSUER_OWNER, input); }
  finishIssuer(input: SchedulerAdmission): Promise<void> { return this.finish(ISSUER_OWNER, input); }
  async assertHistory(input: SchedulerAdmission): Promise<void> {
    input=snapshot(input);
    if (!input || input.kind !== 'scheduler-v2-history-drain') fail('history admission unavailable');
    await this.assertScheduler(input);
  }
  async assertAuditRead(input: SchedulerAdmission): Promise<void> {
    input=snapshot(input);
    if (!input || input.kind !== 'scheduler-v2-read') fail('audit read admission unavailable');
    await this.assertScheduler(input);
  }
  async assertAuditDelivery(input: SchedulerAdmission): Promise<void> {
    input=snapshot(input);
    if (!input || input.kind !== 'scheduler-v2-audit-drain') fail('audit delivery admission unavailable');
    await this.assertScheduler(input);
  }
  private async finish(owner: string, input: SchedulerAdmission, runningOnly = false): Promise<void> {
    input=snapshot(input);
    if (!this.validInput(owner, input)) fail('invalid admission');
    const state = this.read(); if (!state||state.quarantineSeed!==undefined) fail('not bootstrapped');
    if(runningOnly && (!((owner===OWNER && state.runningFinishProtocol===1)||(owner===VAULT_OWNER && state.vaultRunningFinishProtocol===1)) || state.maintenance || state.lease || state.epoch!==input.epoch)) fail('running admission fenced');
    const admissions=state.pending ? await this.verifyCurrent(state) : await this.stable(state);
    const row = this.admitted(admissions,input.id) ?? await this.indexed(state,input.id);
    if (!row || row.owner !== owner || row.kind !== input.kind || row.epoch !== input.epoch || !await this.validCapability(owner, input, row.verifier)) fail('admission unavailable');
    this.sameRows(state,admissions);
    if (row.completed === 1) { if(state.pending) fail('admission unavailable'); await this.stable(state);this.sameRows(state,admissions);return; }
    if (row.completed !== 0) fail('admission unavailable');
    await this.advance({ kind: 'finish', id: input.id, admissionKind: input.kind, owner, admissionEpoch: input.epoch, verifier: row.verifier, ...(runningOnly ? {running:true as const} : {}) });
  }
  /** Upgrade is a fenced format transition. Old binaries reject its event. */
  async enableAdmissionIndex():Promise<void> {const before=this.read();if(!before||before.quarantineSeed!==undefined)fail('not bootstrapped');if(before.indexRoot!==undefined){await this.stable(before);return;}const indexKeyId=await this.indexKeyId();this.same(before);await this.advance({kind:'index-enable',indexKeyId});}
  /** Retain exact terminal evidence before removing the local row. Never compact an unresolved legacy admission. */
  async compactAdmission(input:{id:string}):Promise<{compacted:true;quiescenceVerified:false}> {
    input=snapshot(input);if(!input||!ident(input.id))fail('invalid compaction request');const before=this.read();if(!before||before.indexRoot===undefined)fail('compaction unavailable');
    if(before.pending){if(before.pending.kind!=='compact'||before.pending.compactRow?.id!==input.id)fail('compaction pending');await this.advance(before.pending);return {compacted:true,quiescenceVerified:false};}
    const rows=await this.stable(before),row=this.admitted(rows,input.id);if(!row){const prior=await this.indexed(before,input.id);await this.stable(before);this.sameRows(before,rows);if(!prior)fail('compaction row unavailable');return {compacted:true,quiescenceVerified:false};}
    if(!before.maintenance||before.lease||before.outstanding!==0||![1,2].includes(row.completed)||![OWNER,VAULT_OWNER,ISSUER_OWNER,IDENTITY_OWNER].includes(row.owner))fail('compaction unavailable');
    const root=await this.index().insert(before.indexRoot,row);this.sameRows(before,rows);await this.advance({kind:'compact',compactRow:row,indexRoot:root,baseSeq:before.seq,baseHead:before.head,baseRoot:before.indexRoot});return {compacted:true,quiescenceVerified:false};
  }
  async schedulerStopStatus():Promise<{enabled:boolean;triggerEnabled:boolean;generationEnabled:boolean;vaultStopEnabled:boolean;guardedSealEnabled:boolean;completedClaimsSealEnabled:boolean;drainedClaimsSealEnabled?:true;epoch:number;maintenance:boolean}> {
    const state=this.read();if(!state)fail('not bootstrapped');
    if(state.pending){if(state.pending.kind!=='pause'||state.schedulerStopProtocol===undefined)fail('pending control event');await this.verifyCurrent(state);}else await this.stable(state);
    this.same(state);return {enabled:state.schedulerStopProtocol!==undefined,triggerEnabled:state.schedulerTriggerStopKey!==undefined,generationEnabled:state.generationSealProtocol!==undefined,vaultStopEnabled:state.vaultStopProtocol!==undefined,guardedSealEnabled:state.guardedSealProtocol===1,completedClaimsSealEnabled:state.completedClaimsSealProtocol===1,...(state.drainedClaimsProtocol!==undefined?{drainedClaimsSealEnabled:true as const}:{}),epoch:state.epoch,maintenance:state.maintenance};
  }
  async enableSchedulerStop():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state||state.runningFinishProtocol!==1 || (state.pending!==null && state.pending.kind!=='scheduler-stop-enable'))fail('Scheduler stop upgrade unavailable');
    const key=this.config.schedulerStopPublicKey,objectId=this.config.schedulerStopObjectId;
    if(!key||!objectId||!/^[0-9a-f]{64}$/.test(objectId))fail('Scheduler stop identity unavailable');
    try {const raw=atob(key);if(btoa(raw)!==key)fail('Scheduler stop key invalid');await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);} catch{return fail('Scheduler stop key invalid');}
    this.same(state);if(state.schedulerStopProtocol===undefined)await this.advance({kind:'scheduler-stop-enable',stopKey:key,stopObject:objectId});else await this.stable(state);
    return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  /** Require a fresh key/domain; the legacy signer cannot attest trigger installation. */
  async enableSchedulerTriggerStop():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state||state.guardedSealProtocol!==1||!state.schedulerStopProtocol||(state.pending!==null&&state.pending.kind!=='scheduler-trigger-enable'))fail('Scheduler trigger-stop upgrade unavailable');
    const key=this.config.schedulerStopTriggerPublicKey;if(!key)fail('Scheduler trigger-stop key unavailable');
    try{
      const parse=async(text:string)=>crypto.subtle.exportKey('jwk',await crypto.subtle.importKey('spki',decode(text),{name:'ECDSA',namedCurve:'P-256'},true,['verify']));
      const [next,...prior]=await Promise.all([key,state.schedulerStopProtocol.key,...(state.generationSealProtocol?[state.generationSealProtocol.key]:[]),...(state.vaultStopProtocol?[state.vaultStopProtocol.key]:[])].map(parse));
      if(!next.x||!next.y||prior.some(p=>!p.x||!p.y||(p.x===next.x&&p.y===next.y)))fail('Scheduler trigger-stop key must differ');
    }catch{return fail('Scheduler trigger-stop key invalid');}
    this.same(state);if(state.schedulerTriggerStopKey===undefined)await this.advance({kind:'scheduler-trigger-enable',stopKey:key});else await this.stable(state);
    return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  async enableCompletedClaimsSeal():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state||state.guardedSealProtocol!==1||!state.schedulerTriggerStopKey||(state.pending!==null&&state.pending.kind!=='completed-claims-seal-enable'))fail('completed claims seal upgrade unavailable');
    if(state.completedClaimsSealProtocol===1)await this.stable(state);else await this.advance({kind:'completed-claims-seal-enable'});
    return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  /** Installs explicit expected bridge identities before v5 drained evidence can be used. */
  async enableDrainedClaimsSeal():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(this.config.drainedClaimsEnabled!==true || !state || state.completedClaimsSealProtocol!==1 || !state.schedulerTriggerStopKey || !state.schedulerStopProtocol || !state.generationSealProtocol || !state.vaultStopProtocol || (state.pending!==null&&state.pending.kind!=='drained-claims-seal-enable'))fail('drained claims seal upgrade unavailable');
    let vaultStopKeyId:string;try{vaultStopKeyId=await canonicalPublicKeyId(state.vaultStopProtocol.key);}catch{return fail('vault stop key invalid');}
    const pin:DrainedClaimsPin={bridgeObjectId:this.config.drainedBridgeObjectId!,vaultObjectId:state.vaultStopProtocol.objectId,vaultId:this.config.drainedVaultId!,stageKeyId:this.config.drainedStageKeyId!,bridgeReceiptKeyId:this.config.drainedBridgeReceiptKeyId!,vaultStopKeyId};
    if(!objectId.test(pin.bridgeObjectId)||!/^[a-z0-9]{26}$/.test(pin.vaultId)||!namespace.test(pin.stageKeyId)||!namespace.test(pin.bridgeReceiptKeyId))fail('drained claims identity unavailable');
    try{const ids=await Promise.all([state.generationSealProtocol.key,state.schedulerStopProtocol.key,state.schedulerTriggerStopKey,state.vaultStopProtocol.key].map(canonicalPublicKeyId));if(new Set([...ids,pin.stageKeyId,pin.bridgeReceiptKeyId]).size!==6)fail('drained claims keys must differ');}catch{return fail('drained claims keys invalid');}
    this.same(state);if(state.drainedClaimsProtocol!==undefined){if(JSON.stringify(state.drainedClaimsProtocol)!==JSON.stringify(pin))fail('drained claims identity differs');await this.stable(state);}else await this.advance({kind:'drained-claims-seal-enable',drainedClaimsPin:pin});
    return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  async enableGenerationSeal():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state || !state.schedulerStopProtocol || (state.pending!==null && state.pending.kind!=='generation-seal-enable'))fail('generation seal upgrade unavailable');
    const pin={authorityId:this.config.generationAuthorityId!,sourceRoot:this.config.generationSourceRoot!,generation:this.config.generation!,key:this.config.generationSealPublicKey!};
    if(!id.test(pin.authorityId) || !namespace.test(pin.sourceRoot) || !Number.isSafeInteger(pin.generation) || pin.generation<1 || !pin.key)fail('generation identity unavailable');
    try {const key=await crypto.subtle.importKey('spki',decode(pin.key),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);const stop=await crypto.subtle.importKey('spki',decode(state.schedulerStopProtocol.key),{name:'ECDSA',namedCurve:'P-256'},true,['verify']);const [a,b]=await Promise.all([crypto.subtle.exportKey('jwk',key),crypto.subtle.exportKey('jwk',stop)]);if(a.x===b.x && a.y===b.y)fail('generation signing key must differ');}catch{return fail('generation signing key invalid');}
    this.same(state);if(state.generationSealProtocol===undefined)await this.advance({kind:'generation-seal-enable',generationPin:pin});else await this.stable(state);
    return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  async enableVaultStop():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state||!state.generationSealProtocol||!state.schedulerStopProtocol||(state.pending!==null&&state.pending.kind!=='vault-stop-enable'))fail('vault stop upgrade unavailable');
    const pin={key:this.config.vaultStopPublicKey!,objectId:this.config.vaultStopObjectId!};if(!pin.key||!objectId.test(pin.objectId))fail('vault stop identity unavailable');
    try{const parse=async(k:string)=>crypto.subtle.exportKey('jwk',await crypto.subtle.importKey('spki',decode(k),{name:'ECDSA',namedCurve:'P-256'},true,['verify']));const [a,b,c]=await Promise.all([parse(pin.key),parse(state.schedulerStopProtocol.key),parse(state.generationSealProtocol.key)]);if(!a.x||!a.y||(a.x===b.x&&a.y===b.y)||(a.x===c.x&&a.y===c.y))fail('vault stop key must differ');}catch{return fail('vault stop key invalid');}
    this.same(state);if(state.vaultStopProtocol===undefined)await this.advance({kind:'vault-stop-enable',vaultStopPin:pin});else await this.stable(state);return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  async enableGuardedGenerationSeal():Promise<{enabled:true;quiescenceVerified:false;activationAuthorized:false}> {
    const state=this.read();if(!state || state.vaultRunningFinishProtocol!==1 || !state.vaultStopProtocol || !state.generationSealProtocol || (state.pending!==null && state.pending.kind!=='guarded-seal-enable'))fail('guarded seal upgrade unavailable');
    if(state.guardedSealProtocol===1){await this.stable(state);return {enabled:true,quiescenceVerified:false,activationAuthorized:false};}
    await this.advance({kind:'guarded-seal-enable'});return {enabled:true,quiescenceVerified:false,activationAuthorized:false};
  }
  async pause(): Promise<{ epoch: number; maintenance: true; outstanding: number }> {
    const prior = this.read(); if (!prior) fail('not bootstrapped');
    if(prior.schedulerStopProtocol!==undefined && !prior.maintenance)fail('Scheduler stop proof required');
    const state = prior.maintenance ? (await this.stable(prior), prior) : await this.advance({ kind: 'pause' });
    return { epoch: state.epoch, maintenance: true, outstanding: this.outstanding() };
  }
  async pauseAfterSchedulerStop(proof:LocalStopProof):Promise<{epoch:number;maintenance:true;outstanding:number}> {
    proof=snapshot(proof);const prior=this.read();
    if(!prior||prior.generationSealProtocol!==undefined||prior.schedulerStopProtocol===undefined||prior.maintenance||!proof||proof.controlId!==this.config.controlId||proof.targetNamespace!==this.config.targetNamespace||proof.schedulerObjectId!==prior.schedulerStopProtocol.objectId||proof.epoch!==prior.epoch||!await verifyLocalStop(proof,prior.schedulerTriggerStopKey??prior.schedulerStopProtocol.key,prior.schedulerTriggerStopKey?triggerStopDomain:stopDomain))fail('Scheduler stop proof unavailable');
    this.same(prior);const state=await this.advance({kind:'pause',running:true,admissionEpoch:proof.epoch});
    return {epoch:state.epoch,maintenance:true,outstanding:this.outstanding()};
  }
  async pauseAfterGenerationSeal(stop:LocalStopProof,seal:GenerationSealProof):Promise<{epoch:number;maintenance:true;outstanding:number}> {
    stop=snapshot(stop);seal=snapshot(seal);const prior=this.read(),pin=prior?.generationSealProtocol;
    if(!prior || !pin || prior.vaultStopProtocol!==undefined || !prior.schedulerStopProtocol || prior.maintenance || !stop || stop.controlId!==this.config.controlId || stop.targetNamespace!==this.config.targetNamespace || stop.schedulerObjectId!==prior.schedulerStopProtocol.objectId || stop.epoch!==prior.epoch || !seal || seal.authorityId!==pin.authorityId || seal.sourceRoot!==pin.sourceRoot || seal.controlId!==this.config.controlId || seal.targetNamespace!==this.config.targetNamespace || seal.controlEpoch!==prior.epoch || seal.generation!==pin.generation || !await verifyLocalStop(stop,prior.schedulerTriggerStopKey??prior.schedulerStopProtocol.key,prior.schedulerTriggerStopKey?triggerStopDomain:stopDomain) || !await verifyGenerationSeal(seal,pin.key))fail('generation seal proof unavailable');
    this.same(prior);const state=await this.advance({kind:'pause',running:true,admissionEpoch:prior.epoch,sealSequence:seal.sealSequence,sealHead:seal.sealHead});return {epoch:state.epoch,maintenance:true,outstanding:this.outstanding()};
  }
  async pauseAfterVaultAndGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:GenerationSealProof):Promise<{epoch:number;maintenance:true;outstanding:number}> {
    vault=snapshot(vault);stop=snapshot(stop);seal=snapshot(seal);const prior=this.read(),pin=prior?.generationSealProtocol,vpin=prior?.vaultStopProtocol;
    if(!prior||!pin||!vpin||prior.guardedSealProtocol===1||!prior.schedulerStopProtocol||prior.maintenance||!vault||vault.controlId!==this.config.controlId||vault.targetNamespace!==this.config.targetNamespace||vault.vaultObjectId!==vpin.objectId||vault.epoch!==prior.epoch||!stop||stop.controlId!==this.config.controlId||stop.targetNamespace!==this.config.targetNamespace||stop.schedulerObjectId!==prior.schedulerStopProtocol.objectId||stop.epoch!==prior.epoch||!seal||seal.authorityId!==pin.authorityId||seal.sourceRoot!==pin.sourceRoot||seal.controlId!==this.config.controlId||seal.targetNamespace!==this.config.targetNamespace||seal.controlEpoch!==prior.epoch||seal.generation!==pin.generation||!await verifyVaultStop(vault,vpin.key)||!await verifyLocalStop(stop,prior.schedulerTriggerStopKey??prior.schedulerStopProtocol.key,prior.schedulerTriggerStopKey?triggerStopDomain:stopDomain)||!await verifyGenerationSeal(seal,pin.key))fail('vault stop and generation seal proof unavailable');
    let retained=vault;
    if(prior.pending!==null){const pending=prior.pending,old=pending.vaultStopProof;if(pending.kind!=='pause'||pending.running!==true||pending.admissionEpoch!==prior.epoch||pending.sealSequence!==seal.sealSequence||pending.sealHead!==seal.sealHead||!old||old.controlId!==vault.controlId||old.targetNamespace!==vault.targetNamespace||old.vaultObjectId!==vault.vaultObjectId||old.epoch!==vault.epoch||!await verifyVaultStop(old,vpin.key))fail('pending vault stop differs');retained=old;}
    this.same(prior);const state=await this.advance({kind:'pause',running:true,admissionEpoch:prior.epoch,sealSequence:seal.sealSequence,sealHead:seal.sealHead,vaultStopProof:retained});return {epoch:state.epoch,maintenance:true,outstanding:this.outstanding()};
  }
  /** v14 requires the generation authority's v3 Vault-bound stop proof. */
  async pauseAfterVaultAndGuardedGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:GuardedGenerationSealProof):Promise<{epoch:number;maintenance:true;outstanding:number}> {
    vault=snapshot(vault);stop=snapshot(stop);seal=snapshot(seal);const prior=this.read(),pin=prior?.generationSealProtocol,vpin=prior?.vaultStopProtocol;
    if(!prior||prior.drainedClaimsProtocol!==undefined||prior.guardedSealProtocol!==1||!pin||!vpin||!prior.schedulerStopProtocol||prior.maintenance||!vault||vault.controlId!==this.config.controlId||vault.targetNamespace!==this.config.targetNamespace||vault.vaultObjectId!==vpin.objectId||vault.epoch!==prior.epoch||!stop||stop.controlId!==this.config.controlId||stop.targetNamespace!==this.config.targetNamespace||stop.schedulerObjectId!==prior.schedulerStopProtocol.objectId||stop.epoch!==prior.epoch||!seal||seal.authorityId!==pin.authorityId||seal.sourceRoot!==pin.sourceRoot||seal.controlId!==this.config.controlId||seal.targetNamespace!==this.config.targetNamespace||seal.controlEpoch!==prior.epoch||seal.generation!==pin.generation||seal.vaultObjectId!==vpin.objectId||!await verifyVaultStop(vault,vpin.key)||!await verifyLocalStop(stop,prior.schedulerTriggerStopKey??prior.schedulerStopProtocol.key,prior.schedulerTriggerStopKey?triggerStopDomain:stopDomain)||!await verifyGuardedGenerationSeal(seal,pin.key,prior.completedClaimsSealProtocol===1)||seal.vaultStopKeyId!==await canonicalPublicKeyId(vpin.key))fail('guarded generation seal proof unavailable');
    let retainedVault=vault,retainedSeal=seal,retainedStop=stop;
    if(prior.pending!==null){const pending=prior.pending,old=pending.vaultStopProof,oldSeal=pending.guardedSealProof;if(pending.kind!=='pause'||pending.running!==true||pending.admissionEpoch!==prior.epoch||pending.sealSequence!==seal.sealSequence||pending.sealHead!==seal.sealHead||!old||old.controlId!==vault.controlId||old.targetNamespace!==vault.targetNamespace||old.vaultObjectId!==vault.vaultObjectId||old.epoch!==vault.epoch||!await verifyVaultStop(old,vpin.key)||!oldSeal||oldSeal.authorityId!==seal.authorityId||oldSeal.sourceRoot!==seal.sourceRoot||oldSeal.controlId!==seal.controlId||oldSeal.targetNamespace!==seal.targetNamespace||oldSeal.controlEpoch!==seal.controlEpoch||oldSeal.generation!==seal.generation||oldSeal.sealSequence!==seal.sealSequence||oldSeal.sealHead!==seal.sealHead||oldSeal.vaultObjectId!==seal.vaultObjectId||oldSeal.vaultStopKeyId!==seal.vaultStopKeyId||!await verifyGuardedGenerationSeal(oldSeal,pin.key,prior.completedClaimsSealProtocol===1))fail('pending guarded seal differs');retainedVault=old;retainedSeal=oldSeal;}
    if(prior.schedulerTriggerStopKey && prior.pending!==null){const old=prior.pending.schedulerStopProof;if(!old||old.controlId!==stop.controlId||old.targetNamespace!==stop.targetNamespace||old.schedulerObjectId!==stop.schedulerObjectId||old.epoch!==stop.epoch||!await verifyLocalStop(old,prior.schedulerTriggerStopKey,triggerStopDomain))fail('pending Scheduler stop differs');retainedStop=old;}
    this.same(prior);const state=await this.advance({kind:'pause',running:true,admissionEpoch:prior.epoch,sealSequence:seal.sealSequence,sealHead:seal.sealHead,vaultStopProof:retainedVault,guardedSealProof:retainedSeal,...(prior.schedulerTriggerStopKey?{schedulerStopProof:retainedStop}:{})});return {epoch:state.epoch,maintenance:true,outstanding:this.outstanding()};
  }
  /** Pause based on the exact v5 terminal; it never authorizes activation. */
  async pauseAfterDrainedGeneration(vault:VaultStopProof,stop:LocalStopProof,seal:DrainedGenerationSealProof):Promise<{epoch:number;maintenance:true;outstanding:number;quiescenceVerified:false;activationAuthorized:false}> {
    vault=snapshot(vault);stop=snapshot(stop);seal=snapshot(seal);const prior=this.read(),pin=prior?.generationSealProtocol,vpin=prior?.vaultStopProtocol,drain=prior?.drainedClaimsProtocol;
    const valid=async(v:VaultStopProof,t:LocalStopProof,p:DrainedGenerationSealProof,epoch:number)=>!!prior&&!!pin&&!!vpin&&!!drain&&!!prior.schedulerStopProtocol&&!!prior.schedulerTriggerStopKey&&!!v&&!!t&&Object.keys(t).sort().join(',')==='controlId,epoch,schedulerObjectId,signature,targetNamespace'&&!!p&&v.controlId===this.config.controlId&&v.targetNamespace===this.config.targetNamespace&&v.vaultObjectId===vpin.objectId&&v.epoch===epoch&&t.controlId===this.config.controlId&&t.targetNamespace===this.config.targetNamespace&&t.schedulerObjectId===prior.schedulerStopProtocol.objectId&&t.epoch===epoch&&p.authorityId===pin.authorityId&&p.sourceRoot===pin.sourceRoot&&p.generation===pin.generation&&p.controlId===this.config.controlId&&p.targetNamespace===this.config.targetNamespace&&p.controlEpoch===epoch&&p.bridgeObjectId===drain.bridgeObjectId&&p.vaultObjectId===drain.vaultObjectId&&p.vaultId===drain.vaultId&&p.stageKeyId===drain.stageKeyId&&p.bridgeReceiptKeyId===drain.bridgeReceiptKeyId&&p.vaultStopKeyId===drain.vaultStopKeyId&&p.vaultStopKeyId===await canonicalPublicKeyId(vpin.key)&&p.vaultStopSignature===v.signature&&await verifyVaultStop(v,vpin.key)&&await verifyLocalStop(t,prior.schedulerTriggerStopKey,triggerStopDomain)&&await verifyDrainedGenerationSeal(p,pin.key);
    if(this.config.drainedClaimsEnabled!==true||!prior)fail('drained generation proof unavailable');
    if(prior.maintenance){
      if(prior.pending!==null || prior.lease!==null || prior.epoch<2 || !await valid(vault,stop,seal,prior.epoch-1))fail('drained generation proof unavailable');
      let event:unknown;try{event=JSON.parse(prior.lastBody);}catch{return fail('drained generation proof unavailable');}
      if(!Array.isArray(event)||event[0]!==DRAINED_CLAIMS_SEAL_DOMAIN||event[5]!=='pause'||!event[6]||typeof event[6]!=='object'||Array.isArray(event[6]))fail('drained generation proof unavailable');
      const action=event[6],oldVault=action.vaultStopProof as VaultStopProof|undefined,oldStop=action.schedulerStopProof as LocalStopProof|undefined,oldSeal=action.drainedSealProof as DrainedGenerationSealProof|undefined;
      if(Object.keys(action).sort().join(',')!=='admissionEpoch,drainedSealProof,kind,running,schedulerStopProof,sealHead,sealSequence,vaultStopProof'||action.kind!=='pause'||action.running!==true||action.admissionEpoch!==prior.epoch-1||!oldVault||!oldStop||!oldSeal||action.sealSequence!==seal.sealSequence||action.sealHead!==seal.sealHead||JSON.stringify(drainedSealFields(oldSeal))!==JSON.stringify(drainedSealFields(seal))||!await valid(oldVault,oldStop,oldSeal,prior.epoch-1))fail('drained generation proof unavailable');
      const rows=await this.stable(prior);this.sameRows(prior,rows);return {epoch:prior.epoch,maintenance:true,outstanding:prior.outstanding,quiescenceVerified:false,activationAuthorized:false};
    }
    if(!await valid(vault,stop,seal,prior.epoch))fail('drained generation proof unavailable');
    let keptVault=vault,keptStop=stop,keptSeal=seal;
    if(prior.pending!==null){const pending=prior.pending,oldVault=pending.vaultStopProof,oldStop=pending.schedulerStopProof,oldSeal=pending.drainedSealProof;if(pending.kind!=='pause'||pending.running!==true||pending.admissionEpoch!==prior.epoch||!oldVault||!oldStop||!oldSeal||pending.sealSequence!==seal.sealSequence||pending.sealHead!==seal.sealHead||JSON.stringify(drainedSealFields(oldSeal))!==JSON.stringify(drainedSealFields(seal))||!await valid(oldVault,oldStop,oldSeal,prior.epoch))fail('pending drained seal differs');keptVault=oldVault;keptStop=oldStop;keptSeal=oldSeal;}
    this.same(prior);const state=await this.advance({kind:'pause',running:true,admissionEpoch:prior.epoch,sealSequence:keptSeal.sealSequence,sealHead:keptSeal.sealHead,vaultStopProof:keptVault,drainedSealProof:keptSeal,schedulerStopProof:keptStop});return {epoch:state.epoch,maintenance:true,outstanding:this.outstanding(),quiescenceVerified:false,activationAuthorized:false};
  }
  async acquireMigration(input:{id:string;capability:string;contextDigest:string}):Promise<{id:string;epoch:number}> {
    input=snapshot(input);
    if (!input || !ident(input.id) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability) || typeof input.contextDigest !== 'string' || !tagged(input.contextDigest)) fail('invalid migration lease');
    const before=this.read(); if(!before || before.runningFinishProtocol===1 || !before.maintenance || this.outstanding()!==0) fail('migration lease unavailable');
    if(before.lease) return this.assertMigration(input);
    const history=await this.currentHistory();
    if(!history || history.restoreAuthorized!==false || !Number.isSafeInteger(history.revision) || history.revision<1 || !tagged(history.digest) || !ident(history.anchorId)) fail('history differs');
    this.same(before);
    const verifier=await hmac(this.config.admissionKey,['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,input.id,before.epoch,input.capability,input.contextDigest]);
    const state=await this.advance({kind:'migration',id:input.id,revision:history.revision,digest:history.digest,anchorId:history.anchorId,contextDigest:input.contextDigest,verifier});
    this.same(state); return this.assertMigration(input);
  }
  async assertMigration(input:{id:string;capability:string;contextDigest:string;epoch?:number}):Promise<{id:string;epoch:number}> {
    input=snapshot(input);
    if(!input || !ident(input.id) || typeof input.capability !== 'string' || !capabilityPattern.test(input.capability) || typeof input.contextDigest !== 'string' || !tagged(input.contextDigest)) fail('invalid migration lease');
    const state=this.read(); if(!state || state.runningFinishProtocol===1) fail('migration lease unavailable'); const admissions=await this.stable(state);
    const lease=state.lease;
    if(!state.maintenance || state.outstanding!==0 || !lease || lease.kind!=='migration' || lease.id!==input.id || lease.contextDigest!==input.contextDigest || (input.epoch!==undefined && input.epoch!==lease.epoch)) fail('migration lease unavailable');
    const fields=['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,input.id,lease.epoch,input.capability,input.contextDigest];
    if(!await verifyHmac(this.config.admissionKey,fields,lease.migrationVerifier!)) fail('migration lease unavailable');
    const history=await this.currentHistory();
    if(!history || history.restoreAuthorized!==false || history.revision!==lease.revision || history.digest!==lease.digest || history.anchorId!==lease.anchorId) fail('history changed');
    this.sameRows(state,admissions); return {id:lease.id,epoch:lease.epoch};
  }
  async bindMigrationEvidence(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}):Promise<void> {
    input=snapshot(input);
    if(!input || typeof input.evidenceDigest !== 'string' || !tagged(input.evidenceDigest)) fail('invalid migration evidence');
    let before=this.read(); if(!before || !before.lease || before.lease.kind!=='migration') fail('migration lease unavailable');
    if(before.pending) {
      // Only replay the exact pending journal action with the same lease
      // capability. This reconciles a lost immutable write acknowledgement.
      if(before.pending.kind!=='migration-evidence' || before.pending.id!==input.id || before.pending.evidenceDigest!==input.evidenceDigest || !before.maintenance || before.outstanding!==0 || before.lease.id!==input.id || before.lease.epoch!==input.epoch || before.lease.contextDigest!==input.contextDigest) fail('migration evidence unavailable');
      const fields=['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,input.id,input.epoch,input.capability,input.contextDigest];
      if(!await verifyHmac(this.config.admissionKey,fields,before.lease.migrationVerifier!)) fail('migration lease unavailable');
      const admissions=await this.verifyCurrent(before); const history=await this.currentHistory();
      if(!history || history.restoreAuthorized!==false || history.revision!==before.lease.revision || history.digest!==before.lease.digest || history.anchorId!==before.lease.anchorId) fail('history changed');
      this.sameRows(before,admissions); const after=await this.advance({kind:'migration-evidence',id:input.id,evidenceDigest:input.evidenceDigest});
      this.same(after); await this.assertMigration(input); return;
    }
    await this.assertMigration(input); before=this.read(); if(!before || !before.lease || before.lease.kind!=='migration') fail('migration lease unavailable');
    if(before.lease.evidenceDigest!==undefined) { if(before.lease.evidenceDigest!==input.evidenceDigest) fail('migration evidence differs'); return; }
    const after=await this.advance({kind:'migration-evidence',id:input.id,evidenceDigest:input.evidenceDigest});
    this.same(after); await this.assertMigration(input);
  }

  async reconcileMigrationEvidence(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}):Promise<void> {
    input=snapshot(input);
    const state=this.read(); if(!state) fail('migration lease unavailable');
    if(!state.pending) { await this.assertMigration(input); return; }
    await this.bindMigrationEvidence(input);
  }

  async assertMigrationEvidence(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}):Promise<void> {
    input=snapshot(input);
    if(!input||!tagged(input.evidenceDigest)) fail('migration evidence unavailable');
    await this.assertMigration(input); const state=this.read();
    if(!state || state.lease?.kind!=='migration' || state.lease.evidenceDigest!==input.evidenceDigest) fail('migration evidence unavailable');
    this.same(state);
  }

  /** Consume a unique Scheduler guard while the exact migration evidence and lease remain held.
   * A lost marker acknowledgement is not replayed; the claim remains quarantined. */
  async claimSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;priorIndexClaimId?:string;priorIndexPostDigest?:string}):Promise<{claimed:true;activationAuthorized:false}> {
    input=snapshot(input);
    if(!input || !ident(input.indexClaimId) || !tagged(input.indexGuardTag) || ((input.priorIndexClaimId===undefined)!==(input.priorIndexPostDigest===undefined)) || (input.priorIndexClaimId!==undefined && (!ident(input.priorIndexClaimId) || !tagged(input.priorIndexPostDigest)))) fail('index claim unavailable');
    await this.assertMigrationEvidence(input);
    let state=this.read();if(!state||state.lease?.kind!=='migration')fail('migration lease unavailable');
    const prior=state.lease.indexClaim;
    if(prior?.postDigest!==undefined) {
      if(prior.id!==input.priorIndexClaimId || prior.postDigest!==input.priorIndexPostDigest || prior.id===input.indexClaimId) fail('index predecessor differs');
    } else if(input.priorIndexClaimId!==undefined) fail('index predecessor unavailable');
    const action:Action={kind:'scheduler-index-claim',id:input.id,admissionEpoch:input.epoch,contextDigest:input.contextDigest,evidenceDigest:input.evidenceDigest,indexClaimId:input.indexClaimId,indexGuardTag:input.indexGuardTag,...(input.priorIndexClaimId===undefined?{}:{priorIndexClaimId:input.priorIndexClaimId,priorIndexPostDigest:input.priorIndexPostDigest})};
    const path=`v2-control-index-claims/${this.config.controlId}/${encodeURIComponent(input.indexClaimId)}.json`;
    if(!prior || prior.postDigest!==undefined) {if(await this.archive.head(path))fail('index claim already consumed');this.same(state);state=await this.advance(action);}
    if(state.lease?.indexClaim?.id!==input.indexClaimId || state.lease.indexClaim.guardTag!==input.indexGuardTag || state.lease.indexClaim.postDigest!==undefined)fail('index claim differs');
    const fields=['cygnus.v2-operations.index-claim.v1',this.config.controlId,this.config.targetNamespace,input.id,input.epoch,input.evidenceDigest,input.indexClaimId,input.indexGuardTag,state.seq,state.head];
    const body=JSON.stringify([...fields,await hmac(this.config.historyKey,fields)]);
    let result:unknown;try{result=await this.archive.put(path,body,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{return fail('index claim response unavailable');}
    if(!result || !await this.readExact(path,body))fail('index claim already consumed or unavailable');
    await this.assertMigrationEvidence(input);
    const after=this.read();if(!after || JSON.stringify(after)!==JSON.stringify(state))fail('index claim state changed');
    return {claimed:true,activationAuthorized:false};
  }

  /** Record only an exact independently authenticated poststate. This does not release the migration lease. */
  async completeSchedulerIndex(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string;indexClaimId:string;indexGuardTag:string;indexPostDigest:string}):Promise<{completed:true;activationAuthorized:false}> {
    input=snapshot(input);
    if(!input||!ident(input.indexClaimId)||!tagged(input.indexGuardTag)||!tagged(input.indexPostDigest))fail('index completion unavailable');
    let state=this.read();if(!state||state.lease?.kind!=='migration'||state.lease.id!==input.id||state.lease.epoch!==input.epoch||state.lease.contextDigest!==input.contextDigest||state.lease.evidenceDigest!==input.evidenceDigest||!tagged(input.evidenceDigest)||state.lease.indexClaim?.id!==input.indexClaimId||state.lease.indexClaim.guardTag!==input.indexGuardTag)fail('index completion unavailable');
    const claim=state.lease.indexClaim,claimSeq=claim.postDigest===undefined?state.seq:claim.claimSeq!,claimHead=claim.postDigest===undefined?state.head:claim.claimHead!;
    if(claim.postDigest!==undefined && claim.postDigest!==input.indexPostDigest)fail('index poststate differs');
    const markerFields=['cygnus.v2-operations.index-claim.v1',this.config.controlId,this.config.targetNamespace,input.id,input.epoch,input.evidenceDigest,input.indexClaimId,input.indexGuardTag,claimSeq,claimHead];
    const marker=JSON.stringify([...markerFields,await hmac(this.config.historyKey,markerFields)]),path=`v2-control-index-claims/${this.config.controlId}/${encodeURIComponent(input.indexClaimId)}.json`;
    if(!await this.readExact(path,marker))fail('index claim marker unavailable');
    const action:Action={kind:'scheduler-index-complete',id:input.id,admissionEpoch:input.epoch,contextDigest:input.contextDigest,evidenceDigest:input.evidenceDigest,indexClaimId:input.indexClaimId,indexGuardTag:input.indexGuardTag,indexPostDigest:input.indexPostDigest,indexClaimSeq:claimSeq,indexClaimHead:claimHead};
    if(state.pending){
      if(JSON.stringify(state.pending)!==JSON.stringify(action)||!capabilityPattern.test(input.capability))fail('index completion pending differs');
      const fields=['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,input.id,input.epoch,input.capability,input.contextDigest];
      if(!await verifyHmac(this.config.admissionKey,fields,state.lease.migrationVerifier!))fail('migration lease unavailable');
      const admissions=await this.verifyCurrent(state),history=await this.currentHistory();
      if(!history||history.restoreAuthorized!==false||history.revision!==state.lease.revision||history.digest!==state.lease.digest||history.anchorId!==state.lease.anchorId||await this.archive.head(this.key(state.seq+2)))fail('history changed');
      this.sameRows(state,admissions);state=await this.advance(action);
    } else {
      await this.assertMigrationEvidence(input);this.same(state);
      if(claim.postDigest===undefined)state=await this.advance(action);
    }
    await this.assertMigrationEvidence(input);
    if(!state.lease?.indexClaim || state.lease.indexClaim.postDigest!==input.indexPostDigest || JSON.stringify(this.read())!==JSON.stringify(state))fail('index completion changed');
    return {completed:true,activationAuthorized:false};
  }

  /** Read-only proof permits an exact pending legacy event to be reconciled. */
  async assertRetirementEvidence(input:{id:string;epoch:number;capability:string;contextDigest:string;evidenceDigest:string}):Promise<void> {
    input=snapshot(input);
    const state=this.read();if(!state) fail('migration evidence unavailable');
    if(!state.pending) return this.assertMigrationEvidence(input);
    if(state.pending.kind!=='legacy-import' || !state.maintenance || state.outstanding!==0 || state.lease?.kind!=='migration' || state.lease.id!==input.id || state.lease.epoch!==input.epoch || state.lease.contextDigest!==input.contextDigest || state.lease.evidenceDigest!==input.evidenceDigest || !capabilityPattern.test(input.capability)) fail('migration evidence unavailable');
    const fields=['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,input.id,input.epoch,input.capability,input.contextDigest];
    if(!await verifyHmac(this.config.admissionKey,fields,state.lease.migrationVerifier!)) fail('migration evidence unavailable');
    const admissions=await this.verifyCurrent(state),history=await this.currentHistory();
    if(!history || history.restoreAuthorized!==false || history.revision!==state.lease.revision || history.digest!==state.lease.digest || history.anchorId!==state.lease.anchorId || await this.archive.head(this.key(state.seq+2))) fail('migration evidence unavailable');
    this.sameRows(state,admissions);
  }

  /** Stages legacy IDs as permanently unusable rows under the held gate.
   * The unresolved owner is not a statement that the v1 request stopped. */
  async importLegacyAdmissions(input:LegacyInput):Promise<{nextOffset:number;total:number;unresolved:number;complete:boolean;quiescenceVerified:false;activationAuthorized:false}> {
    try {input=snapshot(input);} catch {return fail('legacy import unavailable');}
    if(this.read()?.quarantineSeed!==undefined || !this.legacy || !input || !input.lease || !ident(input.lease.id) || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || !capabilityPattern.test(input.lease.capability) || typeof input.retirementId!=='string' || !/^[0-9a-f-]{36}$/i.test(input.retirementId) || !Number.isSafeInteger(input.offset) || input.offset<0 || !input.bundle || typeof input.bundle.operationsSnapshot!=='string' || encoder.encode(input.bundle.operationsSnapshot).byteLength>2_000_000 || !/^sha256:[0-9a-f]{64}$/.test(input.bundle.fields?.operationsDigest)) fail('legacy import unavailable');
    const proof={lease:input.lease,bundle:input.bundle};
    const assertProof=async()=>{
      await this.legacy!.assertRetiredBound(proof);
      const result=await this.legacy!.observe({retirementId:input.retirementId,bundle:input.bundle});
      if(!result || result.observed!==true || result.unresolvedAdmissions!==1 || result.topologyVerified!==false || result.quiescenceVerified!==false || result.externalWriterFenceVerified!==false || result.credentialFenceVerified!==false || result.currentSourceVerified!==false || result.restoreAuthorized!==false || result.importAuthorized!==false || result.activationAuthorized!==false) fail('legacy import proof unavailable');
    };
    await assertProof();
    let inventory:unknown;try{inventory=JSON.parse(input.bundle.operationsSnapshot);}catch{return fail('legacy inventory unavailable');}
    if(!Array.isArray(inventory) || inventory.length!==2 || inventory[0]!=='cygnus.v1-ledger-inventory.v2' || JSON.stringify(inventory)!==input.bundle.operationsSnapshot || !Array.isArray(inventory[1])) fail('legacy inventory unavailable');
    const table=inventory[1].filter((x:unknown)=>Array.isArray(x)&&x[0]==='admissions');
    if(table.length!==1 || !Array.isArray(table[0][1]) || table[0][1].length>1000) fail('legacy inventory unavailable');
    const source=table[0][1] as Array<{id:string;epoch:number;kind:string;completed:number}>;
    if(source.some((r,i)=>!r || !ident(r.id) || !Number.isSafeInteger(r.epoch) || r.epoch<1 || typeof r.kind!=='string' || !r.kind || r.kind.length>256 || ![0,1].includes(r.completed) || (i>0 && source[i-1].id>=r.id)) || source.filter(r=>r.completed===0).length!==1) fail('legacy inventory unavailable');
    const expected:AdmissionRow[]=[];
    for(const r of source) expected.push({id:r.id,epoch:r.epoch,kind:r.kind,owner:r.completed===0?LEGACY_UNRESOLVED:LEGACY_DONE,verifier:await hmac(this.config.admissionKey,['cygnus.v2-operations.legacy-admission.v1',this.config.controlId,this.config.targetNamespace,input.lease.id,input.lease.epoch,input.retirementId,input.bundle.fields.operationsDigest,r]),completed:2});
    const state=this.read();if(!state || state.lease?.kind!=='migration' || state.lease.id!==input.lease.id || state.lease.epoch!==input.lease.epoch) fail('legacy import unavailable');
    const existing=this.admissionRows().filter(row=>row.owner!==LEGACY_QUARANTINE);
    if(existing.some(r=>![LEGACY_DONE,LEGACY_UNRESOLVED].includes(r.owner)) || existing.length>expected.length || JSON.stringify(existing)!==JSON.stringify(expected.slice(0,existing.length)) || input.offset>existing.length || input.offset>expected.length || (input.offset%8!==0 && input.offset!==expected.length)) fail('legacy import prefix differs');
    const end=Math.min(input.offset+8,expected.length);
    if(input.offset===existing.length && end>input.offset) {
      await this.advance({kind:'legacy-import',id:input.lease.id,legacyRows:expected.slice(input.offset,end)});
    } else if(end>existing.length) fail('legacy import offset differs');
    await assertProof();
    const after=this.read();if(!after || after.pending || JSON.stringify(this.admissionRows().filter(row=>row.owner!==LEGACY_QUARANTINE))!==JSON.stringify(expected.slice(0,Math.max(existing.length,end)))) fail('legacy import changed');
    return {nextOffset:end,total:expected.length,unresolved:1,complete:end===expected.length,quiescenceVerified:false,activationAuthorized:false};
  }

  /** Seed mode must keep using the exact capture whose keyed inventory is
   * rechecked by currentHistory() against the authenticated quarantine reader. */
  private assertSeedCapture(state:State, value:{sourceNamespace:string;targetNamespace:string;retirementId:string;commitment:string;count:number}):void {
    const pin=state.quarantineSeed?.identity;if(!pin)return;
    if(value.sourceNamespace!==pin.sourceNamespace||value.targetNamespace!==pin.targetNamespace||value.retirementId!==pin.retirementId||value.commitment!==pin.commitment||value.count!==pin.count)fail('quarantine seed capture differs');
  }
  private assertSeedCheckpoint(state:State, context:RetiredCheckpointContext):void {
    const pin=state.quarantineSeed;
    if(pin?.kind==='quarantine-seed-v2'){
      const multi=context as RetiredMultiCheckpointContext;
      if(!pin.identity.v2 || multi.multiSeedDigest!==pin.digest || JSON.stringify(multi.multiSeedIdentity)!==JSON.stringify(pin.identity) || context.totalAdmissions!==pin.identity.count+pin.identity.v2.count || multi.sourceCurrentVerified!==false || multi.indexEnforced!==false || multi.issuerInventoryVerified!==false || multi.restoreAuthorized!==false)fail('multi-source checkpoint differs');
      this.assertSeedCapture(state,{sourceNamespace:context.sourceNamespace,targetNamespace:context.targetNamespace,retirementId:context.retirementId,commitment:context.quarantineCommitment,count:pin.identity.count});return;
    }
    if('multiSeedDigest' in context || 'multiSeedIdentity' in context)fail('checkpoint format differs');
    this.assertSeedCapture(state,{sourceNamespace:context.sourceNamespace,targetNamespace:context.targetNamespace,retirementId:context.retirementId,commitment:context.quarantineCommitment,count:context.totalAdmissions});
  }
  private async assertMultiLegacyRows(state:State,q:QuarantineObservation):Promise<void>{
    if(state.quarantineSeed?.kind!=='quarantine-seed-v2')return;
    if(!this.config.multiRowsKey||!Array.isArray(q.unresolvedAdmissions)||q.unresolvedAdmissions.length!==state.quarantineSeed.identity.count||q.unresolvedAdmissions.some((r,i)=>!r||Object.keys(r).sort().join(',')!=='epoch,id,kind'||!quarantineId(r.id)||!quarantineId(r.kind)||!Number.isSafeInteger(r.epoch)||r.epoch<1||(i>0&&binaryCompare(q.unresolvedAdmissions[i-1].id,r.id)>=0)))fail('legacy inventory differs');
    if(await hmac(this.config.multiRowsKey,['cygnus.v2-control.multi-legacy-rows.v1',this.config.controlId,this.config.targetNamespace,state.quarantineSeed.identity.sourceNamespace,state.quarantineSeed.identity.retirementId,q.commitment,q.unresolvedAdmissions])!==state.quarantineSeed.identity.legacyRowsCommitment)fail('legacy rows commitment differs');
  }

  /** Rebuild collision-safe, provenance-bound v2 tombstones from the encrypted
   * retained manifest. The original fields remain in that manifest. */
  private async multiExpected(lease:QuarantineInput['lease']):Promise<{state:State;expected:AdmissionRow[];legacy:QuarantineObservation}> {
    if(!this.multi||!this.quarantine)fail('multi-source inventory unavailable');
    await this.assertRetirementEvidence(lease);const state=this.read(),pin=state?.quarantineSeed;
    if(!state||!pin||pin.kind!=='quarantine-seed-v2'||!pin.identity.v2)fail('multi-source seed unavailable');
    const observed=await this.multi.readV2();
    if(!observed||Object.keys(observed).sort().join(',')!=='activationAuthorized,currentSourceVerified,historical,identity,quiescenceVerified,rows'||observed.historical!==true||observed.currentSourceVerified!==false||observed.quiescenceVerified!==false||observed.activationAuthorized!==false||!validSourceSeed(observed.identity,this.config.quarantineSeed?.v2)||JSON.stringify(observed.identity)!==JSON.stringify(pin.identity.v2)||!Array.isArray(observed.rows)||observed.rows.length!==pin.identity.v2.count||observed.rows.length>256||observed.rows.some((r,i)=>!r||Object.keys(r).sort().join(',')!=='completed,epoch,id,kind,owner,verifier'||!quarantineId(r.id)||!quarantineId(r.kind)||!ident(r.owner)||!Number.isSafeInteger(r.epoch)||r.epoch<1||![0,1,2].includes(r.completed)||!tagged(r.verifier)||(i>0&&binaryCompare(observed.rows[i-1].id,r.id)>=0))||encoder.encode(JSON.stringify(observed.rows)).length>262144)fail('multi-source inventory differs');
    const value=snapshot(observed);
    const seen=await this.quarantine.read({retirementId:pin.identity.retirementId});
    if(!seen||Object.keys(seen).sort().join(',')!=='activationAuthorized,commitment,credentialFenceVerified,currentSourceVerified,externalWriterFenceVerified,importAuthorized,provisional,quiescenceVerified,restoreAuthorized,retained,retirementId,sourceNamespace,unresolvedAdmissions'||seen.retained!==true||seen.provisional!==true||seen.sourceNamespace!==pin.identity.sourceNamespace||seen.retirementId!==pin.identity.retirementId||seen.commitment!==pin.identity.commitment||seen.quiescenceVerified!==false||seen.externalWriterFenceVerified!==false||seen.credentialFenceVerified!==false||seen.currentSourceVerified!==false||seen.restoreAuthorized!==false||seen.importAuthorized!==false||seen.activationAuthorized!==false||!Array.isArray(seen.unresolvedAdmissions)||seen.unresolvedAdmissions.length!==pin.identity.count||seen.unresolvedAdmissions.some((r,i)=>!r||Object.keys(r).sort().join(',')!=='epoch,id,kind'||!quarantineId(r.id)||!quarantineId(r.kind)||!Number.isSafeInteger(r.epoch)||r.epoch<1||(i>0&&binaryCompare(seen.unresolvedAdmissions[i-1].id,r.id)>=0)))fail('legacy inventory differs');
    const q=snapshot(seen);
    if(!this.config.multiRowsKey||await hmac(this.config.multiRowsKey,['cygnus.v2-control.multi-legacy-rows.v1',this.config.controlId,this.config.targetNamespace,pin.identity.sourceNamespace,pin.identity.retirementId,q.commitment,q.unresolvedAdmissions])!==pin.identity.legacyRowsCommitment)fail('legacy rows commitment differs');
    const used=new Set(q.unresolvedAdmissions.map(r=>r.id)),bases=new Set<string>(),expected:AdmissionRow[]=[];
    for(let i=0;i<value.rows.length;i++){
      const row=value.rows[i];if(!row||Object.keys(row).sort().join(',')!=='completed,epoch,id,kind,owner,verifier'||!quarantineId(row.id)||!quarantineId(row.kind)||!ident(row.owner)||!Number.isSafeInteger(row.epoch)||row.epoch<1||![0,1,2].includes(row.completed)||!tagged(row.verifier)||(i>0&&binaryCompare(value.rows[i-1].id,row.id)>=0))fail('source admission invalid');
      const digest=await hmac(this.config.admissionKey,['cygnus.v2-operations.source-quarantine-id.v1',this.config.controlId,this.config.targetNamespace,pin.identity.v2.controlId,pin.identity.v2.targetNamespace,pin.identity.v2.objectId,row.id]);
      const base=`qv2:${digest.slice('hmac-sha256:v2:'.length)}`;if(bases.has(base))fail('source admission identity collision');bases.add(base);
      let selected=base;for(let n=1;used.has(selected);n++){if(n>100)fail('source admission identity collision');selected=`${base}:${n}`;}used.add(selected);
      const verifier=await hmac(this.config.admissionKey,['cygnus.v2-operations.source-quarantine-row.v1',this.config.controlId,this.config.targetNamespace,pin.digest,pin.identity.v2,selected,row]);
      expected.push({id:selected,epoch:row.epoch,kind:'source-v2-admission',owner:SOURCE_V2_QUARANTINE,verifier,completed:2});
    }
    if(!this.config.multiRowsKey||await hmac(this.config.multiRowsKey,['cygnus.v2-control.multi-source-rows.v1',this.config.controlId,this.config.targetNamespace,value.rows])!==pin.identity.v2.rowsCommitment)fail('source rows commitment differs');
    await this.assertRetirementEvidence(lease);this.same(state);return {state,expected,legacy:q};
  }

  /** Exact historical union only; no source drain or activation proof. */
  async assertMultiQuarantineImported(input:Parameters<V2OperationsControl['assertQuarantineImported']>[0]) {
    input=snapshot(input);
    if(!input || Object.keys(input).sort().join(',')!=='commitment,lease,retirementId,sourceNamespace,targetNamespace,unresolvedAdmissions' || !Array.isArray(input.unresolvedAdmissions) || input.targetNamespace!==this.config.targetNamespace || input.sourceNamespace!==this.quarantine?.sourceNamespace)fail('multi-source binding unavailable');
    const first=await this.multiExpected(input.lease),pin=first.state.quarantineSeed;
    if(first.state.pending || pin?.kind!=='quarantine-seed-v2' || first.legacy.retirementId!==input.retirementId || first.legacy.sourceNamespace!==input.sourceNamespace || first.legacy.commitment!==input.commitment || JSON.stringify(first.legacy.unresolvedAdmissions)!==JSON.stringify(input.unresolvedAdmissions))fail('multi-source binding differs');
    const legacy:AdmissionRow[]=[];
    for(const row of first.legacy.unresolvedAdmissions)legacy.push({id:row.id,epoch:row.epoch,kind:row.kind,owner:LEGACY_QUARANTINE,verifier:await hmac(this.config.admissionKey,['cygnus.v2-operations.quarantine-admission.v1',this.config.controlId,this.config.targetNamespace,input.lease.id,input.lease.epoch,input.sourceNamespace,input.retirementId,input.commitment,row]),completed:2});
    const expected=[...legacy,...first.expected].sort((a,b)=>binaryCompare(a.id,b.id));
    if(JSON.stringify(this.admissionRows())!==JSON.stringify(expected))fail('multi-source imported set differs');
    const second=await this.multiExpected(input.lease);
    if(JSON.stringify(second)!==JSON.stringify(first) || JSON.stringify(this.admissionRows())!==JSON.stringify(expected))fail('multi-source evidence changed');
    this.same(first.state);
    return {matched:true as const,seedDigest:pin.digest,legacyImported:true as const,sourceV2Imported:true as const,sourceCurrentVerified:false as const,indexEnforced:false as const,issuerInventoryVerified:false as const,quiescenceVerified:false as const,restoreAuthorized:false as const,activationAuthorized:false as const};
  }

  /** Import source v2 rows only as inert quarantined tombstones. */
  async importMultiSourceAdmissions(input:{lease:QuarantineInput['lease'];offset:number}):Promise<{nextOffset:number;total:number;complete:boolean;legacyImportVerified:false;indexEnforced:false;issuerInventoryVerified:false;quiescenceVerified:false;activationAuthorized:false}> {
    input=snapshot(input);if(!input||Object.keys(input).sort().join(',')!=='lease,offset'||!Number.isSafeInteger(input.offset)||input.offset<0)fail('multi-source import unavailable');
    const {expected}=await this.multiExpected(input.lease),existing=this.admissionRows(),byId=new Map(existing.map(row=>[row.id,row]));let prefix=0,missing=false;
    for(const row of expected){const current=byId.get(row.id);if(current&&JSON.stringify(current)!==JSON.stringify(row))fail('source admission conflicts');if(current){if(missing)fail('source admission prefix differs');prefix++;}else missing=true;}
    if(input.offset>prefix||input.offset>expected.length||(input.offset%8!==0&&input.offset!==expected.length))fail('source admission offset differs');
    const end=Math.min(input.offset+8,expected.length);
    if(input.offset===prefix&&end>input.offset)await this.advance({kind:'legacy-import',id:input.lease.id,legacyRows:expected.slice(input.offset,end)});else if(end>prefix)fail('source admission prefix differs');
    const after=await this.multiExpected(input.lease);if(JSON.stringify(after.expected)!==JSON.stringify(expected))fail('source admission evidence changed');const current=this.read();if(!current||current.pending)fail('source admission import changed');
    const actual=new Map(this.admissionRows().map(row=>[row.id,row]));for(const row of expected.slice(0,Math.max(prefix,end)))if(JSON.stringify(actual.get(row.id))!==JSON.stringify(row))fail('source admission import changed');
    return {nextOffset:end,total:expected.length,complete:end===expected.length,legacyImportVerified:false,indexEnforced:false,issuerInventoryVerified:false,quiescenceVerified:false,activationAuthorized:false};
  }

  async assertSourceV2Imported(input:{lease:QuarantineInput['lease']}):Promise<{matched:true;legacyImportVerified:false;sourceCurrentVerified:false;indexEnforced:false;issuerInventoryVerified:false;quiescenceVerified:false;restoreAuthorized:false;activationAuthorized:false}> {
    input=snapshot(input);if(!input||Object.keys(input).sort().join(',')!=='lease')fail('multi-source import unavailable');const {state,expected}=await this.multiExpected(input.lease);
    const actual=this.admissionRows().filter(row=>row.owner===SOURCE_V2_QUARANTINE).sort((a,b)=>binaryCompare(a.id,b.id)),ordered=[...expected].sort((a,b)=>binaryCompare(a.id,b.id));
    if(JSON.stringify(actual)!==JSON.stringify(ordered))fail('source admission import differs');this.same(state);
    return {matched:true,legacyImportVerified:false,sourceCurrentVerified:false,indexEnforced:false,issuerInventoryVerified:false,quiescenceVerified:false,restoreAuthorized:false,activationAuthorized:false};
  }

  /** Add exact historical unresolved IDs as permanent quarantine tombstones.
   * Provisional evidence never proves old-writer drain or authorizes release. */
  async importQuarantinedAdmissions(input:QuarantineInput):Promise<{nextOffset:number;total:number;complete:boolean;quiescenceVerified:false;activationAuthorized:false}> {
    input=snapshot(input);
    if(!this.quarantine||!input||!input.lease||!ident(input.lease.id)||!Number.isSafeInteger(input.lease.epoch)||input.lease.epoch<1||!capabilityPattern.test(input.lease.capability)||!tagged(input.lease.contextDigest)||!tagged(input.lease.evidenceDigest)||typeof input.retirementId!=='string'||!/^[0-9a-f-]{36}$/i.test(input.retirementId)||!Number.isSafeInteger(input.offset)||input.offset<0)fail('quarantine import unavailable');
    const proof=async()=>{await this.assertRetirementEvidence(input.lease);let x=await this.quarantine!.read({retirementId:input.retirementId});
      if(!x||x.retained!==true||x.provisional!==true||!/^sha256:[0-9a-f]{64}$/.test(this.quarantine!.sourceNamespace)||x.sourceNamespace!==this.quarantine!.sourceNamespace||x.retirementId!==input.retirementId||!tagged(x.commitment)||x.quiescenceVerified!==false||x.externalWriterFenceVerified!==false||x.credentialFenceVerified!==false||x.currentSourceVerified!==false||x.restoreAuthorized!==false||x.importAuthorized!==false||x.activationAuthorized!==false||!Array.isArray(x.unresolvedAdmissions)||x.unresolvedAdmissions.length<1||x.unresolvedAdmissions.length>100)fail('quarantine evidence unavailable');
      const state=this.read();if(!state)fail('quarantine seed unavailable');this.assertSeedCapture(state,{sourceNamespace:x.sourceNamespace,targetNamespace:this.config.targetNamespace,retirementId:x.retirementId,commitment:x.commitment,count:x.unresolvedAdmissions.length});
      if(state.quarantineSeed?.kind==='quarantine-seed-v2'){if(Object.keys(x).sort().join(',')!=='activationAuthorized,commitment,credentialFenceVerified,currentSourceVerified,externalWriterFenceVerified,importAuthorized,provisional,quiescenceVerified,restoreAuthorized,retained,retirementId,sourceNamespace,unresolvedAdmissions'||x.unresolvedAdmissions.some((r,i)=>!r||Object.keys(r).sort().join(',')!=='epoch,id,kind'||!quarantineId(r.id)||!quarantineId(r.kind)||!Number.isSafeInteger(r.epoch)||r.epoch<1||(i>0&&binaryCompare(x.unresolvedAdmissions[i-1].id,r.id)>=0)))fail('legacy inventory differs');x=snapshot(x);await this.assertMultiLegacyRows(state,x);this.same(state);}
      await this.assertRetirementEvidence(input.lease);return x;};
    const observed=await proof(),source=observed.unresolvedAdmissions;
    if(source.some((row,i)=>!row||Object.keys(row).sort().join(',')!=='epoch,id,kind'||!quarantineId(row.id)||!Number.isSafeInteger(row.epoch)||row.epoch<1||!quarantineId(row.kind)||(i>0&&binaryCompare(source[i-1].id,row.id)>=0)))fail('quarantine inventory invalid');
    const expected:AdmissionRow[]=[];
    for(const row of source)expected.push({id:row.id,epoch:row.epoch,kind:row.kind,owner:LEGACY_QUARANTINE,verifier:await hmac(this.config.admissionKey,['cygnus.v2-operations.quarantine-admission.v1',this.config.controlId,this.config.targetNamespace,input.lease.id,input.lease.epoch,observed.sourceNamespace,input.retirementId,observed.commitment,row]),completed:2});
    const state=this.read();if(!state||state.lease?.kind!=='migration'||state.lease.id!==input.lease.id||state.lease.epoch!==input.lease.epoch)fail('quarantine lease unavailable');
    const existing=this.admissionRows(),byId=new Map(existing.map(row=>[row.id,row]));let prefix=0,missing=false;
    for(const row of expected){const current=byId.get(row.id);if(current&&JSON.stringify(current)!==JSON.stringify(row))fail('quarantine admission conflicts');if(current){if(missing)fail('quarantine prefix differs');prefix++;}else missing=true;}
    if(input.offset>prefix||input.offset>expected.length||(input.offset%8!==0&&input.offset!==expected.length))fail('quarantine offset differs');
    const end=Math.min(input.offset+8,expected.length);
    if(input.offset===prefix&&end>input.offset)await this.advance({kind:'legacy-import',id:input.lease.id,legacyRows:expected.slice(input.offset,end)});
    else if(end>prefix)fail('quarantine prefix differs');
    const afterProof=await proof();if(JSON.stringify(afterProof)!==JSON.stringify(observed))fail('quarantine evidence changed');
    const after=this.read();if(!after||after.pending)fail('quarantine import changed');const actual=new Map(this.admissionRows().map(row=>[row.id,row]));
    for(const row of expected.slice(0,Math.max(prefix,end)))if(JSON.stringify(actual.get(row.id))!==JSON.stringify(row))fail('quarantine import changed');
    return {nextOffset:end,total:expected.length,complete:end===expected.length,quiescenceVerified:false,activationAuthorized:false};
  }

  /** Verify a complete imported quarantine against a sealed export binding.
   * This read-only proof does not authorize a source drain or activation. */
  async assertQuarantineImported(input: {lease:QuarantineInput['lease'];retirementId:string;sourceNamespace:string;targetNamespace:string;commitment:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>}):Promise<{matched:true;quiescenceVerified:false;activationAuthorized:false}> {
    input=snapshot(input);
    if(!this.quarantine || !input || !Array.isArray(input.unresolvedAdmissions) || input.unresolvedAdmissions.length<1 || input.unresolvedAdmissions.length>100 || input.sourceNamespace!==this.quarantine.sourceNamespace || input.targetNamespace!==this.config.targetNamespace || !tagged(input.commitment))fail('quarantine binding unavailable');
    // Check the authenticated lease around a single retained quarantine read.
    // This is read-only and never calls the admission import method.
    await this.assertRetirementEvidence(input.lease);
    const state=this.read();if(!state || state.pending)fail('quarantine import changed');
    if(state.quarantineSeed?.kind==='quarantine-seed-v2')fail('multi-source combined proof unavailable');
    const observed=await this.quarantine.read({retirementId:input.retirementId});
    if(!observed||observed.retained!==true||observed.provisional!==true||observed.sourceNamespace!==input.sourceNamespace||observed.retirementId!==input.retirementId||observed.commitment!==input.commitment||observed.quiescenceVerified!==false||observed.externalWriterFenceVerified!==false||observed.credentialFenceVerified!==false||observed.currentSourceVerified!==false||observed.restoreAuthorized!==false||observed.importAuthorized!==false||observed.activationAuthorized!==false||!Array.isArray(observed.unresolvedAdmissions)||JSON.stringify(observed.unresolvedAdmissions)!==JSON.stringify(input.unresolvedAdmissions))fail('quarantine binding differs');
    this.assertSeedCapture(state,{sourceNamespace:observed.sourceNamespace,targetNamespace:input.targetNamespace,retirementId:observed.retirementId,commitment:observed.commitment,count:observed.unresolvedAdmissions.length});
    await this.assertMultiLegacyRows(state,snapshot(observed));this.same(state);
    if(input.unresolvedAdmissions.some((row,i)=>!row||Object.keys(row).sort().join(',')!=='epoch,id,kind'||!quarantineId(row.id)||!Number.isSafeInteger(row.epoch)||row.epoch<1||!quarantineId(row.kind)||(i>0&&binaryCompare(input.unresolvedAdmissions[i-1].id,row.id)>=0)))fail('quarantine inventory invalid');
    const expected:AdmissionRow[]=[];
    for(const row of input.unresolvedAdmissions) expected.push({id:row.id,epoch:row.epoch,kind:row.kind,owner:LEGACY_QUARANTINE,verifier:await hmac(this.config.admissionKey,['cygnus.v2-operations.quarantine-admission.v1',this.config.controlId,this.config.targetNamespace,input.lease.id,input.lease.epoch,input.sourceNamespace,input.retirementId,input.commitment,row]),completed:2});
    if(JSON.stringify(this.admissionRows().filter(row=>row.owner===LEGACY_QUARANTINE))!==JSON.stringify(expected))fail('quarantine imported set differs');
    await this.assertRetirementEvidence(input.lease);
    if(JSON.stringify(this.read())!==JSON.stringify(state) || JSON.stringify(this.admissionRows().filter(row=>row.owner===LEGACY_QUARANTINE))!==JSON.stringify(expected))fail('quarantine evidence changed');
    return {matched:true,quiescenceVerified:false,activationAuthorized:false};
  }

  /** Read-only checkpoint context. This is not a source-drain or release proof. */
  async captureRetiredCheckpointContext(source:{lease:QuarantineInput['lease'];exportId:string}):Promise<RetiredCheckpointContext> {
    return this.captureCheckpointContext(source,false);
  }
  async captureRetiredMultiCheckpointContext(source:{lease:QuarantineInput['lease'];exportId:string}):Promise<RetiredMultiCheckpointContext> {
    return await this.captureCheckpointContext(source,true) as RetiredMultiCheckpointContext;
  }
  private async captureCheckpointContext(source:{lease:QuarantineInput['lease'];exportId:string},multi:boolean):Promise<RetiredCheckpointContext|RetiredMultiCheckpointContext> {
    const input=snapshot(source),binding=this.retiredCheckpoint;
    if(!binding || !input || !input.lease || !ident(input.lease.id) || !Number.isSafeInteger(input.lease.epoch) || input.lease.epoch<1 || !capabilityPattern.test(input.lease.capability) || !tagged(input.lease.contextDigest) || !tagged(input.lease.evidenceDigest) || typeof input.exportId!=='string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(input.exportId)) fail('retired checkpoint unavailable');
    const schedulerObjectId=binding.schedulerObjectId();if(typeof schedulerObjectId!=='string'||!/^[0-9a-f]{64}$/.test(schedulerObjectId))fail('retired checkpoint unavailable');
    const read=async()=>{
      const item=snapshot(await binding.readStart({exportId:input.exportId}));
      if(!item || typeof item.cursor!=='string' || !item.cursor || !Number.isSafeInteger(item.end) || item.end<0 || item.end>4096 || !this.quarantine || item.sourceNamespace!==this.quarantine.sourceNamespace || typeof item.retirementId!=='string' || !/^[0-9a-f-]{36}$/i.test(item.retirementId) || typeof item.bookmark!=='string' || !item.bookmark || item.bookmark.length>1024 || !Number.isSafeInteger(item.epoch) || item.epoch<1 || !tagged(item.quarantineCommitment) || !tagged(item.manifestTag) || !Array.isArray(item.unresolvedAdmissions) || item.unresolvedAdmissions.length<1 || item.unresolvedAdmissions.length>100 || item.provisional!==true || item.quiescenceVerified!==false || item.currentSourceVerified!==false || item.topologyVerified!==false || item.archiveInventoryComplete!==false || item.restoreAuthorized!==false || item.activationAuthorized!==false) fail('retired checkpoint export unavailable');
      return item;
    };
    // readStart authenticates a retained sealed export. This is one sampled
    // observation; prepare later competes on its exact journal head. Export
    // immutability and old-binary/PITR fencing are independent prerequisites.
    const first=await read();
    const state=this.read();if(!state || state.pending || state.lease?.kind!=='migration' || state.lease.id!==input.lease.id || state.lease.epoch!==input.lease.epoch || state.lease.contextDigest!==input.lease.contextDigest || state.lease.evidenceDigest!==input.lease.evidenceDigest) fail('retired checkpoint lease unavailable');
    if((state.quarantineSeed?.kind==='quarantine-seed-v2')!==multi)fail('retired checkpoint format differs');
    this.assertSeedCapture(state,{sourceNamespace:first.sourceNamespace,targetNamespace:this.config.targetNamespace,retirementId:first.retirementId,commitment:first.quarantineCommitment,count:first.unresolvedAdmissions.length});
    const rows=await this.stable(state);
    const importInput={lease:input.lease,retirementId:first.retirementId,sourceNamespace:first.sourceNamespace,targetNamespace:this.config.targetNamespace,commitment:first.quarantineCommitment,unresolvedAdmissions:first.unresolvedAdmissions};
    if(multi)await this.assertMultiQuarantineImported(importInput);else await this.assertQuarantineImported(importInput);
    this.sameRows(state,rows);
    if(binding.schedulerObjectId()!==schedulerObjectId)fail('retired checkpoint export changed');
    const result:RetiredCheckpointContext={controlId:this.config.controlId,targetNamespace:this.config.targetNamespace,schedulerObjectId,leaseId:state.lease.id,leaseEpoch:state.lease.epoch,contextDigest:state.lease.contextDigest!,evidenceDigest:state.lease.evidenceDigest!,seq:state.seq,head:state.head,admissionSet:state.admissionSet,totalAdmissions:state.totalAdmissions,sourceNamespace:first.sourceNamespace,retirementId:first.retirementId,sourceBookmark:first.bookmark,sourceEpoch:first.epoch,quarantineCommitment:first.quarantineCommitment,manifestTag:first.manifestTag,exportId:input.exportId,exportEnd:first.end,quiescenceVerified:false,activationAuthorized:false};
    if(!multi)return result;const pin=state.quarantineSeed;if(!pin||pin.kind!=='quarantine-seed-v2'||!pin.identity.v2||state.totalAdmissions!==pin.identity.count+pin.identity.v2.count)fail('multi-source checkpoint differs');
    return {...result,multiSeedDigest:pin.digest,multiSeedIdentity:snapshot(pin.identity),sourceCurrentVerified:false,indexEnforced:false,issuerInventoryVerified:false,restoreAuthorized:false};
  }

  private async retiredProof(proof:string):Promise<unknown[]> {
    if(typeof proof!=='string'||proof.length>8192||!this.retiredCheckpoint?.publicKey)fail('retired proof unavailable');
    let fields:unknown;try{fields=JSON.parse(proof);}catch{return fail('retired proof invalid');}
    if(!Array.isArray(fields)||fields.length!==9||JSON.stringify(fields)!==proof||!['cygnus.retired-scheduler.checkpoint.v1','cygnus.retired-scheduler.checkpoint.multi.v1'].includes(fields[0])||typeof fields[1]!=='string'||fields[1]!==this.retiredCheckpoint.schedulerObjectId()||typeof fields[2]!=='string'||!fields[3]||typeof fields[3]!=='object'||!tagged(fields[4])||!tagged(fields[5])||typeof fields[6]!=='string'||!Number.isSafeInteger(fields[7])||typeof fields[8]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(fields[8]))fail('retired proof invalid');
    const current=this.read();if(!current || (fields[0]==='cygnus.retired-scheduler.checkpoint.multi.v1')!==(current.quarantineSeed?.kind==='quarantine-seed-v2'))fail('retired proof format differs');
    try {const encoded=this.retiredCheckpoint.publicKey(),raw=atob(encoded);if(btoa(raw)!==encoded)fail('retired proof key invalid');const key=await crypto.subtle.importKey('spki',Uint8Array.from(raw,c=>c.charCodeAt(0)),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);const sig=Uint8Array.from(fields[8].slice(18).match(/../g)!,x=>parseInt(x,16));if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,sig,encoder.encode(JSON.stringify(fields.slice(0,8)))))fail('retired proof invalid');} catch{return fail('retired proof unavailable');}
    return fields;
  }
  private async assertPendingRetired(state:State,lease:QuarantineInput['lease']):Promise<void> {
    if(!state.maintenance||state.outstanding!==0||state.lease?.kind!=='migration'||state.lease.id!==lease.id||state.lease.epoch!==lease.epoch||state.lease.contextDigest!==lease.contextDigest||state.lease.evidenceDigest!==lease.evidenceDigest)fail('retired lease unavailable');
    const fields=['cygnus.v2-operations.migration-lease.v1',this.config.controlId,this.config.targetNamespace,lease.id,lease.epoch,lease.capability,lease.contextDigest];
    if(!await verifyHmac(this.config.admissionKey,fields,state.lease.migrationVerifier!))fail('retired lease unavailable');
    const rows=await this.verifyCurrent(state),history=await this.currentHistory();
    if(!history||history.restoreAuthorized!==false||history.revision!==state.lease.revision||history.digest!==state.lease.digest||history.anchorId!==state.lease.anchorId)fail('history changed');this.sameRows(state,rows);
  }
  async assertRetiredPrepared(input:{lease:QuarantineInput['lease'];proof:string}):Promise<{prepared:true;seq:number;head:string;proof:string;activationAuthorized:false;restoreAuthorized:false}> {
    input=snapshot(input);if(!input||!input.lease)fail('retired prepare unavailable');const proof=await this.retiredProof(input.proof);await this.assertMigrationEvidence(input.lease);const state=this.read();
    if(!state||state.pending||state.retiredCheckpoint?.phase!=='prepared'||state.retiredCheckpoint.proof!==input.proof)fail('retired prepare unavailable');this.assertSeedCheckpoint(state,proof[3] as RetiredCheckpointContext);this.same(state);
    return {prepared:true,seq:state.seq,head:state.head,proof:input.proof,activationAuthorized:false,restoreAuthorized:false};
  }
  async prepareRetiredCheckpoint(input:{lease:QuarantineInput['lease'];proof:string}):Promise<{prepared:true;seq:number;head:string;proof:string;activationAuthorized:false;restoreAuthorized:false}> {
    input=snapshot(input);if(!input||!input.lease)fail('retired prepare unavailable');const proof=await this.retiredProof(input.proof),context=proof[3] as RetiredCheckpointContext;
    if(proof[2]!==context.exportId||proof[1]!==context.schedulerObjectId)fail('retired proof differs');
    let state=this.read();if(!state)fail('retired prepare unavailable');this.assertSeedCheckpoint(state,context);
    if(state.retiredCheckpoint?.phase==='prepared')return this.assertRetiredPrepared(input);
    const action:Action={kind:'retired-prepare',id:input.lease.id,admissionEpoch:input.lease.epoch,contextDigest:input.lease.contextDigest,evidenceDigest:input.lease.evidenceDigest,baseSeq:context.seq,baseHead:context.head,checkpointAdmissionSet:context.admissionSet,checkpointProof:input.proof};
    if(state.pending){if(JSON.stringify(state.pending)!==JSON.stringify(action))fail('retired prepare pending differs');await this.assertPendingRetired(state,input.lease);}
    else {const actual=proof[0]==='cygnus.retired-scheduler.checkpoint.multi.v1'?await this.captureRetiredMultiCheckpointContext({lease:input.lease,exportId:context.exportId}):await this.captureRetiredCheckpointContext({lease:input.lease,exportId:context.exportId});if(JSON.stringify(actual)!==JSON.stringify(context))fail('retired context differs');}
    state=await this.advance(action);this.same(state);return this.assertRetiredPrepared(input);
  }
  private async observeRetiredSeal(state:State,exportId:string):Promise<RetiredSealObservation> {
    const binding=this.retiredCheckpoint;if(!binding)fail('retired seal unavailable');
    // The authenticated checkpoint state chooses the binding, never the caller.
    // Missing multi bindings fail closed instead of using the legacy entrypoint.
    if(state.quarantineSeed?.kind==='quarantine-seed-v2'){
      if(!binding.observeMulti)fail('multi-source retired seal unavailable');
      return snapshot(await binding.observeMulti({exportId}));
    }
    if(!binding.observe)fail('retired seal unavailable');
    return snapshot(await binding.observe({exportId}));
  }
  async completeRetiredCheckpoint(input:{lease:QuarantineInput['lease'];exportId:string}):Promise<{completed:true;seq:number;head:string;activationAuthorized:false;restoreAuthorized:false}> {
    input=snapshot(input);if(!input||!input.lease||!this.retiredCheckpoint)fail('retired completion unavailable');let state=this.read();if(!state||!state.retiredCheckpoint)fail('retired completion unavailable');const proof=state.retiredCheckpoint.proof,fields=await this.retiredProof(proof);
    if(fields[2]!==input.exportId)fail('retired completion unavailable');this.assertSeedCheckpoint(state,fields[3] as RetiredCheckpointContext);
    const preparedSeq=state.retiredCheckpoint.phase==='prepared'?state.seq:state.retiredCheckpoint.preparedSeq,preparedHead=state.retiredCheckpoint.phase==='prepared'?state.head:state.retiredCheckpoint.preparedHead;
    const seal=await this.observeRetiredSeal(state,input.exportId);if(!seal||seal.proof!==proof||seal.objectId!==fields[1]||seal.exportId!==fields[2]||seal.projection!==fields[4]||seal.importHead!==fields[5]||seal.preparedSeq!==preparedSeq||seal.preparedHead!==preparedHead||seal.activationAuthorized!==false||seal.restoreAuthorized!==false)fail('retired seal differs');
    if(state.pending)await this.assertPendingRetired(state,input.lease);else await this.assertMigrationEvidence(input.lease);this.same(state);
    if(state.retiredCheckpoint.phase==='completed'){
      await this.assertRetiredPrepareEvent(state,input.lease,fields[3] as RetiredCheckpointContext);
      this.same(state);
      return {completed:true,seq:state.seq,head:state.head,activationAuthorized:false,restoreAuthorized:false};
    }
    const action:Action={kind:'retired-complete',id:input.lease.id,admissionEpoch:input.lease.epoch,contextDigest:input.lease.contextDigest,evidenceDigest:input.lease.evidenceDigest,baseSeq:state.seq,baseHead:state.head,checkpointAdmissionSet:state.admissionSet,checkpointProof:proof};
    if(state.pending&&JSON.stringify(state.pending)!==JSON.stringify(action))fail('retired completion pending differs');
    state=await this.advance(action);const again=await this.observeRetiredSeal(state,input.exportId);if(JSON.stringify(again)!==JSON.stringify(seal))fail('retired seal changed');await this.assertMigrationEvidence(input.lease);await this.assertRetiredPrepareEvent(state,input.lease,fields[3] as RetiredCheckpointContext);this.same(state);
    return {completed:true,seq:state.seq,head:state.head,activationAuthorized:false,restoreAuthorized:false};
  }
  /** Check the independently retained predecessor, not just its digest in the final event. */
  private async assertRetiredPrepareEvent(state:State,lease:QuarantineInput['lease'],context:RetiredCheckpointContext):Promise<void> {
    const checkpoint=state.retiredCheckpoint;
    if(!checkpoint || checkpoint.phase!=='completed' || !Number.isSafeInteger(checkpoint.preparedSeq) || !tagged(checkpoint.preparedHead) || context.seq+1!==checkpoint.preparedSeq) fail('retired prepared event unavailable');
    const object=await this.archive.get(this.key(checkpoint.preparedSeq!));
    if(!object || !Number.isSafeInteger(object.size) || object.size<1 || object.size>32768) fail('retired prepared event unavailable');
    const body=await object.text();if(encoder.encode(body).byteLength!==object.size)fail('retired prepared event invalid');
    let prepared:unknown;try{prepared=JSON.parse(body);}catch{return fail('retired prepared event invalid');}
    const action:Action={kind:'retired-prepare',id:lease.id,admissionEpoch:lease.epoch,contextDigest:lease.contextDigest,evidenceDigest:lease.evidenceDigest,baseSeq:context.seq,baseHead:context.head,checkpointAdmissionSet:context.admissionSet,checkpointProof:checkpoint.proof};
    const projected:State={...state,retiredCheckpoint:{proof:checkpoint.proof,phase:'prepared'}};
    if(!Array.isArray(prepared)||prepared.length!==9||JSON.stringify(prepared)!==body||prepared[0]!== (state.quarantineSeed!==undefined?(state.quarantineSeed.kind==='quarantine-seed-v2'?(state.retiredCheckpoint?MULTI_CHECKPOINT_DOMAIN:MULTI_SEED_DOMAIN):QUARANTINE_SEED_DOMAIN):RETIRED_CHECKPOINT_DOMAIN)||prepared[1]!==this.config.controlId||prepared[2]!==this.config.targetNamespace||prepared[3]!==checkpoint.preparedSeq||prepared[4]!==context.head||prepared[5]!=='retired-prepare'||JSON.stringify(prepared[6])!==JSON.stringify(action)||JSON.stringify(prepared[7])!==JSON.stringify(this.summary(projected))||prepared[8]!==checkpoint.preparedHead||!await verifyHmac(this.config.historyKey,prepared.slice(0,8),checkpoint.preparedHead!))fail('retired prepared event differs');
    this.same(state);
  }
  /** Independent read-only observation; never releases or activates the gate. */
  async observeRetiredCheckpointFinal(source:{lease:QuarantineInput['lease'];exportId:string}):Promise<{completed:true;seq:number;head:string;proof:string;objectId:string;exportId:string;projection:string;importHead:string;preparedSeq:number;preparedHead:string;activationAuthorized:false;restoreAuthorized:false}> {
    const input=snapshot(source),binding=this.retiredCheckpoint;
    if(!input||!input.lease||!binding||typeof input.exportId!=='string')fail('retired final unavailable');
    const state=this.read(),checkpoint=state?.retiredCheckpoint;
    if(!state||state.pending||checkpoint?.phase!=='completed'||!Number.isSafeInteger(checkpoint.preparedSeq)||!tagged(checkpoint.preparedHead)||state.seq!==checkpoint.preparedSeq!+1)fail('retired final unavailable');
    const receipt=await this.retiredProof(checkpoint.proof),context=receipt[3] as RetiredCheckpointContext;this.assertSeedCheckpoint(state,context);
    if(receipt[2]!==input.exportId||receipt[1]!==context.schedulerObjectId||context.exportId!==input.exportId||context.seq+1!==checkpoint.preparedSeq||context.controlId!==this.config.controlId||context.targetNamespace!==this.config.targetNamespace||context.leaseId!==input.lease.id||context.leaseEpoch!==input.lease.epoch||context.contextDigest!==input.lease.contextDigest||context.evidenceDigest!==input.lease.evidenceDigest||context.admissionSet!==state.admissionSet||context.totalAdmissions!==state.totalAdmissions||context.quiescenceVerified!==false||context.activationAuthorized!==false)fail('retired final proof differs');
    let event:unknown;try{event=JSON.parse(state.lastBody);}catch{return fail('retired final event invalid');}
    if(!Array.isArray(event)||event[0]!== (state.quarantineSeed!==undefined?(state.quarantineSeed.kind==='quarantine-seed-v2'?(state.retiredCheckpoint?MULTI_CHECKPOINT_DOMAIN:MULTI_SEED_DOMAIN):QUARANTINE_SEED_DOMAIN):RETIRED_CHECKPOINT_DOMAIN)||event[5]!=='retired-complete'||!event[6]||event[6].kind!=='retired-complete'||event[6].checkpointProof!==checkpoint.proof||event[6].id!==input.lease.id||event[6].admissionEpoch!==input.lease.epoch||event[6].contextDigest!==input.lease.contextDigest||event[6].evidenceDigest!==input.lease.evidenceDigest||event[6].checkpointAdmissionSet!==state.admissionSet||event[6].baseSeq!==checkpoint.preparedSeq||event[6].baseHead!==checkpoint.preparedHead||event[4]!==checkpoint.preparedHead)fail('retired final event differs');
    await this.assertRetiredPrepareEvent(state,input.lease,context);
    const seal=await this.observeRetiredSeal(state,input.exportId);
    if(!seal||seal.proof!==checkpoint.proof||seal.objectId!==receipt[1]||seal.exportId!==receipt[2]||seal.projection!==receipt[4]||seal.importHead!==receipt[5]||seal.preparedSeq!==checkpoint.preparedSeq||seal.preparedHead!==checkpoint.preparedHead||seal.activationAuthorized!==false||seal.restoreAuthorized!==false)fail('retired final seal differs');
    await this.assertMigrationEvidence(input.lease);await this.assertRetiredPrepareEvent(state,input.lease,context);this.same(state);
    if(binding.schedulerObjectId()!==receipt[1])fail('retired final target changed');
    return {completed:true,seq:state.seq,head:state.head,proof:checkpoint.proof,objectId:seal.objectId,exportId:seal.exportId,projection:seal.projection,importHead:seal.importHead,preparedSeq:seal.preparedSeq,preparedHead:seal.preparedHead,activationAuthorized:false,restoreAuthorized:false};
  }
  async acquireRestore(input: { id: string; expectedRevision: number; expectedDigest: string }): Promise<Lease> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 1 || !tagged(input.expectedDigest)) fail('invalid restore request');
    const before = this.read(); if (!before || before.runningFinishProtocol===1 || before.quarantineSeed!==undefined || !before.maintenance || this.outstanding() !== 0) fail('restore lease unavailable');
    if (before.lease) {
      if (before.lease.kind !== undefined || before.lease.id !== input.id || before.lease.revision !== input.expectedRevision || before.lease.digest !== input.expectedDigest) fail('restore lease unavailable');
      return this.assertRestore({ id: input.id, epoch: before.lease.epoch });
    }
    const history = await this.currentHistory();
    if (!history || history.restoreAuthorized !== false || history.revision !== input.expectedRevision || history.digest !== input.expectedDigest || !ident(history.anchorId)) fail('history differs');
    this.same(before);
    const state = await this.advance({ kind: 'restore', id: input.id, revision: history.revision, digest: history.digest, anchorId: history.anchorId });
    const after = await this.currentHistory();
    if (after.revision !== history.revision || after.digest !== history.digest || after.anchorId !== history.anchorId) fail('history changed');
    await this.stable(state);
    return state.lease!;
  }
  async assertRestore(input: { id: string; epoch: number }): Promise<Lease> {
    input=snapshot(input);
    if (!input || !ident(input.id) || !Number.isSafeInteger(input.epoch) || input.epoch < 1) fail('invalid restore request');
    const state = this.read(); if (!state||state.runningFinishProtocol===1||state.quarantineSeed!==undefined) fail('not bootstrapped'); const admissions=await this.stable(state);
    if (!state.maintenance || !state.lease || state.lease.kind !== undefined || state.lease.id !== input.id || state.lease.epoch !== input.epoch || this.outstanding() !== 0) fail('restore lease unavailable');
    const history = await this.currentHistory();
    if (history.revision !== state.lease.revision || history.digest !== state.lease.digest || history.anchorId !== state.lease.anchorId || history.restoreAuthorized !== false) fail('history changed');
    this.sameRows(state,admissions); return state.lease;
  }
}

/** A closed target's authenticated copy of the retired Operations inventory. */
type LegacyInventoryAdmission = { id: string; epoch: number; kind: string };
type LegacyInventoryLease = { id: string; epoch: number; capability: string; contextDigest: string; evidenceDigest: string };
type LegacyInventoryObservation = { bookmark: string; epoch: number; maintenance: true; outstanding: number; snapshot: string; retirementArchive: string };
type LegacyInventoryCapture = {
  retained: true; provisional: true; sourceNamespace: string; retirementId: string; commitment: string;
  unresolvedAdmissions: LegacyInventoryAdmission[]; quiescenceVerified: false; externalWriterFenceVerified: false;
  credentialFenceVerified: false; currentSourceVerified: false; restoreAuthorized: false;
  importAuthorized: false; activationAuthorized: false;
};
type LegacyInventoryCaptureResult = { capture: LegacyInventoryCapture; observation: LegacyInventoryObservation };
type LegacyInventoryConfig = { controlId: string; sourceNamespace: string; targetNamespace: string; key: string };
type LegacyInventoryStored = { phase: 'pending' | 'committed'; retirementId: string; commitment: string; observation: LegacyInventoryObservation; leaseDigest: string; digest: string };
type LegacyInventoryJournal = { get(key: string): Promise<{ text(): Promise<string> } | null>; put(key: string, value: string, options: { onlyIf: Headers }): Promise<unknown> };
type LegacyInventoryReader = { read(input: { retirementId: string }): Promise<LegacyInventoryCaptureResult> };
type LegacyInventorySource = { sourceIdentity(): Promise<string>; observe(input: { id: string }): Promise<LegacyInventoryObservation> };
type LegacyInventoryGate = { assertQuarantineImported(input: { lease: LegacyInventoryLease; retirementId: string; sourceNamespace: string; targetNamespace: string; commitment: string; unresolvedAdmissions: LegacyInventoryAdmission[] }): Promise<{ matched: true; quiescenceVerified: false; activationAuthorized: false }> };

const legacyInventoryEncoder = new TextEncoder();
const legacyInventoryTag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const legacyInventoryNamespace = /^sha256:[0-9a-f]{64}$/;
const legacyInventoryIdent = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const legacyInventoryRetirement = /^[0-9a-f-]{36}$/i;
function legacyInventoryFail(stage = 'unavailable'): never { throw new Error(`conflict: retired Operations inventory ${stage}`); }
function legacyInventoryKeyBytes(value: string): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(value)) legacyInventoryFail();
  let raw: string;
  try { raw = atob(value); } catch { return legacyInventoryFail(); }
  if (raw.length !== 32 || btoa(raw) !== value) legacyInventoryFail();
  return Uint8Array.from(raw, character => character.charCodeAt(0));
}

export class LegacyOperationsInventory {
  constructor(
    private readonly storage: DurableObjectStorage,
    private readonly journal: LegacyInventoryJournal,
    private readonly inventory: LegacyInventoryReader,
    private readonly source: LegacyInventorySource,
    private readonly gate: LegacyInventoryGate,
    private readonly config: LegacyInventoryConfig,
  ) {
    if (!legacyInventoryIdent.test(config.controlId) || !legacyInventoryNamespace.test(config.sourceNamespace) || !legacyInventoryNamespace.test(config.targetNamespace) || config.sourceNamespace === config.targetNamespace) legacyInventoryFail();
    legacyInventoryKeyBytes(config.key);
    storage.sql.exec('CREATE TABLE IF NOT EXISTS v2_legacy_operations_inventory (id INTEGER PRIMARY KEY CHECK(id=1), state TEXT NOT NULL)');
  }

  private path(): string { return `v2-legacy-operations/${this.config.controlId}/inventory.json`; }
  private read(): { raw: string; value: LegacyInventoryStored } | null {
    const row = this.storage.sql.exec<{ state: string }>('SELECT state FROM v2_legacy_operations_inventory WHERE id=1').toArray()[0];
    if (!row) return null;
    try {
      const value = JSON.parse(row.state) as LegacyInventoryStored;
      if (!value || JSON.stringify(value) !== row.state || Object.keys(value).sort().join(',') !== 'commitment,digest,leaseDigest,observation,phase,retirementId' || !['pending','committed'].includes(value.phase) || !legacyInventoryRetirement.test(value.retirementId) || !legacyInventoryTag.test(value.commitment) || !legacyInventoryTag.test(value.leaseDigest) || !legacyInventoryTag.test(value.digest) || !value.observation) legacyInventoryFail();
      return { raw: row.state, value };
    } catch { return legacyInventoryFail(); }
  }

  private async mac(fields: unknown[]): Promise<string> {
    const key = await crypto.subtle.importKey('raw', legacyInventoryKeyBytes(this.config.key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const bytes = await crypto.subtle.sign('HMAC', key, legacyInventoryEncoder.encode(JSON.stringify(fields)));
    return 'hmac-sha256:v2:' + Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, '0')).join('');
  }

  private async evidence(input: { lease: LegacyInventoryLease; retirementId: string }, onCapture?: (capture:LegacyInventoryCapture)=>void): Promise<LegacyInventoryStored> {
    if (!input || !legacyInventoryRetirement.test(input.retirementId)) legacyInventoryFail();
    const actual = structuredClone(await this.inventory.read({ retirementId: input.retirementId }));
    const capture = actual?.capture, observation = actual?.observation;
    if (!capture || capture.retained !== true || capture.provisional !== true || capture.sourceNamespace !== this.config.sourceNamespace || capture.retirementId !== input.retirementId || !legacyInventoryTag.test(capture.commitment) || !Array.isArray(capture.unresolvedAdmissions) || capture.quiescenceVerified !== false || capture.externalWriterFenceVerified !== false || capture.credentialFenceVerified !== false || capture.currentSourceVerified !== false || capture.restoreAuthorized !== false || capture.importAuthorized !== false || capture.activationAuthorized !== false || !observation || observation.maintenance !== true || observation.outstanding !== capture.unresolvedAdmissions.length || typeof observation.snapshot !== 'string' || legacyInventoryEncoder.encode(observation.snapshot).length > 2_000_000) legacyInventoryFail('capture differs');
    const proof = await this.gate.assertQuarantineImported({ lease: input.lease, retirementId: input.retirementId, sourceNamespace: this.config.sourceNamespace, targetNamespace: this.config.targetNamespace, commitment: capture.commitment, unresolvedAdmissions: capture.unresolvedAdmissions });
    if (!proof || proof.matched !== true || proof.quiescenceVerified !== false || proof.activationAuthorized !== false) legacyInventoryFail('quarantine proof differs');
    const current = await this.source.observe({ id: input.retirementId });
    if (await this.source.sourceIdentity() !== this.config.sourceNamespace || !current || typeof current.bookmark !== 'string' || !current.bookmark || current.bookmark.length > 1024 || current.epoch !== observation.epoch || current.maintenance !== observation.maintenance || current.outstanding !== observation.outstanding || current.snapshot !== observation.snapshot || current.retirementArchive !== observation.retirementArchive) legacyInventoryFail('source differs');
    const leaseDigest = await this.mac(['cygnus.v2-legacy-operations.lease.v1', this.config.controlId, this.config.targetNamespace, input.lease.id, input.lease.epoch, input.lease.capability, input.lease.contextDigest, input.lease.evidenceDigest]);
    const digest = await this.mac(['cygnus.v2-legacy-operations.inventory.v1', this.config.controlId, this.config.sourceNamespace, this.config.targetNamespace, input.retirementId, capture.commitment, leaseDigest, observation]);
    onCapture?.(structuredClone(capture));
    return { phase: 'pending', retirementId: input.retirementId, commitment: capture.commitment, observation, leaseDigest, digest };
  }

  private manifest(value: LegacyInventoryStored): string {
    return JSON.stringify(['cygnus.v2-legacy-operations.record.v1', this.config.controlId, this.config.sourceNamespace, this.config.targetNamespace, value.retirementId, value.commitment, value.leaseDigest, value.digest]);
  }

  async import(input: { lease: LegacyInventoryLease; retirementId: string }): Promise<{ imported: true; currentSourceVerified: false; activationAuthorized: false; restoreAuthorized: false; quiescenceVerified: false }> {
    input = structuredClone(input);
    const expected = await this.evidence(input), record = this.manifest(expected);
    const prior = this.read(), archived = await this.journal.get(this.path());
    if (!prior && archived) legacyInventoryFail('local state missing');
    if (prior && JSON.stringify({ ...prior.value, phase: 'pending' }) !== JSON.stringify(expected)) legacyInventoryFail('local state differs');
    if (!prior) this.storage.transactionSync(() => {
      if (this.read()) legacyInventoryFail();
      this.storage.sql.exec('INSERT INTO v2_legacy_operations_inventory VALUES (1, ?)', JSON.stringify(expected));
    });
    try { await this.journal.put(this.path(), record, { onlyIf: new Headers({ 'If-None-Match': '*' }) }); } catch { /* An exact readback resolves a lost response. */ }
    const written = await this.journal.get(this.path());
    if (!written || await written.text() !== record || JSON.stringify(await this.evidence(input)) !== JSON.stringify(expected)) legacyInventoryFail('journal or source differs');
    this.storage.transactionSync(() => {
      const current = this.read();
      if (!current || JSON.stringify({ ...current.value, phase: 'pending' }) !== JSON.stringify(expected)) legacyInventoryFail();
      if (current.value.phase === 'pending') this.storage.sql.exec('UPDATE v2_legacy_operations_inventory SET state=? WHERE id=1', JSON.stringify({ ...expected, phase: 'committed' }));
    });
    return { imported: true, currentSourceVerified: false, activationAuthorized: false, restoreAuthorized: false, quiescenceVerified: false };
  }

  private async verifiedCapture(input:{lease:LegacyInventoryLease;retirementId:string}):Promise<LegacyInventoryCaptureResult> {
    input=structuredClone(input);const before=this.read();
    if(!before || before.value.phase!=='committed')legacyInventoryFail();
    let capture:LegacyInventoryCapture|undefined;
    const expected=await this.evidence(input,value=>{capture=value;}),archived=await this.journal.get(this.path());
    if(!capture || JSON.stringify({...before.value,phase:'pending'})!==JSON.stringify(expected) || !archived || await archived.text()!==this.manifest(expected) || this.read()?.raw!==before.raw)legacyInventoryFail();
    return {capture,observation:structuredClone(before.value.observation)};
  }
  async verify(input: { lease: LegacyInventoryLease; retirementId: string }): Promise<{ matched: true; currentSourceVerified: false; activationAuthorized: false; restoreAuthorized: false; quiescenceVerified: false }> {
    await this.verifiedCapture(input);
    return { matched: true, currentSourceVerified: false, activationAuthorized: false, restoreAuthorized: false, quiescenceVerified: false };
  }
  /** Private, lease-bound provisional context, including the verified witness. */
  async context(input:{lease:LegacyInventoryLease;retirementId:string}) {
    input=structuredClone(input);const item=await this.verifiedCapture(input);
    return {matched:true as const,controlId:this.config.controlId,sourceNamespace:this.config.sourceNamespace,controlNamespace:this.config.targetNamespace,retirementId:input.retirementId,captureCommitment:item.capture.commitment,currentSourceVerified:false as const,quiescenceVerified:false as const,importAuthorized:false as const,restoreAuthorized:false as const,activationAuthorized:false as const,...item};
  }

  /** Read legacy identity bookkeeping for reconciliation, never for authentication. */
  async identityRegistry(input: { lease: LegacyInventoryLease; retirementId: string; after: string; limit: number }): Promise<{
    entries: Array<{ id: string; generation: number }>; nextAfter: string | null; total: number;
    sweepCursor: string; generationHighWater: number; legacyCredentialsUsable: false;
    currentSourceVerified: false; quiescenceVerified: false; restoreAuthorized: false; activationAuthorized: false;
  }> {
    input = structuredClone(input);
    if (!input || typeof input.after !== 'string' || !/^(?:|[0-9a-f]{64})$/.test(input.after) || !Number.isSafeInteger(input.limit) || input.limit < 1 || input.limit > 64) legacyInventoryFail('unavailable');
    const before = this.read();
    await this.verify({ lease: input.lease, retirementId: input.retirementId });
    if (!before || this.read()?.raw !== before.raw) legacyInventoryFail('unavailable');
    let inventory: unknown;
    try { inventory = JSON.parse(before.value.observation.snapshot); } catch { return legacyInventoryFail('unavailable'); }
    if (!Array.isArray(inventory) || inventory.length !== 2 || inventory[0] !== 'cygnus.v1-ledger-inventory.v2' || !Array.isArray(inventory[1]) || JSON.stringify(inventory) !== before.value.observation.snapshot) legacyInventoryFail('unavailable');
    const names = ['vault_publications','vault_deletions','issuer_attempts','quarantined_targets','bootstrap_sessions','admissions','retirement','retirement_admissions','bridge_cutovers','restore_previews','recovery_manifests','control','token_registry','token_writers','token_replay'];
    if (inventory[1].length !== names.length || inventory[1].some((row: unknown, i: number) => !Array.isArray(row) || row.length !== 2 || row[0] !== names[i] || !Array.isArray(row[1]))) legacyInventoryFail('unavailable');
    const registry = inventory[1][12][1] as unknown[], writers = inventory[1][13][1] as unknown[], replay = inventory[1][14][1] as unknown[];
    if (registry.length > 1000 || writers.length !== 0 || replay.length !== 1 || !replay[0] || typeof replay[0] !== 'object' || Array.isArray(replay[0])) legacyInventoryFail('unavailable');
    const state = replay[0] as Record<string, unknown>;
    if (Object.keys(state).join(',') !== 'id,cursor,next_generation' || state.id !== 1 || typeof state.cursor !== 'string' || !/^(?:|[0-9a-f]{64})$/.test(state.cursor) || !Number.isSafeInteger(state.next_generation) || (state.next_generation as number) < 0) legacyInventoryFail('unavailable');
    const highWater = state.next_generation as number, entries: Array<{id: string; generation: number}> = [];
    for (const value of registry) {
      if (!value || typeof value !== 'object' || Array.isArray(value)) legacyInventoryFail('unavailable');
      const row = value as Record<string, unknown>;
      if (Object.keys(row).join(',') !== 'id,generation' || typeof row.id !== 'string' || !/^[0-9a-f]{64}$/.test(row.id) || !Number.isSafeInteger(row.generation) || (row.generation as number) < 0 || (row.generation as number) > highWater || (entries.length > 0 && entries[entries.length - 1].id >= row.id)) legacyInventoryFail('unavailable');
      entries.push({ id: row.id, generation: row.generation as number });
    }
    const remaining = entries.filter(row => row.id > input.after), page = remaining.slice(0, input.limit);
    return { entries: page, nextAfter: remaining.length > page.length ? page[page.length - 1].id : null, total: entries.length,
      sweepCursor: state.cursor, generationHighWater: highWater, legacyCredentialsUsable: false,
      currentSourceVerified: false, quiescenceVerified: false, restoreAuthorized: false, activationAuthorized: false };
  }
}
