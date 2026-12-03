import { reconcileLegacySource, validateSourceAdmissions } from './reconcile-source';
import { assertMigrationRpcFits } from '../../shared/v2-migration-rpc';

/** No Worker entrypoint is provided: activation requires a real target lease. */
type Names = {migrationId:string;sourceOpsNamespace:string;sourceVaultNamespace:string;targetLedgerNamespace:string;targetVaultNamespace:string};
type SourceLease = {id:string;epoch:number};
type TargetLease = {id:string;epoch:number;capability:string};
type SourceState = {epoch:number;bookmark:string;end:number;maintenance:true;outstanding:1};
type SignedFields = {names:Names;sourceLease:SourceLease;targetLeaseId:string;targetLeaseEpoch:number;operationsBookmark:string;vaultBookmark:string;operationsDigest:string;archiveDigest:string;vaultDigest:string};
export type SignedMigrationBundle = {fields:SignedFields;operationsSnapshot:string;operationsArchive:string;vaultSnapshot:string;signature:string};
export interface MigrationOperations {
  sourceIdentity():Promise<string>;
  sourceState(input:SourceLease):Promise<SourceState>;
  vaultLedgerSnapshot(input:SourceLease & {bookmark:string}):Promise<string>;
  vaultLedgerArchive(input:SourceLease & {bookmark:string}):Promise<string>;
}
export interface MigrationVault { sourceIdentity():Promise<string>; capture(input:SourceLease & {operationsBookmark:string}):Promise<{bookmark:string;snapshot:string}> }
/** Must independently authenticate a dedicated, exclusive target migration lease. */
export interface MigrationTargetLease { assertMigration(input:TargetLease & {names:Names}):Promise<void> }
export interface AnchorArchive {put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown>;get(key:string):Promise<{size:number;text():Promise<string>}|null>}
export interface SignerConfig { names:Names;sourceLease:SourceLease;targetLease:TargetLease;privateKey:string;publicKey:string }
const encoder=new TextEncoder(), idPattern=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, namespacePattern=/^sha256:[0-9a-f]{64}$/, signaturePattern=/^ecdsa-p256-sha256:[0-9a-f]{128}$/;
const id=(value:unknown):value is string=>typeof value==='string' && idPattern.test(value);
const namespace=(value:unknown):value is string=>typeof value==='string' && namespacePattern.test(value);
const signature=(value:unknown):value is string=>typeof value==='string' && signaturePattern.test(value);
function fail(reason:string):never { throw new Error(`v2 migration signer: ${reason}`); }
function validateNames(n:Names):void {
  if (!n || JSON.stringify(Object.keys(n).sort())!==JSON.stringify(['migrationId','sourceOpsNamespace','sourceVaultNamespace','targetLedgerNamespace','targetVaultNamespace'].sort()) || typeof n.migrationId!=='string' || !id(n.migrationId) || !namespace(n.sourceOpsNamespace) || !namespace(n.sourceVaultNamespace) || !namespace(n.targetLedgerNamespace) || !namespace(n.targetVaultNamespace) ||
      new Set([n.sourceOpsNamespace,n.sourceVaultNamespace,n.targetLedgerNamespace,n.targetVaultNamespace]).size!==4) fail('invalid identities');
}
function validatePosition(s:SourceState,lease:SourceLease):void {
  if (!s || s.epoch!==lease.epoch || s.maintenance!==true || s.outstanding!==1 || !Number.isSafeInteger(s.end) || s.end<0 || typeof s.bookmark!=='string' || !s.bookmark || s.bookmark.length>1024) fail('source fence unavailable');
}
function payload(f:SignedFields):unknown[] {
  return ['cygnus.v2-vault-ledger-migration.v1',f.names.migrationId,f.names.sourceOpsNamespace,f.names.sourceVaultNamespace,f.names.targetLedgerNamespace,f.names.targetVaultNamespace,
    f.sourceLease.id,f.sourceLease.epoch,f.targetLeaseId,f.targetLeaseEpoch,f.operationsBookmark,f.vaultBookmark,f.operationsDigest,f.archiveDigest,f.vaultDigest];
}
async function digest(value:string):Promise<string> {
  if (typeof value!=='string' || !value || encoder.encode(value).byteLength>2_000_000) fail('inventory invalid');
  const bytes=await crypto.subtle.digest('SHA-256',encoder.encode(value));
  return 'sha256:'+Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');
}
function bytes(value:string):Uint8Array<ArrayBuffer> {
  if(typeof value!=='string' || value.length>4096) fail('invalid key');
  let decoded:string;try{decoded=atob(value);}catch{return fail('invalid key');}
  if (!decoded || btoa(decoded)!==value) fail('invalid key');
  return Uint8Array.from(decoded,x=>x.charCodeAt(0));
}
/**
 * Must run in an independently controlled signer service. Capture takes no
 * caller supplied source data or attestations. Designated credential payloads
 * are excluded; captured metadata and operator-controlled text remain
 * sensitive and may themselves contain secrets.
 */
export class V2MigrationSigner {
  #busy=false;
  constructor(private source:MigrationOperations,private vault:MigrationVault,private target:MigrationTargetLease,private archive:AnchorArchive,private config:SignerConfig) {
    validateNames(config.names);
    if (!config.sourceLease || !id(config.sourceLease.id) || !Number.isSafeInteger(config.sourceLease.epoch) || config.sourceLease.epoch<1 ||
        !config.targetLease || !id(config.targetLease.id) || !Number.isSafeInteger(config.targetLease.epoch) || config.targetLease.epoch<1 || typeof config.targetLease.capability!=='string' || !/^cap:v1:[0-9a-f]{64}$/.test(config.targetLease.capability)) fail('invalid lease');
    bytes(config.privateKey);bytes(config.publicKey);
    this.config={names:{...config.names},sourceLease:{...config.sourceLease},targetLease:{...config.targetLease},privateKey:config.privateKey,publicKey:config.publicKey};
  }
  async capture():Promise<SignedMigrationBundle> {
    if(this.#busy) fail('capture in flight');this.#busy=true;
    try {
      const {names,sourceLease,targetLease,privateKey,publicKey}=this.config;
      const targetProof={...targetLease,names};
      const signingKey=await crypto.subtle.importKey('pkcs8',bytes(privateKey),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
      const verificationKey=await crypto.subtle.importKey('spki',bytes(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
      await this.target.assertMigration(structuredClone(targetProof));
      const assertSources=async()=>{
        if (await this.source.sourceIdentity()!==names.sourceOpsNamespace || await this.vault.sourceIdentity()!==names.sourceVaultNamespace) fail('source identity differs');
      };
      await assertSources();
      const before=await this.source.sourceState({...sourceLease});validatePosition(before,sourceLease);
      const sourceArgs={...sourceLease,bookmark:before.bookmark};
      const vaultArgs={...sourceLease,operationsBookmark:before.bookmark};
      const operationsSnapshot=await this.source.vaultLedgerSnapshot({...sourceArgs});
      const operationsArchive=await this.source.vaultLedgerArchive({...sourceArgs});
      const vault=await this.vault.capture({...vaultArgs});
      if (!vault || typeof vault.bookmark!=='string' || !vault.bookmark || vault.bookmark.length>1024 || typeof vault.snapshot!=='string') fail('vault capture unavailable');
      // Parsing and cross-ledger reconciliation reject unsupported or missing
      // history rather than signing caller claims or lower high-water marks.
      const reconciled=reconcileLegacySource({operationsSnapshot,operationsArchive,vaultSnapshot:vault.snapshot});
      validateSourceAdmissions(operationsSnapshot,sourceLease);
      const vaultTables=JSON.parse(vault.snapshot) as [string,Array<[string,unknown[]]>];
      if (reconciled.unresolvedAttempts || reconciled.quarantines || vaultTables[1].find(([name])=>name==='pending')?.[1].length) fail('unresolved source work');
      const againVault=await this.vault.capture({...vaultArgs});
      const againArchive=await this.source.vaultLedgerArchive({...sourceArgs});
      const againSnapshot=await this.source.vaultLedgerSnapshot({...sourceArgs});
      const after=await this.source.sourceState({...sourceLease});validatePosition(after,sourceLease);
      if (JSON.stringify(before)!==JSON.stringify(after) || operationsSnapshot!==againSnapshot || operationsArchive!==againArchive || JSON.stringify(vault)!==JSON.stringify(againVault)) fail('source changed');
      await assertSources();
      await this.target.assertMigration(structuredClone(targetProof));
      const fields:SignedFields={names:{...names},sourceLease:{...sourceLease},targetLeaseId:targetLease.id,targetLeaseEpoch:targetLease.epoch,operationsBookmark:before.bookmark,vaultBookmark:vault.bookmark,
        operationsDigest:await digest(operationsSnapshot),archiveDigest:await digest(operationsArchive),vaultDigest:await digest(vault.snapshot)};
      // Bound the exact largest authenticated transport before signing or
      // anchoring; rejected sources keep their existing fences untouched.
      assertMigrationRpcFits({lease:{...targetLease},bundle:{fields,operationsSnapshot,operationsArchive,vaultSnapshot:vault.snapshot,signature:'ecdsa-p256-sha256:'+'0'.repeat(128)}});
      const signed=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},signingKey,encoder.encode(JSON.stringify(payload(fields))));
      if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},verificationKey,signed,encoder.encode(JSON.stringify(payload(fields))))) fail('signing key differs');
      // Signing is not a substitute for the final live fence checks.
      const finalSource=await this.source.sourceState({...sourceLease});validatePosition(finalSource,sourceLease);
      if (JSON.stringify(before)!==JSON.stringify(finalSource)) fail('source fence changed');
      await this.target.assertMigration(structuredClone(targetProof));
      const candidate='ecdsa-p256-sha256:'+Array.from(new Uint8Array(signed),x=>x.toString(16).padStart(2,'0')).join('');
      const key=`v2-migration-anchors/${encodeURIComponent(names.migrationId)}.json`;
      const body=JSON.stringify([...payload(fields),candidate]);
      try {await this.archive.put(key,body,{onlyIf:new Headers({'If-None-Match':'*'})});} catch { /* Require exact authenticated readback below. */ }
      const archived=await this.archive.get(key);
      if (!archived || !Number.isSafeInteger(archived.size) || archived.size<1 || archived.size>8192) fail('anchor unavailable');
      const savedText=await archived.text();
      if (encoder.encode(savedText).byteLength!==archived.size) fail('anchor unavailable');
      let saved:unknown;try {saved=JSON.parse(savedText);} catch {return fail('anchor invalid');}
      if (!Array.isArray(saved) || saved.length!==payload(fields).length+1 || JSON.stringify(saved)!==savedText || JSON.stringify(saved.slice(0,-1))!==JSON.stringify(payload(fields)) || typeof saved.at(-1)!=='string' || !signature(saved.at(-1))) fail('anchor differs');
      const archivedSignature=saved.at(-1) as string;
      const signatureBytes=Uint8Array.from(archivedSignature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
      if (!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},verificationKey,signatureBytes,encoder.encode(JSON.stringify(payload(fields))))) fail('anchor invalid');
      const anchoredSource=await this.source.sourceState({...sourceLease});validatePosition(anchoredSource,sourceLease);
      if (JSON.stringify(before)!==JSON.stringify(anchoredSource)) fail('source fence changed');
      await assertSources();
      await this.target.assertMigration(structuredClone(targetProof));
      return {fields,operationsSnapshot,operationsArchive,vaultSnapshot:vault.snapshot,signature:archivedSignature};
    } finally {this.#busy=false;}
  }
}
/** A signature proves only the captured snapshot, not a currently held lease. */
export async function verifyMigrationBundle(publicKey:string,expected:{names:Names;sourceLease:SourceLease;targetLeaseId:string;targetLeaseEpoch:number},bundle:SignedMigrationBundle):Promise<boolean> {
  try {
    validateNames(expected.names);
    if (!expected.sourceLease || !id(expected.sourceLease.id) || !Number.isSafeInteger(expected.sourceLease.epoch) || expected.sourceLease.epoch<1 || !id(expected.targetLeaseId) || !Number.isSafeInteger(expected.targetLeaseEpoch) || expected.targetLeaseEpoch<1) return false;
    if (!bundle || JSON.stringify(Object.keys(bundle).sort())!==JSON.stringify(['fields','operationsSnapshot','operationsArchive','vaultSnapshot','signature'].sort()) || !bundle.fields || JSON.stringify(Object.keys(bundle.fields).sort())!==JSON.stringify(['names','sourceLease','targetLeaseId','targetLeaseEpoch','operationsBookmark','vaultBookmark','operationsDigest','archiveDigest','vaultDigest'].sort()) ||
      JSON.stringify(Object.keys(bundle.fields.sourceLease ?? {}).sort())!==JSON.stringify(['id','epoch'].sort()) || !signature(bundle.signature) || JSON.stringify(bundle.fields.names)!==JSON.stringify(expected.names) || JSON.stringify(bundle.fields.sourceLease)!==JSON.stringify(expected.sourceLease) || bundle.fields.targetLeaseId!==expected.targetLeaseId || bundle.fields.targetLeaseEpoch!==expected.targetLeaseEpoch ||
      typeof bundle.fields.operationsBookmark!=='string' || !bundle.fields.operationsBookmark || bundle.fields.operationsBookmark.length>1024 || typeof bundle.fields.vaultBookmark!=='string' || !bundle.fields.vaultBookmark || bundle.fields.vaultBookmark.length>1024) return false;
    if (bundle.fields.operationsDigest!==await digest(bundle.operationsSnapshot) || bundle.fields.archiveDigest!==await digest(bundle.operationsArchive) || bundle.fields.vaultDigest!==await digest(bundle.vaultSnapshot)) return false;
    const reconciled=reconcileLegacySource(bundle);
    validateSourceAdmissions(bundle.operationsSnapshot,expected.sourceLease);
    const vaultTables=JSON.parse(bundle.vaultSnapshot) as [string,Array<[string,unknown[]]>];
    if (reconciled.unresolvedAttempts || reconciled.quarantines || vaultTables[1].find(([name])=>name==='pending')?.[1].length) return false;
    const k=await crypto.subtle.importKey('spki',bytes(publicKey),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
    const sig=Uint8Array.from(bundle.signature.slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
    return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},k,sig,encoder.encode(JSON.stringify(payload(bundle.fields))));
  } catch {return false;}
}
