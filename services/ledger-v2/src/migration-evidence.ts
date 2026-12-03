/**
 * Legacy symmetric commitment helper, not independent migration evidence.
 * A verifier holding this HMAC key can also sign arbitrary source claims.
 * The independent signer prototype is migration-signer.ts; neither helper
 * authorizes target genesis or activation.
 *
 * Migration metadata can include sensitive operator-entered text. This module supplies no RPC or
 * permission to import. A separately deployed signer must itself capture and
 * reconcile source state while holding the v1 maintenance fence. Its key must
 * be distinct from source, target, ledger, and secret-integrity keys.
 */
const encoder = new TextEncoder();
const identity = /^sha256:[0-9a-f]{64}$/;
const digest = /^hmac-sha256:v2:[0-9a-f]{64}$/;
type Names = { migrationId: string; sourceOpsNamespace: string; sourceVaultNamespace: string; targetLedgerNamespace: string; targetVaultNamespace: string };
export type MigrationCapture = Names & { sourceEpoch: number; operationsBookmark: string; vaultBookmark: string; operationsSnapshot: string; operationsArchive: string; vaultSnapshot: string };
export type MigrationEvidence = Names & { sourceEpoch: number; operationsBookmark: string; vaultBookmark: string; operationsDigest: string; archiveDigest: string; vaultDigest: string; signature: string };
function fail(message: string): never { throw new Error(`v2 migration evidence: ${message}`); }
function validateKey(key: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(key) || atob(key).length !== 32 || btoa(atob(key)) !== key) fail('invalid key');
  return Uint8Array.from(atob(key), c=>c.charCodeAt(0));
}
function validateNames(value: Names): void {
  if (!value || typeof value.migrationId !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value.migrationId) || !identity.test(value.sourceOpsNamespace) || !identity.test(value.sourceVaultNamespace) || !identity.test(value.targetLedgerNamespace) || !identity.test(value.targetVaultNamespace) ||
      new Set([value.sourceOpsNamespace,value.sourceVaultNamespace,value.targetLedgerNamespace,value.targetVaultNamespace]).size !== 4) fail('invalid namespaces');
}
function short(value: unknown, limit: number): value is string { return typeof value === 'string' && value.length > 0 && value.length <= limit; }
function fields(e: Omit<MigrationEvidence,'signature'>): unknown[] {
  return ['cygnus.v2-ledger-migration-evidence.v1',e.migrationId,e.sourceOpsNamespace,e.sourceVaultNamespace,e.targetLedgerNamespace,e.targetVaultNamespace,e.sourceEpoch,e.operationsBookmark,e.vaultBookmark,e.operationsDigest,e.archiveDigest,e.vaultDigest];
}
async function mac(key: string, value: unknown): Promise<string> {
  const k=await crypto.subtle.importKey('raw',validateKey(key),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const out=await crypto.subtle.sign('HMAC',k,encoder.encode(JSON.stringify(value)));
  return 'hmac-sha256:v2:' + Array.from(new Uint8Array(out), x=>x.toString(16).padStart(2,'0')).join('');
}
/** Only call inside the independent signer after live source reconciliation. */
export async function signMigrationCapture(key: string, capture: MigrationCapture): Promise<MigrationEvidence> {
  validateNames(capture);
  if (!Number.isSafeInteger(capture.sourceEpoch) || capture.sourceEpoch<1 || !short(capture.operationsBookmark,1024) || !short(capture.vaultBookmark,1024)) fail('invalid source position');
  const values=[capture.operationsSnapshot,capture.operationsArchive,capture.vaultSnapshot];
  if (values.some(x=>!short(x,2_000_000) || encoder.encode(x).byteLength>2_000_000)) fail('invalid inventory');
  const context=[capture.migrationId,capture.sourceOpsNamespace,capture.sourceVaultNamespace,capture.targetLedgerNamespace,capture.targetVaultNamespace,capture.sourceEpoch,capture.operationsBookmark,capture.vaultBookmark];
  const operationsDigest=await mac(key,['cygnus.v2-migration-operations.v1',context,values[0]]);
  const archiveDigest=await mac(key,['cygnus.v2-migration-archive.v1',context,values[1]]);
  const vaultDigest=await mac(key,['cygnus.v2-migration-vault.v1',context,values[2]]);
  const e={migrationId:capture.migrationId,sourceOpsNamespace:capture.sourceOpsNamespace,sourceVaultNamespace:capture.sourceVaultNamespace,targetLedgerNamespace:capture.targetLedgerNamespace,targetVaultNamespace:capture.targetVaultNamespace,sourceEpoch:capture.sourceEpoch,operationsBookmark:capture.operationsBookmark,vaultBookmark:capture.vaultBookmark,operationsDigest,archiveDigest,vaultDigest};
  return {...e,signature:await mac(key,fields(e))};
}
/** Recomputes content commitments, identities, bookmarks and signature. */
export async function verifyMigrationCapture(key: string, capture: MigrationCapture, evidence: MigrationEvidence): Promise<boolean> {
  try {
    if (!evidence || !digest.test(evidence.signature)) return false;
    const expected=await signMigrationCapture(key,capture);
    const signature=Uint8Array.from(evidence.signature.slice('hmac-sha256:v2:'.length).match(/../g)!, x=>parseInt(x,16));
    const k=await crypto.subtle.importKey('raw',validateKey(key),{name:'HMAC',hash:'SHA-256'},false,['verify']);
    return JSON.stringify(fields(evidence))===JSON.stringify(fields(expected)) && crypto.subtle.verify('HMAC',k,signature,encoder.encode(JSON.stringify(fields(expected))));
  } catch { return false; }
}
