// Verify-only evidence contract. No production high-water anchor issuer or
// completion-receipt issuer exists yet; these checks cannot create either.
const ANCHOR_DOMAIN = 'cygnus.scheduler-migration.high-water-anchor.v2';
const RECEIPT_DOMAIN = 'cygnus.scheduler-migration.completion-receipt.v1';
const encoder = new TextEncoder();
const ident = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const topology = (value: unknown): value is string => typeof value === 'string' && /^sha256:[0-9a-f]{64}$/.test(value);
const hmacTag = /^hmac-sha256:v2:[0-9a-f]{64}$/;
const signatureTag = /^ecdsa-p256-sha256:[0-9a-f]{128}$/;
// Require the unique DER SubjectPublicKeyInfo for named P-256 with an
// uncompressed point. BER/nonminimal lengths and compressed points are not
// accepted, even if a platform's Web Crypto importer accepts them.
const p256SpkiPrefix = Uint8Array.from('3059301306072a8648ce3d020106082a8648ce3d03010703420004'.match(/../g)!, pair => parseInt(pair, 16));
const fail = (): never => { throw new Error('scheduler migration evidence invalid or unavailable'); };

export interface ExpectedMigrationEvidence {
  sourceNamespace: string; targetNamespace: string; migrationId: string; epoch: number; keyId: string;
  anchorId: string; anchorKeyId: string; anchorPublicKey: string; receiptKeyId: string; receiptPublicKey: string; historyKey: string;
}
export interface VerifiedMigrationEvidence {
  sourceNamespace: string; targetNamespace: string; migrationId: string; epoch: number; keyId: string;
  anchorId: string; anchorKeyId: string; receiptKeyId: string; end: number; finalCommitment: string;
  operationsBookmark: string; schedulerBookmark: string; admissionId: string; sourceOperationsIdentity:string; anchorPublicKey: string; receiptPublicKey: string; historyKeyCommitment: string;
}

function decodeBase64(value: string, min: number, max: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== 'string' || value.length > 512 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail();
  let binary: string;
  try { binary = atob(value); } catch { return fail(); }
  if (binary.length < min || binary.length > max || btoa(binary) !== value) fail();
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}
function decodeHex(value: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(value.match(/../g)!, pair => parseInt(pair, 16));
}
async function canonicalPublicKey(value: string): Promise<{ key: CryptoKey; x: string; y: string }> {
  const encoded = decodeBase64(value, 91, 91);
  if (!p256SpkiPrefix.every((byte, index) => encoded[index] === byte)) fail();
  const key = await crypto.subtle.importKey('spki', encoded, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
  const canonical = new Uint8Array(await crypto.subtle.exportKey('spki', key));
  const jwk = await crypto.subtle.exportKey('jwk', key);
  if (canonical.length !== encoded.length || !canonical.every((byte, index) => byte === encoded[index]) ||
      jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string' ||
      !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) || !/^[A-Za-z0-9_-]{43}$/.test(jwk.y)) fail();
  return { key, x: jwk.x!, y: jwk.y! };
}
function array(value: string, length: number): unknown[] {
  if (typeof value !== 'string' || value.length > 8192 || encoder.encode(value).byteLength > 8192) fail();
  let parsed: unknown;
  try { parsed = JSON.parse(value); } catch { return fail(); }
  if (!Array.isArray(parsed) || parsed.length !== length || JSON.stringify(parsed) !== value || parsed.some(item => item !== null && typeof item === 'object')) fail();
  return parsed as unknown[];
}

/**
 * Verify an anchor issued by an independently controlled, non-rollback authority
 * and a completion receipt authenticated by the migration coordinator. The
 * caller must pin the currently valid anchor ID and public key externally.
 * Configured namespace hashes bind claimed topology, not actual cloud bindings.
 */
export async function verifyMigrationEvidence(anchor: string, receipt: string, expected: ExpectedMigrationEvidence): Promise<VerifiedMigrationEvidence> {
  if (!expected || !topology(expected.sourceNamespace) || !topology(expected.targetNamespace) || expected.sourceNamespace === expected.targetNamespace ||
      !ident(expected.migrationId) || !ident(expected.keyId) || !ident(expected.anchorId) || !ident(expected.anchorKeyId) || !ident(expected.receiptKeyId) ||
      expected.anchorKeyId === expected.receiptKeyId ||
      !Number.isSafeInteger(expected.epoch) || expected.epoch < 1) fail();
  const a = array(anchor, 15), r = array(receipt, 12);
  if (a[0] !== ANCHOR_DOMAIN || a[1] !== expected.anchorId || a[2] !== expected.anchorKeyId || a[3] !== expected.sourceNamespace ||
      a[4] !== expected.targetNamespace || a[5] !== expected.migrationId || a[6] !== expected.epoch || a[7] !== expected.keyId ||
      typeof a[8] !== 'string' || !hmacTag.test(a[8]) || !Number.isSafeInteger(a[9]) || (a[9] as number) < 1 ||
      typeof a[10] !== 'string' || !a[10] || a[10].length > 1024 || typeof a[11] !== 'string' || !a[11] || a[11].length > 1024 ||
      !ident(a[12]) || !topology(a[13]) || typeof a[14] !== 'string' || !signatureTag.test(a[14])) fail();
  if (r[0] !== RECEIPT_DOMAIN || r[1] !== a[1] || r[2] !== a[3] || r[3] !== a[4] || r[4] !== a[5] || r[5] !== a[6] ||
      r[6] !== a[7] || r[7] !== a[9] || typeof r[8] !== 'string' || !hmacTag.test(r[8]) || r[9] !== a[14] || r[10] !== expected.receiptKeyId ||
      typeof r[11] !== 'string' || !signatureTag.test(r[11])) fail();
  try {
    const [anchorKey, receiptKey] = await Promise.all([canonicalPublicKey(expected.anchorPublicKey), canonicalPublicKey(expected.receiptPublicKey)]);
    if (anchorKey.x === receiptKey.x && anchorKey.y === receiptKey.y) fail();
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, anchorKey.key, decodeHex((a[14] as string).slice('ecdsa-p256-sha256:'.length)), encoder.encode(JSON.stringify(a.slice(0, 14))))) fail();
    const historyKey = await crypto.subtle.importKey('raw', decodeBase64(expected.historyKey, 32, 32), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const keyDomain = ['cygnus.scheduler-migration.history-key-commitment.v1', expected.sourceNamespace, expected.targetNamespace, expected.migrationId, expected.keyId];
    if (!await crypto.subtle.verify('HMAC', historyKey, decodeHex((a[8] as string).slice('hmac-sha256:v2:'.length)), encoder.encode(JSON.stringify(keyDomain)))) fail();
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, receiptKey.key, decodeHex((r[11] as string).slice('ecdsa-p256-sha256:'.length)), encoder.encode(JSON.stringify(r.slice(0, 11))))) fail();
  } catch { return fail(); }
  return { sourceNamespace: a[3] as string, targetNamespace: a[4] as string, migrationId: a[5] as string, epoch: a[6] as number,
    keyId: a[7] as string, anchorId: a[1] as string, anchorKeyId: a[2] as string, receiptKeyId: r[10] as string, end: a[9] as number, finalCommitment: r[8] as string,
    operationsBookmark: a[10] as string, schedulerBookmark: a[11] as string, admissionId: a[12] as string, sourceOperationsIdentity:a[13] as string,
    anchorPublicKey: expected.anchorPublicKey, receiptPublicKey: expected.receiptPublicKey, historyKeyCommitment: a[8] as string };
}
