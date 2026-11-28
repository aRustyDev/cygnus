const encoder = new TextEncoder();
const prefix = 'hmac-sha256:v2:';

async function keyFromSecret(secret: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) {
    throw new Error('integrity: key must be a base64-encoded 32-byte value');
  }
  const bytes = Uint8Array.from(atob(secret), (character) => character.charCodeAt(0));
  if (bytes.length !== 32) throw new Error('integrity: invalid key length');
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

function message(path: string, data: Record<string, unknown>, version: number, itemId: string): Uint8Array<ArrayBuffer> {
  if (!path || !Number.isSafeInteger(version) || version < 0 || !itemId) throw new Error('integrity: invalid identity');
  // Version zero denotes an operation-bound pending digest, never a committed version.
  return encoder.encode(JSON.stringify(['cygnus-secret-integrity-v2', path, version, itemId, data]));
}

export async function signSecret(secret: string, path: string, data: Record<string, unknown>, version: number, itemId: string): Promise<string> {
  const signature = await crypto.subtle.sign('HMAC', await keyFromSecret(secret), message(path, data, version, itemId));
  return prefix + Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function verifySecret(secret: string, path: string, data: Record<string, unknown>, tag: string, version: number, itemId: string): Promise<boolean> {
  if (!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(tag)) return false;
  const hex = tag.slice(prefix.length);
  const bytes = Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
  return crypto.subtle.verify('HMAC', await keyFromSecret(secret), bytes, message(path, data, version, itemId));
}
