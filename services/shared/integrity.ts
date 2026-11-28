const encoder = new TextEncoder();
const prefix = 'hmac-sha256:v1:';

async function keyFromSecret(secret: string): Promise<CryptoKey> {
  if (typeof secret !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(secret)) {
    throw new Error('integrity: key must be a base64-encoded 32-byte value');
  }
  const bytes = Uint8Array.from(atob(secret), (character) => character.charCodeAt(0));
  if (bytes.length !== 32) throw new Error('integrity: invalid key length');
  return crypto.subtle.importKey('raw', bytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

function message(path: string, data: Record<string, unknown>): Uint8Array<ArrayBuffer> {
  return encoder.encode(JSON.stringify(['cygnus-secret-integrity-v1', path, data]));
}

export async function signSecret(secret: string, path: string, data: Record<string, unknown>): Promise<string> {
  const signature = await crypto.subtle.sign('HMAC', await keyFromSecret(secret), message(path, data));
  return prefix + Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export async function verifySecret(secret: string, path: string, data: Record<string, unknown>, tag: string): Promise<boolean> {
  if (!/^hmac-sha256:v1:[0-9a-f]{64}$/.test(tag)) return false;
  const hex = tag.slice(prefix.length);
  const bytes = Uint8Array.from(hex.match(/../g)!, (pair) => parseInt(pair, 16));
  return crypto.subtle.verify('HMAC', await keyFromSecret(secret), bytes, message(path, data));
}

// Only used to authenticate records written before integrity keys were introduced.
export async function verifyLegacy(data: Record<string, unknown>, tag: string): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/.test(tag)) return false;
  const hash = await crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify(data)));
  const expected = Uint8Array.from(tag.match(/../g)!, (pair) => parseInt(pair, 16));
  const actual = new Uint8Array(hash);
  let difference = 0;
  for (let i = 0; i < actual.length; i++) difference |= actual[i] ^ expected[i];
  return difference === 0;
}
