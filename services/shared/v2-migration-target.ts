import type { SignedMigrationBundle } from '../ledger-v2/src/migration-signer';
export type MigrationLease = {id:string;epoch:number;capability:string};
export type MigrationInput = {lease:MigrationLease;bundle:SignedMigrationBundle};
export interface BoundMigrationProof {
  assertBound(input:MigrationInput):Promise<void>;
  assertTargetKey(input:MigrationInput & {kind:'ledger'|'vault';publicKey:string}):Promise<void>;
}
const encoder=new TextEncoder();
type GenesisArchive = {list(input:{prefix:string;limit:number}):Promise<{objects:Array<{key:string}>;truncated:boolean}>;get(key:string):Promise<{size:number;text():Promise<string>}|null>};
/** No unknown retained evidence may be hidden behind a fresh/retry genesis. */
export async function assertGenesisPrefix(archive:GenesisArchive,prefix:string,expected:{key:string;body:string}|null,allowAbsent:boolean):Promise<void> {
  const page=await archive.list({prefix,limit:2});
  if (!page || page.truncated!==false || !Array.isArray(page.objects) || page.objects.length>1 || page.objects.some(object=>!object || typeof object.key!=='string' || !object.key.startsWith(prefix))) throw new Error('migration archive prefix unavailable or differs');
  if (!page.objects.length) {if(!allowAbsent) throw new Error('migration archive prefix unavailable or differs');return;}
  if (!expected || page.objects[0].key!==expected.key) throw new Error('migration archive prefix unavailable or differs');
  const object=await archive.get(expected.key);
  if (!object || object.size!==encoder.encode(expected.body).byteLength || await object.text()!==expected.body) throw new Error('migration archive prefix unavailable or differs');
}
/** Target identity binds the actual named Durable Object, not a caller label. */
export async function targetIdentity(kind:'ledger'|'vault',objectId:string):Promise<string> {
  if (!/^[0-9a-f]{64}$/.test(objectId)) throw new Error('invalid target object identity');
  const hash=await crypto.subtle.digest('SHA-256',encoder.encode(JSON.stringify(['cygnus.v2-migration-target.v1',kind,objectId])));
  return 'sha256:'+Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
}
/** A content identifier, not an authorization; the bound proof supplies that. */
export async function migrationBundleDigest(bundle:SignedMigrationBundle):Promise<string> {
  if (!bundle || typeof bundle!=='object') throw new Error('invalid migration bundle');
  const encoded=encoder.encode(JSON.stringify(bundle));
  if (encoded.byteLength>6_100_000) throw new Error('migration bundle exceeds bound');
  const hash=await crypto.subtle.digest('SHA-256',encoded);
  return 'sha256:'+Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,'0')).join('');
}
