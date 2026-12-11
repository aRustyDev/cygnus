// The caller must hold an independent, durable per-version dispatch fence.
// This primitive provides no authorization or replay protection on its own.
import { createHmac, timingSafeEqual } from 'node:crypto';
import { readStagedMetadata } from './item-metadata.mjs';

function fail() { throw new Error('migration copy unavailable or requires reconciliation'); }
function key(s) { if(typeof s!=='string'||!/^[A-Za-z0-9+/]{43}=$/.test(s)) fail(); const k=Buffer.from(s,'base64'); if(k.length!==32||k.toString('base64')!==s)fail(); return k; }
function tag(k, fields) { return 'hmac-sha256:v2:'+createHmac('sha256',k).update(JSON.stringify(fields)).digest('hex'); }
function secretTag(k,path,data,version,itemId) { return tag(k,['cygnus-secret-integrity-v2',path,version,itemId,data]); }
function matches(a,b) { if(typeof a!=='string'||typeof b!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(a)||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(b))return false; return timingSafeEqual(Buffer.from(a),Buffer.from(b)); }
function valid(i) {
  return !!i && typeof i==='object' && !Array.isArray(i) && Object.keys(i).sort().join(',')==='captureCommitment,copyOperationId,operationId,path,receiptDigest,receiptOperationId,sourceDigest,sourceItemId,sourceNamespace,sourceVaultId,targetNamespace,targetVaultId,version' &&
    typeof i.captureCommitment==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(i.captureCommitment) && typeof i.sourceNamespace==='string' && /^sha256:[0-9a-f]{64}$/.test(i.sourceNamespace) && typeof i.targetNamespace==='string' && /^sha256:[0-9a-f]{64}$/.test(i.targetNamespace) && i.sourceNamespace!==i.targetNamespace &&
    typeof i.sourceVaultId==='string' && /^[a-z0-9]{26}$/.test(i.sourceVaultId) && typeof i.targetVaultId==='string' && /^[a-z0-9]{26}$/.test(i.targetVaultId) && i.sourceVaultId!==i.targetVaultId &&
    typeof i.operationId==='string' && /^[a-zA-Z0-9-]{1,128}$/.test(i.operationId) && typeof i.copyOperationId==='string' && /^m-[0-9a-f]{64}$/.test(i.copyOperationId) && typeof i.path==='string' && i.path.length>0 && i.path.length<=512 &&
    Number.isSafeInteger(i.version) && i.version>0 && typeof i.sourceItemId==='string' && i.sourceItemId.length>0 && i.sourceItemId.length<=512 &&
    typeof i.sourceDigest==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(i.sourceDigest) && ((i.receiptDigest===null && i.receiptOperationId===null) || (typeof i.receiptDigest==='string' && /^hmac-sha256:v2:[0-9a-f]{64}$/.test(i.receiptDigest) && typeof i.receiptOperationId==='string' && i.receiptOperationId===i.operationId && /^[a-zA-Z0-9-]{1,128}$/.test(i.receiptOperationId)));
}
function copyId(i,k) {return 'm-'+createHmac('sha256',k).update(JSON.stringify(['cygnus.migration.copy-id.v1',i.captureCommitment,i.sourceNamespace,i.sourceVaultId,i.operationId,i.path,i.version,i.sourceItemId,i.sourceDigest,i.receiptOperationId,i.receiptDigest,i.targetNamespace,i.targetVaultId])).digest('hex');}
export function migrationCopyId(identity,copyKey) {return copyId(identity,key(copyKey));}
function snapshot(c) {const source=c.sourceClient.items,target=c.targetClient.items;return {sourceVaultId:c.sourceVaultId,targetVaultId:c.targetVaultId,sourceIntegrityKey:c.sourceIntegrityKey,targetIntegrityKey:c.targetIntegrityKey,copyKey:c.copyKey,sourceClient:{items:{get:source.get.bind(source)}},targetClient:{items:{get:target.get.bind(target),create:target.create.bind(target)}},types:{Text:c.types.Text,Concealed:c.types.Concealed},category:c.category};}
function validate(i,c) {
  if(!valid(i)||!c||c.sourceVaultId!==i.sourceVaultId||c.targetVaultId!==i.targetVaultId||!c.sourceClient?.items||!c.targetClient?.items||!c.types||!c.category)fail();
  const source=key(c.sourceIntegrityKey),target=key(c.targetIntegrityKey),copy=key(c.copyKey);
  if(source.equals(target)||source.equals(copy)||target.equals(copy)||copyId(i,copy)!==i.copyOperationId)fail();
  return {source,target};
}
async function sourceData(i,c,keys) {
  const item=await c.sourceClient.items.get(c.sourceVaultId,i.sourceItemId),value=readStagedMetadata(item,c.types,i.sourceItemId);
  if(value.operationId!==i.operationId||value.path!==i.path||value.version!==i.version||!matches(i.sourceDigest,secretTag(keys.source,i.path,value.data,i.version,i.sourceItemId)))fail();
  if(i.receiptDigest!==null&&!matches(i.receiptDigest,secretTag(keys.source,i.path,value.data,i.version,'rotation-receipt:'+i.receiptOperationId)))fail();
  return value.data;
}
async function verifyTarget(i,c,keys,data,itemId) {
  if(typeof itemId!=='string'||!itemId||itemId.length>512)fail();
  const target=readStagedMetadata(await c.targetClient.items.get(c.targetVaultId,itemId),c.types,itemId);
  if(target.operationId!==i.copyOperationId||target.path!==i.path||target.version!==i.version||JSON.stringify(target.data)!==JSON.stringify(data))fail();
  const mapping={captureCommitment:i.captureCommitment,sourceNamespace:i.sourceNamespace,sourceVaultId:i.sourceVaultId,sourceItemId:i.sourceItemId,sourceOperationId:i.operationId,sourceDigest:i.sourceDigest,sourceReceiptDigest:i.receiptDigest,copyOperationId:i.copyOperationId,path:i.path,version:i.version,targetNamespace:i.targetNamespace,targetVaultId:i.targetVaultId,targetItemId:itemId,targetDigest:secretTag(keys.target,i.path,data,i.version,itemId),targetReceiptDigest:i.receiptDigest===null?null:secretTag(keys.target,i.path,data,i.version,'rotation-receipt:'+i.receiptOperationId),receiptOperationId:i.receiptOperationId,activationAuthorized:false};
  return {...mapping,mappingCommitment:tag(key(c.copyKey),['cygnus.migration.item-mapping.v1',mapping])};
}
/** Authenticate a retained mapping only; this never authorizes import. */
export function verifyMigrationMapping(record,copyKey) {
  try {
    const fields=['captureCommitment','sourceNamespace','sourceVaultId','sourceItemId','sourceOperationId','sourceDigest','sourceReceiptDigest','copyOperationId','path','version','targetNamespace','targetVaultId','targetItemId','targetDigest','targetReceiptDigest','receiptOperationId','activationAuthorized'];
    if(!record||typeof record!=='object'||Array.isArray(record)||Object.keys(record).length!==fields.length+1||fields.some(name=>!Object.hasOwn(record,name))||!Object.hasOwn(record,'mappingCommitment')||record.activationAuthorized!==false)return false;
    const mapping=Object.fromEntries(fields.map(name=>[name,record[name]]));
    return matches(record.mappingCommitment,tag(key(copyKey),['cygnus.migration.item-mapping.v1',mapping]));
  } catch { return false; }
}
/** Call once after a durable migration-specific dispatch fence. Any failure
 * after invocation is uncertain; never retry create from absence. */
export async function copyVerifiedVersion(i,c) {
  try {
    i=structuredClone(i); c=snapshot(c);
    const keys=validate(i,c),data=await sourceData(i,c,keys);
    const item=await c.targetClient.items.create({title:`cygnus:${i.copyOperationId}`,category:c.category,vaultId:c.targetVaultId,tags:['cygnus-managed'],fields:[{id:'operationId',title:'Operation ID',fieldType:c.types.Text,value:i.copyOperationId},{id:'path',title:'Path',fieldType:c.types.Text,value:i.path},{id:'version',title:'Version',fieldType:c.types.Text,value:String(i.version)},{id:'data',title:'Secret data',fieldType:c.types.Concealed,value:JSON.stringify(data)}]});
    return await verifyTarget(i,c,keys,data,item?.id);
  } catch { return fail(); }
}
/** Verify only an independently known target item ID; no list absence proof. */
export async function verifyCopiedVersion(i,c,itemId) {
  try {i=structuredClone(i);c=snapshot(c);const keys=validate(i,c),data=await sourceData(i,c,keys);return await verifyTarget(i,c,keys,data,itemId);} catch {return fail();}
}
