import { verifyMigrationBundle, type SignedMigrationBundle, type SignerConfig } from '../../ledger-v2/src/migration-signer';
import { operationsMigrationSchema, validateMigrationRows } from '../../shared/migration-inventory-schema';

type Observation={bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string};
type Source={sourceIdentity():Promise<string>;observe(input:{id:string}):Promise<Observation>};
type Bucket={get(key:string):Promise<{size:number;text():Promise<string>}|null>;put(key:string,value:string,options:{onlyIf:Headers}):Promise<unknown>};
type AnchorReader={readAnchor(input:{migrationId:string}):Promise<string>};
type Expected={names:SignerConfig['names'];sourceLease:SignerConfig['sourceLease'];targetLeaseId:string;targetLeaseEpoch:number};
type Config={expected:Expected;prePublicKey:string;publicKey:string;privateKey:string;commitKey:string};
const enc=new TextEncoder();
function fail():never {throw new Error('retirement witness unavailable');}
function decode(value:string):Uint8Array<ArrayBuffer> {if(typeof value!=='string'||value.length>4096) fail();let binary:string;try{binary=atob(value);}catch{return fail();}if(!binary||btoa(binary)!==value)fail();return Uint8Array.from(binary,x=>x.charCodeAt(0));}
function parse(body:string):Array<[string,Array<Record<string,unknown>>]> {
 if(typeof body!=='string'||enc.encode(body).byteLength>2_000_000)fail();let value:unknown;try{value=JSON.parse(body);}catch{return fail();}
 if(!Array.isArray(value)||value.length!==2||value[0]!=='cygnus.v1-ledger-inventory.v2'||JSON.stringify(value)!==body)fail();
 validateMigrationRows(value[1],operationsMigrationSchema);return value[1];
}
function rows(tables:Array<[string,Array<Record<string,unknown>>]>,name:string):Array<Record<string,unknown>> {const row=tables.find(x=>x[0]===name);if(!row)fail();return row[1];}
function prePayload(b:SignedMigrationBundle):unknown[] {const f=b.fields,n=f.names;return ['cygnus.v2-vault-ledger-migration.v1',n.migrationId,n.sourceOpsNamespace,n.sourceVaultNamespace,n.targetLedgerNamespace,n.targetVaultNamespace,f.sourceLease.id,f.sourceLease.epoch,f.targetLeaseId,f.targetLeaseEpoch,f.operationsBookmark,f.vaultBookmark,f.operationsDigest,f.archiveDigest,f.vaultDigest];}
async function readExact(bucket:Bucket,key:string,max:number):Promise<string> {const object=await bucket.get(key);if(!object||!Number.isSafeInteger(object.size)||object.size<1||object.size>max)fail();const body=await object.text();if(enc.encode(body).byteLength!==object.size)fail();return body;}
async function commit(key:string,fields:unknown[]):Promise<string> {const raw=decode(key);if(raw.length!==32)fail();const k=await crypto.subtle.importKey('raw',raw,{name:'HMAC',hash:'SHA-256'},false,['sign']);return 'hmac-sha256:v2:'+Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',k,enc.encode(JSON.stringify(fields)))),x=>x.toString(16).padStart(2,'0')).join('');}

/** Historical diagnostic only. Source identity and storage isolation remain external assumptions. */
export async function observeRetirement(input:{retirementId:string;bundle:SignedMigrationBundle},source:Source,preAnchors:AnchorReader,journal:Bucket,config:Config):Promise<{observed:true;unresolvedAdmissions:number;topologyVerified:false;quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false}> {
 if(!input||typeof input.retirementId!=='string'||!/^[0-9a-f-]{36}$/i.test(input.retirementId)||!input.bundle||enc.encode(JSON.stringify(input.bundle)).byteLength>65536)fail();
 if(!await verifyMigrationBundle(config.prePublicKey,config.expected,input.bundle))fail();
 const prePublic=decode(config.prePublicKey),publicBytes=decode(config.publicKey);
 const preKey=await crypto.subtle.importKey('spki',prePublic,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
 const publicKey=await crypto.subtle.importKey('spki',publicBytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
 const canonicalPre=new Uint8Array(await crypto.subtle.exportKey('spki',preKey)),canonicalWitness=new Uint8Array(await crypto.subtle.exportKey('spki',publicKey));
 if(canonicalPre.length!==prePublic.length||!canonicalPre.every((x,i)=>x===prePublic[i])||canonicalWitness.length!==publicBytes.length||!canonicalWitness.every((x,i)=>x===publicBytes[i])||
    (canonicalPre.length===canonicalWitness.length&&canonicalPre.every((x,i)=>x===canonicalWitness[i])))fail();
 const privateKey=await crypto.subtle.importKey('pkcs8',decode(config.privateKey),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 const anchor=await preAnchors.readAnchor({migrationId:config.expected.names.migrationId});
 if(typeof anchor!=='string'||enc.encode(anchor).byteLength>8192)fail();
 if(anchor!==JSON.stringify([...prePayload(input.bundle),input.bundle.signature]))fail();
 if(await source.sourceIdentity()!==config.expected.names.sourceOpsNamespace)fail();
 const first=await source.observe({id:input.retirementId});
 if(!first||typeof first.bookmark!=='string'||!first.bookmark||first.bookmark.length>1024||first.maintenance!==true||first.epoch!==config.expected.sourceLease.epoch+1||first.outstanding!==1)fail();
 const pre=parse(input.bundle.operationsSnapshot),post=parse(first.snapshot);
 for(const [name,data] of pre) if(name!=='retirement'&&name!=='retirement_admissions'&&name!=='control'&&JSON.stringify(data)!==JSON.stringify(rows(post,name)))fail();
 if(JSON.stringify(rows(pre,'control'))!==JSON.stringify([{id:1,epoch:config.expected.sourceLease.epoch,maintenance:1}])||JSON.stringify(rows(post,'control'))!==JSON.stringify([{id:1,epoch:first.epoch,maintenance:1}]))fail();
 if(rows(pre,'retirement').length||rows(pre,'retirement_admissions').length)fail();
 const admission=rows(pre,'admissions').filter(x=>x.completed===0);
 if(admission.length!==1||admission[0].id!==config.expected.sourceLease.id||admission[0].epoch!==config.expected.sourceLease.epoch||admission[0].kind!=='scheduler-history-recovery')fail();
 const retirement=rows(post,'retirement'),preserved=rows(post,'retirement_admissions');
 if(retirement.length!==1||preserved.length!==1||JSON.stringify(preserved[0])!==JSON.stringify({id:admission[0].id,epoch:admission[0].epoch,kind:admission[0].kind}))fail();
 const r=retirement[0];
 if(r.id!==input.retirementId||r.epoch!==first.epoch||r.state!=='archived'||typeof r.evidence!=='string'||r.evidence!==first.retirementArchive)fail();
 const evidence=JSON.stringify({id:r.id,epoch:r.epoch,reason:r.reason,operator:r.operator,requestId:r.request_id,createdAt:r.created_at,admissions:preserved,disposition:'unresolved',resumeAuthorized:false});
 if(r.evidence!==evidence)fail();
 const again=await source.observe({id:input.retirementId});if(JSON.stringify(again)!==JSON.stringify(first)||await source.sourceIdentity()!==config.expected.names.sourceOpsNamespace)fail();
 const flags={observed:true as const,unresolvedAdmissions:1,topologyVerified:false as const,quiescenceVerified:false as const,externalWriterFenceVerified:false as const,credentialFenceVerified:false as const,currentSourceVerified:false as const,restoreAuthorized:false as const,importAuthorized:false as const,activationAuthorized:false as const};
 const fields=['cygnus.v2-retirement-witness.v1',config.expected.names.migrationId,config.expected.names.sourceOpsNamespace,input.retirementId,await commit(config.commitKey,['pre',input.bundle]),await commit(config.commitKey,['post',first]),flags];
 const key=`v2-retirement-witness/${encodeURIComponent(config.expected.names.migrationId)}.json`;
 const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,enc.encode(JSON.stringify(fields)));
 if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,signature,enc.encode(JSON.stringify(fields))))fail();
 const candidate=JSON.stringify([...fields,'ecdsa-p256-sha256:'+Array.from(new Uint8Array(signature),x=>x.toString(16).padStart(2,'0')).join('')]);
 try{await journal.put(key,candidate,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Resolve lost acknowledgements through authenticated readback. */}
 const saved=await readExact(journal,key,8192);let record:unknown;try{record=JSON.parse(saved);}catch{return fail();}
 if(!Array.isArray(record)||record.length!==fields.length+1||JSON.stringify(record)!==saved||JSON.stringify(record.slice(0,-1))!==JSON.stringify(fields)||typeof record.at(-1)!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(record.at(-1)))fail();
 const sig=Uint8Array.from((record.at(-1) as string).slice('ecdsa-p256-sha256:'.length).match(/../g)!,x=>parseInt(x,16));
 if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,sig,enc.encode(JSON.stringify(fields))))fail();
 if(JSON.stringify(await source.observe({id:input.retirementId}))!==JSON.stringify(first)||await source.sourceIdentity()!==config.expected.names.sourceOpsNamespace||
    await preAnchors.readAnchor({migrationId:config.expected.names.migrationId})!==anchor||await readExact(journal,key,8192)!==saved)fail();
 return flags;
}
