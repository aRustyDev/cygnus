import { operationsMigrationSchema, validateMigrationRows } from '../../shared/migration-inventory-schema';

type Observation={bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string};
type Source={sourceIdentity():Promise<string>;observe(input:{id:string}):Promise<Observation>};
type Bucket={get(key:string):Promise<{size:number;text():Promise<string>}|null>;put(key:string,body:string,options:{onlyIf:Headers}):Promise<unknown>};
type Config={sourceNamespace:string;publicKey:string;privateKey:string;commitKey:string;encryptionKey:string};
type Admission={id:string;epoch:number;kind:string};
const enc=new TextEncoder();
function fail():never {throw new Error('quarantine observation unavailable');}
function raw(value:string):Uint8Array<ArrayBuffer> {
 if(typeof value!=='string'||value.length>4096)fail();
 let text:string;try{text=atob(value);}catch{return fail();}
 if(!text||btoa(text)!==value)fail();return Uint8Array.from(text,c=>c.charCodeAt(0));
}
function hex(bytes:ArrayBuffer|Uint8Array):string{return Array.from(new Uint8Array(bytes),x=>x.toString(16).padStart(2,'0')).join('');}
function unhex(value:string):Uint8Array<ArrayBuffer> {if(typeof value!=='string'||!/^([0-9a-f]{2})+$/.test(value))fail();return Uint8Array.from(value.match(/../g)!,x=>parseInt(x,16));}
function tables(snapshot:string):Array<[string,Array<Record<string,unknown>>]>{
 if(typeof snapshot!=='string'||enc.encode(snapshot).length>2_000_000)fail();
 let parsed:unknown;try{parsed=JSON.parse(snapshot);}catch{return fail();}
 if(!Array.isArray(parsed)||parsed.length!==2||parsed[0]!=='cygnus.v1-ledger-inventory.v2'||JSON.stringify(parsed)!==snapshot)fail();
 validateMigrationRows(parsed[1],operationsMigrationSchema);return parsed[1];
}
function rows(data:Array<[string,Array<Record<string,unknown>>]>,name:string):Array<Record<string,unknown>> {const entry=data.find(x=>x[0]===name);if(!entry)fail();return entry[1];}
function validateObservation(obs:Observation,id:string):Admission[] {
 if(!obs||typeof obs.bookmark!=='string'||!obs.bookmark||obs.bookmark.length>1024||!Number.isSafeInteger(obs.epoch)||obs.epoch<1||obs.maintenance!==true||!Number.isSafeInteger(obs.outstanding)||obs.outstanding<1||obs.outstanding>100||typeof obs.retirementArchive!=='string'||enc.encode(obs.retirementArchive).length>100_000)fail();
 const data=tables(obs.snapshot),control=rows(data,'control'),retirements=rows(data,'retirement'),preserved=rows(data,'retirement_admissions'),admissions=rows(data,'admissions');
 if(JSON.stringify(control)!==JSON.stringify([{id:1,epoch:obs.epoch,maintenance:1}])||retirements.length!==1)fail();
 if(admissions.some(r=>r.completed!==0&&r.completed!==1||typeof r.id!=='string'||!r.id||r.id.length>256))fail();
 const ordered=(a:string,b:string)=>{const x=enc.encode(a),y=enc.encode(b);for(let i=0;i<Math.min(x.length,y.length);i++)if(x[i]!==y[i])return x[i]<y[i];return x.length<y.length;};
 if(admissions.some((r,i)=>i>0&&!ordered(admissions[i-1].id as string,r.id as string)))fail();
 const unresolved=admissions.filter(r=>r.completed===0).map(r=>({id:r.id,epoch:r.epoch,kind:r.kind}));
 if(unresolved.length!==obs.outstanding||JSON.stringify(unresolved)!==JSON.stringify(preserved))fail();
 if(unresolved.some(r=>typeof r.id!=='string'||!r.id||r.id.length>256||!Number.isSafeInteger(r.epoch)||Number(r.epoch)<1||typeof r.kind!=='string'||!r.kind||r.kind.length>256))fail();
 const r=retirements[0];
 if(r.id!==id||r.epoch!==obs.epoch||r.state!=='archived'||typeof r.evidence!=='string'||r.evidence!==obs.retirementArchive)fail();
 const expected=JSON.stringify({id:r.id,epoch:r.epoch,reason:r.reason,operator:r.operator,requestId:r.request_id,createdAt:r.created_at,admissions:preserved,disposition:'unresolved',resumeAuthorized:false});
 if(expected!==obs.retirementArchive)fail();
 return unresolved as Admission[];
}
/** Historical, read-only capture. It cannot establish quiescence or authorize import. */
export async function captureQuarantinedRetirement(input:{retirementId:string},source:Source,journal:Bucket,config:Config):Promise<{retained:true;provisional:true;unresolvedAdmissions:Admission[];quiescenceVerified:false;externalWriterFenceVerified:false;credentialFenceVerified:false;currentSourceVerified:false;restoreAuthorized:false;importAuthorized:false;activationAuthorized:false}> {
 input=structuredClone(input);config=structuredClone(config);
 if(!input||typeof input.retirementId!=='string'||!/^[0-9a-f-]{36}$/i.test(input.retirementId)||!config||typeof config.sourceNamespace!=='string'||!/^sha256:[0-9a-f]{64}$/.test(config.sourceNamespace))fail();
 const commitRaw=raw(config.commitKey),encryptionRaw=raw(config.encryptionKey);
 if(commitRaw.length!==32||encryptionRaw.length!==32||commitRaw.every((v,i)=>v===encryptionRaw[i]))fail();
 const hmacKey=await crypto.subtle.importKey('raw',commitRaw,{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const aes=await crypto.subtle.importKey('raw',encryptionRaw,{name:'AES-GCM'},false,['encrypt','decrypt']);
 const publicBytes=raw(config.publicKey),publicKey=await crypto.subtle.importKey('spki',publicBytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
 const canonical=new Uint8Array(await crypto.subtle.exportKey('spki',publicKey));if(canonical.length!==publicBytes.length||!canonical.every((v,i)=>v===publicBytes[i]))fail();
 const privateKey=await crypto.subtle.importKey('pkcs8',raw(config.privateKey),{name:'ECDSA',namedCurve:'P-256'},false,['sign']);
 if(await source.sourceIdentity()!==config.sourceNamespace)fail();
 const first=structuredClone(await source.observe({id:input.retirementId})),unresolved=validateObservation(first,input.retirementId);
 if(JSON.stringify(await source.observe({id:input.retirementId}))!==JSON.stringify(first)||await source.sourceIdentity()!==config.sourceNamespace)fail();
 const plain=JSON.stringify(['cygnus.v1-retirement-snapshot.v1',config.sourceNamespace,input.retirementId,first]);
 const commitment='hmac-sha256:v2:'+hex(await crypto.subtle.sign('HMAC',hmacKey,enc.encode(plain)));
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const flags={provisional:true,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
 const fields=['cygnus.v1-quarantine-provisional.v1',config.sourceNamespace,input.retirementId,first.bookmark,first.epoch,unresolved.length,commitment,flags];
 const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(fields))},aes,enc.encode(plain));
 const signed=[...fields,hex(iv),hex(ciphertext)];
 const signature=await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},privateKey,enc.encode(JSON.stringify(signed)));
 if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,signature,enc.encode(JSON.stringify(signed))))fail();
 const candidate=JSON.stringify([...signed,'ecdsa-p256-sha256:'+hex(signature)]);
 const key='v1-quarantine-provisional/'+encodeURIComponent(input.retirementId)+'.json';
 try{await journal.put(key,candidate,{onlyIf:new Headers({'If-None-Match':'*'})});}catch{/* Resolve by authenticated exact-content readback. */}
 const object=await journal.get(key);if(!object||!Number.isSafeInteger(object.size)||object.size<1||object.size>5_000_000)fail();
 const body=await object.text();if(enc.encode(body).length!==object.size)fail();
 let saved:unknown;try{saved=JSON.parse(body);}catch{return fail();}
 if(!Array.isArray(saved)||saved.length!==11||JSON.stringify(saved)!==body||JSON.stringify(saved.slice(0,8))!==JSON.stringify(fields)||typeof saved[8]!=='string'||typeof saved[9]!=='string'||typeof saved[10]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(saved[10]))fail();
 const savedSig=unhex(saved[10].slice('ecdsa-p256-sha256:'.length));
 if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,savedSig,enc.encode(JSON.stringify(saved.slice(0,10)))))fail();
 const savedIv=unhex(saved[8]),savedCipher=unhex(saved[9]);if(savedIv.length!==12)fail();
 let decrypted:ArrayBuffer;try{decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv:savedIv,additionalData:enc.encode(JSON.stringify(fields))},aes,savedCipher);}catch{return fail();}
 if(new TextDecoder('utf-8',{fatal:true}).decode(decrypted)!==plain)fail();
 if(JSON.stringify(await source.observe({id:input.retirementId}))!==JSON.stringify(first)||await source.sourceIdentity()!==config.sourceNamespace)fail();
 const finalObject=await journal.get(key);if(!finalObject||finalObject.size!==object.size||await finalObject.text()!==body)fail();
 return {retained:true,provisional:true,unresolvedAdmissions:unresolved,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
}

/** Authenticate and decrypt retained provisional inventory for quarantine only. */
async function readRetainedQuarantine(input:{retirementId:string},journal:Bucket,config:{sourceNamespace:string;publicKey:string;commitKey:string;encryptionKey:string}) {
 input=structuredClone(input);config=structuredClone(config);
 if(!input||typeof input.retirementId!=='string'||!/^[0-9a-f-]{36}$/i.test(input.retirementId)||!config||typeof config.sourceNamespace!=='string'||!/^sha256:[0-9a-f]{64}$/.test(config.sourceNamespace))fail();
 const commitRaw=raw(config.commitKey),encryptionRaw=raw(config.encryptionKey);if(commitRaw.length!==32||encryptionRaw.length!==32||commitRaw.every((v,i)=>v===encryptionRaw[i]))fail();
 const hmacKey=await crypto.subtle.importKey('raw',commitRaw,{name:'HMAC',hash:'SHA-256'},false,['verify']);
 const aes=await crypto.subtle.importKey('raw',encryptionRaw,{name:'AES-GCM'},false,['decrypt']);
 const publicBytes=raw(config.publicKey),publicKey=await crypto.subtle.importKey('spki',publicBytes,{name:'ECDSA',namedCurve:'P-256'},true,['verify']);
 const canonical=new Uint8Array(await crypto.subtle.exportKey('spki',publicKey));if(canonical.length!==publicBytes.length||!canonical.every((v,i)=>v===publicBytes[i]))fail();
 const key='v1-quarantine-provisional/'+encodeURIComponent(input.retirementId)+'.json';
 const object=await journal.get(key);if(!object||!Number.isSafeInteger(object.size)||object.size<1||object.size>5_000_000)fail();
 const body=await object.text();if(enc.encode(body).length!==object.size)fail();let data:unknown;try{data=JSON.parse(body);}catch{return fail();}
 const flags={provisional:true,quiescenceVerified:false,externalWriterFenceVerified:false,credentialFenceVerified:false,currentSourceVerified:false,restoreAuthorized:false,importAuthorized:false,activationAuthorized:false};
 if(!Array.isArray(data)||data.length!==11||JSON.stringify(data)!==body||data[0]!=='cygnus.v1-quarantine-provisional.v1'||data[1]!==config.sourceNamespace||data[2]!==input.retirementId||typeof data[3]!=='string'||!data[3]||data[3].length>1024||!Number.isSafeInteger(data[4])||data[4]<1||!Number.isSafeInteger(data[5])||data[5]<1||data[5]>100||typeof data[6]!=='string'||!/^hmac-sha256:v2:[0-9a-f]{64}$/.test(data[6])||JSON.stringify(data[7])!==JSON.stringify(flags)||typeof data[8]!=='string'||typeof data[9]!=='string'||typeof data[10]!=='string'||!/^ecdsa-p256-sha256:[0-9a-f]{128}$/.test(data[10]))fail();
 const sig=unhex(data[10].slice('ecdsa-p256-sha256:'.length));if(!await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},publicKey,sig,enc.encode(JSON.stringify(data.slice(0,10)))))fail();
 const iv=unhex(data[8]),cipher=unhex(data[9]);if(iv.length!==12)fail();let decrypted:ArrayBuffer;try{decrypted=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(JSON.stringify(data.slice(0,8)))},aes,cipher);}catch{return fail();}
 let plain:string;try{plain=new TextDecoder('utf-8',{fatal:true}).decode(decrypted);}catch{return fail();}
 const mac=unhex(data[6].slice('hmac-sha256:v2:'.length));if(!await crypto.subtle.verify('HMAC',hmacKey,mac,enc.encode(plain)))fail();
 let contents:unknown;try{contents=JSON.parse(plain);}catch{return fail();}
 if(!Array.isArray(contents)||contents.length!==4||JSON.stringify(contents)!==plain||contents[0]!=='cygnus.v1-retirement-snapshot.v1'||contents[1]!==config.sourceNamespace||contents[2]!==input.retirementId)fail();
 const observed=contents[3] as Observation,unresolved=validateObservation(observed,input.retirementId);
 if(observed.bookmark!==data[3]||observed.epoch!==data[4]||unresolved.length!==data[5])fail();
 const again=await journal.get(key);if(!again||again.size!==object.size||await again.text()!==body)fail();
 const capture={retained:true as const,provisional:true as const,sourceNamespace:config.sourceNamespace,retirementId:input.retirementId,commitment:data[6] as string,unresolvedAdmissions:unresolved,quiescenceVerified:false as const,externalWriterFenceVerified:false as const,credentialFenceVerified:false as const,currentSourceVerified:false as const,restoreAuthorized:false as const,importAuthorized:false as const,activationAuthorized:false as const};
 return {capture,observation:observed};
}

export async function readQuarantinedRetirement(input:{retirementId:string},journal:Bucket,config:{sourceNamespace:string;publicKey:string;commitKey:string;encryptionKey:string}) {
 return (await readRetainedQuarantine(input,journal,config)).capture;
}

/** Full sensitive inventory for a private, maintenance-only importer. */
export async function readQuarantinedInventory(input:{retirementId:string},journal:Bucket,config:{sourceNamespace:string;publicKey:string;commitKey:string;encryptionKey:string}) {
 return readRetainedQuarantine(input,journal,config);
}

/** Bind a caller's exact source observation to the encrypted retained capture. */
export async function verifyQuarantineExportBinding(input:{retirementId:string;observation:Observation},journal:Bucket,config:{sourceNamespace:string;publicKey:string;commitKey:string;encryptionKey:string}):Promise<{sourceNamespace:string;retirementId:string;bookmark:string;epoch:number;commitment:string;unresolvedAdmissions:Admission[];quiescenceVerified:false;currentSourceVerified:false;activationAuthorized:false}> {
 input=structuredClone(input);config=structuredClone(config);
 if(!input || !input.observation)fail();
 const saved=await readQuarantinedRetirement({retirementId:input.retirementId},journal,config),rows=validateObservation(input.observation,input.retirementId);
 const rawKey=raw(config.commitKey);if(rawKey.length!==32)fail();
 const key=await crypto.subtle.importKey('raw',rawKey,{name:'HMAC',hash:'SHA-256'},false,['verify']);
 const message=JSON.stringify(['cygnus.v1-retirement-snapshot.v1',config.sourceNamespace,input.retirementId,input.observation]);
 const mac=unhex(saved.commitment.slice('hmac-sha256:v2:'.length));
 if(!await crypto.subtle.verify('HMAC',key,mac,enc.encode(message)) || JSON.stringify(rows)!==JSON.stringify(saved.unresolvedAdmissions))fail();
 return {sourceNamespace:config.sourceNamespace,retirementId:input.retirementId,bookmark:input.observation.bookmark,epoch:input.observation.epoch,commitment:saved.commitment,unresolvedAdmissions:rows,quiescenceVerified:false,currentSourceVerified:false,activationAuthorized:false};
}
