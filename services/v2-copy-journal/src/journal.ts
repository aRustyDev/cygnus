/** Internal coordinator; no Worker entrypoint is provided. The required
 * independent source verifier and rollback-resistant authority do not exist. */
type Identity={captureCommitment:string;sourceNamespace:string;sourceVaultId:string;operationId:string;path:string;version:number;sourceItemId:string;sourceDigest:string;receiptOperationId:string|null;receiptDigest:string|null;copyOperationId:string;targetNamespace:string;targetVaultId:string};
type Row={identity:string;state:string;mapping:string|null};
type Storage={sql:{exec<T=Record<string,unknown>>(sql:string,...args:(string|number|null)[]):{toArray():T[]}};transactionSync<T>(f:()=>T):T};
type Dependencies={capture:{read():Promise<{captureCommitment:string;provisional:true;sourceCurrentVerified:false;ledgerVerified:false;importAuthorized:false;activationAuthorized:false;inventory:unknown}>};source:{assertMember(input:{capture:unknown;identity:Identity}):Promise<{member:true;captureCommitment:string;identity:Identity}>};authority:{claim(input:Identity):Promise<{claimed:true;identity:Identity}>;beginDispatch(input:Identity):Promise<{dispatchAuthorized:boolean;identity:Identity}>;assertKnownItem(input:{identity:Identity;itemId:string}):Promise<{known:true;identity:Identity;itemId:string}>;complete(input:{identity:Identity;mapping:unknown}):Promise<{completed:true;identity:Identity;mapping:unknown}>};provider:{copy(input:Identity):Promise<unknown>;verify(input:{identity:Identity;itemId:string}):Promise<unknown>};mapping:{verify(input:{identity:Identity;mapping:unknown}):Promise<{verified:true;identity:Identity;mapping:unknown}>}};
const tag=/^hmac-sha256:v2:[0-9a-f]{64}$/,ns=/^sha256:[0-9a-f]{64}$/,op=/^[a-zA-Z0-9-]{1,128}$/,copy=/^m-[0-9a-f]{64}$/,vault=/^[a-z0-9]{26}$/;
function fail():never{throw Error('migration journal unavailable or quarantined');}
function same(a:unknown,b:unknown):boolean{try{return JSON.stringify(a)===JSON.stringify(b);}catch{return false;}}
function valid(i:Identity):boolean{return !!i&&typeof i==='object'&&!Array.isArray(i)&&Object.keys(i).sort().join(',')==='captureCommitment,copyOperationId,operationId,path,receiptDigest,receiptOperationId,sourceDigest,sourceItemId,sourceNamespace,sourceVaultId,targetNamespace,targetVaultId,version'&&typeof i.captureCommitment==='string'&&tag.test(i.captureCommitment)&&typeof i.sourceNamespace==='string'&&ns.test(i.sourceNamespace)&&typeof i.targetNamespace==='string'&&ns.test(i.targetNamespace)&&i.sourceNamespace!==i.targetNamespace&&typeof i.sourceVaultId==='string'&&vault.test(i.sourceVaultId)&&typeof i.targetVaultId==='string'&&vault.test(i.targetVaultId)&&i.sourceVaultId!==i.targetVaultId&&typeof i.operationId==='string'&&op.test(i.operationId)&&typeof i.copyOperationId==='string'&&copy.test(i.copyOperationId)&&typeof i.path==='string'&&i.path.length>0&&i.path.length<=512&&Number.isSafeInteger(i.version)&&i.version>0&&typeof i.sourceItemId==='string'&&i.sourceItemId.length>0&&i.sourceItemId.length<=512&&typeof i.sourceDigest==='string'&&tag.test(i.sourceDigest)&&((i.receiptOperationId===null&&i.receiptDigest===null)||(i.receiptOperationId===i.operationId&&typeof i.receiptDigest==='string'&&tag.test(i.receiptDigest)));}
/** Every create is preceded by two irreversible local phases plus an
 * independently retained authority claim/dispatch. A dispatched call is never
 * repeated; recovery may only read a known immutable provider item ID. */
export class CopyJournal {
 #busy=false;
 constructor(private storage:Storage,private deps:Dependencies){
  storage.sql.exec('CREATE TABLE IF NOT EXISTS migration_copy_journal (copy_id TEXT PRIMARY KEY, source_operation_id TEXT NOT NULL UNIQUE, path TEXT NOT NULL, version INTEGER NOT NULL, identity TEXT NOT NULL, state TEXT NOT NULL, mapping TEXT, UNIQUE(path,version))');
 }
 #row(id:string):Row|null {const r=this.storage.sql.exec<Row>('SELECT identity,state,mapping FROM migration_copy_journal WHERE copy_id=?',id).toArray();if(r.length>1)fail();return r[0]??null;}
 async #source(i:Identity):Promise<void>{const capture=await this.deps.capture.read();if(!capture||capture.captureCommitment!==i.captureCommitment||capture.provisional!==true||capture.sourceCurrentVerified!==false||capture.ledgerVerified!==false||capture.importAuthorized!==false||capture.activationAuthorized!==false)fail();const proof=await this.deps.source.assertMember({capture:structuredClone(capture),identity:structuredClone(i)});if(!proof||proof.member!==true||proof.captureCommitment!==i.captureCommitment||!same(proof.identity,i))fail();}
 async #mapping(i:Identity,mapping:unknown):Promise<void>{const proof=await this.deps.mapping.verify({identity:structuredClone(i),mapping:structuredClone(mapping)});if(!proof||proof.verified!==true||!same(proof.identity,i)||!same(proof.mapping,mapping))fail();}
 async #complete(i:Identity,mapping:unknown):Promise<void>{const proof=await this.deps.authority.complete({identity:structuredClone(i),mapping:structuredClone(mapping)});if(!proof||proof.completed!==true||!same(proof.identity,i)||!same(proof.mapping,mapping))fail();}
 async #run<T>(f:()=>Promise<T>):Promise<T>{if(this.#busy)fail();this.#busy=true;try{return await f();}catch{return fail();}finally{this.#busy=false;}}
 async copy(input:Identity):Promise<{mapping:unknown;activationAuthorized:false}> {return this.#run(async()=>{
  const i=structuredClone(input);if(!valid(i))fail();const body=JSON.stringify(i);await this.#source(i);
  this.storage.transactionSync(()=>{if(this.#row(i.copyOperationId))fail();this.storage.sql.exec("INSERT INTO migration_copy_journal VALUES(?,?,?,?,?,'claiming',NULL)",i.copyOperationId,i.operationId,i.path,i.version,body);});
  // A lost claim acknowledgement is never treated as absence or retried.
  const claim=await this.deps.authority.claim(structuredClone(i));if(!claim||claim.claimed!==true||!same(claim.identity,i))fail();const row=this.#row(i.copyOperationId);if(!row||row.identity!==body||row.state!=='claiming'||row.mapping!==null)fail();
  this.storage.sql.exec("UPDATE migration_copy_journal SET state='dispatching' WHERE copy_id=? AND state='claiming'",i.copyOperationId);
  // Unknown dispatch status is fenced even if provider was never called.
  const grant=await this.deps.authority.beginDispatch(structuredClone(i));if(!grant||grant.dispatchAuthorized!==true||!same(grant.identity,i))fail();await this.#source(i);
  const dispatch=this.#row(i.copyOperationId);if(!dispatch||dispatch.identity!==body||dispatch.state!=='dispatching'||dispatch.mapping!==null)fail();
  const mapping=structuredClone(await this.deps.provider.copy(structuredClone(i)));await this.#mapping(i,mapping);await this.#source(i);const encoded=JSON.stringify(mapping);if(!encoded||encoded.length>16384)fail();
  const before=this.#row(i.copyOperationId);if(!before||before.identity!==body||before.state!=='dispatching'||before.mapping!==null)fail();
  this.storage.sql.exec("UPDATE migration_copy_journal SET state='mapping',mapping=? WHERE copy_id=? AND state='dispatching'",encoded,i.copyOperationId);
  await this.#complete(i,mapping);await this.#source(i);const after=this.#row(i.copyOperationId);if(!after||after.identity!==body||after.state!=='mapping'||after.mapping!==encoded)fail();this.storage.sql.exec("UPDATE migration_copy_journal SET state='complete' WHERE copy_id=? AND state='mapping'",i.copyOperationId);
  return {mapping,activationAuthorized:false};
 });}
 /** Exact known-ID readback is allowed only after independent authority proof.
  * An absent search result is never accepted, and create is never repeated. */
 async recoverKnown(input:Identity,itemId:string):Promise<{mapping:unknown;activationAuthorized:false}> {return this.#run(async()=>{
  const i=structuredClone(input);if(!valid(i)||typeof itemId!=='string'||!itemId||itemId.length>512)fail();const body=JSON.stringify(i),row=this.#row(i.copyOperationId);if(!row||row.identity!==body||row.state!=='dispatching'||row.mapping!==null)fail();
  await this.#source(i);const proof=await this.deps.authority.assertKnownItem({identity:structuredClone(i),itemId});if(!proof||proof.known!==true||proof.itemId!==itemId||!same(proof.identity,i))fail();
  const known=this.#row(i.copyOperationId);if(!known||known.identity!==body||known.state!=='dispatching'||known.mapping!==null)fail();
  const mapping=structuredClone(await this.deps.provider.verify({identity:structuredClone(i),itemId}));await this.#mapping(i,mapping);await this.#source(i);const encoded=JSON.stringify(mapping);if(!encoded||encoded.length>16384)fail();
  const current=this.#row(i.copyOperationId);if(!current||current.identity!==body||current.state!=='dispatching'||current.mapping!==null)fail();this.storage.sql.exec("UPDATE migration_copy_journal SET state='mapping',mapping=? WHERE copy_id=? AND state='dispatching'",encoded,i.copyOperationId);
  await this.#complete(i,mapping);await this.#source(i);const after=this.#row(i.copyOperationId);if(!after||after.identity!==body||after.state!=='mapping'||after.mapping!==encoded)fail();this.storage.sql.exec("UPDATE migration_copy_journal SET state='complete' WHERE copy_id=? AND state='mapping'",i.copyOperationId);return {mapping,activationAuthorized:false};
 });}
 /** Completion acknowledgements may be replayed only for the exact stored
  * mapping and an authority that idempotently retains that mapping. */
 async reconcileCompletion(input:Identity):Promise<{mapping:unknown;activationAuthorized:false}>{return this.#run(async()=>{
  const i=structuredClone(input);if(!valid(i))fail();const body=JSON.stringify(i),row=this.#row(i.copyOperationId);if(!row||row.identity!==body||row.state!=='mapping'||!row.mapping)fail();const mapping=JSON.parse(row.mapping) as unknown;
  await this.#source(i);await this.#mapping(i,mapping);const before=this.#row(i.copyOperationId);if(!before||before.identity!==body||before.state!=='mapping'||before.mapping!==row.mapping)fail();await this.#complete(i,mapping);await this.#source(i);const after=this.#row(i.copyOperationId);if(!after||after.identity!==body||after.state!=='mapping'||after.mapping!==row.mapping)fail();this.storage.sql.exec("UPDATE migration_copy_journal SET state='complete' WHERE copy_id=? AND state='mapping'",i.copyOperationId);return {mapping,activationAuthorized:false};
 });}
 /** Recovery read never calls create and requires an independent authority to
  * attest an exact item ID before this method is exposed by any service. */
 async status(copyId:string):Promise<{state:string;activationAuthorized:false}>{if(!copy.test(copyId))fail();const row=this.#row(copyId);if(!row)fail();return {state:row.state,activationAuthorized:false};}
}
