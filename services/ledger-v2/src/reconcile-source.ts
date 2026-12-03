import { operationsMigrationSchema, validateMigrationRows, vaultMigrationSchema } from '../../shared/migration-inventory-schema';

/**
 * Conservative v1 archive reconciliation. This does not authorize import.
 * Unknown or incomplete legacy cases fail closed for operator reconciliation.
 */
type Row = Record<string, unknown>;
type Tables = Map<string, Row[]>;
function fail(message: string): never { throw new Error(`v2 migration reconciliation: ${message}`); }
function text(value: unknown): value is string { return typeof value === 'string' && value.length > 0 && value.length <= 8192; }
function integer(value: unknown): value is number { return Number.isSafeInteger(value) && (value as number) > 0; }
function parseTables(body: string, domain: string): Tables {
  if (typeof body !== 'string' || new TextEncoder().encode(body).byteLength>2_000_000) fail('invalid inventory');
  let x: unknown; try {x=JSON.parse(body);} catch {return fail('invalid inventory');}
  if (!Array.isArray(x) || x.length!==2 || x[0]!==domain || !Array.isArray(x[1]) || JSON.stringify(x)!==body) fail('invalid inventory');
  validateMigrationRows(x[1],domain==='cygnus.v1-ledger-inventory.v2' ? operationsMigrationSchema : vaultMigrationSchema);
  const result: Tables=new Map();
  for (const entry of x[1]) {
    if (!Array.isArray(entry) || entry.length!==2 || !text(entry[0]) || !Array.isArray(entry[1]) || entry[1].length>1000 || result.has(entry[0]) || entry[1].some((r:unknown)=>!r || typeof r!=='object' || Array.isArray(r))) fail('invalid table');
    result.set(entry[0],entry[1]);
  }
  return result;
}
function rows(tables: Tables, name: string): Row[] { const value=tables.get(name); if (!value) fail('missing table'); return value; }
function unique(rows: Row[], key: string): Map<unknown, Row> {
  const result=new Map<unknown,Row>();
  for (const row of rows) { if (!text(row[key]) || result.has(row[key])) fail('invalid or duplicate identifier'); result.set(row[key],row); }
  return result;
}
function archiveMap(body: string): Map<string,string> {
  if (typeof body !== 'string' || new TextEncoder().encode(body).byteLength>2_000_000) fail('invalid archive');
  let x:unknown;try{x=JSON.parse(body);}catch{return fail('invalid archive');}
  if (!Array.isArray(x) || x.length!==2 || x[0]!=='cygnus.v1-ledger-archive.v1' || !Array.isArray(x[1]) || x[1].length>1000 || JSON.stringify(x)!==body) fail('invalid archive');
  const result=new Map<string,string>();
  for (const entry of x[1]) {
    if (!Array.isArray(entry) || entry.length!==2 || !text(entry[0]) || typeof entry[1]!=='string' || result.has(entry[0])) fail('invalid archive record');
    result.set(entry[0],entry[1]);
  }
  return result;
}
function consume(map:Map<string,string>, key:string, expected:unknown, required=true): boolean {
  const body=map.get(key); if (body===undefined) {if(required) fail('archive record missing');return false;}
  if (body!==JSON.stringify(expected)) fail('archive record differs');
  map.delete(key);return true;
}
function equalVersion(row:Row, version:Row): boolean {
  return row.version===version.version && row.operation_id===version.operationId && row.item_id===version.itemId && row.digest===version.digest;
}
function requireEmptyIdentityState(ops:Tables):void {
  const replay=rows(ops,'token_replay')[0];
  if(!replay || rows(ops,'token_registry').length || rows(ops,'token_writers').length || replay.next_generation!==0 || replay.cursor!=='') fail('unsupported identity token state import');
}

/** Check the complete captured admissions against the selected source lease.
 * This authenticates neither source routing nor whether an external writer has
 * stopped, and it does not import legacy admission IDs into the target. */
export function validateSourceAdmissions(operationsSnapshot:string, lease:{id:string;epoch:number}):void {
  if (!lease || !text(lease.id) || !integer(lease.epoch)) fail('invalid source admission lease');
  const tables=parseTables(operationsSnapshot,'cygnus.v1-ledger-inventory.v2');
  const control=rows(tables,'control');if(control.length!==1 || control[0].id!==1 || control[0].epoch!==lease.epoch || control[0].maintenance!==1) fail('source control fence differs');
  const admissions=unique(rows(tables,'admissions'),'id');
  let outstanding=0;
  for (const admission of admissions.values()) {
    if (!text(admission.kind) || !integer(admission.epoch) || admission.epoch>lease.epoch || ![0,1].includes(admission.completed as number)) fail('invalid source admission');
    if (admission.completed===0) {
      outstanding++;
      if (admission.id!==lease.id || admission.epoch!==lease.epoch || admission.kind!=='scheduler-history-recovery') fail('source admission fence differs');
    }
  }
  if (outstanding!==1) fail('source admission fence differs');
}
export type ReconciledSource = { operationsSnapshot:string; operationsArchive:string; vaultSnapshot:string; unresolvedAttempts:number; quarantines:number };
/** Validates known formats only; preserve all input bytes as independent evidence. */
export function reconcileLegacySource(input:{operationsSnapshot:string;operationsArchive:string;vaultSnapshot:string}):ReconciledSource {
  if (!input) fail('invalid source');
  const ops=parseTables(input.operationsSnapshot,'cygnus.v1-ledger-inventory.v2');
  const vault=parseTables(input.vaultSnapshot,'cygnus.v2-vault-state.v1');
  const expectedOps=['vault_publications','vault_deletions','issuer_attempts','quarantined_targets','bootstrap_sessions','admissions','retirement','retirement_admissions','bridge_cutovers','restore_previews','recovery_manifests','control','token_registry','token_writers','token_replay'];
  const expectedVault=['paths','versions','pending','audit_outbox','operations','stage_attempts','rotation_receipts','publication_outbox','deletion_outbox','quarantined_paths'];
  if (JSON.stringify([...ops.keys()])!==JSON.stringify(expectedOps) || JSON.stringify([...vault.keys()])!==JSON.stringify(expectedVault)) fail('inventory schema differs');
  for (const table of ['retirement','retirement_admissions','restore_previews','recovery_manifests','bridge_cutovers']) {
    if (rows(ops,table).length) fail(`unsupported nonempty ${table}`);
  }
  for (const table of ['publication_outbox','deletion_outbox','audit_outbox']) {
    if (rows(vault,table).length) fail(`unsupported nonempty ${table}`);
  }
  const archive=archiveMap(input.operationsArchive);
  const paths=unique(rows(vault,'paths'),'path'), operations=unique(rows(vault,'operations'),'operation_id');
  const publications=unique(rows(ops,'vault_publications'),'operation_id');
  const attempts=unique(rows(ops,'issuer_attempts'),'job_id');
  const admissions=unique(rows(ops,'admissions'),'id');
  const control=rows(ops,'control'), replay=rows(ops,'token_replay'), registry=unique(rows(ops,'token_registry'),'id');
  if(control.length!==1 || control[0].id!==1 || !integer(control[0].epoch) || control[0].maintenance!==1 || replay.length!==1 || replay[0].id!==1 || !Number.isSafeInteger(replay[0].next_generation) || (replay[0].next_generation as number)<0 || typeof replay[0].cursor!=='string' || !/^(?:|[0-9a-f]{64})$/.test(replay[0].cursor)) fail('invalid token registry control');
  if(rows(ops,'token_writers').length) fail('unsupported unresolved token writers');
  for(const entry of registry.values()) if(typeof entry.id!=='string'||!/^[0-9a-f]{64}$/.test(entry.id)||!Number.isSafeInteger(entry.generation)||(entry.generation as number)<0||(entry.generation as number)>(replay[0].next_generation as number)) fail('invalid token registry generation');
  const receipts=unique(rows(vault,'rotation_receipts'),'operation_id');
  const versions=rows(vault,'versions'), versionKeys=new Set<string>(), itemIds=new Set<string>(), operationVersions=new Map<string,Row>();
  for (const operation of operations.values()) {
    if (!text(operation.path) || !integer(operation.version) || typeof operation.digest!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(operation.digest)) fail('invalid vault operation');
    const key=JSON.stringify([operation.path,operation.version]); if (operationVersions.has(key)) fail('duplicate version operation');
    operationVersions.set(key,operation);
  }
  for (const row of versions) {
    if (!text(row.path) || !integer(row.version) || !text(row.item_id) || typeof row.digest!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(row.digest) || itemIds.has(row.item_id)) fail('invalid vault version');
    itemIds.add(row.item_id);
    const key=JSON.stringify([row.path,row.version]); if(versionKeys.has(key)) fail('duplicate vault version');versionKeys.add(key);
    const path=paths.get(row.path); if (!path || !Number.isSafeInteger(path.current_version) || (path.current_version as number)<(row.version as number)) fail('version exceeds pointer');
    const operation=operationVersions.get(key);
    if (!operation || operation.digest!==row.digest) fail('version operation differs');
    const publication=publications.get(operation.operation_id);
    if (!publication || publication.path!==row.path || publication.version!==row.version || publication.item_id!==row.item_id || publication.digest!==row.digest) fail('publication differs from vault');
  }
  for (const p of paths.values()) {
    if (!Number.isSafeInteger(p.current_version) || (p.current_version as number)<0 || ![0,1].includes(p.managed as number)) fail('invalid path');
    if (p.current_version!==0 && !versionKeys.has(JSON.stringify([p.path,p.current_version]))) fail('current version missing');
    if (versions.filter(v=>v.path===p.path).length!==p.current_version) fail('version history has gaps');
  }
  for (const o of operations.values()) if (!versionKeys.has(JSON.stringify([o.path,o.version]))) fail('orphan vault operation');
  const pending=unique(rows(vault,'pending'),'path');
  for (const p of pending.values()) {
    const path=paths.get(p.path); if (!path || !integer(p.version) || p.version!==(path.current_version as number)+1 || !text(p.operation_id) || !['write','rotation'].includes(String(p.kind)) || operations.has(p.operation_id)) fail('invalid pending operation');
    // V2 requires per-rotation reserved metadata headroom, which this planner
    // does not yet derive or authenticate from a v1 reservation.
    if (p.kind==='rotation') fail('unsupported pending rotation capacity');
  }
  for (const stage of rows(vault,'stage_attempts')) {
    if (!text(stage.operation_id) || (!operations.has(stage.operation_id) && ![...pending.values()].some(p=>p.operation_id===stage.operation_id))) fail('orphan staging attempt');
  }
  // A completed v1 bootstrap is an alternate immutable proof for publications
  // and deletion tombstones which predate the ordinary prepared/completed files.
  const bootstrapVersions: Array<{path:unknown;version:Row}>=[];
  for (const session of rows(ops,'bootstrap_sessions')) {
    if (session.state==='cancelled') continue;
    if (session.state!=='committed' || !text(session.id) || !text(session.snapshot)) fail('bootstrap unresolved');
    let snapshot:unknown;try{snapshot=JSON.parse(session.snapshot);}catch{return fail('invalid bootstrap');}
    if (!snapshot || typeof snapshot!=='object' || Array.isArray(snapshot)) fail('invalid bootstrap');
    const s=snapshot as Row;
    if (s.path!==session.path || !Array.isArray(s.versions)) fail('bootstrap path differs');
    consume(archive,`bootstraps/${encodeURIComponent(session.id)}/preview.json`,{id:session.id,evidence:session.evidence,reason:session.reason,operator:session.operator,requestId:session.request_id,epoch:session.epoch,snapshot:s});
    consume(archive,`bootstraps/${encodeURIComponent(session.id)}/commit.json`,{id:session.id,evidence:session.evidence,reason:session.reason,epoch:session.epoch,operator:session.commit_operator,requestId:session.commit_request_id,attested:true,snapshot:s});
    for (const v of s.versions) {if(!v || typeof v!=='object' || Array.isArray(v)) fail('invalid bootstrap version');bootstrapVersions.push({path:s.path,version:v as Row});}
  }
  for (const p of publications.values()) {
    if (!text(p.operation_id) || !text(p.path) || !integer(p.version) || !text(p.item_id) || !text(p.digest) || p.completed!==1) fail('invalid or incomplete publication');
    const proof={operationId:p.operation_id,path:p.path,version:p.version,itemId:p.item_id,digest:p.digest};
    const prepared=consume(archive,`publications/${encodeURIComponent(p.operation_id)}/prepared.json`,{...proof,phase:'prepared'},false);
    if (prepared) { if (p.completed===1) consume(archive,`publications/${encodeURIComponent(p.operation_id)}/completed.json`,{...proof,phase:'completed'}); }
    else if (p.completed!==1 || !bootstrapVersions.some(v=>v.path===p.path && equalVersion(p,v.version))) fail('publication archive missing');
    // An archive-only or incomplete publication may be evidence of a restore.
    // It must be reconciled explicitly rather than silently lowering high-water.
    const operation=operations.get(p.operation_id);
    if (!operation || operation.path!==p.path || operation.version!==p.version || operation.digest!==p.digest) fail('publication absent from vault');
  }
  for (const d of rows(ops,'vault_deletions')) {
    if (!text(d.operation_id) || !text(d.path) || !integer(d.version) || !text(d.deleted_at) || d.completed!==1) fail('invalid or incomplete deletion');
    const proof={operationId:d.operation_id,path:d.path,version:d.version,deletedAt:d.deleted_at};
    const prepared=consume(archive,`deletions/${encodeURIComponent(d.operation_id)}/prepared.json`,{...proof,phase:'prepared'},false);
    if (prepared) { if(d.completed===1) consume(archive,`deletions/${encodeURIComponent(d.operation_id)}/completed.json`,{...proof,phase:'completed'}); }
    else if (d.completed!==1 || !bootstrapVersions.some(v=>v.path===d.path && v.version.version===d.version && v.version.deletedAt===d.deleted_at)) fail('deletion archive missing');
    const vaultVersion=versions.find(v=>v.path===d.path && v.version===d.version);
    if (!vaultVersion || (d.completed===1 && vaultVersion.deleted_at!==d.deleted_at)) fail('deletion differs from vault');
  }
  for (const v of versions) {
    if (v.deleted_at !== null && !rows(ops,'vault_deletions').some(d=>d.path===v.path && d.version===v.version && d.deleted_at===v.deleted_at)) fail('vault tombstone lacks independent deletion');
  }
  let unresolvedAttempts=0;
  for (const a of attempts.values()) {
    if (!text(a.job_id) || !text(a.path) || !integer(a.version) || !text(a.account_id) || !text(a.token_id) || !text(a.admission_id) || ![0,1].includes(a.settled as number)) fail('invalid issuer attempt');
    const admission=admissions.get(a.admission_id);if (!admission || !integer(admission.epoch)) fail('issuer admission missing');
    consume(archive,`issuance/${encodeURIComponent(a.job_id)}/attempt.json`,{jobId:a.job_id,path:a.path,version:a.version,accountId:a.account_id,serviceTokenId:a.token_id,admissionId:a.admission_id,epoch:admission.epoch});
    const receiptKey=`issuance/${encodeURIComponent(a.job_id)}/receipt.json`, receipt=receipts.get(a.job_id);
    if (archive.has(receiptKey)) {
      if (!receipt || receipt.path!==a.path || receipt.version!==a.version || typeof receipt.digest!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(receipt.digest)) fail('issuer receipt differs');
      consume(archive,receiptKey,{jobId:a.job_id,digest:receipt.digest});
    } else if(a.settled===1) fail('settled issuer receipt missing');
    if(a.settled===0) unresolvedAttempts++;
  }
  for (const q of rows(ops,'quarantined_targets')) {
    if (!text(q.job_id) || !text(q.path) || !text(q.account_id) || !text(q.token_id)) fail('invalid quarantine');
    consume(archive,`quarantines/${encodeURIComponent(q.job_id)}.json`,{path:q.path,accountId:q.account_id,serviceTokenId:q.token_id,jobId:q.job_id});
    const local=rows(vault,'quarantined_paths').find(x=>x.path===q.path);
    if (!local || local.job_id!==q.job_id) fail('quarantine differs from vault');
  }
  for (const q of rows(vault,'quarantined_paths')) {
    if (!rows(ops,'quarantined_targets').some(x=>x.path===q.path && x.job_id===q.job_id)) fail('vault quarantine lacks independent record');
  }
  for (const r of receipts.values()) {
    const attempt=attempts.get(r.operation_id);
    if (!attempt || attempt.path!==r.path || attempt.version!==r.version || typeof r.digest!=='string' || !/^hmac-sha256:v2:[0-9a-f]{64}$/.test(r.digest)) fail('vault receipt lacks valid issuer attempt');
  }
  // All remaining source events are retained in the signed archive, but their
  // relationship to restore/retirement evidence is not implemented yet.
  if (archive.size) fail('unreconciled archive evidence');
  return {...input,unresolvedAttempts,quarantines:rows(ops,'quarantined_targets').length};
}

/**
 * Produces target-shaped metadata only. It does not install records, establish
 * the independent authority, release either fence, or authorize activation.
 */
export function planLegacyLedgerImport(input:{operationsSnapshot:string;operationsArchive:string;vaultSnapshot:string}): {publications:Row[];deletions:Row[];attempts:Row[];quarantines:Row[]} {
  reconcileLegacySource(input);
  const ops=parseTables(input.operationsSnapshot,'cygnus.v1-ledger-inventory.v2');
  // Identity v2 cannot yet restore registry generations or its sweep cursor.
  // Do not silently certify a ledger import as a complete Operations cutover.
  requireEmptyIdentityState(ops);
  const vault=parseTables(input.vaultSnapshot,'cygnus.v2-vault-state.v1');
  const receipts=unique(rows(vault,'rotation_receipts'),'operation_id');
  return {
    publications: rows(ops,'vault_publications').map(x=>({operation_id:x.operation_id,path:x.path,version:x.version,item_id:x.item_id,digest:x.digest,completed:x.completed})),
    deletions: rows(ops,'vault_deletions').map(x=>({operation_id:x.operation_id,path:x.path,version:x.version,deleted_at:x.deleted_at,completed:x.completed})),
    attempts: rows(ops,'issuer_attempts').map(x=>({job_id:x.job_id,path:x.path,version:x.version,account_id:x.account_id,token_id:x.token_id,admission_id:x.admission_id,receipt:receipts.get(x.job_id)?.digest ?? null,settled:x.settled})),
    quarantines: rows(ops,'quarantined_targets').map(x=>({path:x.path,job_id:x.job_id,account_id:x.account_id,token_id:x.token_id})),
  };
}

/** Reject metadata that the target RPCs cannot address without renaming it. */
export function validateTargetIdentifiers(input:{operationsSnapshot:string;vaultSnapshot:string}):void {
  const ops=parseTables(input.operationsSnapshot,'cygnus.v1-ledger-inventory.v2');
  requireEmptyIdentityState(ops);
  const vault=parseTables(input.vaultSnapshot,'cygnus.v2-vault-state.v1');
  const path=(value:unknown):boolean=>{
    if(typeof value!=='string' || !value || value.length>512 || value.split('/').some(x=>!x || x==='.' || x==='..' || x.includes('\\') || /[\x00-\x1f]/.test(x))) return false;
    try {encodeURIComponent(value);return true;} catch {return false;}
  };
  const id=(value:unknown,max=128):boolean=>typeof value==='string' && value.length<=max && /^[A-Za-z0-9-]+$/.test(value);
  const text=(value:unknown):boolean=>typeof value==='string' && !!value && value.length<=512;
  for(const [name,data] of [...vault,...ops]) {
    // Only these tables are installed. Unrelated source maintenance records
    // are rejected or authenticated separately by reconcileLegacySource.
    if(!['paths','versions','operations','stage_attempts','rotation_receipts','vault_publications','vault_deletions','issuer_attempts'].includes(name)) continue;
    for(const row of data) {
      if ('path' in row && !path(row.path)) fail('target path unavailable');
      if ('operation_id' in row && !id(row.operation_id)) fail('target operation ID unavailable');
      if ('job_id' in row && !id(row.job_id,121)) fail('target issuer ID unavailable');
      if ('item_id' in row && !text(row.item_id)) fail('target item ID unavailable');
      if ('admission_id' in row && !text(row.admission_id)) fail('target admission ID unavailable');
      if ('account_id' in row && (typeof row.account_id!=='string' || !/^[0-9a-f]{32}$/.test(row.account_id))) fail('target issuer account unavailable');
      if ('token_id' in row && (typeof row.token_id!=='string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(row.token_id))) fail('target issuer token unavailable');
      if (name==='paths' && row.managed===1 && (typeof row.path!=='string' || !/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(row.path))) fail('target managed path unavailable');
    }
  }
}

/**
 * Derive a historical, non-authorizing projection for a retired source. This
 * validates consistency of caller-supplied evidence; it does not authenticate
 * the caller, source, witness, Vault, archive or their currentness. Never feed
 * this result to the ordinary Ledger importer as authority to initialize it.
 */
export function planRetiredLedgerProjection(input:{operationsSnapshot:string;operationsArchive:string;vaultSnapshot:string;retirementId:string;unresolvedAdmissions:Array<{id:string;epoch:number;kind:string}>}):{
  projection:{publications:Row[];deletions:Row[];attempts:Row[];quarantines:Row[]};
  unresolvedAdmissions:number;legacyRegistryEntries:number;legacyGenerationHighWater:number;
  sourceAuthenticated:false;identityImported:false;quiescenceVerified:false;importAuthorized:false;restoreAuthorized:false;activationAuthorized:false;
} {
  if (!input || typeof input.retirementId!=='string' || !/^[0-9a-f-]{36}$/i.test(input.retirementId) || !Array.isArray(input.unresolvedAdmissions) || input.unresolvedAdmissions.length<1 || input.unresolvedAdmissions.length>1000) fail('invalid retired observation');
  const ops=parseTables(input.operationsSnapshot,'cygnus.v1-ledger-inventory.v2');
  const archive=archiveMap(input.operationsArchive), retired=rows(ops,'retirement'), control=rows(ops,'control');
  if(retired.length!==1 || control.length!==1) fail('retirement differs');
  const r=retired[0], c=control[0], key=`retirements/${encodeURIComponent(input.retirementId)}.json`;
  if(r.id!==input.retirementId || r.state!=='archived' || r.epoch!==c.epoch || c.id!==1 || c.maintenance!==1 || !integer(r.epoch) || typeof r.evidence!=='string' || archive.get(key)!==r.evidence) fail('retirement differs');
  let evidence:unknown;try{evidence=JSON.parse(r.evidence);}catch{return fail('retirement differs');}
  if(!evidence || typeof evidence!=='object' || Array.isArray(evidence) || JSON.stringify(evidence)!==r.evidence) fail('retirement differs');
  const e=evidence as Row;
  if(Object.keys(e).join(',')!=='id,epoch,reason,operator,requestId,createdAt,admissions,disposition,resumeAuthorized' || e.id!==r.id || e.epoch!==r.epoch || e.reason!==r.reason || e.operator!==r.operator || e.requestId!==r.request_id || e.createdAt!==r.created_at || e.disposition!=='unresolved' || e.resumeAuthorized!==false || !Array.isArray(e.admissions)) fail('retirement differs');
  const normalize=(items:unknown[]):Map<string,string>=>{
    const result=new Map<string,string>();
    for(const item of items){
      if(!item || typeof item!=='object' || Array.isArray(item)) fail('retired admissions differ');
      const x=item as Row;
      if(!text(x.id) || !integer(x.epoch) || (x.epoch as number)>=(r.epoch as number) || !text(x.kind) || result.has(x.id)) fail('retired admissions differ');
      result.set(x.id,JSON.stringify([x.epoch,x.kind]));
    }
    return result;
  };
  const expected=normalize(input.unresolvedAdmissions), retiredRows=normalize(rows(ops,'retirement_admissions')),
    evidenceRows=normalize(e.admissions), pending=normalize(rows(ops,'admissions').filter(x=>x.completed===0));
  const same=(a:Map<string,string>,b:Map<string,string>)=>a.size===b.size && [...a].every(([id,value])=>b.get(id)===value);
  if(!same(expected,retiredRows) || !same(expected,evidenceRows) || !same(expected,pending)) fail('retired admissions differ');
  archive.delete(key);
  const archiveBody=JSON.stringify(['cygnus.v1-ledger-archive.v1',[...archive.entries()]]);
  const encode=(tables:Tables)=>JSON.stringify(['cygnus.v1-ledger-inventory.v2',[...tables.entries()]]);
  const withoutRetirement=new Map(ops);withoutRetirement.set('retirement',[]);withoutRetirement.set('retirement_admissions',[]);
  const historical={operationsSnapshot:encode(withoutRetirement),operationsArchive:archiveBody,vaultSnapshot:input.vaultSnapshot};
  // Validate the original identity rows and all Vault/archive relationships
  // before deriving a projection that deliberately excludes identity state.
  reconcileLegacySource(historical);
  const replay=rows(ops,'token_replay')[0];
  const projectionTables=new Map(withoutRetirement);projectionTables.set('token_registry',[]);projectionTables.set('token_writers',[]);projectionTables.set('token_replay',[{id:1,cursor:'',next_generation:0}]);
  const projected={...historical,operationsSnapshot:encode(projectionTables)};
  const projection=planLegacyLedgerImport(projected);validateTargetIdentifiers(projected);
  return {projection,unresolvedAdmissions:expected.size,legacyRegistryEntries:rows(ops,'token_registry').length,legacyGenerationHighWater:replay.next_generation as number,
    sourceAuthenticated:false,identityImported:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
}
