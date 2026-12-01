/** Explicit v1 metadata schemas; operator-controlled text can contain secrets. */
type Column = {name:string;type:'TEXT'|'INTEGER';nullable?:boolean};
type Table = {name:string;order:string;columns:Column[]};
const T=(name:string,nullable=false):Column=>({name,type:'TEXT',nullable});
const I=(name:string,nullable=false):Column=>({name,type:'INTEGER',nullable});
const table=(name:string,order:string,columns:Column[]):Table=>({name,order,columns});
export const vaultMigrationSchema:Table[]=[
 table('paths','path',[T('path'),I('current_version'),I('managed')]),
 table('versions','path,version',[T('path'),I('version'),T('item_id'),T('digest'),T('created_at'),T('deleted_at',true)]),
 table('pending','path',[T('path'),I('version'),T('operation_id'),T('digest',true),T('kind'),T('created_at')]),
 table('audit_outbox','id',[T('id'),T('action'),T('path'),I('version',true),T('created_at')]),
 table('operations','operation_id',[T('operation_id'),T('path'),I('version'),T('digest')]),
 table('stage_attempts','operation_id',[T('operation_id')]),
 table('rotation_receipts','operation_id',[T('operation_id'),T('path'),I('version'),T('digest')]),
 table('publication_outbox','operation_id',[T('operation_id'),T('path'),I('version'),T('item_id'),T('digest')]),
 table('deletion_outbox','operation_id',[T('operation_id'),T('path'),I('version'),T('deleted_at'),I('committed')]),
 table('quarantined_paths','path',[T('path'),T('job_id')]),
];
export const operationsMigrationSchema:Table[]=[
 table('vault_publications','operation_id',[T('operation_id'),T('path'),I('version'),T('item_id'),T('digest'),I('completed')]),
 table('vault_deletions','operation_id',[T('operation_id'),T('path'),I('version'),T('deleted_at'),I('completed')]),
 table('issuer_attempts','job_id',[T('job_id'),T('path'),T('account_id'),T('token_id'),T('admission_id'),T('created_at'),I('settled'),I('version',true)]),
 table('quarantined_targets','path',[T('path'),T('account_id'),T('token_id'),T('job_id')]),
 table('bootstrap_sessions','id',[T('id'),T('path'),T('evidence'),T('reason'),T('operator'),T('request_id'),I('epoch'),T('state'),T('snapshot',true),T('commit_operator',true),T('commit_request_id',true)]),
 table('admissions','id',[T('id'),I('epoch'),T('kind'),I('completed')]),
 table('retirement','id',[T('id'),I('epoch'),T('reason'),T('operator'),T('request_id'),T('created_at'),T('state'),T('evidence')]),
 table('retirement_admissions','id',[T('id'),I('epoch'),T('kind')]),
 table('bridge_cutovers','id',[T('id'),I('epoch'),T('operator'),T('request_id'),T('evidence'),T('state'),T('proof',true),T('commit_operator',true),T('commit_request_id',true)]),
 table('restore_previews','id',[T('id'),T('target'),T('bookmark'),T('undo_bookmark'),T('reason'),T('operator'),I('epoch'),T('state'),T('actual_undo_bookmark',true),T('preview_request_id',true),T('claim_operator',true),T('claim_request_id',true),T('cancel_operator',true),T('cancel_request_id',true),T('verify_operator',true),T('verify_request_id',true),T('undo_of',true)]),
 table('recovery_manifests','id',[T('id'),T('path'),T('evidence'),T('operator'),T('request_id'),I('epoch'),T('created_at'),T('state'),T('manifest',true)]),
 table('control','id',[I('id'),I('epoch'),I('maintenance')]),
 table('token_registry','id',[T('id'),I('generation')]),
 table('token_writers','token_id,admission_id',[T('token_id'),T('admission_id')]),
 table('token_replay','id',[I('id'),T('cursor'),I('next_generation')]),
];
const encoder=new TextEncoder();
const primaryKeys:Record<string,string[]>={
 paths:['path'],versions:['path','version'],pending:['path'],audit_outbox:['id'],operations:['operation_id'],stage_attempts:['operation_id'],rotation_receipts:['operation_id'],publication_outbox:['operation_id'],deletion_outbox:['operation_id'],quarantined_paths:['path'],
 vault_publications:['operation_id'],vault_deletions:['operation_id'],issuer_attempts:['job_id'],quarantined_targets:['path'],bootstrap_sessions:['id'],admissions:['id'],retirement:['id'],retirement_admissions:['id'],bridge_cutovers:['id'],restore_previews:['id'],recovery_manifests:['id'],control:['id'],token_registry:['id'],token_writers:['token_id','admission_id'],token_replay:['id'],
};
function fail():never { throw new Error('conflict: migration inventory schema differs'); }
function validateRows(spec:Table, rows:unknown): asserts rows is Array<Record<string,unknown>> {
 if (!Array.isArray(rows) || rows.length>1000) fail();
 const expected=spec.columns.map(c=>c.name);
 for (const row of rows) {
   if (!row || typeof row!=='object' || Array.isArray(row) || JSON.stringify(Object.keys(row))!==JSON.stringify(expected)) fail();
   const r=row as Record<string,unknown>;
   for (const col of spec.columns) {
     const value=r[col.name];
     if (value===null && col.nullable) continue;
     if (col.type==='TEXT' ? typeof value!=='string' || encoder.encode(value).byteLength>100_000 : !Number.isSafeInteger(value)) fail();
   }
   if (encoder.encode(JSON.stringify(row)).byteLength>100_000) fail();
 }
}
/** Reject extra/missing fields even if supplied by a compromised source. */
export function validateMigrationRows(data:unknown,schema:Table[]): void {
 if (!Array.isArray(data) || data.length!==schema.length) fail();
 for (let i=0;i<schema.length;i++) {
   const pair=data[i];if (!Array.isArray(pair) || pair.length!==2 || pair[0]!==schema[i].name) fail();
   validateRows(schema[i],pair[1]);
 }
}
/** Check hidden/generated fields and use projections instead of SELECT *. */
export function captureMigrationRows(sql:SqlStorage,schema:Table[]): Array<[string,Array<Record<string,unknown>>]> {
 const data:Array<[string,Array<Record<string,unknown>>]>=[];
 for (const spec of schema) {
   const columns=sql.exec<{name:string;type:string;hidden:number;notnull:number;pk:number}>(`PRAGMA table_xinfo(${spec.name})`).toArray();
   const primary=primaryKeys[spec.name];if (!primary) fail();
   if (columns.length!==spec.columns.length || columns.some((c,i)=>{
     const expected=spec.columns[i], position=primary.indexOf(expected.name)+1;
     const notnull=expected.nullable || (primary.length===1 && position===1) ? 0 : 1;
     return c.name!==expected.name || c.type.toUpperCase()!==expected.type || c.hidden!==0 || c.notnull!==notnull || c.pk!==position;
   })) fail();
   const fields=spec.columns.map(c=>c.name).join(',');
   const rows=sql.exec<Record<string,SqlStorageValue>>(`SELECT ${fields} FROM ${spec.name} ORDER BY ${spec.order} LIMIT 1001`).toArray();
   validateRows(spec,rows);data.push([spec.name,rows]);
 }
 return data;
}
