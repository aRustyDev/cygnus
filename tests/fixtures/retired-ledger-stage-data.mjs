export const namespace='sha256:'+'a'.repeat(64),tag='hmac-sha256:v2:'+'b'.repeat(64);
export const sourceNamespace='sha256:'+'b'.repeat(64),controlNamespace='sha256:'+'c'.repeat(64);
export const retirementId='33333333-3333-4333-8333-333333333333';
export const lease={id:'migration',epoch:1,capability:'cap:v1:'+'c'.repeat(64),contextDigest:tag,evidenceDigest:tag};
const digest='hmac-sha256:v2:'+'d'.repeat(64);
const domain=(name,value)=>JSON.stringify([name,Object.entries(value)]);
export function observation(){
 const admissions=Array.from({length:13},(_,i)=>({id:`legacy-${String(i).padStart(2,'0')}`,epoch:1,kind:'gateway'}));
 const retirement={id:retirementId,epoch:2,reason:'retired',operator:'operator',requestId:'request',createdAt:'2026-01-01',admissions,disposition:'unresolved',resumeAuthorized:false};
 const evidence=JSON.stringify(retirement),pub={operation_id:'operation',path:'p',version:1,item_id:'item',digest,completed:1};
 const operations={vault_publications:[pub],vault_deletions:[],issuer_attempts:[{job_id:'job',path:'p',account_id:'a'.repeat(32),token_id:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admission_id:'issuer-admission',created_at:'2026-01-01',settled:1,version:1}],quarantined_targets:[],bootstrap_sessions:[],admissions:[...admissions.map(x=>({...x,completed:0})),{id:'issuer-admission',epoch:1,kind:'issuer',completed:1}],retirement:[{id:retirementId,epoch:2,reason:'retired',operator:'operator',request_id:'request',created_at:'2026-01-01',state:'archived',evidence}],retirement_admissions:admissions,bridge_cutovers:[],restore_previews:[],recovery_manifests:[],control:[{id:1,epoch:2,maintenance:1}],token_registry:[{id:'1'.repeat(64),generation:2}],token_writers:[],token_replay:[{id:1,cursor:'',next_generation:2}]};
 const vault={paths:[{path:'p',current_version:1,managed:0}],versions:[{path:'p',version:1,item_id:'item',digest,created_at:'t',deleted_at:null}],pending:[],audit_outbox:[],operations:[{operation_id:'operation',path:'p',version:1,digest}],stage_attempts:[],rotation_receipts:[{operation_id:'job',path:'p',version:1,digest}],publication_outbox:[],deletion_outbox:[],quarantined_paths:[]};
 const proof={operationId:'operation',path:'p',version:1,itemId:'item',digest};
 const archive=[['publications/operation/prepared.json',JSON.stringify({...proof,phase:'prepared'})],['publications/operation/completed.json',JSON.stringify({...proof,phase:'completed'})],['issuance/job/attempt.json',JSON.stringify({jobId:'job',path:'p',version:1,accountId:'a'.repeat(32),serviceTokenId:'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',admissionId:'issuer-admission',epoch:1})],['issuance/job/receipt.json',JSON.stringify({jobId:'job',digest})],[`retirements/${retirementId}.json`,evidence]];
 return {operationsSnapshot:domain('cygnus.v1-ledger-inventory.v2',operations),operationsArchive:JSON.stringify(['cygnus.v1-ledger-archive.v1',archive]),vaultSnapshot:domain('cygnus.v2-vault-state.v1',vault),retirementId,sourceNamespace,controlNamespace,captureCommitment:tag,unresolvedAdmissions:admissions,sourceAuthenticated:false,currentSourceVerified:false,quiescenceVerified:false,importAuthorized:false,restoreAuthorized:false,activationAuthorized:false};
}
