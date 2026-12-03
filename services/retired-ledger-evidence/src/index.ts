import {WorkerEntrypoint} from 'cloudflare:workers';
import {RetiredLedgerEvidence} from './evidence';

type Env={ENABLED:string;CONTROL_ID:string;SOURCE_NAMESPACE:string;CONTROL_NAMESPACE:string;TARGET_NAMESPACE:string;ENCRYPTION_KEY:string;COMMITMENT_KEY:string;JOURNAL:R2Bucket;CONTEXT:ConstructorParameters<typeof RetiredLedgerEvidence>[1]['context']};
function service(env:Env){if(env.ENABLED!=='true')throw Error('retired Ledger evidence disabled');return new RetiredLedgerEvidence(env.JOURNAL,{context:env.CONTEXT},{controlId:env.CONTROL_ID,sourceNamespace:env.SOURCE_NAMESPACE,controlNamespace:env.CONTROL_NAMESPACE,targetNamespace:env.TARGET_NAMESPACE,encryptionKey:env.ENCRYPTION_KEY,commitmentKey:env.COMMITMENT_KEY});}
/** Private admin; retains provisional evidence but never authorizes import. */
export class RetiredLedgerEvidenceAdmin extends WorkerEntrypoint<Env>{stage(input:Parameters<RetiredLedgerEvidence['stage']>[0]){return service(this.env).stage(input)}}
/** Private reader for the inert Ledger staging path. */
export class RetiredLedgerEvidenceReader extends WorkerEntrypoint<Env>{read(input:Parameters<RetiredLedgerEvidence['read']>[0],targetNamespace:string){return service(this.env).read(input,targetNamespace)}assertBound(input:Parameters<RetiredLedgerEvidence['assertBound']>[0],observation:Parameters<RetiredLedgerEvidence['assertBound']>[1],targetNamespace:string){return service(this.env).assertBound(input,observation,targetNamespace)}}
export default {fetch(){return new Response(null,{status:404})}};
