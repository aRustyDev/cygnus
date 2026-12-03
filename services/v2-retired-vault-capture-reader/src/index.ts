import { WorkerEntrypoint } from 'cloudflare:workers';
import { decodeRetiredVaultInventory, type CaptureScope } from '../../shared/v2-retired-vault-capture';
type Env={CAPTURE_READER_ENABLED:string;SOURCE_NAMESPACE:string;SOURCE_OBJECT_ID:string;AUTHORITY_ID:string;SOURCE_ROOT:string;GENERATION:string;SEAL_HEAD:string;SEAL_SEQUENCE:string;TARGET_CLAIM:string;CAPTURE_ID:string;CAPTURE_ARCHIVE:R2Bucket;CAPTURE_COMMIT_KEY:string;CAPTURE_ENCRYPTION_KEY:string};
/** Private reader for redacted metadata only. It never authorizes import. */
export class RetiredVaultCaptureReader extends WorkerEntrypoint<Env>{
  read(){
    if(this.env.CAPTURE_READER_ENABLED!=='true')throw Error('retired capture reader disabled');
    const generation=Number(this.env.GENERATION),sealSequence=Number(this.env.SEAL_SEQUENCE);
    if(String(generation)!==this.env.GENERATION||String(sealSequence)!==this.env.SEAL_SEQUENCE)throw Error('retired capture reader unavailable');
    const scope:CaptureScope={sourceNamespace:this.env.SOURCE_NAMESPACE,sourceObjectId:this.env.SOURCE_OBJECT_ID,authorityId:this.env.AUTHORITY_ID,sourceRoot:this.env.SOURCE_ROOT,generation,sealHead:this.env.SEAL_HEAD,sealSequence,targetClaim:this.env.TARGET_CLAIM,captureId:this.env.CAPTURE_ID};
    return decodeRetiredVaultInventory(scope,this.env.CAPTURE_ARCHIVE,{commit:this.env.CAPTURE_COMMIT_KEY,encryption:this.env.CAPTURE_ENCRYPTION_KEY});
  }
}
export default {fetch(){return new Response('Not Found',{status:404});}};
