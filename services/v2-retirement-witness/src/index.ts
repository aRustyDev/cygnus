import { WorkerEntrypoint } from 'cloudflare:workers';
import { observeRetirement } from './witness';
import { captureQuarantinedRetirement, readQuarantinedRetirement, readQuarantinedInventory, verifyQuarantineExportBinding } from './quarantine';
import type { SignedMigrationBundle, SignerConfig } from '../../ledger-v2/src/migration-signer';

type Env={SOURCE:{sourceIdentity():Promise<string>;observe(input:{id:string}):Promise<{bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string}>};PRE_ANCHORS:{readAnchor(input:{migrationId:string}):Promise<string>};WITNESS_JOURNAL:R2Bucket;
 MIGRATION_NAMES:string;SOURCE_LEASE_ID:string;SOURCE_LEASE_EPOCH:string;TARGET_LEASE_ID:string;TARGET_LEASE_EPOCH:string;PRE_PUBLIC_KEY:string;WITNESS_PUBLIC_KEY:string;WITNESS_PRIVATE_KEY:string;WITNESS_COMMIT_KEY:string;QUARANTINE_CAPTURE_ENABLED:string;QUARANTINE_READ_ENABLED:string;QUARANTINE_SOURCE_NAMESPACE:string;QUARANTINE_PUBLIC_KEY:string;QUARANTINE_PRIVATE_KEY:string;QUARANTINE_COMMIT_KEY:string;QUARANTINE_ENCRYPTION_KEY:string};
function epoch(value:string):number {if(typeof value!=='string'||!/^[1-9][0-9]{0,15}$/.test(value)||!Number.isSafeInteger(Number(value)))throw new Error('retirement witness unavailable');return Number(value);}
/** Private read-only observation. It has no activation, import, or release method. */
export class RetirementWitness extends WorkerEntrypoint<Env> {
 observe(input:{retirementId:string;bundle:SignedMigrationBundle}) {
   let names:SignerConfig['names'];try{names=JSON.parse(this.env.MIGRATION_NAMES);}catch{throw new Error('retirement witness unavailable');}
   return observeRetirement(input,this.env.SOURCE,this.env.PRE_ANCHORS,this.env.WITNESS_JOURNAL,{expected:{names,sourceLease:{id:this.env.SOURCE_LEASE_ID,epoch:epoch(this.env.SOURCE_LEASE_EPOCH)},targetLeaseId:this.env.TARGET_LEASE_ID,targetLeaseEpoch:epoch(this.env.TARGET_LEASE_EPOCH)},prePublicKey:this.env.PRE_PUBLIC_KEY,publicKey:this.env.WITNESS_PUBLIC_KEY,privateKey:this.env.WITNESS_PRIVATE_KEY,commitKey:this.env.WITNESS_COMMIT_KEY});
 }
}
/** Read-only quarantine input; no capture or journal-write RPC. */
export class QuarantineReader extends WorkerEntrypoint<Env> {
 read(input:{retirementId:string}) {
   if(this.env.QUARANTINE_READ_ENABLED!=='true')throw new Error('quarantine observation unavailable');
   return readQuarantinedRetirement(input,this.env.WITNESS_JOURNAL,{sourceNamespace:this.env.QUARANTINE_SOURCE_NAMESPACE,publicKey:this.env.QUARANTINE_PUBLIC_KEY,commitKey:this.env.QUARANTINE_COMMIT_KEY,encryptionKey:this.env.QUARANTINE_ENCRYPTION_KEY});
 }
}
/** Sensitive, authenticated source inventory for a private maintenance importer. */
export class QuarantineInventory extends WorkerEntrypoint<Env> {
 read(input:{retirementId:string}) {
   if(this.env.QUARANTINE_READ_ENABLED!=='true')throw new Error('quarantine observation unavailable');
   return readQuarantinedInventory(input,this.env.WITNESS_JOURNAL,{sourceNamespace:this.env.QUARANTINE_SOURCE_NAMESPACE,publicKey:this.env.QUARANTINE_PUBLIC_KEY,commitKey:this.env.QUARANTINE_COMMIT_KEY,encryptionKey:this.env.QUARANTINE_ENCRYPTION_KEY});
 }
}
/** Exact historical binding for a separate exporter; never grants import or release. */
export class QuarantineExportProof extends WorkerEntrypoint<Env> {
 verify(input:{retirementId:string;observation:{bookmark:string;epoch:number;maintenance:true;outstanding:number;snapshot:string;retirementArchive:string}}) {
   if(this.env.QUARANTINE_READ_ENABLED!=='true')throw new Error('quarantine observation unavailable');
   return verifyQuarantineExportBinding(input,this.env.WITNESS_JOURNAL,{sourceNamespace:this.env.QUARANTINE_SOURCE_NAMESPACE,publicKey:this.env.QUARANTINE_PUBLIC_KEY,commitKey:this.env.QUARANTINE_COMMIT_KEY,encryptionKey:this.env.QUARANTINE_ENCRYPTION_KEY});
 }
}
export class QuarantineWitness extends WorkerEntrypoint<Env> {
 capture(input:{retirementId:string}) {
   if(this.env.QUARANTINE_CAPTURE_ENABLED!=='true')throw new Error('quarantine observation unavailable');
   return captureQuarantinedRetirement(input,this.env.SOURCE,this.env.WITNESS_JOURNAL,{sourceNamespace:this.env.QUARANTINE_SOURCE_NAMESPACE,publicKey:this.env.QUARANTINE_PUBLIC_KEY,privateKey:this.env.QUARANTINE_PRIVATE_KEY,commitKey:this.env.QUARANTINE_COMMIT_KEY,encryptionKey:this.env.QUARANTINE_ENCRYPTION_KEY});
 }
}
export default {fetch():Response{return new Response(null,{status:404});}};
