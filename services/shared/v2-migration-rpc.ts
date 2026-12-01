/** Maximum authenticated ledger RPC message body in UTF-8 bytes. */
export const LEDGER_RPC_MAX_BYTES = 65_536;
const encoder = new TextEncoder();
/** This exact encoding is authenticated by the private ledger RPC transport. */
export function ledgerRpcPayload(role:string,method:string,input:unknown):Uint8Array<ArrayBuffer> {
  const encoded=JSON.stringify(['cygnus.v2-ledger-rpc.v1',role,method,input]);
  if (!encoded) throw new Error('migration RPC input invalid');
  return encoder.encode(encoded);
}
/** Check both the initial ledger import and its largest history-authority call
 * before a source signer creates an immutable migration anchor. */
export function assertMigrationRpcFits(input:{lease:{id:string;epoch:number;capability:string};bundle:unknown}):void {
  const digest='hmac-sha256:v2:'+'0'.repeat(64),proof='ecdsa-p256-sha256:'+'0'.repeat(128);
  for (const [role,method,body] of [
    ['migration','bootstrapMigration',input],
    ['history','assertMigrationReady',{...input,proof,stateDigest:digest}],
    ['history','bootstrapMigration',{...input,stateDigest:digest,proof}],
  ] as const) {
    if (ledgerRpcPayload(role,method,body).byteLength>LEDGER_RPC_MAX_BYTES) throw new Error('migration bundle exceeds ledger RPC capacity');
  }
}
