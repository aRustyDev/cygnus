/** Canonical non-secret commitment to one issuer ledger mutation. */
export type IssuerLedgerStep = 'capacity' | 'claim' | 'receipt' | 'complete';
export async function issuerLedgerIntentDigest(step: IssuerLedgerStep, jobId: string, fields: Array<string | number>): Promise<string> {
  const bytes = new TextEncoder().encode(JSON.stringify(['cygnus.v2-issuer-ledger-intent.v1', step, jobId, ...fields]));
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return 'sha256:' + Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}
