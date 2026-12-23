// Synthetic service binding for local consumer tests. Never connects to a vault.
export const leaf = 'https://mlflow-signer.example.invalid/v1/secret/data/fixture';

export function sealedSigner(state = 'current') {
  return { async fetch(input, init) {
    const request = new Request(input, init);
    const reject = status => new Response(null, {status, headers:{'cache-control':'no-store'}});
    if (request.method !== 'GET' || request.url !== leaf+'?version=1' ||
        request.headers.get('x-vault-token') !== 'fixture') return reject(403);
    if (state === 'retired') return reject(410);
    if (state !== 'current') return reject(503);
    return Response.json({data:{metadata:{version:1},data:{key:Buffer.alloc(32,7).toString('base64')}}},
      {headers:{'cache-control':'no-store'}});
  }};
}
