import { test } from 'node:test';
import assert from 'node:assert/strict';
import gateway from '../services/gateway/src/index.ts';

const calls = [];
const env = {
  IDENTITY: { login: async () => ({client_token:'token'}), lookup: async token => token === 'good' ? {role:'test',subject:'workload',expiresAt:Date.now()+1000} : null, revoke: async () => true },
  POLICY: { authorize: async (_role, path, operation) => { calls.push([path,operation]); return path === 'secret/data/app' && ['read','write'].includes(operation); } },
  KV: { read: async () => ({data:{password:'value'},metadata:{version:1}}), write: async input => ({version:input.cas+1}), list: async () => ({keys:[]}), delete: async () => {} },
  ROTATION: {}, AUDIT: { record: async () => {} }
};
function req(path, options={}) { return new Request(`https://example.test/v1/${path}`, { ...options, headers:{'x-vault-token':'good', ...options.headers} }); }

test('mount discovery checks actual secret policy and reports KV v2', async () => {
  const result = await gateway.fetch(req('sys/internal/ui/mounts/secret/app'),env);
  assert.equal(result.status,200);
  assert.equal((await result.json()).data.options.version,'2');
  assert.deepEqual(calls.at(-1),['secret/data/app','read']);
});
test('reads preserve KV envelope and disable caching', async () => {
  const result = await gateway.fetch(req('secret/data/app'),env);
  assert.equal(result.status,200);
  assert.equal(result.headers.get('cache-control'),'no-store');
  assert.equal((await result.json()).data.data.password,'value');
});
test('write passes CAS and rejects bad requests and paths', async () => {
  const result = await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{password:'x'},options:{cas:1}})}),env);
  assert.equal((await result.json()).data.version,2);
  assert.equal((await gateway.fetch(req('secret/data/app',{method:'POST',body:JSON.stringify({data:{},options:{cas:-1}})}),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/app%2Fother'),env)).status,400);
  assert.equal((await gateway.fetch(req('secret/data/private'),env)).status,403);
});
