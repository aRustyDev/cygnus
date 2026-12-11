import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';
import ts from 'typescript';

const load = async file => ts.transpileModule(await readFile(new URL(file, import.meta.url), 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;

test('checkpoint Durable Object retains its head and rejects stale or altered observations', async () => {
  const source = (await load('../services/v2-checkpoint-authority/src/index.ts'))
    .replace("'../../v2-generation-authority/src/checkpoint'", "'./checkpoint.js'");
  const checkpoint = await load('../services/v2-generation-authority/src/checkpoint.ts');
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const encode = async (key, format) => Buffer.from(await crypto.subtle.exportKey(format, key)).toString('base64');
  const root = 'sha256:' + 'a'.repeat(64);
  const spec = {
    workers: [{
      name: 'checkpoint',
      compatibilityDate: '2026-11-30',
      modules: [{ type: 'ESModule', path: 'index.js', contents: source }, { type: 'ESModule', path: 'checkpoint.js', contents: checkpoint }],
      durableObjects: { CHECKPOINT: { className: 'CheckpointAuthority', useSQLite: true } },
      r2Buckets: { ARCHIVE: 'checkpoint-archive' },
      bindings: { ENABLED: 'true', AUTHORITY_ID: 'test', SOURCE_ROOT: root, OBJECT_ID: '', SIGNING_KEY: await encode(keys.privateKey, 'pkcs8'), VERIFY_KEY: await encode(keys.publicKey, 'spki') },
    }, {
      name: 'client', compatibilityDate: '2026-11-30', modules: true,
      script: `export default { async fetch(request, env) { try { const {method,args} = await request.json(); const value = await env.CHECKPOINT.getByName('test')[method](...args); return Response.json({value}); } catch (error) { return Response.json({error:String(error)}, {status:409}); } } };`,
      durableObjects: { CHECKPOINT: { className: 'CheckpointAuthority', scriptName: 'checkpoint' } },
    }],
  };
  const mf = new Miniflare(convertV4MiniflareOptions(spec));
  try {
    let namespace = await mf.getDurableObjectNamespace('CHECKPOINT', 'checkpoint');
    spec.workers[0].bindings.OBJECT_ID = namespace.idFromName('test').toString();
    await mf.setOptions(convertV4MiniflareOptions(spec));
    namespace = await mf.getDurableObjectNamespace('CHECKPOINT', 'checkpoint');
    const call = async (method, ...args) => {
      const response = await (await mf.getWorker('client')).fetch('https://client.invalid', { method: 'POST', body: JSON.stringify({ method, args }) });
      const body = await response.json();
      if (!response.ok) throw new Error(body.error);
      return body.value;
    };
    const one = 'sha256:' + '1'.repeat(64);
    const two = 'sha256:' + '2'.repeat(64);
    const first = await call('commit', null, one);
    assert.deepEqual(await call('assertCurrent', first.head, one), { current: true, activationAuthorized: false });
    const second = await call('commit', first.head, two);
    await assert.rejects(call('assertCurrent', first.head, one), /unavailable/);
    await mf.setOptions(convertV4MiniflareOptions(spec));
    assert.deepEqual(await call('assertCurrent', second.head, two), { current: true, activationAuthorized: false });
    const bucket = await mf.getR2Bucket('ARCHIVE', 'checkpoint');
    const listed = await bucket.list();
    assert.equal(listed.objects.length, 2);
    await bucket.delete(listed.objects.find(object => object.key.endsWith('0000000000000002.json')).key);
    await assert.rejects(call('assertCurrent', second.head, two), /unavailable/);
    await assert.rejects(call('commit', second.head, one), /unavailable/);
  } finally {
    await mf.dispose();
  }
});
