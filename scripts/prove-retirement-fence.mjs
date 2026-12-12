import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { convertV4MiniflareOptions, Miniflare } from 'miniflare';
import { rolldown } from 'rolldown';

async function bundle(path) {
  const build = await rolldown({
    input: fileURLToPath(new URL(path, import.meta.url)), external: ['cloudflare:workers'],
  });
  try {
    const { output: [chunk] } = await build.generate({ format: 'es' });
    return chunk.code;
  } finally {
    await build.close();
  }
}

const [gateway, operations] = await Promise.all([
  bundle('../tests/fixtures/retirement-fence.worker.mjs'),
  bundle('../services/operations/src/index.ts'),
]);
const readEntered = Promise.withResolvers(), releaseRead = Promise.withResolvers();
const deletionPrepared = Promise.withResolvers(), releaseDeletion = Promise.withResolvers();
const auditEvents = [];
const runtime = new Miniflare(convertV4MiniflareOptions({
  host: '127.0.0.1', port: 0,
  workers: [
    {
      name: 'gateway', modules: true, script: gateway, compatibilityDate: '2026-11-28',
      serviceBindings: {
        CONTROL: 'operations',
        async FIXTURE(request) {
          const event = await request.json();
          auditEvents.push(event);
          if (event.phase === 'success' && event.capability === 'read' && event.role === 'dispatcher') {
            readEntered.resolve(event.requestId);
            await releaseRead.promise;
          }
          if (event.phase === 'fixture-deletion-prepared') {
            deletionPrepared.resolve();
            await releaseDeletion.promise;
          }
          return new Response(null, { status: 204 });
        },
      },
    },
    {
      name: 'operations', modules: true, script: operations, compatibilityDate: '2026-11-28',
      durableObjects: { OPERATIONS: { className: 'OperationsState', useSQLite: true } },
      r2Buckets: ['OPERATIONS_ARCHIVE'],
    },
  ],
}));
const request = (path, role, method = 'GET', body) => runtime.dispatchFetch(`https://fixture.invalid/v1/${path}`, {
  method, headers: { 'x-vault-token': role }, body: body && JSON.stringify(body),
  signal: AbortSignal.timeout(10_000),
});
const read = (version, role = 'verifier') => request(`secret/data/fixture/webhook?version=${version}`, role);
const pending = [];
try {
  const before = await read(1);
  assert.equal(before.status, 200);
  assert.equal((await before.json()).data.metadata.version, 1);
  const delayed = read(1, 'dispatcher');
  pending.push(delayed);
  const requestId = await Promise.race([
    readEntered.promise,
    delayed.then(() => { throw Error('fixture read did not wait for the audit acknowledgment'); }),
  ]);
  const retiring = request('secret/retire/fixture/webhook', 'custodian', 'POST', { version: 1 });
  pending.push(retiring);
  await Promise.race([
    deletionPrepared.promise,
    retiring.then(() => { throw Error('fixture retirement did not wait after prepare'); }),
  ]);
  const namespace = await runtime.getDurableObjectNamespace('OPERATIONS', 'operations');
  const control = namespace.get(namespace.idFromName('control'));
  assert.equal((await control.deletionStatus({ path: 'fixture/webhook', version: 1 })).completed, false);
  releaseRead.resolve();
  const denied = await delayed;
  assert.equal(denied.status, 404);
  assert.equal(denied.headers.get('cache-control'), 'no-store');
  assert.deepEqual(await denied.json(), { errors: ['not_found: secret version'] });
  assert.ok(auditEvents.some(event => event.requestId === requestId && event.phase === 'failure' && event.status === 404));
  console.log('PASS prepared tombstone withheld the delayed v1 response');

  const current = await read(2);
  assert.equal(current.status, 200);
  assert.equal((await current.json()).data.metadata.version, 2);
  releaseDeletion.resolve();
  assert.equal((await retiring).status, 204);
  assert.equal((await read(1)).status, 404);
  assert.equal((await control.status()).outstanding, 0);
  const archive = await runtime.getR2Bucket('OPERATIONS_ARCHIVE', 'operations');
  const receipts = await archive.list({ prefix: 'deletions/' });
  assert.equal(receipts.objects.length, 2);
  assert.deepEqual((await Promise.all(receipts.objects.map(async ({ key }) => (await (await archive.get(key)).json()).phase))).sort(),
    ['completed', 'prepared']);
  assert.doesNotMatch(JSON.stringify(auditEvents), /synthetic-key/);
  console.log('PASS v2 remained available, v1 stayed denied and the archive and admissions reconciled');
} finally {
  releaseRead.resolve();
  releaseDeletion.resolve();
  await Promise.allSettled(pending);
  await runtime.dispose();
}
console.log('PASS local Workers and disposable runtime storage retired');
