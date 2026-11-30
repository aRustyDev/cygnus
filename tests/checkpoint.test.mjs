import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

const source = await readFile(new URL('../services/checkpoint/src/index.ts', import.meta.url), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { capture } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

test('checkpoint archives both independent bookmarks with a create-only write', async () => {
  let archived;
  const env = {
    VAULT: { currentBookmark: async () => 'vault-bookmark' },
    SCHEDULER: { currentBookmark: async () => 'scheduler-bookmark' },
    CHECKPOINT_BUCKET: { put: async (key, payload, options) => { archived = { key, payload: JSON.parse(payload), options }; return {}; } },
  };
  assert.equal(await capture(env), archived.key);
  assert.match(archived.key, /^checkpoints\/.*\.json$/);
  assert.equal(archived.payload.coordinated, false);
  assert.deepEqual(archived.payload.bookmarks, { vault: 'vault-bookmark', scheduler: 'scheduler-bookmark' });
  assert.deepEqual(archived.options.onlyIf, { etagDoesNotMatch: '*' });
  assert.deepEqual(Object.keys(archived.payload).sort(), ['bookmarks', 'completedAt', 'coordinated', 'id', 'schema', 'startedAt']);
});

test('checkpoint does not write an incomplete manifest and reports archive failures', async () => {
  let writes = 0;
  const env = {
    VAULT: { currentBookmark: async () => 'vault-bookmark' },
    SCHEDULER: { currentBookmark: async () => { throw new Error('offline'); } },
    CHECKPOINT_BUCKET: { put: async () => { writes++; return {}; } },
  };
  await assert.rejects(capture(env), /offline/);
  assert.equal(writes, 0);
  env.SCHEDULER.currentBookmark = async () => '';
  await assert.rejects(capture(env), /bookmark unavailable/);
  assert.equal(writes, 0);
  env.SCHEDULER.currentBookmark = async () => 'scheduler-bookmark';
  env.CHECKPOINT_BUCKET.put = async () => null;
  await assert.rejects(capture(env), /already exists/);
});
