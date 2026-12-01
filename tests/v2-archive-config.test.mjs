import {test} from 'node:test';
import assert from 'node:assert/strict';
import scheduler from '../services/rotation-v2/cloudflare.config.ts';
import reader from '../services/v2-archive-reader/cloudflare.config.ts';

test('Scheduler receives only private read-only archive entrypoints',()=>{
  assert.equal(reader.worker.workersDev,false);assert.equal(reader.worker.previewUrls,false);
  for(const [binding,entrypoint] of [['MIGRATION_ARCHIVE','MigrationArchiveReader'],['RESTORE_HISTORY_ARCHIVE','AuthorityArchiveReader']]) {
    assert.equal(scheduler.worker.env[binding].type,'worker');
    assert.equal(scheduler.worker.env[binding].worker,reader.worker.name);
    assert.equal(scheduler.worker.env[binding].exportName,entrypoint);
    assert.equal(reader.worker.exports[entrypoint].type,'worker');
  }
  assert.equal(reader.worker.env.MIGRATION_ARCHIVE.type,'r2');
  assert.equal(reader.worker.env.HISTORY_ARCHIVE.type,'r2');
  assert.notEqual(reader.worker.env.MIGRATION_ARCHIVE.name,reader.worker.env.HISTORY_ARCHIVE.name);
});
