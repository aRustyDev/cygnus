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


test('retired Scheduler import is private and disabled with placeholder bindings',()=>{
  const w=scheduler.worker,e=w.env;
  assert.equal(w.workersDev,false);assert.equal(w.previewUrls,false);
  assert.equal(w.routes,undefined);assert.equal(w.route,undefined);
  assert.equal(w.exports.SchedulerV2RetiredImport.type,'worker');
  assert.deepEqual(e.RETIRED_IMPORT_ENABLED,{type:'text',value:'false'});
  assert.equal(e.RETIRED_IMPORT_KEY.type,'secret');
  assert.deepEqual(e.RETIRED_TARGET_OBJECT_ID,{type:'text',value:''});
  assert.deepEqual(e.RETIRED_SOURCE_NAMESPACE,{type:'text',value:''});
  assert.deepEqual(e.RETIRED_CONTROL_TARGET,{type:'text',value:''});
  assert.equal(e.RETIRED_IMPORT_JOURNAL.type,'r2');assert.match(e.RETIRED_IMPORT_JOURNAL.name,/-unconfigured$/);
  assert.equal(e.RETIRED_EXPORT.type,'worker');assert.match(e.RETIRED_EXPORT.worker,/-unconfigured$/);assert.equal(e.RETIRED_EXPORT.exportName,'RetiredHistoryExport');
  assert.equal(e.RETIRED_GATE.type,'worker');assert.match(e.RETIRED_GATE.worker,/-unconfigured$/);assert.equal(e.RETIRED_GATE.exportName,'V2QuarantineImport');
});
