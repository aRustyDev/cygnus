import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

globalThis.MonitorBase = class { constructor(ctx, env) { this.ctx = ctx; this.env = env; } };
const source = (await readFile(new URL('../services/staging-monitor/src/index.ts', import.meta.url), 'utf8'))
  .replace("import { DurableObject, WorkerEntrypoint } from 'cloudflare:workers';", 'const DurableObject = globalThis.MonitorBase, WorkerEntrypoint = globalThis.MonitorBase;');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText;
const { Watchdog, ConsumerHeartbeat, MonitorOperator, check } = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);

function fixture() {
  const db = new DatabaseSync(':memory:');
  const ctx = { storage: { sql: { exec(query, ...args) {
    const statement = db.prepare(query);
    if (statement.columns().length) return { toArray: () => statement.all(...args) };
    statement.run(...args); return { toArray: () => [] };
  } } }, blockConcurrencyWhile(fn) { return fn(); } };
  const ops = { registryCountLowerBound: 1, registryCountCapped: false, tokenWritersLowerBound: 0, tokenWritersCapped: false,
    admissionsCountLowerBound: 1, admissionsCountCapped: false, admissionsOutstandingLowerBound: 0, admissionsOutstandingCapped: false, databaseBytes: 4096 };
  const audit = { eventCountLowerBound: 1, eventCountCapped: false, pendingCountLowerBound: 0, pendingCountCapped: false, oldestPendingAt: null, databaseBytes: 4096 };
  const scheduler = { jobsLowerBound: 1, scanCapped: false, estimatedSnapshotBytes: 2048, maxJobs: 100, maxSnapshotBytes: 10000 };
  const env = { EXPECTED_RELEASE_ID: 'release-1', EXPECTED_SECRET_PATH: 'staging/credential',
    HEARTBEAT_MAX_AGE_SECONDS: '60', BOOTSTRAP_GRACE_SECONDS: '120', ACCESS_TOKEN_EXPIRES_AT: '2030-01-01T00:00:00Z', ACCESS_TOKEN_WARN_SECONDS: '86400',
    REGISTRY_WARN_COUNT: '100', OPERATIONS_WARN_BYTES: '500000', AUDIT_WARN_BYTES: '500000', AUDIT_PENDING_WARN_SECONDS: '600',
    UNSETTLED_WARN_SECONDS: '900', UNSETTLED_MAX_GAP_SECONDS: '600',
    OPERATIONS_METRICS: { async retentionMetrics() { return ops; } }, AUDIT_METRICS: { async retentionMetrics() { return audit; } },
    SCHEDULER_METRICS: { async historyCapacity() { return scheduler; } } };
  const watchdog = new Watchdog(ctx, env);
  env.WATCHDOG = { getByName(name) { assert.equal(name, 'staging-consumer'); return watchdog; } };
  return { db, env, ops, audit, scheduler, watchdog };
}

test('scheduler capacity warnings are bounded, independent, redacted and throttled', async () => {
  const f = fixture(), errors = [], logs = [], originalNow = Date.now, originalError = console.error, originalLog = console.log;
  let now = 1_000_000; Date.now = () => now;
  console.error = value => errors.push(JSON.parse(value)); console.log = value => logs.push(JSON.parse(value));
  try {
    f.scheduler.jobsLowerBound = 80; f.scheduler.estimatedSnapshotBytes = 256 + 256 * 80;
    f.scheduler.unexpected = 'sensitive-data';
    await check(f.env);
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_threshold').length, 1);
    assert.equal(JSON.stringify(logs).includes('sensitive-data'), false);
    now += 3600000;
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_threshold').length, 2);
    f.scheduler.jobsLowerBound = 1; f.scheduler.scanCapped = true;
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_threshold').length, 2);
    f.env.SCHEDULER_METRICS.historyCapacity = async () => { throw Error('sensitive-error'); };
    await check(f.env);
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_check_failed').length, 1);
    assert.equal(JSON.stringify(errors).includes('sensitive-error'), false);
    assert.ok(logs.some(e => e.event === 'staging_monitor_heartbeat'));
    f.env.SCHEDULER_METRICS.historyCapacity = async () => ({ ...f.scheduler, jobsLowerBound: 100001, scanCapped: false });
    now += 3600000;
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_check_failed').length, 2);
    f.scheduler.jobsLowerBound = 0; f.scheduler.scanCapped = false; f.scheduler.estimatedSnapshotBytes = 2048;
    f.env.SCHEDULER_METRICS.historyCapacity = async () => f.scheduler;
    await check(f.env);
    f.scheduler.estimatedSnapshotBytes = 8000;
    await check(f.env);
    assert.equal(errors.filter(e => e.event === 'staging_scheduler_capacity_threshold').length, 3);
  } finally { Date.now = originalNow; console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('impossible scheduler byte estimates fail closed and preserve other checks', async () => {
  const f = fixture(), errors = [], logs = [], originalError = console.error, originalLog = console.log;
  console.error = value => errors.push(JSON.parse(value)); console.log = value => logs.push(JSON.parse(value));
  try {
    f.scheduler.jobsLowerBound = 1; f.scheduler.estimatedSnapshotBytes = 0;
    await check(f.env);
    assert.ok(errors.some(e => e.event === 'staging_scheduler_capacity_check_failed'));
    assert.ok(logs.some(e => e.event === 'staging_monitor_heartbeat'));
    assert.equal(logs.some(e => e.event === 'staging_scheduler_capacity_metrics'), false);
  } finally { console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('watchdog detects missing and stale adoption independently for each release and path', async () => {
  const f = fixture(), originalNow = Date.now;
  let now = 1_000_000;
  Date.now = () => now;
  try {
    const input = { releaseId: 'release-1', path: 'staging/credential', maxAgeMs: 60_000, bootstrapMs: 120_000 };
    assert.equal((await f.watchdog.inspect(input)).stale, false);
    now += 120_000;
    assert.equal((await f.watchdog.inspect(input)).stale, true);
    await new ConsumerHeartbeat({}, f.env).record({ releaseId: input.releaseId, path: input.path, version: 4 });
    assert.deepEqual(await new MonitorOperator({}, f.env).latest(input), { observedAt: now, version: 4 });
    assert.equal((await f.watchdog.inspect(input)).stale, false);
    const replacement = { ...input, releaseId: 'release-2', path: 'staging/replacement' };
    assert.equal(await new MonitorOperator({}, f.env).latest(replacement), null);
    assert.equal((await f.watchdog.inspect(replacement)).stale, false);
    now += 60_000;
    assert.equal((await f.watchdog.inspect(input)).stale, true);
    assert.equal((await f.watchdog.inspect(replacement)).stale, false);
    await assert.rejects(f.watchdog.record({ releaseId: 'release-1', path: '../bad', version: 4 }));
    await assert.rejects(f.watchdog.record({ releaseId: 'release-1', path: input.path, version: 0 }));
  } finally { Date.now = originalNow; f.db.close(); }
});

test('a delayed older heartbeat cannot overwrite newer adoption or refresh its liveness', async () => {
  const f = fixture(), originalNow = Date.now;
  let now = 1_000_000; Date.now = () => now;
  try {
    const identity = { releaseId: 'release-1', path: 'staging/credential' };
    await f.watchdog.record({ ...identity, version: 5 });
    now += 60_000;
    await f.watchdog.record({ ...identity, version: 4 });
    assert.deepEqual(await f.watchdog.latest(identity), { observedAt: 1_000_000, version: 5 });
    assert.equal((await f.watchdog.inspect({ ...identity, maxAgeMs: 60_000, bootstrapMs: 120_000 })).stale, true);
    await f.watchdog.record({ ...identity, version: 5 });
    assert.deepEqual(await f.watchdog.latest(identity), { observedAt: now, version: 5 });
    assert.equal((await f.watchdog.inspect({ ...identity, maxAgeMs: 60_000, bootstrapMs: 120_000 })).stale, false);
  } finally { Date.now = originalNow; f.db.close(); }
});

test('checks token expiry, bounded retention metrics and heartbeat independently', async () => {
  const f = fixture(), errors = [], logs = [];
  const originalError = console.error, originalLog = console.log;
  console.error = value => errors.push(JSON.parse(value)); console.log = value => logs.push(JSON.parse(value));
  const now = Date.parse('2029-12-31T12:00:00Z');
  try {
    f.ops.registryCountLowerBound = 100;
    f.audit.pendingCountLowerBound = 1;
    f.audit.oldestPendingAt = new Date(now - 601_000).toISOString();
    await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_access_token_expiry' && e.expired === false));
    assert.ok(errors.some(e => e.event === 'staging_operations_retention_threshold'));
    assert.ok(errors.some(e => e.event === 'staging_audit_retention_threshold'));
    assert.ok(logs.some(e => e.event === 'staging_monitor_heartbeat'));
    errors.length = 0;
    f.env.OPERATIONS_METRICS.retentionMetrics = async () => { throw Error('secret upstream error'); };
    f.env.ACCESS_TOKEN_EXPIRES_AT = 'invalid';
    await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_operations_retention_check_failed'));
    assert.ok(errors.some(e => e.event === 'staging_access_token_expiry_check_failed'));
    assert.ok(errors.every(e => !JSON.stringify(e).includes('secret upstream error')));
    assert.ok(logs.filter(e => e.event === 'staging_monitor_heartbeat').length >= 2);
  } finally { console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('audit compaction backlog monitoring is opt-in, bounded and does not log extra metric fields', async () => {
  const f = fixture(), errors = [], logs = [];
  const originalError = console.error, originalLog = console.log;
  console.error = value => errors.push(JSON.parse(value)); console.log = value => logs.push(JSON.parse(value));
  const now = Date.parse('2029-12-31T12:00:00Z');
  try {
    f.audit.oldestExportedAt = new Date(now - 601_000).toISOString();
    f.audit.compactedCountLowerBound = 4; f.audit.compactedCountCapped = false;
    f.audit.unexpected = 'private-audit-value'; f.ops.unexpected = 'private-operations-value';
    await check(f.env, now);
    assert.equal(errors.some(e => e.event === 'staging_audit_compaction_backlog'), false);
    assert.equal(JSON.stringify(logs).includes('private-audit-value'), false);
    assert.equal(JSON.stringify(logs).includes('private-operations-value'), false);
    assert.ok(logs.some(e => e.event === 'staging_audit_retention_metrics' && e.compactedCountLowerBound === 4 && e.oldestExportedAt === f.audit.oldestExportedAt));
    f.env.AUDIT_COMPACTION_WARN_SECONDS = '600';
    await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_backlog'));
    errors.length = 0; f.audit.oldestExportedAt = new Date(now - 599_000).toISOString();
    await check(f.env, now);
    assert.equal(errors.some(e => e.event === 'staging_audit_compaction_backlog'), false);
    f.audit.eventCountLowerBound = 0; f.audit.oldestExportedAt = null; await check(f.env, now);
    assert.equal(errors.some(e => e.event === 'staging_audit_compaction_check_failed'), false);
    f.audit.oldestExportedAt = undefined; await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    errors.length = 0; f.audit.eventCountLowerBound = 1; f.audit.oldestExportedAt = new Date(now + 1).toISOString(); await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    errors.length = 0; f.audit.eventCountLowerBound = 0; f.audit.oldestExportedAt = null; f.env.AUDIT_COMPACTION_WARN_SECONDS = 'invalid'; await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    assert.ok(logs.some(e => e.event === 'staging_monitor_heartbeat'));
  } finally { console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('audit compaction checks count consistency and isolates malformed exported timestamps', async () => {
  const f = fixture(), errors = [], originalError = console.error, originalLog = console.log;
  console.error = value => errors.push(JSON.parse(value)); console.log = () => {};
  const now = Date.parse('2029-12-31T12:00:00Z');
  f.env.AUDIT_COMPACTION_WARN_SECONDS = '600';
  try {
    f.audit.eventCountLowerBound = 5; f.audit.pendingCountLowerBound = 1;
    f.audit.oldestPendingAt = new Date(now - 601_000).toISOString(); f.audit.oldestExportedAt = null;
    await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    assert.ok(errors.some(e => e.event === 'staging_audit_retention_threshold'));
    errors.length = 0; f.audit.eventCountLowerBound = 1001; f.audit.eventCountCapped = true;
    await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    errors.length = 0; f.audit.pendingCountLowerBound = 1001; f.audit.pendingCountCapped = true;
    await check(f.env, now);
    assert.equal(errors.some(e => e.event === 'staging_audit_compaction_check_failed'), false);
    errors.length = 0; f.audit.eventCountLowerBound = 1; f.audit.eventCountCapped = false;
    f.audit.pendingCountLowerBound = 1; f.audit.pendingCountCapped = false;
    f.audit.oldestExportedAt = new Date(now - 601_000).toISOString(); await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    errors.length = 0; f.audit.oldestExportedAt = 'not-a-timestamp'; await check(f.env, now);
    assert.ok(errors.some(e => e.event === 'staging_audit_compaction_check_failed'));
    assert.ok(errors.some(e => e.event === 'staging_audit_retention_threshold'));
    assert.equal(errors.some(e => e.event === 'staging_audit_retention_check_failed'), false);
  } finally { console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('malformed metrics fail closed and ordinary capped history does not cause a permanent count alarm', async () => {
  const f = fixture(), errors = [], originalError = console.error, originalLog = console.log;
  console.error = value => errors.push(JSON.parse(value)); console.log = () => {};
  try {
    f.ops.admissionsCountLowerBound = 1001; f.ops.admissionsCountCapped = true;
    await check(f.env);
    assert.equal(errors.some(e => e.event === 'staging_operations_retention_threshold'), false);
    f.ops.admissionsOutstandingLowerBound = 1;
    f.ops.tokenWritersLowerBound = 1;
    await check(f.env);
    assert.equal(errors.some(e => e.event === 'staging_operations_unsettled'), false);
    errors.length = 0;
    f.ops.databaseBytes = undefined;
    f.audit.oldestPendingAt = '2020-01-01T00:00:00Z'; // pending count is zero
    await check(f.env);
    assert.ok(errors.some(e => e.event === 'staging_operations_retention_check_failed'));
    assert.ok(errors.some(e => e.event === 'staging_audit_retention_check_failed'));
  } finally { console.error = originalError; console.log = originalLog; f.db.close(); }
});

test('unsettled alert requires sustained observations and resets after a gap or a drained sample', async () => {
  const f = fixture(), originalNow = Date.now;
  let now = 1_000_000; Date.now = () => now;
  const sample = nonzero => f.watchdog.observeUnsettled({ nonzero, warnAfterMs: 900_000, maxGapMs: 600_000 });
  try {
    assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), true);
    assert.equal(await sample(false), false);
    now += 300_000; assert.equal(await sample(true), false);
    now += 601_000; assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), false);
    now += 300_000; assert.equal(await sample(true), true);
  } finally { Date.now = originalNow; f.db.close(); }
});
