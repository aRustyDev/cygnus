import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createStageQueue } from '../services/adapter/container/stage-queue.mjs';

test('local staging observation waits for the in-process stage without reissuing it', async () => {
  const queue=createStageQueue();let release,started,creates=0;
  const hold=new Promise(resolve=>{release=resolve;}),running=new Promise(resolve=>{started=resolve;});
  const stage=queue(async()=>{creates++;started();await hold;return 'item';});await running;
  let observed=false;const find=queue(async()=>{observed=true;return 'item';});
  await Promise.resolve();assert.equal(observed,false);release();
  assert.equal(await stage,'item');assert.equal(await find,'item');assert.equal(creates,1);
});

test('local staging observation runs after an ambiguous stage error but never converts it to absence proof', async () => {
  const queue=createStageQueue();let creates=0;
  await assert.rejects(queue(async()=>{creates++;throw Error('unknown remote result');}),/unknown remote result/);
  assert.equal(await queue(async()=>null),null);assert.equal(creates,1);
});
