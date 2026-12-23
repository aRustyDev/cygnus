import {test} from 'node:test';
import assert from 'node:assert/strict';
import {sealedSigner,leaf} from './fixtures/local-signer.mjs';

test('synthetic signer limits reads to one leaf, version, method and caller', async () => {
  const current = leaf+'?version=1';
  const headers={'x-vault-token':'fixture'};
  for (const [target, init, state, status] of [
    [leaf,{headers},'current',403], [leaf+'/child?version=1',{headers},'current',403],
    [current,{},'current',403], [current,{headers,method:'POST'},'current',403],
    [leaf+'?version=2',{headers},'current',403], [current+'&version=1',{headers},'current',403],
    [current,{headers},'retired',410], [current,{headers},'unavailable',503],
    [current,{headers},'current',200],
  ]) {
    const response=await sealedSigner(state).fetch(target,init);
    assert.equal(response.status,status);
    assert.equal(response.headers.get('cache-control'),'no-store');
    if (status!==200) assert.equal(await response.text(),'');
    else assert.equal((await response.json()).data.metadata.version,1);
  }
});
