import gateway from '../../services/gateway/src/index.ts';

const keyPath = 'fixture/webhook';
const readPath = `secret/data/${keyPath}`;
const retirePath = `secret/retire/${keyPath}`;

async function observe(env, event) {
  const response = await env.FIXTURE.fetch('https://cygnus-fixture.invalid/event', {
    method: 'POST', body: JSON.stringify(event),
  });
  if (!response.ok) throw new Error('fixture observation unavailable');
}

export default {
  fetch(request, env) {
    return gateway.fetch(request, {
      OPERATIONS: env.CONTROL,
      IDENTITY: { async lookup(role) {
        return ['dispatcher', 'verifier', 'custodian'].includes(role) ? { role, subject: role } : null;
      } },
      POLICY: { async authorize(role, path, capability) {
        return (['dispatcher', 'verifier'].includes(role) && path === readPath && capability === 'read') ||
          (role === 'custodian' && path === retirePath && capability === 'retire');
      } },
      AUDIT: { record: event => observe(env, event) },
      KV: {
        async read({ version }) {
          return { data: { key: `synthetic-key-${version}` }, metadata: { version } };
        },
        async retire({ path, version, requestId }) {
          const deletion = { path, version, operationId: requestId, deletedAt: new Date().toISOString() };
          await env.CONTROL.prepareDeletion(deletion);
          await observe(env, { phase: 'fixture-deletion-prepared' });
          await env.CONTROL.completeDeletion(deletion);
        },
      },
    });
  },
};
