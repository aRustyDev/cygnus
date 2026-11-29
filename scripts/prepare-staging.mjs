import { cpSync, existsSync, statSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const required = ['STAGING_OP_VAULT_ID', 'STAGING_PROBE_HOST', 'STAGING_JWT_ROLES', 'STAGING_OPERATOR_ROLES', 'STAGING_POLICIES'];
for (const name of required) {
  if (!process.env[name]) throw new Error(`${name} is required`);
}
const roles = JSON.parse(process.env.STAGING_JWT_ROLES);
const operatorRoles = JSON.parse(process.env.STAGING_OPERATOR_ROLES);
const policies = JSON.parse(process.env.STAGING_POLICIES);
if (!roles || typeof roles !== 'object' || Array.isArray(roles) ||
    !operatorRoles || typeof operatorRoles !== 'object' || Array.isArray(operatorRoles) ||
    !policies || typeof policies !== 'object' || Array.isArray(policies)) {
  throw new Error('Staging role and policy settings must be JSON objects');
}
const probe = new URL(`https://${process.env.STAGING_PROBE_HOST}`);
if (probe.hostname !== process.env.STAGING_PROBE_HOST || probe.port || probe.username || probe.password || probe.pathname !== '/') {
  throw new Error('STAGING_PROBE_HOST must be a hostname');
}
if (!existsSync(join(root, 'node_modules'))) throw new Error('Install project dependencies before preparing staging');
const parent = realpathSync(resolve(process.argv[2] || tmpdir()));
const relativeParent = relative(realpathSync(root), parent);
if (relativeParent !== '..' && !relativeParent.startsWith(`..${sep}`) && !isAbsolute(relativeParent)) {
  throw new Error('Staging workspace must be outside the source checkout');
}
const target = mkdtempSync(join(parent, 'cygnus-staging-'));
for (const name of ['package.json', 'package-lock.json', 'tsconfig.json']) {
  cpSync(join(root, name), join(target, name));
}
const services = ['adapter', 'audit', 'checkpoint', 'gateway', 'identity', 'issuer', 'kv', 'operations', 'policy', 'rotation'];
for (const service of services) {
  const directory = join(target, 'services', service);
  mkdirSync(join(directory, 'src'), { recursive: true });
  for (const name of ['package.json', 'vite.config.ts', 'cloudflare.config.ts', 'src/index.ts']) {
    cpSync(join(root, 'services', service, name), join(directory, name));
  }
}
mkdirSync(join(target, 'services', 'shared'), { recursive: true });
cpSync(join(root, 'services', 'shared', 'integrity.ts'), join(target, 'services', 'shared', 'integrity.ts'));
mkdirSync(join(target, 'services', 'adapter', 'container'), { recursive: true });
for (const name of ['Dockerfile', 'package.json', 'server.mjs', 'body.mjs']) {
  cpSync(join(root, 'services', 'adapter', 'container', name), join(target, 'services', 'adapter', 'container', name));
}
symlinkSync(join(root, 'node_modules'), join(target, 'node_modules'), 'dir');
for (const service of services) {
  const originalModules = join(root, 'services', service, 'node_modules');
  if (existsSync(originalModules) && statSync(originalModules).isDirectory()) {
    symlinkSync(originalModules, join(target, 'services', service, 'node_modules'), 'dir');
  }
  const config = join(target, 'services', service, 'cloudflare.config.ts');
  let content = readFileSync(config, 'utf8').replaceAll('cygnus-', 'cygnus-staging-');
  let value;
  if (service === 'adapter') value = process.env.STAGING_OP_VAULT_ID;
  if (service === 'issuer' || service === 'rotation') value = process.env.STAGING_PROBE_HOST;
  if (service === 'identity') value = JSON.stringify(roles);
  if (service === 'policy') value = JSON.stringify(policies);
  if (value !== undefined) {
    const placeholder = 'bindings.text("' + (service === 'identity' || service === 'policy' ? '{}' : '') + '")';
    if (!content.includes(placeholder)) throw new Error(`Cannot find configuration placeholder for ${service}`);
    content = content.replace(placeholder, `bindings.text(${JSON.stringify(value)})`);
    if (service === 'identity') {
      if (!content.includes('OPERATOR_ROLES: bindings.text("{}")')) throw new Error('Cannot find operator role placeholder');
      content = content.replace('OPERATOR_ROLES: bindings.text("{}")', `OPERATOR_ROLES: bindings.text(${JSON.stringify(JSON.stringify(operatorRoles))})`);
    }
  }
  writeFileSync(config, content);
}
console.log(target);
