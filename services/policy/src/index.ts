import { WorkerEntrypoint } from 'cloudflare:workers';

type Capability = 'read' | 'list' | 'write' | 'delete' | 'rotate' | 'retire';
interface PolicyRule {
  path: string;
  capabilities: Capability[];
}
interface Env {
  POLICIES: string;
}

export default class PolicyWorker extends WorkerEntrypoint<Env> {
  fetch(): Response { return new Response(null, { status: 404 }); }

  async authorizeMount(role: string, mount: string): Promise<boolean> {
    if (!mount || mount.includes('/') || mount.includes('*')) return false;
    let policies: unknown;
    try { policies = JSON.parse(this.env.POLICIES); } catch { return false; }
    if (!policies || typeof policies !== 'object' || Array.isArray(policies) || !Object.hasOwn(policies, role)) return false;
    const rules = (policies as Record<string, unknown>)[role];
    if (!Array.isArray(rules)) return false;
    return rules.some((rule: PolicyRule) => {
      if (!rule || typeof rule.path !== 'string' || !Array.isArray(rule.capabilities)) return false;
      return (rule.path.startsWith(`${mount}/data/`) && rule.capabilities.some((cap) => ['read', 'write', 'delete'].includes(cap))) ||
        ((rule.path === `${mount}/metadata` || rule.path.startsWith(`${mount}/metadata/`)) && rule.capabilities.includes('list'));
    });
  }

  async authorize(role: string, path: string, capability: Capability): Promise<boolean> {
    if (typeof path !== 'string' || !path || path.startsWith('/') || path.endsWith('/') ||
        path.includes('\\') || path.split('/').some((part) => !part || part === '.' || part === '..')) {
      return false;
    }
    if (!['read', 'list', 'write', 'delete', 'rotate', 'retire'].includes(capability)) return false;
    let policies: unknown;
    try {
      policies = JSON.parse(this.env.POLICIES);
    } catch {
      return false;
    }
    if (!policies || typeof policies !== 'object' || Array.isArray(policies) ||
        !Object.hasOwn(policies, role)) return false;
    const rules = (policies as Record<string, unknown>)[role];
    if (!Array.isArray(rules)) return false;
    return rules.some((rule: PolicyRule) => {
      if (!rule || typeof rule.path !== 'string' || !Array.isArray(rule.capabilities) ||
          !rule.capabilities.includes(capability)) return false;
      if (rule.path.endsWith('/*') && rule.path.indexOf('*') === rule.path.length - 1) {
        return path.startsWith(rule.path.slice(0, -1));
      }
      return !rule.path.includes('*') && rule.path === path;
    });
  }
}
