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
    return this.#observeDecision('authorize_mount', () => this.#evaluateMount(role, mount));
  }

  #evaluateMount(role: string, mount: string): boolean {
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
    return this.#observeDecision('authorize', () => this.#evaluate(role, path, capability));
  }

  #observeDecision(operation: 'authorize' | 'authorize_mount', evaluate: () => boolean): boolean {
    const started = Date.now();
    let outcome: 'allow' | 'deny' | 'error' = 'error';
    try {
      const allowed = evaluate();
      outcome = allowed ? 'allow' : 'deny';
      return allowed;
    } finally {
      // Only bounded values are emitted; policy inputs can contain private data.
      try {
        console.log(JSON.stringify({ event: 'policy_authorization', role: 'policy', operation, outcome, duration_ms: Math.max(0, Date.now() - started) }));
      } catch { /* Telemetry must not alter the authorization decision. */ }
    }
  }

  #evaluate(role: string, path: string, capability: Capability): boolean {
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
