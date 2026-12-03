import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

// A verification response authenticates this token value, not the value stored
// in a deployment system such as GitHub Actions.
export function checkExpiry(response, expectedId, now, warningMs) {
  const fail = () => { throw Error('token expiry verification unavailable'); };
  if (!/^[a-f0-9]{32}$/.test(expectedId) || !Number.isSafeInteger(now) ||
      !Number.isSafeInteger(warningMs) || warningMs < 1) fail();
  const result = response?.result;
  if (response?.success !== true || result?.id !== expectedId || result.status !== 'active' ||
      typeof result.expires_on !== 'string' ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(result.expires_on)) fail();
  const expiry = Date.parse(result.expires_on);
  if (!Number.isFinite(expiry) || new Date(expiry).toISOString().slice(0, 19) !== result.expires_on.slice(0, 19)) fail();
  return { expiresAt: new Date(expiry).toISOString(), state: expiry <= now ? 'expired' : expiry - now <= warningMs ? 'expiring' : 'healthy' };
}

async function main() {
  const [reference, accountId, tokenId, warningDays] = process.argv.slice(2);
  if (process.argv.length !== 6 || !/^op:\/\/[^\s]+$/.test(reference) ||
      !/^[a-f0-9]{32}$/.test(accountId) || !/^[a-f0-9]{32}$/.test(tokenId) ||
      !/^[1-9][0-9]{0,2}$/.test(warningDays) || Number(warningDays) > 365) throw Error('invalid arguments');
  const token = execFileSync('op', ['read', reference], { encoding: 'utf8', timeout: 30000, maxBuffer: 4096, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  if (!token || /\s/.test(token)) throw Error('invalid credential');
  const response = await fetch(`https://api.cloudflare.com/client/v4/accounts/${accountId}/tokens/verify`, {
    headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30000), redirect: 'error'
  });
  if (!response.ok) throw Error('provider verification failed');
  const data = await response.json();
  const result = checkExpiry(data, tokenId, Date.now(), Number(warningDays) * 86400000);
  process.stdout.write(JSON.stringify(result) + '\n');
  if (result.state !== 'healthy') process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => { process.stderr.write('token expiry verification unavailable\n'); process.exitCode = 2; });
}
