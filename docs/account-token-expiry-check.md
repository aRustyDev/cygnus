# Account token expiry check

`scripts/check-account-token-expiry.mjs` verifies an account-owned Cloudflare API token held in 1Password. It requires the `op` CLI to be signed in and takes a secret reference, the account ID, the expected token ID and a warning interval in days:

```sh
node scripts/check-account-token-expiry.mjs 'op://vault/item/field' ACCOUNT_ID TOKEN_ID 30
```

The tool sends the token only to Cloudflare's fixed account-token verification endpoint. It prints only a normalized expiry and `healthy`, `expiring` or `expired`. Exit status 0 means healthy, 1 means expiring or expired, and 2 means verification failed, including a missing expiry, wrong token identity or inactive token. The reference and identifiers are not secret values. The tool does not change a token, publish an alert, verify which value is installed in GitHub, renew a credential, or establish an independent deployment fence. A periodic operator or monitoring system must treat both nonzero exits and missing executions as alerts; no alert delivery destination is configured by this tool.

For rotation, an authorized operator must issue a separate expiring replacement with the required resource scopes, store it in the intended vault, verify its identity and allowed and denied operations, install it into the intended deployment environment, and run that environment's normal deployment and smoke checks. Correlate the active deployed version and provider audit actor before retiring the old credential. Preserve a working rollback credential until all consumers are accounted for; do not roll the only value in place when its response or a secret update could be lost. Reconcile an ambiguous creation or secret update before retrying, and establish an owner and warning destination before enabling an expiry on a live token. This is an operator procedure, not an implemented automated renewal protocol.

Cloudflare's [account-token creation](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/create/) supports expiry. Its [token roll API](https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/subresources/value/methods/update/) requires account-token write permission; an unattended holder of that account-scoped authority would not be an independent fence. Do not deploy one as a renewal service until its authority, deployment and secret access are independently constrained and verified.
