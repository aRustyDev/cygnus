import type { ExpectedMigrationEvidence } from './scheduler-history-receipt';

export interface AuthorityEnvironment {
  SOURCE_NAMESPACE: string; TARGET_NAMESPACE: string; MIGRATION_ID: string; SOURCE_EPOCH: string; HISTORY_KEY_ID: string; HISTORY_KEY: string;
  ANCHOR_ID: string; ANCHOR_KEY_ID: string; ANCHOR_PUBLIC_KEY: string; RECEIPT_KEY_ID: string; RECEIPT_PUBLIC_KEY: string;
}

export function authorityConfig(env: AuthorityEnvironment): ExpectedMigrationEvidence {
  if (!env || typeof env.SOURCE_EPOCH !== 'string' || !/^[1-9][0-9]{0,15}$/.test(env.SOURCE_EPOCH)) throw new Error('invalid authority configuration');
  const epoch = Number(env.SOURCE_EPOCH);
  if (!Number.isSafeInteger(epoch)) throw new Error('invalid authority configuration');
  return { sourceNamespace: env.SOURCE_NAMESPACE, targetNamespace: env.TARGET_NAMESPACE, migrationId: env.MIGRATION_ID, epoch,
    keyId: env.HISTORY_KEY_ID, historyKey: env.HISTORY_KEY, anchorId: env.ANCHOR_ID, anchorKeyId: env.ANCHOR_KEY_ID, anchorPublicKey: env.ANCHOR_PUBLIC_KEY,
    receiptKeyId: env.RECEIPT_KEY_ID, receiptPublicKey: env.RECEIPT_PUBLIC_KEY };
}
