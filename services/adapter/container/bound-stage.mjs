// A container may survive a Worker configuration change. Compare against its
// own startup vault before making any SDK call; a caller's assertion alone is
// not evidence about the container's actual credentials or startup target.
export async function stageInBoundVault(vaultId, input, stage) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || input.expectedVaultId !== vaultId) throw new Error('provider vault differs');
  return stage(input);
}
