/** Run the same consumer identity against a separately authorized replacement path.
 * The candidate acknowledgement is not a post-cutover receipt: operators must
 * switch the active path and verify a fresh primary heartbeat before retirement.
 */
export async function consumeCandidate<E extends { SECRET_PATH: string; CANDIDATE_PATH?: string }>(
  env: E,
  consume: (candidateEnv: E) => Promise<number>,
): Promise<number | null> {
  const candidate = env.CANDIDATE_PATH;
  if (candidate === undefined || candidate === '') return null;
  if (!/^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/.test(candidate) || candidate === env.SECRET_PATH) {
    throw new Error('invalid candidate path');
  }
  return consume({ ...env, SECRET_PATH: candidate });
}
