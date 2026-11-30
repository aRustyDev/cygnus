interface BookmarkSource {
  currentBookmark(): Promise<string>;
}

interface Env {
  VAULT: BookmarkSource;
  SCHEDULER: BookmarkSource;
  CHECKPOINT_BUCKET: R2Bucket;
}

/** Capture independent object bookmarks. This is not a coordinated snapshot. */
export async function capture(env: Env): Promise<string> {
  const startedAt = new Date().toISOString();
  const [vault, scheduler] = await Promise.all([
    env.VAULT.currentBookmark(),
    env.SCHEDULER.currentBookmark(),
  ]);
  if (typeof vault !== 'string' || !vault || typeof scheduler !== 'string' || !scheduler) {
    throw new Error('checkpoint bookmark unavailable');
  }
  const id = crypto.randomUUID();
  const record = {
    schema: 1,
    id,
    startedAt,
    completedAt: new Date().toISOString(),
    coordinated: false,
    bookmarks: { vault, scheduler },
  };
  const key = `checkpoints/${id}.json`;
  const written = await env.CHECKPOINT_BUCKET.put(key, JSON.stringify(record), {
    onlyIf: { etagDoesNotMatch: '*' },
    httpMetadata: { contentType: 'application/json' },
  });
  if (!written) throw new Error('checkpoint ID already exists');
  return key;
}

export default {
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    try {
      await capture(env);
      console.log(JSON.stringify({ event: 'checkpoint_heartbeat' }));
    } catch (error) {
      console.error(JSON.stringify({ event: 'checkpoint_failed' }));
      throw error;
    }
  },
};
