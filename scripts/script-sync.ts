// Shared runner helpers for large-source Deno import scripts: sync_log reporting, chunked
// bulk_upsert_threats upload with lease checks, and lease lifecycle management (DOS/DOS.AI#7625,
// DOS/DOS.AI#7928).

import {
  type DeltaStore,
  type FeedLeases,
  type ScriptFeedLease,
  finishRun,
  planDelta,
  rpcFeedLeases,
  savedRunStatus,
  scriptFeedLease,
  startRun,
  storageDeltaStore,
} from "./feed-delta.ts";

export const DEFAULT_CHUNK_SIZE = 5000;
const DEFAULT_RETRY_DELAY_MS = 5000;
const DEFAULT_TIMEOUT_MS = 120_000;
const SYNC_LOG_TIMEOUT_MS = 30_000;

export interface SyncLogEntry {
  source: string;
  started_at: string;
  finished_at: string;
  entries_processed: number;
  entries_added: number;
  status: "success" | "partial" | "failed";
  error: string | null;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Writes one finished run row to dosafe.sync_log; logs a warning instead of throwing on failure. */
export async function writeSyncLog(opts: {
  url: string;
  key: string;
  entry: SyncLogEntry;
  fetch?: typeof fetch;
  timeoutMs?: number;
}): Promise<void> {
  const doFetch = opts.fetch ?? fetch;
  const timeoutMs = opts.timeoutMs ?? SYNC_LOG_TIMEOUT_MS;
  try {
    const resp = await doFetch(`${opts.url}/rest/v1/sync_log`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Content-Profile": "dosafe",
        Authorization: `Bearer ${opts.key}`,
        apikey: opts.key,
        Prefer: "return=minimal",
      },
      body: JSON.stringify(opts.entry),
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (resp.ok) {
      await resp.body?.cancel().catch(() => undefined);
      console.log("Sync log entry written ✓");
    } else {
      console.warn(`Failed to write sync_log: ${resp.status} ${await resp.text()}`);
    }
  } catch (e) {
    console.warn(`Failed to write sync_log: ${errorMessage(e)}`);
  }
}

/** Uploads entries in chunks via dosafe.bulk_upsert_threats, verifying the lease before each chunk. */
export async function uploadChunks(opts: {
  url: string;
  key: string;
  entries: unknown[];
  lease: ScriptFeedLease;
  chunkSize?: number;
  fetch?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  retryDelayMs?: number;
  timeoutMs?: number;
  onChunkAdded?: (added: number) => void;
}): Promise<number> {
  const doFetch = opts.fetch ?? fetch;
  const sleep = opts.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const chunkSize = opts.chunkSize ?? DEFAULT_CHUNK_SIZE;
  const retryDelayMs = opts.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;

  let totalAdded = 0;
  const totalChunks = Math.ceil(opts.entries.length / chunkSize);

  for (let i = 0; i < opts.entries.length; i += chunkSize) {
    // Stop writing if this run no longer holds the feed (DOS/DOS.AI#7625).
    await opts.lease.ensure();
    const chunk = opts.entries.slice(i, i + chunkSize);
    const chunkNum = Math.floor(i / chunkSize) + 1;

    let retries = 3;
    while (retries > 0) {
      try {
        const resp = await doFetch(`${opts.url}/rest/v1/rpc/bulk_upsert_threats`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "Content-Profile": "dosafe",
            Authorization: `Bearer ${opts.key}`,
            apikey: opts.key,
          },
          body: JSON.stringify({ p_entries: chunk }),
          signal: AbortSignal.timeout(timeoutMs),
        });

        if (!resp.ok) {
          const err = await resp.text();
          if (retries > 1 && resp.status >= 500) {
            retries--;
            console.log(`Chunk ${chunkNum}/${totalChunks} failed (${resp.status}), retrying... (${retries} left)`);
            await sleep(retryDelayMs);
            continue;
          }
          console.error(`Chunk ${chunkNum}/${totalChunks} failed: ${resp.status} ${err}`);
          break;
        }

        await resp.body?.cancel().catch(() => undefined);
        totalAdded += chunk.length;
        opts.onChunkAdded?.(chunk.length);
        console.log(`Uploaded ${totalAdded}/${opts.entries.length} (chunk ${chunkNum}/${totalChunks})`);
        break;
      } catch (e) {
        if (retries > 1) {
          retries--;
          console.log(`Chunk ${chunkNum}/${totalChunks} error: ${e}, retrying... (${retries} left)`);
          await sleep(retryDelayMs);
          continue;
        }
        console.error(`Chunk ${chunkNum}/${totalChunks} error: ${e}`);
        break;
      }
    }
  }

  return totalAdded;
}

export interface RunFeedImportOptions {
  source: string;
  feed: string;
  ttlSeconds: number;
  supabaseUrl: string;
  supabaseKey: string;
  loadEntries: (doFetch: typeof fetch) => Promise<unknown[]>;
  onIncomplete?: (totalAdded: number, plannedCount: number, feedCount: number) => void;
  onPartialStateSave?: () => void;
  throwOnIncomplete?: (totalAdded: number, plannedCount: number) => Error;
  chunkSize?: number;
  fetch?: typeof fetch;
  leases?: FeedLeases;
  deltaStore?: DeltaStore;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  retryDelayMs?: number;
}

/**
 * Runs a delta-aware leased feed import end-to-end, logging failures (including lease acquire and
 * ensure errors) to sync_log and always releasing the lease when leaving scope.
 */
export async function runFeedImport(opts: RunFeedImportOptions): Promise<void> {
  const doFetch = opts.fetch ?? fetch;
  const now = opts.now ?? Date.now;
  const leases = opts.leases ?? rpcFeedLeases({ url: opts.supabaseUrl, key: opts.supabaseKey, fetch: doFetch });
  const deltaStore = opts.deltaStore ?? storageDeltaStore({ url: opts.supabaseUrl, key: opts.supabaseKey, fetch: doFetch });
  const startedAt = new Date(now()).toISOString();

  // One run of this feed at a time (DOS/DOS.AI#7625): the lease lasts the job's timeout and is
  // released when the scope ends, also when it throws.
  await using lease = await scriptFeedLease(leases, opts.feed, opts.ttlSeconds, { now })
    .catch(async (e) => {
      // A lease error is a failed run: log it so the failure alert sees it (a held lease is not one).
      await writeSyncLog({
        url: opts.supabaseUrl,
        key: opts.supabaseKey,
        fetch: doFetch,
        entry: {
          source: opts.source,
          started_at: startedAt,
          finished_at: new Date(now()).toISOString(),
          entries_processed: 0,
          entries_added: 0,
          status: "failed",
          error: `feed lease unavailable: ${errorMessage(e)}`,
        },
      });
      throw e;
    });
  if (!lease) return;

  let entries: unknown[] = [];
  let totalAdded = 0;
  let uploadComplete = false;
  let syncLogWritten = false;

  try {
    const feedEntries = await opts.loadEntries(doFetch);

    // Between full sends (every 6 days) only new or changed entries are sent (DOS/DOS.AI#7620).
    const plan = await planDelta(feedEntries, await deltaStore.load(opts.feed), now());
    entries = await startRun(deltaStore, opts.feed, plan);
    console.log(`Sending ${entries.length} of ${feedEntries.length} entries (${plan.reason})`);

    await uploadChunks({
      url: opts.supabaseUrl,
      key: opts.supabaseKey,
      entries,
      lease,
      chunkSize: opts.chunkSize,
      fetch: doFetch,
      sleep: opts.sleep,
      retryDelayMs: opts.retryDelayMs,
      onChunkAdded(added) {
        totalAdded += added;
      },
    });

    console.log(`\nDone! Total uploaded: ${totalAdded}/${entries.length}`);
    // Complete when the feed was not empty and every entry sent was stored (a delta run may send none).
    uploadComplete = feedEntries.length > 0 && totalAdded === entries.length;
    const saved = uploadComplete
      ? savedRunStatus(await finishRun(deltaStore, lease, opts.feed, plan.next))
      : null;

    if (saved?.status === "partial") opts.onPartialStateSave?.();
    if (!uploadComplete) opts.onIncomplete?.(totalAdded, entries.length, feedEntries.length);

    await writeSyncLog({
      url: opts.supabaseUrl,
      key: opts.supabaseKey,
      fetch: doFetch,
      entry: {
        source: opts.source,
        started_at: startedAt,
        finished_at: new Date(now()).toISOString(),
        entries_processed: entries.length,
        entries_added: totalAdded,
        status: saved ? saved.status : "failed",
        error: saved
          ? saved.error
          : feedEntries.length === 0
          ? "Empty feed: 0 entries parsed"
          : `Incomplete upload: ${totalAdded}/${entries.length}`,
      },
    });
    syncLogWritten = true;
  } catch (e) {
    if (!syncLogWritten) {
      await writeSyncLog({
        url: opts.supabaseUrl,
        key: opts.supabaseKey,
        fetch: doFetch,
        entry: {
          source: opts.source,
          started_at: startedAt,
          finished_at: new Date(now()).toISOString(),
          entries_processed: entries.length,
          entries_added: totalAdded,
          status: "failed",
          error: errorMessage(e),
        },
      });
    }
    throw e;
  }

  if (!uploadComplete && opts.throwOnIncomplete) {
    throw opts.throwOnIncomplete(totalAdded, entries.length);
  }
}
