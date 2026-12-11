/**
 * Import Phishing.Database active phishing links into DOSafe threat_intel.
 *
 * The phishing-links-ACTIVE.txt file is 65MB / 789k URLs — too large for
 * Supabase Edge Function wall-time. Run this locally instead.
 *
 * Usage:
 *   deno run --allow-net --allow-env scripts/import-phishing-links.ts
 *
 * Env vars:
 *   SUPABASE_URL              - e.g. https://xxx.supabase.co
 *   SUPABASE_SERVICE_ROLE_KEY  - service role key for RPC calls
 *
 * Each URL is stored in the gateway's normalised form as an `exact` row (DOS/DOS.AI#6641), the form
 * `/v1/dosafe/url-check` looks up; raw_data.feed_url keeps the URL as listed when that changed it.
 */

import { parsePhishingDatabaseLinks } from "./url-feeds.ts";
import { type RawEntry, sanitizeEntry } from "./entries.ts";
import type { DeltaStore, FeedLeases } from "./feed-delta.ts";
import { runFeedImport } from "./script-sync.ts";

export const LINKS_URL = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt";

/**
 * Parses, normalises and deduplicates Phishing.Database links into sanitized rows.
 * One entry per stored identity (lower(value), source): normalising can collapse two lines into the
 * same URL; the first line of each wins.
 */
export function buildPhishingDatabaseEntries(text: string): {
  entries: RawEntry[];
  parsedCount: number;
  invalidCount: number;
} {
  const parsed = parsePhishingDatabaseLinks(text);
  const byKey = new Map<string, RawEntry>();
  let invalidCount = 0;
  for (const entry of parsed) {
    const clean = sanitizeEntry(entry);
    if (!clean) {
      invalidCount++;
      continue;
    }
    const key = clean.entity_value.toLowerCase();
    if (!byKey.has(key)) byKey.set(key, clean);
  }
  return { entries: [...byKey.values()], parsedCount: parsed.length, invalidCount };
}

export interface PhishingLinksImportOptions {
  supabaseUrl: string;
  supabaseKey: string;
  feedUrl?: string;
  chunkSize?: number;
  fetch?: typeof fetch;
  leases?: FeedLeases;
  deltaStore?: DeltaStore;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  retryDelayMs?: number;
}

export async function runPhishingLinksImport(opts: PhishingLinksImportOptions): Promise<void> {
  const feedUrl = opts.feedUrl ?? LINKS_URL;

  await runFeedImport({
    source: "phishing_database_links",
    feed: "phishing_database_links",
    ttlSeconds: 60 * 60,
    supabaseUrl: opts.supabaseUrl,
    supabaseKey: opts.supabaseKey,
    chunkSize: opts.chunkSize,
    fetch: opts.fetch,
    leases: opts.leases,
    deltaStore: opts.deltaStore,
    now: opts.now,
    sleep: opts.sleep,
    retryDelayMs: opts.retryDelayMs,
    async loadEntries(doFetch) {
      console.log("Fetching phishing-links-ACTIVE.txt (65MB)...");
      const res = await doFetch(feedUrl, { signal: AbortSignal.timeout(300000) });
      if (!res.ok) {
        await res.body?.cancel().catch(() => undefined);
        throw new Error(`Fetch failed: ${res.status}`);
      }

      const { entries, parsedCount, invalidCount } = buildPhishingDatabaseEntries(await res.text());
      console.log(`Parsed ${parsedCount} phishing links → ${entries.length} unique, ${invalidCount} invalid skipped`);
      return entries;
    },
    onIncomplete(totalAdded, plannedCount, feedCount) {
      // Annotated, not a failed exit: a failed step would skip the HaGeZi TIF import that follows it
      // in the same job (sync-large-sources.yml). The state is not saved, so the next run sends again.
      if (feedCount === 0) {
        console.log("::error::phishing_database_links: empty feed (0 entries parsed)");
      } else {
        console.log(`::error::phishing_database_links: incomplete upload ${totalAdded}/${plannedCount}`);
      }
    },
    onPartialStateSave() {
      console.log("::warning::phishing_database_links: all rows stored, but the delta state was not saved: the next runs send the whole feed");
    },
  });
}

if (import.meta.main) {
  const SUPABASE_URL = Deno.env.get("SUPABASE_URL");
  const SUPABASE_KEY = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

  if (!SUPABASE_URL || !SUPABASE_KEY) {
    console.error("Missing required env vars: SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY");
    Deno.exit(1);
  }

  await runPhishingLinksImport({ supabaseUrl: SUPABASE_URL, supabaseKey: SUPABASE_KEY });
}
