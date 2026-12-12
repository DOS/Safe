/**
 * Import HaGeZi Threat Intelligence Feeds (TIF) domains into DOSafe threat_intel.
 *
 * The TIF list aggregates ~300 threat intel sources (PhishTank, Cert.pl, ThreatFox,
 * Cisco Talos, etc.) into ~2.1M domains - too large for Supabase Edge Function
 * wall-time. Run this locally instead.
 *
 * Usage:
 *   deno run --allow-net --allow-env scripts/import-hagezi-tif.ts
 *
 * Env vars:
 *   SUPABASE_URL              - e.g. https://xxx.supabase.co
 *   SUPABASE_SERVICE_ROLE_KEY  - service role key for RPC calls
 */

import { parseTifDomains, TIF_URL } from "./hagezi-tif.ts";
import type { DeltaStore, FeedLeases } from "./feed-delta.ts";
import { runFeedImport } from "./script-sync.ts";

export interface HageziImportOptions {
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

export async function runHageziImport(opts: HageziImportOptions): Promise<void> {
  const feedUrl = opts.feedUrl ?? TIF_URL;

  await runFeedImport({
    source: "hagezi_tif",
    feed: "hagezi_tif",
    ttlSeconds: 90 * 60,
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
      console.log("Fetching HaGeZi TIF domains list...");
      const res = await doFetch(feedUrl, { signal: AbortSignal.timeout(120000) });
      if (!res.ok) {
        await res.body?.cancel().catch(() => undefined);
        throw new Error(`Fetch failed: ${res.status}`);
      }

      const uniqueDomains = parseTifDomains(await res.text());
      console.log(`Parsed ${uniqueDomains.length} unique domains`);

      return uniqueDomains.map((domain) => ({
        entity_type: "domain",
        entity_value: domain,
        source: "hagezi_tif",
        category: "phishing",
        risk_score: 80,
        raw_data: {},
      }));
    },
    throwOnIncomplete(totalAdded, plannedCount) {
      return new Error(`Incomplete HaGeZi upload: ${totalAdded}/${plannedCount}`);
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

  await runHageziImport({ supabaseUrl: SUPABASE_URL, supabaseKey: SUPABASE_KEY });
}
