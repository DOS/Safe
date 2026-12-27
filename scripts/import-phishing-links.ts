/**
 * Import Phishing.Database active phishing links into DOSafe threat_intel.
 *
 * Phishing.Database replaced the single phishing-links-ACTIVE.txt file with a
 * split-file manifest under phishing-links-ACTIVE/ (too large for Supabase Edge
 * Function wall-time). Run this via GitHub Actions or locally.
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

export const LINKS_MANIFEST_URL =
  "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/phishing-links-ACTIVE.manifest.txt";
export const DEFAULT_MAX_MANIFEST_BYTES = 1024 * 1024; // 1 MiB
export const DEFAULT_MAX_PART_BYTES = 128 * 1024 * 1024; // 128 MiB
export const DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024; // 256 MiB
export const DEFAULT_MAX_PARTS = 100;

const SAFE_PART_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*\.txt$/;

/**
 * Parses a Phishing.Database split-file manifest: ignores blank and `#` comment lines,
 * strictly validates each entry as a safe single `.txt` filename (no path separators or `..`),
 * deduplicates while preserving order, and rejects empty or oversized manifests.
 */
export function parsePhishingDatabaseManifest(
  text: string,
  maxParts = DEFAULT_MAX_PARTS,
): string[] {
  const seen = new Set<string>();
  const parts: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const name = rawLine.trim();
    if (!name || name.startsWith("#")) continue;

    if (!SAFE_PART_NAME.test(name) || name.includes("..")) {
      throw new Error(`Invalid Phishing.Database manifest entry: ${JSON.stringify(name)}`);
    }

    if (seen.has(name)) continue;
    seen.add(name);
    if (parts.length >= maxParts) {
      throw new Error(`Phishing.Database manifest exceeds max parts (${maxParts})`);
    }
    parts.push(name);
  }

  if (parts.length === 0) {
    throw new Error("Empty Phishing.Database manifest");
  }

  return parts;
}

/** Reads a response body as UTF-8 text while enforcing a hard byte limit. */
async function readResponseTextWithLimit(
  res: Response,
  maxBytes: number,
  label: string,
): Promise<{ text: string; bytes: number }> {
  const contentEncoding = res.headers.get("content-encoding");
  const contentLengthHeader = res.headers.get("content-length");
  if (!contentEncoding && contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      await res.body?.cancel().catch(() => undefined);
      throw new Error(`${label} exceeds ${maxBytes} byte limit (content-length: ${declaredLength})`);
    }
  }

  if (!res.body) return { text: "", bytes: 0 };

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let totalBytes = 0;
  const chunks: string[] = [];

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new Error(`${label} exceeds ${maxBytes} byte limit`);
      }
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return { text: chunks.join(""), bytes: totalBytes };
  } finally {
    reader.releaseLock();
  }
}

/** Fetches the split-file manifest and concatenates all validated, deduplicated part files. */
export async function fetchPhishingDatabaseLinksText(opts: {
  manifestUrl?: string;
  fetch?: typeof fetch;
  timeoutMs?: number;
  maxManifestBytes?: number;
  maxPartBytes?: number;
  maxTotalBytes?: number;
  maxParts?: number;
} = {}): Promise<{ text: string; parts: string[] }> {
  const manifestUrl = opts.manifestUrl ?? LINKS_MANIFEST_URL;
  const doFetch = opts.fetch ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 300_000;
  const maxManifestBytes = opts.maxManifestBytes ?? DEFAULT_MAX_MANIFEST_BYTES;
  const maxPartBytes = opts.maxPartBytes ?? DEFAULT_MAX_PART_BYTES;
  const maxTotalBytes = opts.maxTotalBytes ?? DEFAULT_MAX_TOTAL_BYTES;
  const maxParts = opts.maxParts ?? DEFAULT_MAX_PARTS;

  const baseUrl = new URL(manifestUrl);
  const manifestRes = await doFetch(manifestUrl, { signal: AbortSignal.timeout(timeoutMs) });
  if (!manifestRes.ok) {
    await manifestRes.body?.cancel().catch(() => undefined);
    throw new Error(`Manifest fetch failed: ${manifestRes.status}`);
  }

  const { text: manifestText } = await readResponseTextWithLimit(
    manifestRes,
    maxManifestBytes,
    "Phishing.Database manifest",
  );
  const parts = parsePhishingDatabaseManifest(manifestText, maxParts);
  const partTexts: string[] = [];
  let totalBytes = 0;

  for (const partName of parts) {
    const partUrl = new URL(partName, baseUrl);
    if (partUrl.origin !== baseUrl.origin) {
      throw new Error(`Refusing cross-origin manifest part: ${JSON.stringify(partName)}`);
    }

    const remainingBytes = maxTotalBytes - totalBytes;
    const partByteLimit = Math.min(maxPartBytes, remainingBytes);
    const partRes = await doFetch(partUrl.href, { signal: AbortSignal.timeout(timeoutMs) });
    if (!partRes.ok) {
      await partRes.body?.cancel().catch(() => undefined);
      throw new Error(`Part fetch failed (${partName}): ${partRes.status}`);
    }

    const { text: partText, bytes: partBytes } = await readResponseTextWithLimit(
      partRes,
      partByteLimit,
      `Phishing.Database part ${partName}`,
    );
    totalBytes += partBytes;
    partTexts.push(partText);
  }

  return { text: partTexts.join("\n"), parts };
}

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
  maxManifestBytes?: number;
  maxPartBytes?: number;
  maxTotalBytes?: number;
  maxParts?: number;
}

export async function runPhishingLinksImport(opts: PhishingLinksImportOptions): Promise<void> {
  const feedUrl = opts.feedUrl ?? LINKS_MANIFEST_URL;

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
      console.log("Fetching Phishing.Database links manifest...");
      const { text, parts } = await fetchPhishingDatabaseLinksText({
        manifestUrl: feedUrl,
        fetch: doFetch,
        maxManifestBytes: opts.maxManifestBytes,
        maxPartBytes: opts.maxPartBytes,
        maxTotalBytes: opts.maxTotalBytes,
        maxParts: opts.maxParts,
      });
      const { entries, parsedCount, invalidCount } = buildPhishingDatabaseEntries(text);
      console.log(
        `Fetched ${parts.length} part(s); parsed ${parsedCount} phishing links → ${entries.length} unique, ${invalidCount} invalid skipped`,
      );
      return entries;
    },
    onIncomplete(totalAdded, plannedCount, feedCount) {
      // Annotated, not a failed exit: delta state is not saved, so the next run retries.
      // HaGeZi TIF runs in its own workflow job (sync-large-sources.yml).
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
