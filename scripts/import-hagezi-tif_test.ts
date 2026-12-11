import { parseTifDomains, TIF_URL } from "./hagezi-tif.ts";
import { runHageziImport } from "./import-hagezi-tif.ts";
import { type DeltaStore, type FeedLeases, SCRIPT_LEASE_RENEW_EVERY_MS } from "./feed-delta.ts";

function assertEquals(actual: unknown, expected: unknown): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(
      `Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
    );
  }
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

Deno.test("HaGeZi importer uses the current plain-domain TIF feed", () => {
  assertEquals(
    TIF_URL,
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif-onlydomains.txt",
  );
});

Deno.test("parseTifDomains removes metadata, blanks, case variants, and duplicates", () => {
  const input = [
    "# metadata",
    "! comment",
    "Example.COM",
    "example.com",
    "",
    "evil.test",
  ].join("\n");

  assertEquals(parseTifDomains(input), ["example.com", "evil.test"]);
});

// B7 (DOS/DOS.AI#7928 / #7942): a lease error (acquire or ensure) writes a failed sync_log row,
// sends no further chunks, disposes the lease via await using, and rethrows.

function memoryDeltaStore(): DeltaStore {
  return {
    load: () => Promise.resolve(null),
    save: () => Promise.resolve(true),
    clear: () => Promise.resolve(true),
  };
}

Deno.test("runHageziImport writes a failed sync_log row and rethrows on a lease acquire error", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const upserted: unknown[] = [];

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      upserted.push(JSON.parse(String(init?.body)));
      return new Response("null", { status: 200 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  const failingLeases: FeedLeases = {
    acquire: () => Promise.reject(new Error("feed lease for hagezi_tif: HTTP 503")),
  };

  let threw: Error | null = null;
  try {
    await runHageziImport({
      supabaseUrl: "https://db.example",
      supabaseKey: "test-key",
      fetch: fakeFetch,
      leases: failingLeases,
      deltaStore: memoryDeltaStore(),
      now: () => Date.parse("2026-12-11T01:30:00Z"),
    });
  } catch (e) {
    threw = e as Error;
  }

  assert(threw !== null && threw.message.includes("HTTP 503"), `expected rethrow, got ${threw}`);
  assertEquals(upserted.length, 0);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "hagezi_tif");
  assertEquals(syncLogs[0].status, "failed");
  assertEquals(syncLogs[0].entries_processed, 0);
  assertEquals(syncLogs[0].entries_added, 0);
  assert(String(syncLogs[0].error).includes("feed lease unavailable: feed lease for hagezi_tif: HTTP 503"), String(syncLogs[0].error));
});

Deno.test("runHageziImport writes a failed sync_log row, releases lease, stops sending, and rethrows on lease.ensure error", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const upsertedChunks: unknown[][] = [];
  let released = 0;
  let clock = Date.parse("2026-12-11T01:30:00Z");

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === TIF_URL) {
      return new Response("one.example\ntwo.example\nthree.example\n", { status: 200 });
    }
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      const body = JSON.parse(String(init?.body)) as { p_entries: unknown[] };
      upsertedChunks.push(body.p_entries);
      // Advance clock past SCRIPT_LEASE_RENEW_EVERY_MS so the next chunk triggers lease.renew().
      clock += SCRIPT_LEASE_RENEW_EVERY_MS + 1000;
      return new Response("null", { status: 200 });
    }
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  const leases: FeedLeases = {
    acquire: () =>
      Promise.resolve({
        held: true,
        lease: {
          supported: true,
          renew: () => Promise.resolve("lost"),
          release: () => {
            released++;
            return Promise.resolve();
          },
        },
      }),
  };

  let threw: Error | null = null;
  try {
    await runHageziImport({
      supabaseUrl: "https://db.example",
      supabaseKey: "test-key",
      chunkSize: 1,
      fetch: fakeFetch,
      leases,
      deltaStore: memoryDeltaStore(),
      now: () => clock,
      sleep: () => Promise.resolve(),
    });
  } catch (e) {
    threw = e as Error;
  }

  assert(threw !== null && threw.message.includes("lost"), `expected lease lost rethrow, got ${threw}`);
  // Only the first chunk ran before clock crossed SCRIPT_LEASE_RENEW_EVERY_MS and ensure() threw.
  assertEquals(upsertedChunks.length, 1);
  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "hagezi_tif");
  assertEquals(syncLogs[0].status, "failed");
  assertEquals(syncLogs[0].entries_processed, 3);
  assertEquals(syncLogs[0].entries_added, 1);
  assert(String(syncLogs[0].error).includes("feed lease for hagezi_tif lost"), String(syncLogs[0].error));
});

Deno.test("runHageziImport writes no sync_log row when another run holds the lease", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  await runHageziImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: fakeFetch,
    leases: { acquire: () => Promise.resolve({ held: false, until: "2026-12-11T03:00:00Z" }) },
    deltaStore: memoryDeltaStore(),
  });

  assertEquals(syncLogs.length, 0);
});

Deno.test("runHageziImport writes partial sync_log when state save fails and failed sync_log on incomplete upload", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  let released = 0;

  const fakeFetch = (status: number) =>
    (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url === TIF_URL) return new Response("a.example\nb.example\n", { status: 200 });
      if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) return new Response("resp", { status });
      if (url.endsWith("/rest/v1/sync_log")) {
        syncLogs.push(JSON.parse(String(init?.body)));
        return new Response("", { status: 201 });
      }
      throw new Error(`unexpected fetch ${url}`);
    }) as typeof fetch;

  const leases: FeedLeases = {
    acquire: () =>
      Promise.resolve({
        held: true,
        lease: {
          supported: true,
          renew: () => Promise.resolve("held"),
          release: () => {
            released++;
            return Promise.resolve();
          },
        },
      }),
  };

  await runHageziImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: fakeFetch(200),
    leases,
    deltaStore: {
      load: () => Promise.resolve(null),
      clear: () => Promise.resolve(true),
      save: () => Promise.resolve(false),
    },
  });

  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].status, "partial");

  let threw: Error | null = null;
  try {
    await runHageziImport({
      supabaseUrl: "https://db.example",
      supabaseKey: "test-key",
      fetch: fakeFetch(400),
      leases,
      deltaStore: memoryDeltaStore(),
      sleep: () => Promise.resolve(),
    });
  } catch (e) {
    threw = e as Error;
  }

  assert(threw !== null && threw.message.includes("Incomplete HaGeZi upload: 0/2"), `expected throw, got ${threw}`);
  assertEquals(released, 2);
  assertEquals(syncLogs.length, 2);
  assertEquals(syncLogs[1].status, "failed");
  assertEquals(syncLogs[1].error, "Incomplete upload: 0/2");
});
