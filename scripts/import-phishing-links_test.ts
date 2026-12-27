import {
  buildPhishingDatabaseEntries,
  fetchPhishingDatabaseLinksText,
  LINKS_MANIFEST_URL,
  parsePhishingDatabaseManifest,
  runPhishingLinksImport,
} from "./import-phishing-links.ts";
import { type DeltaStore, type FeedLeases, SCRIPT_LEASE_RENEW_EVERY_MS } from "./feed-delta.ts";

const PART1_URL = new URL("phishing-links-ACTIVE1.txt", LINKS_MANIFEST_URL).href;
const PART2_URL = new URL("phishing-links-ACTIVE2.txt", LINKS_MANIFEST_URL).href;

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

function assertEquals(actual: unknown, expected: unknown): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

async function assertRejects(fn: () => Promise<unknown>, expectedSubstring: string): Promise<void> {
  let threw: unknown = null;
  try {
    await fn();
  } catch (e) {
    threw = e;
  }
  assert(threw instanceof Error, `Expected rejection with "${expectedSubstring}", got ${threw}`);
  assert(
    threw.message.includes(expectedSubstring),
    `Expected error message containing "${expectedSubstring}", got "${threw.message}"`,
  );
}

function assertThrows(fn: () => unknown, expectedSubstring: string): void {
  let threw: unknown = null;
  try {
    fn();
  } catch (e) {
    threw = e;
  }
  assert(threw instanceof Error, `Expected error with "${expectedSubstring}", got ${threw}`);
  assert(
    threw.message.includes(expectedSubstring),
    `Expected error message containing "${expectedSubstring}", got "${threw.message}"`,
  );
}

function manifestFetch(partsBody: string, extra?: (url: string) => Response | undefined): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    const custom = extra?.(url);
    if (custom) return custom;
    if (url === LINKS_MANIFEST_URL) {
      return new Response("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE1.txt\n", { status: 200 });
    }
    if (url === PART1_URL) {
      return new Response(partsBody, { status: 200 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
}

Deno.test("parsePhishingDatabaseManifest deduplicates preserving order and ignores blank and # lines", () => {
  const manifest = [
    "# Phishing.Database manifest",
    "",
    "  phishing-links-ACTIVE1.txt  ",
    "phishing-links-ACTIVE1.txt",
    "# comment",
    "phishing-links-ACTIVE2.txt",
    "phishing-links-ACTIVE1.txt",
  ].join("\r\n");

  assertEquals(parsePhishingDatabaseManifest(manifest), [
    "phishing-links-ACTIVE1.txt",
    "phishing-links-ACTIVE2.txt",
  ]);
});

Deno.test("parsePhishingDatabaseManifest rejects empty manifests and unsafe filenames", () => {
  assertThrows(() => parsePhishingDatabaseManifest("# only comments\n  \n"), "Empty");
  assertThrows(() => parsePhishingDatabaseManifest("../phishing-links-ACTIVE1.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("sub/phishing-links-ACTIVE1.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("https://evil.example/a.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("//evil.example/a.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("foo..bar.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest(".hidden.txt\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("part1.json\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("part1.txt?x=1\n"), "Invalid");
  assertThrows(() => parsePhishingDatabaseManifest("part1.txt\npart2.txt\npart3.txt\n", 2), "max parts");
});

Deno.test("fetchPhishingDatabaseLinksText deduplicates duplicate manifest entries and concatenates multi-part manifests cleanly", async () => {
  const requested: string[] = [];
  const fakeFetch = (async (input: string | URL | Request) => {
    const url = String(input);
    requested.push(url);
    if (url === LINKS_MANIFEST_URL) {
      return new Response(
        "# split list\nphishing-links-ACTIVE1.txt\nphishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n",
        { status: 200 },
      );
    }
    if (url === PART1_URL) return new Response("https://a.example/1", { status: 200 }); // no trailing newline
    if (url === PART2_URL) return new Response("https://b.example/2\n", { status: 200 });
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  const result = await fetchPhishingDatabaseLinksText({ fetch: fakeFetch });
  assertEquals(result.parts, ["phishing-links-ACTIVE1.txt", "phishing-links-ACTIVE2.txt"]);
  assertEquals(requested, [LINKS_MANIFEST_URL, PART1_URL, PART2_URL]);
  assertEquals(result.text, "https://a.example/1\nhttps://b.example/2\n");
});

Deno.test("fetchPhishingDatabaseLinksText fails closed when any part fails or exceeds byte caps", async () => {
  // Partial part failure (part 1 OK, part 2 HTTP 404)
  await assertRejects(
    () =>
      fetchPhishingDatabaseLinksText({
        fetch: (async (input: string | URL | Request) => {
          const url = String(input);
          if (url === LINKS_MANIFEST_URL) {
            return new Response("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n", { status: 200 });
          }
          if (url === PART1_URL) return new Response("https://a.example/1\n", { status: 200 });
          if (url === PART2_URL) return new Response("not found", { status: 404 });
          throw new Error(`unexpected fetch ${url}`);
        }) as typeof fetch,
      }),
    "Part fetch failed (phishing-links-ACTIVE2.txt): 404",
  );

  // Oversized manifest
  await assertRejects(
    () =>
      fetchPhishingDatabaseLinksText({
        maxManifestBytes: 10,
        fetch: manifestFetch("https://a.example/1\n"),
      }),
    "manifest exceeds 10 byte limit",
  );

  // Oversized part (streamed without content-length header)
  await assertRejects(
    () =>
      fetchPhishingDatabaseLinksText({
        maxPartBytes: 10,
        fetch: manifestFetch("https://a.example/very-long-url\n"),
      }),
    "part phishing-links-ACTIVE1.txt exceeds 10 byte limit",
  );

  // Cumulative total cap exceeded across two parts that each fit maxPartBytes
  await assertRejects(
    () =>
      fetchPhishingDatabaseLinksText({
        maxPartBytes: 25,
        maxTotalBytes: 30,
        fetch: (async (input: string | URL | Request) => {
          const url = String(input);
          if (url === LINKS_MANIFEST_URL) {
            return new Response("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n", { status: 200 });
          }
          if (url === PART1_URL) return new Response("https://a.example/1\n", { status: 200 }); // 20 bytes
          if (url === PART2_URL) return new Response("https://b.example/2\n", { status: 200 }); // 20 bytes
          throw new Error(`unexpected fetch ${url}`);
        }) as typeof fetch,
      }),
    "exceeds 10 byte limit",
  );
});

Deno.test("buildPhishingDatabaseEntries normalises URLs, sets match_scope exact, keeps raw_data.feed_url, and deduplicates first-wins", () => {
  const text = [
    "# Phishing.Database links",
    "// comment",
    "",
    "https://www.Phish.example/Login?utm_source=x&b=2&a=1#frag",
    "https://phish.example/login?a=1&b=2", // same lower(entity_value) after normalisation -> dropped
    "https://www.Clean.example/path/", // trailing slash removed when no query remains
    "ftp://188.128.111.33/iptv/view.html", // left as listed, still exact
    "https://bad\u0000.example/x", // control char -> dropped by sanitizeEntry
    "https://" + "a".repeat(2050) + ".example/long", // > 2048 -> dropped by sanitizeEntry
  ].join("\n");

  const { entries, parsedCount, invalidCount } = buildPhishingDatabaseEntries(text);
  assertEquals(parsedCount, 6);
  assertEquals(invalidCount, 2);
  assertEquals(entries.length, 3);

  assertEquals(entries[0], {
    entity_type: "url",
    entity_value: "https://phish.example/Login?a=1&b=2",
    source: "phishing_database",
    category: "phishing",
    risk_score: 85,
    raw_data: { feed_url: "https://www.Phish.example/Login?utm_source=x&b=2&a=1#frag" },
    match_scope: "exact",
  });
  assertEquals(entries[1], {
    entity_type: "url",
    entity_value: "https://clean.example/path",
    source: "phishing_database",
    category: "phishing",
    risk_score: 85,
    raw_data: { feed_url: "https://www.Clean.example/path/" },
    match_scope: "exact",
  });
  assertEquals(entries[2], {
    entity_type: "url",
    entity_value: "ftp://188.128.111.33/iptv/view.html",
    source: "phishing_database",
    category: "phishing",
    risk_score: 85,
    raw_data: {},
    match_scope: "exact",
  });
});

// B8 (DOS/DOS.AI#7928 / #7942): write a sync_log row with savedRunStatus(await finishRun(...)).

Deno.test("runPhishingLinksImport writes a partial sync_log row when delta state save fails and success when it saves", async () => {
  const makeHarness = (saveOk: boolean) => {
    const syncLogs: Record<string, unknown>[] = [];
    const sentEntries: Record<string, unknown>[] = [];
    let released = 0;

    const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      if (url === LINKS_MANIFEST_URL) {
        return new Response("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE1.txt\n", { status: 200 });
      }
      if (url === PART1_URL) {
        return new Response("https://www.Evil.example/a/?utm_source=x\nhttps://other.example/b\n", { status: 200 });
      }
      if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
        const body = JSON.parse(String(init?.body)) as { p_entries: Record<string, unknown>[] };
        sentEntries.push(...body.p_entries);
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
            renew: () => Promise.resolve("held"),
            release: () => {
              released++;
              return Promise.resolve();
            },
          },
        }),
    };

    const deltaStore: DeltaStore = {
      load: () => Promise.resolve(null),
      clear: () => Promise.resolve(true),
      save: () => Promise.resolve(saveOk),
    };

    return { syncLogs, sentEntries, fakeFetch, leases, deltaStore, getReleased: () => released };
  };

  // Case 1: delta state save fails -> partial sync_log row with savedRunStatus message.
  const partialRun = makeHarness(false);
  await runPhishingLinksImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: partialRun.fakeFetch,
    leases: partialRun.leases,
    deltaStore: partialRun.deltaStore,
    now: () => Date.parse("2026-12-11T01:30:00Z"),
  });

  assertEquals(partialRun.sentEntries.length, 2);
  assert(partialRun.sentEntries.some((e) => e.entity_value === "https://evil.example/a" && e.match_scope === "exact"), "normalised URL uploaded");
  assertEquals(partialRun.getReleased(), 1);
  assertEquals(partialRun.syncLogs.length, 1);
  assertEquals(partialRun.syncLogs[0].source, "phishing_database_links");
  assertEquals(partialRun.syncLogs[0].status, "partial");
  assertEquals(partialRun.syncLogs[0].entries_processed, 2);
  assertEquals(partialRun.syncLogs[0].entries_added, 2);
  assertEquals(
    partialRun.syncLogs[0].error,
    "all rows stored, but the delta state was not saved: the next runs send the whole feed",
  );

  // Case 2: delta state saves -> success sync_log row with null error.
  const okRun = makeHarness(true);
  await runPhishingLinksImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: okRun.fakeFetch,
    leases: okRun.leases,
    deltaStore: okRun.deltaStore,
    now: () => Date.parse("2026-12-11T01:30:00Z"),
  });

  assertEquals(okRun.getReleased(), 1);
  assertEquals(okRun.syncLogs.length, 1);
  assertEquals(okRun.syncLogs[0].status, "success");
  assertEquals(okRun.syncLogs[0].error, null);
});

Deno.test("runPhishingLinksImport writes a failed sync_log row on incomplete upload without throwing so downstream steps run", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  let savedCalled = false;
  let released = 0;

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === LINKS_MANIFEST_URL) {
      return new Response("phishing-links-ACTIVE1.txt\n", { status: 200 });
    }
    if (url === PART1_URL) {
      return new Response("https://a.example/1\nhttps://b.example/2\n", { status: 200 });
    }
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      return new Response("bad request", { status: 400 });
    }
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  await runPhishingLinksImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: fakeFetch,
    leases: {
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
    },
    deltaStore: {
      load: () => Promise.resolve(null),
      clear: () => Promise.resolve(true),
      save: () => {
        savedCalled = true;
        return Promise.resolve(true);
      },
    },
    sleep: () => Promise.resolve(),
  });

  assertEquals(savedCalled, false);
  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "phishing_database_links");
  assertEquals(syncLogs[0].status, "failed");
  assertEquals(syncLogs[0].entries_processed, 2);
  assertEquals(syncLogs[0].entries_added, 0);
  assertEquals(syncLogs[0].error, "Incomplete upload: 0/2");
});

Deno.test("runPhishingLinksImport writes a failed sync_log row, releases lease, and rethrows on lease.ensure error", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const upsertedChunks: unknown[][] = [];
  let released = 0;
  let clock = Date.parse("2026-12-11T01:30:00Z");

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === LINKS_MANIFEST_URL) {
      return new Response("phishing-links-ACTIVE1.txt\n", { status: 200 });
    }
    if (url === PART1_URL) {
      return new Response("https://one.example/a\nhttps://two.example/b\n", { status: 200 });
    }
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      const body = JSON.parse(String(init?.body)) as { p_entries: unknown[] };
      upsertedChunks.push(body.p_entries);
      clock += SCRIPT_LEASE_RENEW_EVERY_MS + 1000;
      return new Response("null", { status: 200 });
    }
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  let threw: Error | null = null;
  try {
    await runPhishingLinksImport({
      supabaseUrl: "https://db.example",
      supabaseKey: "test-key",
      chunkSize: 1,
      fetch: fakeFetch,
      leases: {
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
      },
      deltaStore: {
        load: () => Promise.resolve(null),
        clear: () => Promise.resolve(true),
        save: () => Promise.resolve(true),
      },
      now: () => clock,
      sleep: () => Promise.resolve(),
    });
  } catch (e) {
    threw = e as Error;
  }

  assert(threw !== null && threw.message.includes("lost"), `expected rethrow, got ${threw}`);
  assertEquals(upsertedChunks.length, 1);
  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "phishing_database_links");
  assertEquals(syncLogs[0].status, "failed");
  assertEquals(syncLogs[0].entries_processed, 2);
  assertEquals(syncLogs[0].entries_added, 1);
});

Deno.test("runPhishingLinksImport writes a failed sync_log row and rethrows on lease acquire error", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  let threw: Error | null = null;
  try {
    await runPhishingLinksImport({
      supabaseUrl: "https://db.example",
      supabaseKey: "test-key",
      fetch: fakeFetch,
      leases: { acquire: () => Promise.reject(new Error("feed lease for phishing_database_links: HTTP 503")) },
      deltaStore: { load: () => Promise.resolve(null), save: () => Promise.resolve(true), clear: () => Promise.resolve(true) },
    });
  } catch (e) {
    threw = e as Error;
  }

  assert(threw !== null && threw.message.includes("HTTP 503"), `expected rethrow, got ${threw}`);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "phishing_database_links");
  assertEquals(syncLogs[0].status, "failed");
  assert(String(syncLogs[0].error).includes("feed lease unavailable"), String(syncLogs[0].error));
});

Deno.test("runPhishingLinksImport writes a failed sync_log row on empty feed without throwing or saving delta state", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  let saved = false;
  let released = 0;

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === LINKS_MANIFEST_URL) return new Response("phishing-links-ACTIVE1.txt\n", { status: 200 });
    if (url === PART1_URL) return new Response("# empty feed\n", { status: 200 });
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  await runPhishingLinksImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: fakeFetch,
    leases: {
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
    },
    deltaStore: {
      load: () => Promise.resolve(null),
      clear: () => Promise.resolve(true),
      save: () => {
        saved = true;
        return Promise.resolve(true);
      },
    },
  });

  assertEquals(saved, false);
  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].status, "failed");
  assertEquals(syncLogs[0].error, "Empty feed: 0 entries parsed");
});

Deno.test("runPhishingLinksImport counts an HTTP 200 chunk without retrying when resp.body.cancel rejects", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  let upsertCalls = 0;

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === LINKS_MANIFEST_URL) return new Response("phishing-links-ACTIVE1.txt\n", { status: 200 });
    if (url === PART1_URL) return new Response("https://a.example/1\n", { status: 200 });
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      upsertCalls++;
      const erroredBody = new ReadableStream({
        start(controller) {
          controller.error(new Error("stream teardown failed"));
        },
      });
      return new Response(erroredBody, { status: 200 });
    }
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  await runPhishingLinksImport({
    supabaseUrl: "https://db.example",
    supabaseKey: "test-key",
    fetch: fakeFetch,
    leases: {
      acquire: () =>
        Promise.resolve({
          held: true,
          lease: { supported: true, renew: () => Promise.resolve("held"), release: () => Promise.resolve() },
        }),
    },
    deltaStore: { load: () => Promise.resolve(null), clear: () => Promise.resolve(true), save: () => Promise.resolve(true) },
    sleep: () => Promise.resolve(),
  });

  assertEquals(upsertCalls, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].status, "success");
  assertEquals(syncLogs[0].entries_added, 1);
});

Deno.test("runPhishingLinksImport writes a failed sync_log row and rethrows when a manifest part fails", async () => {
  const syncLogs: Record<string, unknown>[] = [];
  const upserted: unknown[] = [];
  let released = 0;

  const fakeFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    if (url === LINKS_MANIFEST_URL) {
      return new Response("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n", { status: 200 });
    }
    if (url === PART1_URL) return new Response("https://a.example/1\n", { status: 200 });
    if (url === PART2_URL) return new Response("error", { status: 503 });
    if (url.endsWith("/rest/v1/rpc/bulk_upsert_threats")) {
      upserted.push(JSON.parse(String(init?.body)));
      return new Response("null", { status: 200 });
    }
    if (url.endsWith("/rest/v1/sync_log")) {
      syncLogs.push(JSON.parse(String(init?.body)));
      return new Response("", { status: 201 });
    }
    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;

  await assertRejects(
    () =>
      runPhishingLinksImport({
        supabaseUrl: "https://db.example",
        supabaseKey: "test-key",
        fetch: fakeFetch,
        leases: {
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
        },
        deltaStore: {
          load: () => Promise.resolve(null),
          clear: () => Promise.resolve(true),
          save: () => Promise.resolve(true),
        },
      }),
    "Part fetch failed (phishing-links-ACTIVE2.txt): 503",
  );

  assertEquals(upserted.length, 0);
  assertEquals(released, 1);
  assertEquals(syncLogs.length, 1);
  assertEquals(syncLogs[0].source, "phishing_database_links");
  assertEquals(syncLogs[0].status, "failed");
  assert(
    String(syncLogs[0].error).includes("Part fetch failed (phishing-links-ACTIVE2.txt): 503"),
    String(syncLogs[0].error),
  );
});
