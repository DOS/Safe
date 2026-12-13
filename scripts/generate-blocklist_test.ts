import { buildDomainEntries, buildPhoneEntries, type DomainRow, type PhoneRow } from './blocklist-entries.ts'
import {
  encodeTusMetadata,
  gzipCompress,
  publishBlocklistFiles,
  resolveTusUploadUrl,
  sha256hex,
  TUS_RESUMABLE_VERSION,
  uploadToStorage,
  uploadViaTus,
} from './generate-blocklist.ts'

function assertEquals(actual: unknown, expected: unknown): void {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`)
  }
}

function assert(condition: boolean, message: string): void {
  if (!condition) throw new Error(message)
}

async function assertRejects(fn: () => Promise<unknown>, includes: string): Promise<void> {
  try {
    await fn()
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    if (!msg.includes(includes)) {
      throw new Error(`Expected error including "${includes}", got "${msg}"`)
    }
    return
  }
  throw new Error(`Expected rejection including "${includes}"`)
}

function assertThrows(fn: () => unknown, includes: string): void {
  try {
    fn()
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e)
    if (!msg.includes(includes)) {
      throw new Error(`Expected error including "${includes}", got "${msg}"`)
    }
    return
  }
  throw new Error(`Expected throw including "${includes}"`)
}

async function gunzipWeb(gz: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const stream = new Blob([gz]).stream().pipeThrough(new DecompressionStream('gzip'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

async function gzipWebDefault(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const stream = new Blob([data]).stream().pipeThrough(new CompressionStream('gzip'))
  return new Uint8Array(await new Response(stream).arrayBuffer())
}

function decodeTusMetadata(header: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const part of header.split(',')) {
    const spaceIdx = part.indexOf(' ')
    if (spaceIdx === -1) {
      out[part] = ''
    } else {
      const key = part.slice(0, spaceIdx)
      const raw = atob(part.slice(spaceIdx + 1))
      const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0))
      out[key] = new TextDecoder().decode(bytes)
    }
  }
  return out
}

function makePatternBytes(size: number): Uint8Array<ArrayBuffer> {
  const buf = new Uint8Array(size)
  for (let i = 0; i < size; i++) buf[i] = (i * 31 + 17) & 0xff
  return buf
}

Deno.test('gzipCompress produces valid RFC 1952 gzip readable by DecompressionStream', async () => {
  const payload = {
    v: 2,
    generated: '2026-12-13T00:00:00.000Z',
    phones: { total: 2, entries: [{ p: '0901234567', n: 'Lừa đảo ngân hàng', c: 'scam', r: 95 }] },
    domains: { total: 2, entries: [{ d: 'bad-bank.example', c: 'phishing', s: 'hagezi_tif' }] },
  }
  const raw = new TextEncoder().encode(JSON.stringify(payload))
  const gz = gzipCompress(raw)

  assert(gz.length >= 18 && gz[0] === 0x1f && gz[1] === 0x8b, 'Missing RFC 1952 gzip magic bytes')
  const roundTripped = await gunzipWeb(gz)
  assertEquals(new TextDecoder().decode(roundTripped), JSON.stringify(payload))
})

Deno.test('sorted entries + level-9 gzip compresses significantly smaller than unsorted Web CompressionStream', async () => {
  const feeds: Array<{ category: string; source: string }> = [
    { category: 'phishing', source: 'hagezi_tif' },
    { category: 'phishing', source: 'metamask' },
    { category: 'phishing', source: 'scamsniffer' },
    { category: 'scam', source: 'scam_vn' },
    { category: 'malware', source: 'urlhaus' },
  ]
  const tlds = ['com', 'net', 'org', 'xyz', 'top', 'shop', 'info']

  // Deterministic pseudo-random interleaved order mimicking Postgres heap scan.
  let seed = 0x12345678
  const nextRand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
    return seed
  }
  const randomStem = () =>
    nextRand().toString(36).padStart(7, 'a') + '-' + nextRand().toString(36).padStart(7, 'b')
  // 250 distinct campaign stems tied to their source feed, interleaved in heap order so
  // unsorted same-stem domains fall outside gzip's 32 KiB LZ77 sliding window.
  const campaigns = Array.from({ length: 250 }, (_, idx) => ({
    stem: randomStem(),
    ...feeds[idx % feeds.length],
  }))

  const domainRows: DomainRow[] = []
  const phoneRows: PhoneRow[] = []

  for (let i = 0; i < 6000; i++) {
    const r = nextRand()
    const campaign = campaigns[r % campaigns.length]
    const tld = tlds[(r >>> 9) % tlds.length]
    domainRows.push({
      entity_value: `${campaign.stem}-${String(i).padStart(4, '0')}.${tld}`,
      category: campaign.category,
      source: campaign.source,
    })
  }
  for (let i = 0; i < 1000; i++) {
    const num = `09${String(nextRand() % 100_000_000).padStart(8, '0')}`
    phoneRows.push({
      entity_value: num,
      category: feeds[i % feeds.length].category,
      name: null,
      risk_score: 50 + (i % 50),
    })
  }

  // New pipeline: sorted entries + node:zlib level 9.
  const sortedPhones = buildPhoneEntries(phoneRows)
  const sortedDomains = buildDomainEntries(domainRows)

  // Baseline 1: unsorted heap-order entries compressed with Web CompressionStream('gzip').
  // Deduplicate identically via Maps in insertion order so both payloads carry the exact same entry set.
  const domainEntryByKey = new Map(sortedDomains.map((e) => [e.d, e]))
  const phoneEntryByKey = new Map(sortedPhones.map((e) => [e.p, e]))
  const seenDomains = new Set<string>()
  const unsortedDomains = domainRows
    .map((r) => r.entity_value!.toLowerCase())
    .filter((d) => {
      if (seenDomains.has(d) || !domainEntryByKey.has(d)) return false
      seenDomains.add(d)
      return true
    })
    .map((d) => domainEntryByKey.get(d)!)
  const seenPhones = new Set<string>()
  const unsortedPhones = phoneRows
    .map((r) => r.entity_value!)
    .filter((p) => {
      if (seenPhones.has(p) || !phoneEntryByKey.has(p)) return false
      seenPhones.add(p)
      return true
    })
    .map((p) => phoneEntryByKey.get(p)!)

  // Baseline 2: previous block-range generator ordering (sorted by value, then source) + Web CompressionStream.
  const prevOrderDomains = [...sortedDomains].sort((a, b) =>
    a.d !== b.d ? (a.d < b.d ? -1 : 1) : ((a.s ?? '') < (b.s ?? '') ? -1 : (a.s ?? '') > (b.s ?? '') ? 1 : 0)
  )
  const prevOrderPhones = [...sortedPhones]

  assertEquals(unsortedDomains.length, sortedDomains.length)
  assertEquals(unsortedPhones.length, sortedPhones.length)
  assertEquals(prevOrderDomains.length, sortedDomains.length)

  const baselineJson = new TextEncoder().encode(JSON.stringify({
    v: 2,
    generated: '2026-12-13T00:00:00.000Z',
    phones: { total: unsortedPhones.length, entries: unsortedPhones },
    domains: { total: unsortedDomains.length, entries: unsortedDomains },
  }))
  const baselineGz = await gzipWebDefault(baselineJson)

  const prevOrderJson = new TextEncoder().encode(JSON.stringify({
    v: 2,
    generated: '2026-12-13T00:00:00.000Z',
    phones: { total: prevOrderPhones.length, entries: prevOrderPhones },
    domains: { total: prevOrderDomains.length, entries: prevOrderDomains },
  }))
  const prevOrderGz = await gzipWebDefault(prevOrderJson)

  const sortedJson = new TextEncoder().encode(JSON.stringify({
    v: 2,
    generated: '2026-12-13T00:00:00.000Z',
    phones: { total: sortedPhones.length, entries: sortedPhones },
    domains: { total: sortedDomains.length, entries: sortedDomains },
  }))
  const sortedGz = gzipCompress(sortedJson)

  // Must achieve a meaningful compression reduction (>15% smaller than heap order, and strictly smaller than prev order).
  const ratioVsHeap = sortedGz.byteLength / baselineGz.byteLength
  assert(
    ratioVsHeap < 0.85,
    `Expected sorted level-9 gzip to be >15% smaller than unsorted Web gzip, got ${sortedGz.byteLength} vs ${baselineGz.byteLength} (ratio ${ratioVsHeap.toFixed(3)})`,
  )
  assert(
    sortedGz.byteLength < prevOrderGz.byteLength,
    `Expected sorted level-9 gzip to beat previous value-sorted Web gzip, got ${sortedGz.byteLength} vs ${prevOrderGz.byteLength}`,
  )

  // Verify Web DecompressionStream restores the exact sorted JSON.
  const decoded = JSON.parse(new TextDecoder().decode(await gunzipWeb(sortedGz)))
  assertEquals(decoded.domains.total, sortedDomains.length)
  assertEquals(decoded.phones.total, sortedPhones.length)
})

Deno.test('encodeTusMetadata base64-encodes UTF-8 values and rejects invalid keys', () => {
  const encoded = encodeTusMetadata({
    bucketName: 'blocklist',
    objectName: 'blocklist.json.gz',
    contentType: 'application/gzip',
    cacheControl: '3600',
    note: 'Tiếng Việt',
    empty: '',
  })
  assertEquals(decodeTusMetadata(encoded), {
    bucketName: 'blocklist',
    objectName: 'blocklist.json.gz',
    contentType: 'application/gzip',
    cacheControl: '3600',
    note: 'Tiếng Việt',
    empty: '',
  })
  assertThrows(() => encodeTusMetadata({ 'bad key': 'x' }), 'Invalid TUS metadata key')
  assertThrows(() => encodeTusMetadata({ 'bad,key': 'x' }), 'Invalid TUS metadata key')
})

Deno.test('resolveTusUploadUrl accepts relative and same-origin absolute URLs and refuses cross-origin/downgrade/userinfo', () => {
  const endpoint = 'https://proj.supabase.co/storage/v1/upload/resumable'

  assertEquals(
    resolveTusUploadUrl(endpoint, '/storage/v1/upload/resumable/upload-123'),
    'https://proj.supabase.co/storage/v1/upload/resumable/upload-123',
  )
  assertEquals(
    resolveTusUploadUrl(endpoint, 'https://proj.supabase.co/storage/v1/upload/resumable/upload-456'),
    'https://proj.supabase.co/storage/v1/upload/resumable/upload-456',
  )

  assertThrows(() => resolveTusUploadUrl(endpoint, null), 'missing Location')
  assertThrows(() => resolveTusUploadUrl(endpoint, '   '), 'missing Location')
  assertThrows(
    () => resolveTusUploadUrl(endpoint, 'https://evil.example/storage/v1/upload/resumable/1'),
    'cross-origin',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, '//evil.example/storage/v1/upload/resumable/1'),
    'cross-origin',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, 'http://proj.supabase.co/storage/v1/upload/resumable/1'),
    'cross-origin',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, 'https://proj.supabase.co:8443/storage/v1/upload/resumable/1'),
    'cross-origin',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, 'https://user:pass@proj.supabase.co/storage/v1/upload/resumable/1'),
    'embedded credentials',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, '/rest/v1/rpc/evil'),
    'outside endpoint path',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, '/functions/v1/admin-fn'),
    'outside endpoint path',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, '/storage/v1/upload/resumable/../../../rest/v1/rpc/foo'),
    'outside endpoint path',
  )
  assertThrows(
    () => resolveTusUploadUrl(endpoint, '/storage/v1/upload/resumable/'),
    'outside endpoint path',
  )
})

Deno.test('uploadToStorage uses standard PUT/POST below threshold and TUS at or above threshold', async () => {
  const requests: Array<{ method: string; url: string }> = []
  const mockFetch: typeof fetch = (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    const method = init?.method ?? 'GET'
    requests.push({ method, url })

    if (method === 'PUT') {
      // Simulate object not yet created -> triggers POST fallback
      return Promise.resolve(new Response('not found', { status: 404 }))
    }
    if (method === 'POST' && url.includes('/storage/v1/object/')) {
      return Promise.resolve(new Response('{}', { status: 200 }))
    }
    if (method === 'POST' && url.endsWith('/storage/v1/upload/resumable')) {
      return Promise.resolve(
        new Response(null, {
          status: 201,
          headers: { Location: '/storage/v1/upload/resumable/session-1' },
        }),
      )
    }
    if (method === 'PATCH') {
      const bodyLen = (init?.body as Uint8Array).byteLength
      const offset = Number((init?.headers as Record<string, string>)['Upload-Offset'])
      return Promise.resolve(
        new Response(null, {
          status: 204,
          headers: { 'Upload-Offset': String(offset + bodyLen) },
        }),
      )
    }
    throw new Error(`Unexpected request: ${method} ${url}`)
  }

  const opts = {
    supabaseUrl: 'https://proj.supabase.co',
    supabaseKey: 'test-service-key',
    tusThresholdBytes: 100,
    tusChunkSizeBytes: 64,
    fetch: mockFetch,
    sleep: () => Promise.resolve(),
  }

  // Below threshold (99 bytes) -> standard PUT then POST fallback
  await uploadToStorage('blocklist', 'small.json.gz', makePatternBytes(99), opts)
  assertEquals(requests, [
    { method: 'PUT', url: 'https://proj.supabase.co/storage/v1/object/blocklist/small.json.gz' },
    { method: 'POST', url: 'https://proj.supabase.co/storage/v1/object/blocklist/small.json.gz' },
  ])

  requests.length = 0
  // At threshold (100 bytes) -> TUS create + 2 PATCH chunks (64 + 36)
  await uploadToStorage('blocklist', 'large.json.gz', makePatternBytes(100), opts)
  assertEquals(requests, [
    { method: 'POST', url: 'https://proj.supabase.co/storage/v1/upload/resumable' },
    { method: 'PATCH', url: 'https://proj.supabase.co/storage/v1/upload/resumable/session-1' },
    { method: 'PATCH', url: 'https://proj.supabase.co/storage/v1/upload/resumable/session-1' },
  ])
})

Deno.test('uploadViaTus handles multi-chunk handshake, headers, relative/absolute Location, and partial offset ack', async () => {
  for (const locationStyle of ['relative', 'absolute'] as const) {
    const payload = makePatternBytes(250)
    const received = new Uint8Array(payload.byteLength)
    let serverOffset = 0
    let postHeaders: Record<string, string> = {}
    const patchOffsets: number[] = []
    let firstPatch = true

    const mockFetch: typeof fetch = (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = init?.method ?? 'GET'
      const headers = (init?.headers ?? {}) as Record<string, string>
      assertEquals(init?.redirect, 'manual')

      if (method === 'POST') {
        assertEquals(url, 'https://proj.supabase.co/storage/v1/upload/resumable')
        postHeaders = headers
        const location = locationStyle === 'relative'
          ? '/storage/v1/upload/resumable/tok-1'
          : 'https://proj.supabase.co/storage/v1/upload/resumable/tok-1'
        return Promise.resolve(new Response(null, { status: 201, headers: { Location: location } }))
      }

      if (method === 'PATCH') {
        assertEquals(url, 'https://proj.supabase.co/storage/v1/upload/resumable/tok-1')
        assertEquals(headers['Tus-Resumable'], TUS_RESUMABLE_VERSION)
        assertEquals(headers['Content-Type'], 'application/offset+octet-stream')
        assertEquals(headers['apikey'], 'secret-key')
        assertEquals(headers['Authorization'], 'Bearer secret-key')
        const clientOffset = Number(headers['Upload-Offset'])
        assertEquals(clientOffset, serverOffset)
        patchOffsets.push(clientOffset)

        const chunk = init?.body as Uint8Array
        // Simulate partial acceptance on first PATCH (accept only 50 of 100 bytes) to prove offset tracking
        const acceptLen = firstPatch ? 50 : chunk.byteLength
        firstPatch = false
        received.set(chunk.subarray(0, acceptLen), serverOffset)
        serverOffset += acceptLen

        return Promise.resolve(
          new Response(null, {
            status: 204,
            headers: { 'Upload-Offset': String(serverOffset) },
          }),
        )
      }

      throw new Error(`Unexpected ${method} ${url}`)
    }

    await uploadViaTus('blocklist', 'blocklist.json.gz', payload, {
      supabaseUrl: 'https://proj.supabase.co/',
      supabaseKey: 'secret-key',
      tusChunkSizeBytes: 100,
      fetch: mockFetch,
      sleep: () => Promise.resolve(),
    })

    assertEquals(postHeaders['Tus-Resumable'], TUS_RESUMABLE_VERSION)
    assertEquals(postHeaders['x-upsert'], 'true')
    assertEquals(postHeaders['Upload-Length'], '250')
    assertEquals(postHeaders['apikey'], 'secret-key')
    assertEquals(postHeaders['Authorization'], 'Bearer secret-key')
    assertEquals(decodeTusMetadata(postHeaders['Upload-Metadata']), {
      bucketName: 'blocklist',
      objectName: 'blocklist.json.gz',
      contentType: 'application/gzip',
      cacheControl: '3600',
    })
    assertEquals(patchOffsets, [0, 50, 150])
    assertEquals(serverOffset, 250)
    assertEquals(Array.from(received), Array.from(payload))
  }
})

Deno.test('uploadViaTus refuses cross-origin Location without sending PATCH or credentials', async () => {
  const calledUrls: string[] = []
  const mockFetch: typeof fetch = (input) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    calledUrls.push(url)
    return Promise.resolve(
      new Response(null, {
        status: 201,
        headers: { Location: 'https://attacker.example/steal-token' },
      }),
    )
  }

  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(128), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'super-secret-key',
        tusChunkSizeBytes: 64,
        fetch: mockFetch,
        sleep: () => Promise.resolve(),
      }),
    'cross-origin',
  )
  assertEquals(calledUrls, ['https://proj.supabase.co/storage/v1/upload/resumable'])
})

Deno.test('uploadViaTus retries transient 5xx/429 and reconciles 409 via HEAD', async () => {
  const payload = makePatternBytes(120)
  const received = new Uint8Array(payload.byteLength)
  let serverOffset = 0
  let postAttempts = 0
  let patchStep = 0
  const sleepDelays: number[] = []

  const mockFetch: typeof fetch = (input, init) => {
    const method = init?.method ?? 'GET'
    const headers = (init?.headers ?? {}) as Record<string, string>

    if (method === 'POST') {
      postAttempts++
      if (postAttempts === 1) {
        return Promise.resolve(new Response('overloaded', { status: 503 }))
      }
      return Promise.resolve(
        new Response(null, {
          status: 201,
          headers: { Location: '/storage/v1/upload/resumable/retry-1' },
        }),
      )
    }

    if (method === 'HEAD') {
      return Promise.resolve(
        new Response(null, {
          status: 200,
          headers: { 'Upload-Offset': String(serverOffset) },
        }),
      )
    }

    if (method === 'PATCH') {
      patchStep++
      const chunk = init?.body as Uint8Array
      const clientOffset = Number(headers['Upload-Offset'])

      // Step 1: 429 rate-limited with Retry-After: 2
      if (patchStep === 1) {
        return Promise.resolve(new Response('slow down', { status: 429, headers: { 'Retry-After': '2' } }))
      }
      // Step 2: chunk actually lands on server, but gateway returns 502!
      if (patchStep === 2) {
        received.set(chunk, serverOffset)
        serverOffset += chunk.byteLength
        return Promise.resolve(new Response('bad gateway', { status: 502 }))
      }
      // Step 3: client retries at old offset 0 -> server responds 409 Conflict!
      if (patchStep === 3) {
        assertEquals(clientOffset, 0)
        return Promise.resolve(new Response('offset mismatch', { status: 409 }))
      }
      // Step 4: after HEAD reconciliation, client sends second chunk at offset 60
      assertEquals(clientOffset, serverOffset)
      received.set(chunk, serverOffset)
      serverOffset += chunk.byteLength
      return Promise.resolve(
        new Response(null, {
          status: 204,
          headers: { 'Upload-Offset': String(serverOffset) },
        }),
      )
    }

    throw new Error(`Unexpected ${method} ${input}`)
  }

  await uploadViaTus('blocklist', 'blocklist.json.gz', payload, {
    supabaseUrl: 'https://proj.supabase.co',
    supabaseKey: 'key',
    tusChunkSizeBytes: 60,
    maxRetries: 3,
    retryBaseDelayMs: 100,
    fetch: mockFetch,
    sleep: (ms) => {
      sleepDelays.push(ms)
      return Promise.resolve()
    },
  })

  assertEquals(postAttempts, 2)
  assertEquals(patchStep, 4)
  assertEquals(serverOffset, 120)
  assertEquals(Array.from(received), Array.from(payload))
  // First sleep: POST 503 backoff (100ms); second sleep: PATCH 429 Retry-After 2s (2000ms); third: PATCH 502 backoff (200ms)
  assertEquals(sleepDelays, [100, 2000, 200])
})

Deno.test('uploadViaTus fails fast on non-retryable 4xx and fails after exhausting retries or invalid offset', async () => {
  let calls = 0
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        maxRetries: 3,
        fetch: () => {
          calls++
          return Promise.resolve(new Response('entity too large', { status: 413 }))
        },
        sleep: () => Promise.resolve(),
      }),
    '413',
  )
  assertEquals(calls, 1)

  // Exhausted 503 retries on PATCH
  let patchCalls = 0
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        maxRetries: 2,
        fetch: (_input, init) => {
          if (init?.method === 'POST') {
            return Promise.resolve(
              new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/x' } }),
            )
          }
          patchCalls++
          return Promise.resolve(new Response('down', { status: 503 }))
        },
        sleep: () => Promise.resolve(),
      }),
    '503',
  )
  assertEquals(patchCalls, 3) // 1 initial + 2 retries

  // Non-advancing Upload-Offset rejected
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        fetch: (_input, init) => {
          if (init?.method === 'POST') {
            return Promise.resolve(
              new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/x' } }),
            )
          }
          return Promise.resolve(new Response(null, { status: 204, headers: { 'Upload-Offset': '0' } }))
        },
        sleep: () => Promise.resolve(),
      }),
    'invalid Upload-Offset',
  )

  // Unexpected 3xx redirect refused
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        fetch: () =>
          Promise.resolve(new Response(null, { status: 302, headers: { Location: 'https://evil.example/' } })),
        sleep: () => Promise.resolve(),
      }),
    'unexpected redirect',
  )

  // 409 -> HEAD returning serverOffset > end MUST fail (never silently skip unuploaded bytes)
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(200), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        tusChunkSizeBytes: 64,
        maxRetries: 2,
        fetch: (_input, init) => {
          if (init?.method === 'POST') {
            return Promise.resolve(
              new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/x' } }),
            )
          }
          if (init?.method === 'HEAD') {
            return Promise.resolve(new Response(null, { status: 200, headers: { 'Upload-Offset': '128' } }))
          }
          return Promise.resolve(new Response('conflict', { status: 409 }))
        },
        sleep: () => Promise.resolve(),
      }),
    'unexpected Upload-Offset 128',
  )

  // Final retry 409 -> HEAD network error surfaces HEAD error immediately without re-sending stale PATCH
  let headErrPatches = 0
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        maxRetries: 0,
        fetch: (_input, init) => {
          if (init?.method === 'POST') {
            return Promise.resolve(
              new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/x' } }),
            )
          }
          if (init?.method === 'HEAD') {
            return Promise.reject(new TypeError('head socket reset'))
          }
          headErrPatches++
          return Promise.resolve(new Response('conflict', { status: 409 }))
        },
        sleep: () => Promise.resolve(),
      }),
    'head socket reset',
  )
  assertEquals(headErrPatches, 1)

  // Final permitted PATCH gets 409 when previous 502 actually committed the chunk:
  // HEAD reconciles completion even though write retry budget is exhausted.
  let finalConflictPatches = 0
  let finalConflictHeads = 0
  await uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
    supabaseUrl: 'https://proj.supabase.co',
    supabaseKey: 'key',
    tusChunkSizeBytes: 64,
    maxRetries: 1,
    fetch: (_input, init) => {
      if (init?.method === 'POST') {
        return Promise.resolve(
          new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/last-409' } }),
        )
      }
      if (init?.method === 'PATCH') {
        finalConflictPatches++
        // First PATCH stores chunk on server then proxy returns 502 (spends only retry);
        // second (final) PATCH gets 409.
        return Promise.resolve(new Response('err', { status: finalConflictPatches === 1 ? 502 : 409 }))
      }
      if (init?.method === 'HEAD') {
        finalConflictHeads++
        return Promise.resolve(new Response(null, { status: 200, headers: { 'Upload-Offset': '64' } }))
      }
      throw new Error(`Unexpected ${init?.method}`)
    },
    sleep: () => Promise.resolve(),
  })
  assertEquals(finalConflictPatches, 2)
  assertEquals(finalConflictHeads, 1)

  // When retry budget is exhausted and HEAD confirms no progress (offset unchanged), fail without another PATCH.
  let noProgressPatches = 0
  let noProgressHeads = 0
  await assertRejects(
    () =>
      uploadViaTus('blocklist', 'blocklist.json.gz', makePatternBytes(64), {
        supabaseUrl: 'https://proj.supabase.co',
        supabaseKey: 'key',
        tusChunkSizeBytes: 64,
        maxRetries: 0,
        fetch: (_input, init) => {
          if (init?.method === 'POST') {
            return Promise.resolve(
              new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/no-prog' } }),
            )
          }
          if (init?.method === 'PATCH') {
            noProgressPatches++
            return Promise.resolve(new Response('conflict', { status: 409 }))
          }
          if (init?.method === 'HEAD') {
            noProgressHeads++
            return Promise.resolve(new Response(null, { status: 200, headers: { 'Upload-Offset': '0' } }))
          }
          throw new Error(`Unexpected ${init?.method}`)
        },
        sleep: () => Promise.resolve(),
      }),
    '409',
  )
  assertEquals(noProgressPatches, 1)
  assertEquals(noProgressHeads, 1)
})

Deno.test('uploadViaTus retries 423 Locked and recovers from stalled request timeouts', async () => {
  const payload = makePatternBytes(64)
  let patchAttempt = 0
  const mockFetch: typeof fetch = (_input, init) => {
    if (init?.method === 'POST') {
      return Promise.resolve(
        new Response(null, { status: 201, headers: { Location: '/storage/v1/upload/resumable/lock-1' } }),
      )
    }
    if (init?.method === 'PATCH') {
      patchAttempt++
      if (patchAttempt === 1) {
        return Promise.resolve(new Response('locked', { status: 423 }))
      }
      if (patchAttempt === 2) {
        // Simulate a hung socket that only resolves when aborted by requestTimeoutMs
        return new Promise<Response>((_resolve, reject) => {
          const signal = init.signal
          if (signal?.aborted) {
            reject(signal.reason)
            return
          }
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true })
        })
      }
      return Promise.resolve(
        new Response(null, { status: 204, headers: { 'Upload-Offset': '64' } }),
      )
    }
    throw new Error(`Unexpected method ${init?.method}`)
  }

  await uploadViaTus('blocklist', 'blocklist.json.gz', payload, {
    supabaseUrl: 'https://proj.supabase.co',
    supabaseKey: 'key',
    tusChunkSizeBytes: 64,
    maxRetries: 3,
    retryBaseDelayMs: 0,
    requestTimeoutMs: 20,
    fetch: mockFetch,
    sleep: () => Promise.resolve(),
  })
  assertEquals(patchAttempt, 3)
})

Deno.test('publishBlocklistFiles uploads meta.json last and never uploads meta.json if any data file fails', async () => {
  const combinedGz = makePatternBytes(150)
  const phonesGz = makePatternBytes(40)
  const domainsGz = makePatternBytes(120)
  const checksum = await sha256hex(combinedGz)
  const meta = {
    version: checksum.slice(0, 12),
    generated: '2026-12-13T00:00:00.000Z',
    phones: 10,
    domains: 20,
    total: 30,
    sizeBytes: combinedGz.byteLength,
    checksum,
  }

  // Case 1: domains.json.gz fails during TUS -> meta.json MUST NOT be uploaded.
  const failedRunUrls: string[] = []
  await assertRejects(
    () =>
      publishBlocklistFiles(
        'blocklist',
        { combinedGz, phonesGz, domainsGz, meta },
        {
          supabaseUrl: 'https://proj.supabase.co',
          supabaseKey: 'key',
          tusThresholdBytes: 100,
          tusChunkSizeBytes: 64,
          maxRetries: 0,
          sleep: () => Promise.resolve(),
          fetch: (input, init) => {
            const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
            const method = init?.method ?? 'GET'
            const headers = (init?.headers ?? {}) as Record<string, string>
            failedRunUrls.push(`${method} ${url}`)

            if (url.endsWith('/storage/v1/upload/resumable') && method === 'POST') {
              const md = decodeTusMetadata(headers['Upload-Metadata'])
              if (md.objectName === 'domains.json.gz') {
                return Promise.resolve(new Response('boom', { status: 500 }))
              }
              return Promise.resolve(
                new Response(null, {
                  status: 201,
                  headers: { Location: `/storage/v1/upload/resumable/${md.objectName}` },
                }),
              )
            }
            if (method === 'PATCH') {
              const offset = Number(headers['Upload-Offset'])
              const len = (init?.body as Uint8Array).byteLength
              return Promise.resolve(
                new Response(null, { status: 204, headers: { 'Upload-Offset': String(offset + len) } }),
              )
            }
            return Promise.resolve(new Response('{}', { status: 200 }))
          },
        },
      ),
    'meta.json not updated',
  )
  assert(
    !failedRunUrls.some((entry) => entry.includes('meta.json')),
    `meta.json must not be uploaded when any data upload fails; saw ${JSON.stringify(failedRunUrls)}`,
  )

  // Case 2: all 3 data files succeed -> meta.json is uploaded LAST via standard PUT with Cache-Control.
  const successEvents: string[] = []
  let metaCacheControl = ''
  await publishBlocklistFiles(
    'blocklist',
    { combinedGz, phonesGz, domainsGz, meta },
    {
      supabaseUrl: 'https://proj.supabase.co',
      supabaseKey: 'key',
      tusThresholdBytes: 100,
      tusChunkSizeBytes: 80,
      sleep: () => Promise.resolve(),
      fetch: (input, init) => {
        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
        const method = init?.method ?? 'GET'
        const headers = (init?.headers ?? {}) as Record<string, string>
        successEvents.push(`${method} ${url}`)

        if (url.endsWith('/storage/v1/upload/resumable') && method === 'POST') {
          const md = decodeTusMetadata(headers['Upload-Metadata'])
          return Promise.resolve(
            new Response(null, {
              status: 201,
              headers: { Location: `/storage/v1/upload/resumable/${md.objectName}` },
            }),
          )
        }
        if (method === 'PATCH') {
          const offset = Number(headers['Upload-Offset'])
          const len = (init?.body as Uint8Array).byteLength
          return Promise.resolve(
            new Response(null, { status: 204, headers: { 'Upload-Offset': String(offset + len) } }),
          )
        }
        if (url.endsWith('/meta.json')) {
          metaCacheControl = headers['Cache-Control'] ?? ''
        }
        return Promise.resolve(new Response('{}', { status: 200 }))
      },
    },
  )

  assertEquals(
    successEvents[successEvents.length - 1],
    'PUT https://proj.supabase.co/storage/v1/object/blocklist/meta.json',
  )
  assertEquals(metaCacheControl, 'public, max-age=0, must-revalidate')
})
