/**
 * Generates compressed blocklist files for mobile download.
 *
 * Output: uploads to Supabase Storage `blocklist` bucket:
 *   - blocklist.json.gz — combined phones + domains
 *   - phones.json.gz — phone numbers only (legacy)
 *   - domains.json.gz — domains only
 *   - meta.json — manifest uploaded last, only if all data uploads succeed
 *
 * Only blocking threats are written: see scripts/blocklist-entries.ts
 * (DOS/DOS.AI#7444). The rows are read in one pass over the table: see
 * scripts/blocklist-fetch.ts (DOS/DOS.AI#7620). Payloads at or above
 * TUS_THRESHOLD_BYTES use Supabase TUS resumable uploads (DOS/DOS.AI#10295).
 *
 * Usage: deno run --allow-net --allow-env scripts/generate-blocklist.ts
 *
 * Requires: SUPABASE_SERVICE_ROLE_KEY env var.
 * Note: service_role has 120s statement_timeout (vs 8s for anon/authenticated).
 */

import { gzipSync } from 'node:zlib'
import { buildDomainEntries, buildPhoneEntries } from './blocklist-entries.ts'
import { fetchBlocklistRows, type Rpc } from './blocklist-fetch.ts'

export const TUS_THRESHOLD_BYTES = 45 * 1024 * 1024 // 45 MiB
export const TUS_CHUNK_SIZE_BYTES = 6 * 1024 * 1024 // 6 MiB
export const TUS_RESUMABLE_VERSION = '1.0.0'
const DEFAULT_TUS_MAX_RETRIES = 3
const DEFAULT_TUS_RETRY_BASE_MS = 1000
const MAX_TUS_RETRY_DELAY_MS = 30_000
const DEFAULT_TUS_CACHE_CONTROL = '3600'
const DEFAULT_REQUEST_TIMEOUT_MS = 120_000

export interface StorageUploadOptions {
  supabaseUrl: string
  supabaseKey: string
  contentType?: string
  cacheControl?: string
  tusThresholdBytes?: number
  tusChunkSizeBytes?: number
  maxRetries?: number
  retryBaseDelayMs?: number
  requestTimeoutMs?: number
  fetch?: typeof fetch
  sleep?: (ms: number) => Promise<void>
  log?: (line: string) => void
}

export interface BlocklistMeta {
  version: string
  generated: string
  phones: number
  domains: number
  total: number
  sizeBytes: number
  checksum: string
}

export interface BlocklistBundle {
  combinedGz: Uint8Array<ArrayBuffer>
  phonesGz: Uint8Array<ArrayBuffer>
  domainsGz: Uint8Array<ArrayBuffer>
  meta: BlocklistMeta
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function createRpc(supabaseUrl: string, supabaseKey: string): Rpc {
  const baseUrl = supabaseUrl.replace(/\/+$/, '')
  /** One database call. Null when the function does not exist (PostgREST 404 PGRST202), so the caller can fall back. */
  return async (fnName, body) => {
    const res = await fetch(`${baseUrl}/rest/v1/rpc/${fnName}`, {
      method: 'POST',
      headers: {
        'apikey': supabaseKey,
        'Authorization': `Bearer ${supabaseKey}`,
        'Content-Type': 'application/json',
        'Content-Profile': 'dosafe',
      },
      body: JSON.stringify(body),
    })
    if (res.status === 404) {
      const text = await res.text()
      if (text.includes('PGRST202')) return null
      throw new Error(`RPC ${fnName} error: 404 ${text}`)
    }
    // Throw rather than return []: an empty page ends pagination, so a failed
    // call would publish a truncated or empty blocklist.
    if (!res.ok) {
      throw new Error(`RPC ${fnName} error: ${res.status} ${await res.text()}`)
    }
    return await res.json()
  }
}

/** Compress bytes to RFC 1952 gzip at level 9 for minimum mobile download size. */
export function gzipCompress(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const compressed = gzipSync(data, { level: 9 })
  if (compressed.buffer instanceof ArrayBuffer) {
    return new Uint8Array(compressed.buffer, compressed.byteOffset, compressed.byteLength)
  }
  return new Uint8Array(compressed)
}

function toBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value)
  const parts: string[] = []
  const chunk = 8192
  for (let i = 0; i < bytes.length; i += chunk) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + chunk)))
  }
  return btoa(parts.join(''))
}

/** Encodes TUS Upload-Metadata header (`key base64(utf8(value))`, comma-separated). */
export function encodeTusMetadata(metadata: Record<string, string>): string {
  return Object.entries(metadata).map(([key, value]) => {
    if (!key || /[\s,]/.test(key)) {
      throw new Error(`Invalid TUS metadata key: ${JSON.stringify(key)}`)
    }
    return value.length === 0 ? key : `${key} ${toBase64Utf8(value)}`
  }).join(',')
}

/**
 * Resolves a TUS `Location` header against the creation endpoint and enforces a
 * strict same-origin check so credentials (`apikey` / `Authorization`) are never
 * sent to a different host, port, or downgraded scheme.
 */
export function resolveTusUploadUrl(endpointUrl: string | URL, locationHeader: string | null): string {
  const raw = locationHeader?.trim()
  if (!raw) {
    throw new Error('TUS create response missing Location header')
  }
  const base = endpointUrl instanceof URL ? endpointUrl : new URL(endpointUrl)
  if ((base.protocol !== 'https:' && base.protocol !== 'http:') || base.origin === 'null') {
    throw new Error(`Invalid TUS endpoint URL: ${base.href}`)
  }
  let resolved: URL
  try {
    resolved = new URL(raw, base)
  } catch {
    throw new Error(`Invalid TUS Location header: ${JSON.stringify(raw)}`)
  }
  if (resolved.origin !== base.origin) {
    throw new Error(
      `Refusing cross-origin TUS Location (${resolved.origin} !== ${base.origin})`,
    )
  }
  if (resolved.username !== '' || resolved.password !== '') {
    throw new Error('Refusing TUS Location with embedded credentials')
  }
  const expectedPrefix = `${base.pathname.replace(/\/+$/, '')}/`
  if (!resolved.pathname.startsWith(expectedPrefix) || resolved.pathname.length === expectedPrefix.length) {
    throw new Error(`Refusing TUS Location outside endpoint path (${resolved.pathname})`)
  }
  return resolved.href
}

/** Parses a strict non-negative integer `Upload-Offset` header. */
export function parseUploadOffset(headerValue: string | null): number {
  const raw = headerValue?.trim()
  if (!raw || !/^\d+$/.test(raw)) {
    throw new Error(`Invalid TUS Upload-Offset header: ${JSON.stringify(headerValue)}`)
  }
  const parsed = Number(raw)
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`Out-of-range TUS Upload-Offset header: ${JSON.stringify(headerValue)}`)
  }
  return parsed
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 423 || status === 429 || (status >= 500 && status <= 599)
}

async function withRequestTimeout<T>(
  timeoutMs: number,
  fn: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const controller = new AbortController()
  const timer = setTimeout(() => {
    controller.abort(new Error(`Request timed out after ${timeoutMs}ms`))
  }, timeoutMs)
  try {
    return await fn(controller.signal)
  } finally {
    clearTimeout(timer)
  }
}

function resolveRequestTimeoutMs(timeoutMs?: number): number {
  const value = timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`requestTimeoutMs must be a positive finite number, got ${value}`)
  }
  return value
}

function computeRetryDelayMs(
  attempt: number,
  retryAfterHeader: string | null,
  baseDelayMs: number,
): number {
  const backoff = Math.min(baseDelayMs * (2 ** attempt), MAX_TUS_RETRY_DELAY_MS)
  if (!retryAfterHeader) return backoff
  const trimmed = retryAfterHeader.trim()
  if (/^\d+$/.test(trimmed)) {
    const retryAfterMs = Math.min(Number(trimmed) * 1000, MAX_TUS_RETRY_DELAY_MS)
    return Math.max(backoff, retryAfterMs)
  }
  const parsedDate = Date.parse(trimmed)
  if (Number.isFinite(parsedDate)) {
    const retryAfterMs = Math.min(Math.max(0, parsedDate - Date.now()), MAX_TUS_RETRY_DELAY_MS)
    return Math.max(backoff, retryAfterMs)
  }
  return backoff
}

async function drainBody(res: Response): Promise<void> {
  await res.body?.cancel().catch(() => undefined)
}

/**
 * Uploads an object using Supabase Storage's TUS 1.0.0 resumable upload protocol.
 *
 * Uses 6 MiB chunks by default, sends `x-upsert: true`, validates the returned
 * `Location` against the creation origin, and applies bounded retries on 429/5xx
 * or transient network failures (reconciling offset via HEAD on 409 Conflict).
 */
export async function uploadViaTus(
  bucket: string,
  path: string,
  data: Uint8Array<ArrayBuffer>,
  opts: StorageUploadOptions,
): Promise<void> {
  const chunkSize = opts.tusChunkSizeBytes ?? TUS_CHUNK_SIZE_BYTES
  if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0) {
    throw new Error(`tusChunkSizeBytes must be a positive integer, got ${chunkSize}`)
  }
  const maxRetries = opts.maxRetries ?? DEFAULT_TUS_MAX_RETRIES
  if (!Number.isSafeInteger(maxRetries) || maxRetries < 0) {
    throw new Error(`maxRetries must be a non-negative integer, got ${maxRetries}`)
  }
  const retryBaseDelayMs = opts.retryBaseDelayMs ?? DEFAULT_TUS_RETRY_BASE_MS
  const requestTimeoutMs = resolveRequestTimeoutMs(opts.requestTimeoutMs)
  const doFetch = opts.fetch ?? fetch
  const sleep = opts.sleep ?? defaultSleep

  const baseUrl = opts.supabaseUrl.replace(/\/+$/, '')
  const endpointUrl = new URL(`${baseUrl}/storage/v1/upload/resumable`)
  const baseHeaders: Record<string, string> = {
    'apikey': opts.supabaseKey,
    'Authorization': `Bearer ${opts.supabaseKey}`,
    'Tus-Resumable': TUS_RESUMABLE_VERSION,
    'x-upsert': 'true',
  }
  const uploadMetadata = encodeTusMetadata({
    bucketName: bucket,
    objectName: path,
    contentType: opts.contentType ?? 'application/gzip',
    cacheControl: opts.cacheControl ?? DEFAULT_TUS_CACHE_CONTROL,
  })

  // 1. Create the TUS upload session.
  let uploadUrl = ''
  for (let attempt = 0; ; attempt++) {
    let outcome:
      | { kind: 'ok'; location: string | null }
      | { kind: 'retry'; status: number; body: string; retryAfter: string | null }
      | { kind: 'redirect'; status: number }
      | { kind: 'error'; status: number; body: string }
    try {
      outcome = await withRequestTimeout(requestTimeoutMs, async (signal) => {
        const res = await doFetch(endpointUrl.href, {
          method: 'POST',
          headers: {
            ...baseHeaders,
            'Upload-Length': String(data.byteLength),
            'Upload-Metadata': uploadMetadata,
          },
          redirect: 'manual',
          signal,
        })
        if (isRetryableStatus(res.status)) {
          return {
            kind: 'retry',
            status: res.status,
            body: await res.text().catch(() => ''),
            retryAfter: res.headers.get('Retry-After'),
          }
        }
        if (res.status >= 300 && res.status < 400) {
          await drainBody(res)
          return { kind: 'redirect', status: res.status }
        }
        if (!res.ok) {
          return { kind: 'error', status: res.status, body: await res.text().catch(() => '') }
        }
        const location = res.headers.get('Location')
        await drainBody(res)
        return { kind: 'ok', location }
      })
    } catch (err) {
      if (attempt < maxRetries) {
        await sleep(computeRetryDelayMs(attempt, null, retryBaseDelayMs))
        continue
      }
      throw new Error(
        `TUS create ${path} network error: ${err instanceof Error ? err.message : String(err)}`,
      )
    }

    if (outcome.kind === 'retry') {
      if (attempt < maxRetries) {
        await sleep(computeRetryDelayMs(attempt, outcome.retryAfter, retryBaseDelayMs))
        continue
      }
      throw new Error(`TUS create ${path} failed: ${outcome.status} ${outcome.body}`)
    }
    if (outcome.kind === 'redirect') {
      throw new Error(`TUS create ${path} received unexpected redirect: ${outcome.status}`)
    }
    if (outcome.kind === 'error') {
      throw new Error(`TUS create ${path} failed: ${outcome.status} ${outcome.body}`)
    }

    uploadUrl = resolveTusUploadUrl(endpointUrl, outcome.location)
    break
  }

  // 2. Upload chunks sequentially via PATCH until all bytes are acknowledged.
  let offset = 0
  let attempt = 0
  while (offset < data.byteLength) {
    const end = Math.min(offset + chunkSize, data.byteLength)
    const chunk = data.subarray(offset, end)

    let patchOutcome:
      | { kind: 'ok'; rawOffset: string | null }
      | { kind: 'retry'; status: number; body: string; retryAfter: string | null }
      | { kind: 'conflict'; body: string }
      | { kind: 'redirect'; status: number }
      | { kind: 'error'; status: number; body: string }
    try {
      patchOutcome = await withRequestTimeout(requestTimeoutMs, async (signal) => {
        const res = await doFetch(uploadUrl, {
          method: 'PATCH',
          headers: {
            ...baseHeaders,
            'Upload-Offset': String(offset),
            'Content-Type': 'application/offset+octet-stream',
          },
          body: chunk,
          redirect: 'manual',
          signal,
        })
        if (isRetryableStatus(res.status)) {
          return {
            kind: 'retry',
            status: res.status,
            body: await res.text().catch(() => ''),
            retryAfter: res.headers.get('Retry-After'),
          }
        }
        if (res.status === 409) {
          return { kind: 'conflict', body: await res.text().catch(() => '') }
        }
        if (res.status >= 300 && res.status < 400) {
          await drainBody(res)
          return { kind: 'redirect', status: res.status }
        }
        if (!res.ok) {
          return { kind: 'error', status: res.status, body: await res.text().catch(() => '') }
        }
        const rawOffset = res.headers.get('Upload-Offset')
        await drainBody(res)
        return { kind: 'ok', rawOffset }
      })
    } catch (err) {
      if (attempt < maxRetries) {
        await sleep(computeRetryDelayMs(attempt, null, retryBaseDelayMs))
        attempt++
        continue
      }
      throw new Error(
        `TUS PATCH ${path} at offset ${offset} network error: ${err instanceof Error ? err.message : String(err)}`,
      )
    }

    if (patchOutcome.kind === 'retry') {
      if (attempt < maxRetries) {
        await sleep(computeRetryDelayMs(attempt, patchOutcome.retryAfter, retryBaseDelayMs))
        attempt++
        continue
      }
      throw new Error(`TUS PATCH ${path} at offset ${offset} failed: ${patchOutcome.status} ${patchOutcome.body}`)
    }

    if (patchOutcome.kind === 'conflict') {
      // Always reconcile via read-only HEAD before enforcing the write retry budget:
      // if the previous timed-out/502 PATCH actually committed bytes (or finished
      // the upload), HEAD confirms progress without issuing another write.
      let headOutcome:
        | { kind: 'ok'; rawOffset: string | null }
        | { kind: 'retry'; status: number; retryAfter: string | null }
        | { kind: 'redirect'; status: number }
        | { kind: 'error'; status: number }
      try {
        headOutcome = await withRequestTimeout(requestTimeoutMs, async (signal) => {
          const headRes = await doFetch(uploadUrl, {
            method: 'HEAD',
            headers: baseHeaders,
            redirect: 'manual',
            signal,
          })
          if (isRetryableStatus(headRes.status)) {
            const retryAfter = headRes.headers.get('Retry-After')
            await drainBody(headRes)
            return { kind: 'retry', status: headRes.status, retryAfter }
          }
          if (headRes.status >= 300 && headRes.status < 400) {
            await drainBody(headRes)
            return { kind: 'redirect', status: headRes.status }
          }
          if (!headRes.ok) {
            await drainBody(headRes)
            return { kind: 'error', status: headRes.status }
          }
          const rawOffset = headRes.headers.get('Upload-Offset')
          await drainBody(headRes)
          return { kind: 'ok', rawOffset }
        })
      } catch (err) {
        if (attempt < maxRetries) {
          attempt++
          await sleep(computeRetryDelayMs(attempt - 1, null, retryBaseDelayMs))
          continue
        }
        throw new Error(
          `TUS HEAD ${path} after 409 network error: ${err instanceof Error ? err.message : String(err)}`,
        )
      }

      if (headOutcome.kind === 'retry') {
        if (attempt < maxRetries) {
          attempt++
          await sleep(computeRetryDelayMs(attempt - 1, headOutcome.retryAfter, retryBaseDelayMs))
          continue
        }
        throw new Error(`TUS PATCH ${path} conflict (409) and HEAD failed: ${headOutcome.status}`)
      }
      if (headOutcome.kind === 'redirect') {
        throw new Error(`TUS HEAD ${path} received unexpected redirect: ${headOutcome.status}`)
      }
      if (headOutcome.kind === 'error') {
        throw new Error(`TUS PATCH ${path} conflict (409) and HEAD failed: ${headOutcome.status}`)
      }

      const serverOffset = parseUploadOffset(headOutcome.rawOffset)
      // This session never sent bytes beyond `end`; accepting `serverOffset > end` would
      // silently skip unuploaded bytes and publish a corrupted file.
      if (serverOffset > offset && serverOffset <= end) {
        offset = serverOffset
        attempt = 0
        continue
      }
      if (serverOffset === offset) {
        if (attempt < maxRetries) {
          attempt++
          await sleep(computeRetryDelayMs(attempt - 1, null, retryBaseDelayMs))
          continue
        }
        throw new Error(`TUS PATCH ${path} at offset ${offset} failed: 409 ${patchOutcome.body}`)
      }
      throw new Error(
        `TUS HEAD ${path} returned unexpected Upload-Offset ${serverOffset} (expected [${offset}, ${end}])`,
      )
    }

    if (patchOutcome.kind === 'redirect') {
      throw new Error(`TUS PATCH ${path} received unexpected redirect: ${patchOutcome.status}`)
    }
    if (patchOutcome.kind === 'error') {
      throw new Error(`TUS PATCH ${path} at offset ${offset} failed: ${patchOutcome.status} ${patchOutcome.body}`)
    }

    const nextOffset = parseUploadOffset(patchOutcome.rawOffset)
    if (nextOffset <= offset || nextOffset > end) {
      throw new Error(
        `TUS PATCH ${path} returned invalid Upload-Offset ${nextOffset} (expected (${offset}, ${end}])`,
      )
    }
    offset = nextOffset
    attempt = 0
  }
}

async function uploadStandardObject(
  url: string,
  path: string,
  data: Uint8Array<ArrayBuffer>,
  headers: Record<string, string>,
  opts: StorageUploadOptions,
): Promise<void> {
  const doFetch = opts.fetch ?? fetch
  const requestTimeoutMs = resolveRequestTimeoutMs(opts.requestTimeoutMs)

  const putOk = await withRequestTimeout(requestTimeoutMs, async (signal) => {
    const res = await doFetch(url, {
      method: 'PUT',
      headers,
      body: data,
      redirect: 'manual',
      signal,
    })
    await drainBody(res)
    return res.ok
  })
  if (putOk) return

  await withRequestTimeout(requestTimeoutMs, async (signal) => {
    const res = await doFetch(url, {
      method: 'POST',
      headers,
      body: data,
      redirect: 'manual',
      signal,
    })
    if (!res.ok) {
      const errText = await res.text().catch(() => '')
      throw new Error(`Upload ${path} failed: ${res.status} ${errText}`)
    }
    await drainBody(res)
  })
}

/**
 * Uploads binary object data to Supabase Storage, switching automatically to TUS
 * resumable uploads when `data.byteLength >= tusThresholdBytes` (default 45 MiB).
 */
export async function uploadToStorage(
  bucket: string,
  path: string,
  data: Uint8Array<ArrayBuffer>,
  opts: StorageUploadOptions,
): Promise<void> {
  const tusThreshold = opts.tusThresholdBytes ?? TUS_THRESHOLD_BYTES
  if (!Number.isFinite(tusThreshold) || tusThreshold < 0) {
    throw new Error(`tusThresholdBytes must be a non-negative finite number, got ${tusThreshold}`)
  }
  if (data.byteLength >= tusThreshold) {
    opts.log?.(`  Uploading ${path} (${(data.byteLength / 1024 / 1024).toFixed(1)}MB) via TUS...`)
    await uploadViaTus(bucket, path, data, opts)
    return
  }

  const baseUrl = opts.supabaseUrl.replace(/\/+$/, '')
  const url = `${baseUrl}/storage/v1/object/${bucket}/${path}`
  const headers: Record<string, string> = {
    'apikey': opts.supabaseKey,
    'Authorization': `Bearer ${opts.supabaseKey}`,
    'Content-Type': opts.contentType ?? 'application/gzip',
  }
  if (opts.cacheControl) {
    headers['Cache-Control'] = opts.cacheControl
  }
  await uploadStandardObject(url, path, data, headers, opts)
}

export async function uploadJson(
  bucket: string,
  path: string,
  obj: unknown,
  opts: StorageUploadOptions,
): Promise<void> {
  const baseUrl = opts.supabaseUrl.replace(/\/+$/, '')
  const url = `${baseUrl}/storage/v1/object/${bucket}/${path}`
  const data = new TextEncoder().encode(JSON.stringify(obj))
  const headers: Record<string, string> = {
    'apikey': opts.supabaseKey,
    'Authorization': `Bearer ${opts.supabaseKey}`,
    'Content-Type': 'application/json',
    'Cache-Control': 'public, max-age=0, must-revalidate',
  }
  await uploadStandardObject(url, path, data, headers, opts)
}

/**
 * Fail-closed publication order: uploads all compressed data files first and
 * publishes `meta.json` last, ONLY if every data file upload succeeds.
 */
export async function publishBlocklistFiles(
  bucket: string,
  bundle: BlocklistBundle,
  opts: StorageUploadOptions,
): Promise<void> {
  const uploads: Array<[string, Uint8Array<ArrayBuffer>]> = [
    ['blocklist.json.gz', bundle.combinedGz],
    ['phones.json.gz', bundle.phonesGz],
    ['domains.json.gz', bundle.domainsGz],
  ]
  const results = await Promise.allSettled(
    uploads.map(([path, data]) => uploadToStorage(bucket, path, data, opts)),
  )
  const failures: string[] = []
  results.forEach((result, idx) => {
    if (result.status === 'rejected') {
      const msg = result.reason instanceof Error ? result.reason.message : String(result.reason)
      failures.push(`${uploads[idx][0]}: ${msg}`)
    }
  })
  if (failures.length > 0) {
    throw new Error(`Some uploads failed; meta.json not updated (${failures.join('; ')})`)
  }
  await uploadJson(bucket, 'meta.json', bundle.meta, opts)
}

export async function sha256hex(data: Uint8Array<ArrayBuffer>): Promise<string> {
  const hash = await crypto.subtle.digest('SHA-256', data)
  return Array.from(new Uint8Array(hash)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

function encodeAndCompress(obj: unknown): { jsonBytes: number; gz: Uint8Array<ArrayBuffer> } {
  const json = new TextEncoder().encode(JSON.stringify(obj))
  return { jsonBytes: json.byteLength, gz: gzipCompress(json) }
}

async function main(supabaseUrl: string, supabaseKey: string) {
  const rpc = createRpc(supabaseUrl, supabaseKey)
  console.log('Fetching blocklist rows...')
  const t0 = Date.now()
  const rows = await fetchBlocklistRows(rpc, (line) => console.log(line))
  console.log(`  ${rows.method}: ${rows.phones.length} phone rows, ${rows.domains.length} domain rows, ${rows.calls} calls, ${((Date.now() - t0) / 1000).toFixed(1)}s`)

  const phones = buildPhoneEntries(rows.phones)
  console.log(`  Kept ${phones.length} blocking phones`)

  const domains = buildDomainEntries(rows.domains)
  console.log(`  Kept ${domains.length} blocking domains`)

  // Never replace the published files with an empty list.
  if (phones.length === 0 || domains.length === 0) {
    throw new Error(`Refusing to upload: ${phones.length} phones, ${domains.length} domains`)
  }

  const now = new Date().toISOString()

  // Generate combined file
  console.log('Generating blocklist.json.gz...')
  const combined = encodeAndCompress({
    v: 2,
    generated: now,
    phones: { total: phones.length, entries: phones },
    domains: { total: domains.length, entries: domains },
  })
  console.log(`  JSON: ${(combined.jsonBytes / 1024 / 1024).toFixed(1)}MB → GZ: ${(combined.gz.byteLength / 1024 / 1024).toFixed(1)}MB`)

  // Generate phones-only (legacy)
  console.log('Generating phones.json.gz...')
  const phonesFile = encodeAndCompress({ v: 1, generated: now, total: phones.length, phones })
  console.log(`  JSON: ${(phonesFile.jsonBytes / 1024 / 1024).toFixed(1)}MB → GZ: ${(phonesFile.gz.byteLength / 1024 / 1024).toFixed(1)}MB`)

  // Generate domains-only
  console.log('Generating domains.json.gz...')
  const domainsFile = encodeAndCompress({ v: 1, generated: now, total: domains.length, domains })
  console.log(`  JSON: ${(domainsFile.jsonBytes / 1024 / 1024).toFixed(1)}MB → GZ: ${(domainsFile.gz.byteLength / 1024 / 1024).toFixed(1)}MB`)

  // Generate meta.json — lightweight manifest for mobile to check before downloading
  const checksum = await sha256hex(combined.gz)
  const meta: BlocklistMeta = {
    version: checksum.slice(0, 12),
    generated: now,
    phones: phones.length,
    domains: domains.length,
    total: phones.length + domains.length,
    sizeBytes: combined.gz.byteLength,
    checksum,
  }
  console.log(`Generating meta.json (version: ${meta.version})...`)

  // Upload the data files first; meta.json goes last so mobile never sees a
  // version whose files did not upload.
  console.log('Uploading to Supabase Storage...')
  await publishBlocklistFiles(
    'blocklist',
    {
      combinedGz: combined.gz,
      phonesGz: phonesFile.gz,
      domainsGz: domainsFile.gz,
      meta,
    },
    {
      supabaseUrl,
      supabaseKey,
      log: (line) => console.log(line),
    },
  )
  console.log('✅ All files uploaded successfully!')

  console.log(`\nSummary:`)
  console.log(`  Phones: ${phones.length}`)
  console.log(`  Domains: ${domains.length}`)
  console.log(`  Combined GZ: ${(combined.gz.byteLength / 1024 / 1024).toFixed(1)}MB`)
  console.log(`  Version: ${meta.version}`)
}

if (import.meta.main) {
  const supabaseUrl = Deno.env.get('SUPABASE_URL') ||
    Deno.env.get('NEXT_PUBLIC_SUPABASE_URL') ||
    'https://gulptwduchsjcsbndmua.supabase.co'
  const supabaseKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')

  if (!supabaseKey) {
    console.error('ERROR: SUPABASE_SERVICE_ROLE_KEY is required.')
    Deno.exit(1)
  }

  main(supabaseUrl, supabaseKey).catch((err) => {
    console.error(`❌ ${err instanceof Error ? err.message : err}`)
    Deno.exit(1)
  })
}
