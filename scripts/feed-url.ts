// URL feed entries (DOS/DOS.AI#6641). Pure functions, so they can be tested.
//
// Copy of the DOSafe feed-url module; keep the two equal.
//
// `/v1/dosafe/url-check` normalises the checked URL with the gateway's `NormalizeURL` and looks
// up the hash of the result in dosafe.threat_intel, for rows with match_scope 'exact'
// (dosafe.lookup_url_threats). A feed URL therefore has to be stored in that same form and as an
// `exact` row, or the lookup never finds it.
//
// normalizeFeedUrl is a documented copy of `NormalizeURL` for the URLs where the copy is exact: an
// http or https URL of printable ASCII, with no userinfo, no IPv6 literal and no character that Go
// would re-escape in the path. Any other URL is stored as the feed wrote it, as before this change
// (the T1 lookup still probes the as-sent form). feed-url_test.ts pins the copy against outputs of
// the Go function itself.
//
// The rules of `NormalizeURL`:
//  1. "https://" is added when the value has no "://";
//  2. scheme and host are lowercased, and one leading "www." is removed from the host;
//  3. tracking parameters are removed from the query (TRACKING_PARAMS, compared lowercased);
//  4. the other parameters are decoded, sorted by key (byte order, values of one key in their order)
//     and re-encoded with Go's url.QueryEscape; a parameter with an empty value keeps only its key;
//  5. the fragment is removed;
//  6. trailing slashes are removed when the result ends with one and the path is neither "" nor "/".

/** Gateway NormalizeURL trackingParams. */
const TRACKING_PARAMS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'gclsrc', 'dclid', 'gbraid', 'wbraid', 'msclkid', 'twclid', 'li_fat_id',
  'mc_cid', 'mc_eid', 'ref', '_ref', 'ref_src', 'ref_url', 'source', '_source', 'igshid', 'si',
])

// Printable ASCII only: a space, a control or a non-ASCII character is left to the as-sent form.
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/
// Host and optional port, after lowercasing: characters Go's url.Parse accepts unescaped.
const HOST_PORT = /^[a-z0-9._~-]+(?::[0-9]*)?$/
// Characters Go's validEncoded keeps as written in a path (unreserved, sub-delims, ":@[]/" and "%").
const PATH_CHARS = /^[A-Za-z0-9\-._~!$&'()*+,;=:@[\]/%]*$/
const BAD_ESCAPE = /%(?![0-9A-Fa-f]{2})/

/**
 * Go url.QueryUnescape: "+" is a space; null on a malformed escape. Bytes, as Go strings are. The
 * input is printable ASCII (normalizeFeedUrl checks it first), so each other character is one byte.
 */
function queryUnescape(text: string): Uint8Array | null {
  const out: number[] = []
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]
    if (ch === '%') {
      const hex = text.slice(i + 1, i + 3)
      if (!/^[0-9A-Fa-f]{2}$/.test(hex)) return null
      out.push(parseInt(hex, 16))
      i += 2
    } else if (ch === '+') {
      out.push(0x20)
    } else {
      out.push(ch.charCodeAt(0))
    }
  }
  return Uint8Array.from(out)
}

/** Go url.QueryEscape of bytes: A-Z a-z 0-9 - _ . ~ kept, space as "+", the rest as upper-case %XX. */
function queryEscape(bytes: Uint8Array): string {
  let out = ''
  for (const b of bytes) {
    const unreserved = (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a) ||
      b === 0x2d || b === 0x5f || b === 0x2e || b === 0x7e
    if (unreserved) out += String.fromCharCode(b)
    else if (b === 0x20) out += '+'
    else out += '%' + b.toString(16).toUpperCase().padStart(2, '0')
  }
  return out
}

/** Byte-order comparison, as Go's sort.Strings. */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

/** One char per byte, so a byte string can key a Map (TextDecoder 'latin1' is windows-1252, not lossless). */
function byteString(bytes: Uint8Array): string {
  let out = ''
  for (const b of bytes) out += String.fromCharCode(b)
  return out
}

/**
 * Go's strings.ToLower of a decoded query key, as far as the tracking-key test needs it: the result
 * equals an ASCII tracking name only when every rune lowercases to that ASCII letter. Go maps A-Z,
 * U+212A (Kelvin sign, UTF-8 E2 84 AA) to "k" and U+0130 (C4 B0) to "i"; no other code point
 * lowercases to ASCII in Go (checked over all of Unicode). Every other non-ASCII byte becomes
 * U+FFFD, which no tracking name contains. Bytes, not a TextDecoder: a decoder can drop a leading
 * BOM (EF BB BF) or remap bytes, and Go keeps them.
 */
function goLowerKey(key: Uint8Array): string {
  let out = ''
  for (let i = 0; i < key.length; i++) {
    const b = key[i]
    if (b >= 0x41 && b <= 0x5a) out += String.fromCharCode(b + 0x20)
    else if (b < 0x80) out += String.fromCharCode(b)
    else if (b === 0xe2 && key[i + 1] === 0x84 && key[i + 2] === 0xaa) { out += 'k'; i += 2 }
    else if (b === 0xc4 && key[i + 1] === 0xb0) { out += 'i'; i += 1 }
    else out += '\ufffd'
  }
  return out
}

/**
 * Go url.ParseQuery plus the filter and re-encoding of NormalizeURL; "" when nothing is left.
 */
function normalizeQuery(rawQuery: string): string {
  // key (as a byte string, see byteString) -> its values in order
  const values = new Map<string, Uint8Array[]>()
  for (const pair of rawQuery.split('&')) {
    // Go skips an empty pair and refuses (skips) a pair that holds a semicolon.
    if (pair === '' || pair.includes(';')) continue
    const eq = pair.indexOf('=')
    const key = queryUnescape(eq >= 0 ? pair.slice(0, eq) : pair)
    const value = queryUnescape(eq >= 0 ? pair.slice(eq + 1) : '')
    if (key === null || value === null) continue
    if (TRACKING_PARAMS.has(goLowerKey(key))) continue
    const id = byteString(key)
    const list = values.get(id)
    if (list) list.push(value)
    else values.set(id, [value])
  }
  const keys = [...values.keys()].map(id => ({ id, bytes: Uint8Array.from(id, c => c.charCodeAt(0)) }))
  keys.sort((a, b) => compareBytes(a.bytes, b.bytes))
  const parts: string[] = []
  for (const { id, bytes } of keys) {
    for (const v of values.get(id) ?? []) {
      parts.push(v.length > 0 ? `${queryEscape(bytes)}=${queryEscape(v)}` : queryEscape(bytes))
    }
  }
  return parts.join('&')
}

/**
 * The gateway's NormalizeURL form of a feed URL, or null when this copy cannot reproduce Go exactly
 * (the caller then stores the URL as the feed wrote it).
 */
export function normalizeFeedUrl(rawUrl: string): string | null {
  let raw = rawUrl.trim()
  if (raw === '' || !PRINTABLE_ASCII.test(raw)) return null
  if (!raw.includes('://')) raw = 'https://' + raw

  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(raw)
  if (!scheme || !['http', 'https'].includes(scheme[1].toLowerCase())) return null
  let rest = raw.slice(scheme[0].length)

  // url.Parse: the fragment is cut first, then the query, then the authority ends at the first "/".
  const hash = rest.indexOf('#')
  if (hash >= 0) {
    // NormalizeURL drops the fragment, but url.Parse refuses a malformed escape in it.
    if (BAD_ESCAPE.test(rest.slice(hash + 1))) return null
    rest = rest.slice(0, hash)
  }
  let rawQuery: string | null = null
  const question = rest.indexOf('?')
  if (question >= 0) {
    rawQuery = rest.slice(question + 1)
    rest = rest.slice(0, question)
  }
  // A bare "?" makes Go keep the "?" (ForceQuery); left to the as-sent form.
  if (rawQuery === '') return null

  const slash = rest.indexOf('/')
  let host = (slash >= 0 ? rest.slice(0, slash) : rest).toLowerCase()
  const path = slash >= 0 ? rest.slice(slash) : ''
  if (host === '' || !HOST_PORT.test(host)) return null
  if (!PATH_CHARS.test(path) || BAD_ESCAPE.test(path)) return null
  if (host.startsWith('www.')) host = host.slice(4)
  if (host === '' || host.startsWith(':')) return null

  const query = rawQuery === null ? '' : normalizeQuery(rawQuery)
  let result = `${scheme[1].toLowerCase()}://${host}${path}${query ? '?' + query : ''}`
  if (result.endsWith('/') && path !== '/' && path !== '') result = result.replace(/\/+$/, '')
  return result
}

export type MatchScope = 'exact' | 'wildcard' | 'path_prefix'

// The limits of entries.ts sanitizeEntry (MAX_VALUE_LENGTH, MAX_RAW_DATA_BYTES; a test keeps them
// equal). Normalising re-escapes the query and can lengthen the URL, and feed_url adds to raw_data:
// neither may make sanitizeEntry drop a row, or drop raw_data, that it kept before.
export const FEED_VALUE_MAX = 2048
export const FEED_RAW_DATA_MAX = 4096

export interface UrlFeedEntry {
  entity_type: 'url'
  entity_value: string
  source: string
  category: string
  risk_score: number
  match_scope: 'exact'
  raw_data: Record<string, unknown>
}

/**
 * One URL feed row: the gateway form of the URL as an `exact` row (the URL as listed when the form
 * would pass FEED_VALUE_MAX). When normalising changed the URL, raw_data.feed_url keeps what the feed
 * wrote, unless that would pass FEED_RAW_DATA_MAX.
 */
export function urlFeedEntry(
  url: string,
  source: string,
  category: string,
  riskScore: number,
  rawData: Record<string, unknown> = {},
): UrlFeedEntry {
  const sent = url.trim()
  const normalized = normalizeFeedUrl(sent)
  const value = normalized !== null && normalized.length <= FEED_VALUE_MAX ? normalized : sent
  let raw = rawData
  if (value !== sent) {
    const withFeedUrl = { ...rawData, feed_url: sent }
    if (JSON.stringify(withFeedUrl).length <= FEED_RAW_DATA_MAX) raw = withFeedUrl
  }
  return {
    entity_type: 'url',
    entity_value: value,
    source,
    category,
    risk_score: riskScore,
    match_scope: 'exact',
    raw_data: raw,
  }
}
