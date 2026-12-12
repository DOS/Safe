// Validation of a threat-feed row before it is sent to dosafe.bulk_upsert_threats (DOS/DOS.AI#6642).
//
// Copy of the DOSafe entries module; keep the two equal.
//
// A feed is third-party text: one NUL character makes PostgreSQL's jsonb reject the whole call, and
// a very long value or a huge raw_data bloats it. Pure functions, so they can be tested.

import type { MatchScope } from './feed-url.ts'

export interface RawEntry {
  entity_type: string
  entity_value: string
  source: string
  category: string
  risk_score: number
  raw_data: Record<string, unknown>
  /**
   * Sent only by the URL feeds ('exact', DOS/DOS.AI#6641). Without it dosafe.bulk_upsert_threats
   * stores a URL as 'exact' and any other type as 'wildcard'.
   */
  match_scope?: MatchScope
}

const MATCH_SCOPES: readonly string[] = ['exact', 'wildcard', 'path_prefix']

export const MAX_VALUE_LENGTH = 2048
const MAX_LABEL_LENGTH = 64
export const MAX_RAW_DATA_BYTES = 4096

// C0 controls (including NUL) and DEL.
const CONTROL = /[\u0000-\u001f\u007f]/

/** Control characters removed, and an unpaired surrogate replaced with U+FFFD: PostgreSQL refuses one in JSON. */
function stripControl(text: string): string {
  return text.replace(/[\u0000-\u001f\u007f]/g, '').toWellFormed()
}

/**
 * At most `max` UTF-16 units, never ending between the two halves of a surrogate pair: `slice` there leaves a lone
 * high surrogate (511 ASCII characters and an emoji cut at 512), and PostgreSQL then refuses the whole row
 * (DOS/DOS.AI#7286).
 */
export function truncate(text: string, max: number): string {
  if (text.length <= max) return text
  const last = text.charCodeAt(max - 1)
  return text.slice(0, last >= 0xd800 && last <= 0xdbff ? max - 1 : max)
}

function cleanJson(value: unknown, depth = 0, maxStringLen = Infinity): unknown {
  if (typeof value === 'string') {
    const stripped = stripControl(value)
    return Number.isFinite(maxStringLen) ? truncate(stripped, maxStringLen) : stripped
  }
  if (depth > 4) return null
  if (Array.isArray(value)) return value.slice(0, 50).map((v) => cleanJson(v, depth + 1, maxStringLen))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>).slice(0, 50)) {
      out[truncate(stripControl(k), MAX_LABEL_LENGTH)] = cleanJson(v, depth + 1, maxStringLen)
    }
    return out
  }
  return value
}

/**
 * The row ready to send, or null when it cannot be stored: no value, a value with a control
 * character (garbage, not a domain, URL or address), or a value that is too long. Labels are
 * bounded, the score is kept in 0..100 and raw_data is cleaned and size-limited.
 */
export function sanitizeEntry(entry: RawEntry): RawEntry | null {
  const value = entry.entity_value
  if (typeof value !== 'string') return null
  // The value is stored as the feed gave it (a trimmed copy would change its hash and add a second row).
  // An unpaired surrogate cannot be stored either (PostgreSQL refuses it), and the value is not altered.
  if (value.trim() === '' || value.length > MAX_VALUE_LENGTH || CONTROL.test(value) || !value.isWellFormed()) return null
  const type = typeof entry.entity_type === 'string' ? truncate(stripControl(entry.entity_type), MAX_LABEL_LENGTH) : ''
  const source = typeof entry.source === 'string' ? truncate(stripControl(entry.source), MAX_LABEL_LENGTH) : ''
  if (type === '' || source === '') return null
  const category = typeof entry.category === 'string' ? truncate(stripControl(entry.category), MAX_LABEL_LENGTH) : 'scam'

  let raw = cleanJson(entry.raw_data ?? {}) as Record<string, unknown>
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) raw = {}
  if (JSON.stringify(raw).length > MAX_RAW_DATA_BYTES) raw = { truncated: true }

  const score = Number.isFinite(entry.risk_score) ? Math.min(100, Math.max(0, Math.round(entry.risk_score))) : 50
  const out: RawEntry = { entity_type: type, entity_value: value, source, category, risk_score: score, raw_data: raw }
  // An unknown scope would fail the table's check and with it the whole chunk: it is left out, and
  // the database default applies.
  if (entry.match_scope !== undefined && MATCH_SCOPES.includes(entry.match_scope)) out.match_scope = entry.match_scope
  return out
}

/** The stored identity: dosafe.bulk_upsert_threats conflicts on (hash of lower(value), source). */
export function entryKey(entry: RawEntry): string {
  return `${entry.source}\u0000${entry.entity_value.toLowerCase()}`
}

/**
 * Merges a duplicate entry into an earlier entry with the same key using the same rules as
 * `dosafe.bulk_upsert_threats`: `greatest(risk_score)` and shallow JSONB merge `raw_data || excluded.raw_data`
 * (bounded by `MAX_RAW_DATA_BYTES`).
 */
export function mergeEntries(existing: RawEntry, incoming: RawEntry): RawEntry {
  let mergedRaw: Record<string, unknown> = { ...existing.raw_data, ...incoming.raw_data }
  if (JSON.stringify(mergedRaw).length > MAX_RAW_DATA_BYTES) {
    mergedRaw = { ...incoming.raw_data }
    if (JSON.stringify(mergedRaw).length > MAX_RAW_DATA_BYTES) mergedRaw = { truncated: true }
  }
  return {
    ...existing,
    category: incoming.category || existing.category,
    risk_score: Math.max(existing.risk_score, incoming.risk_score),
    raw_data: mergedRaw,
  }
}

/**
 * The whole feed cleaned and merged per stored identity, as `upsertInChunks` would send it, with the
 * counts of the rows dropped or folded. The delta of a run is taken on these rows (DOS/DOS.AI#7620),
 * so a change of the merged record is seen, and the invalid share is measured on the whole feed.
 */
export function prepareFeed(entries: RawEntry[]): { rows: RawEntry[]; invalid: number; duplicates: number } {
  const byKey = new Map<string, RawEntry>()
  let invalid = 0
  let duplicates = 0
  for (const entry of entries) {
    const clean = sanitizeEntry(entry)
    if (clean === null) {
      invalid++
      continue
    }
    const key = entryKey(clean)
    const existing = byKey.get(key)
    if (existing) duplicates++
    byKey.set(key, existing ? mergeEntries(existing, clean) : clean)
  }
  return { rows: [...byKey.values()], invalid, duplicates }
}

export interface RawImportRow {
  source: string
  source_id: string
  raw_data: Record<string, unknown>
}

/**
 * Validates and cleans a row for `dosafe.bulk_upsert_raw_imports`, which conflicts on `(source, source_id)`.
 * Individual string values inside `raw_data` are bounded to 512 chars so extractable entity fields
 * (`phone`, `bank_account`, `domain`, `name`) survive even when a report title or note is long; if
 * the cleaned payload still exceeds `MAX_RAW_DATA_BYTES` or has no object payload, the row is
 * rejected (`null`) and counted as invalid rather than stored with an empty payload.
 */
export function sanitizeRawImportEntry(entry: RawImportRow): RawImportRow | null {
  const source = typeof entry.source === 'string' ? truncate(stripControl(entry.source).trim(), MAX_LABEL_LENGTH) : ''
  const sourceId = typeof entry.source_id === 'string' ? stripControl(entry.source_id).trim() : ''
  if (source === '' || sourceId === '' || sourceId.length > MAX_VALUE_LENGTH) return null
  if (!entry.raw_data || typeof entry.raw_data !== 'object' || Array.isArray(entry.raw_data)) return null
  const raw = cleanJson(entry.raw_data, 0, 512) as Record<string, unknown>
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  if (JSON.stringify(raw).length > MAX_RAW_DATA_BYTES) return null
  return { source, source_id: sourceId, raw_data: raw }
}

/** The stored identity: `dosafe.bulk_upsert_raw_imports` conflicts on `(source, source_id)`. */
export function rawImportKey(entry: RawImportRow): string {
  return `${entry.source}\u0000${entry.source_id}`
}
