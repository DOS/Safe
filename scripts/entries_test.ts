import { entryKey, MAX_VALUE_LENGTH, mergeEntries, prepareFeed, rawImportKey, type RawEntry, sanitizeEntry, sanitizeRawImportEntry, truncate } from './entries.ts'

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}

function entry(value: string, overrides: Partial<RawEntry> = {}): RawEntry {
  return { entity_type: 'domain', entity_value: value, source: 'test_feed', category: 'phishing', risk_score: 90, raw_data: { list: 'blacklist' }, ...overrides }
}

Deno.test('a NUL or other control character in the value drops the row', () => {
  assert(sanitizeEntry(entry('bad\u0000.example.com')) === null, 'NUL kept')
  assert(sanitizeEntry(entry('bad\u0007.example.com')) === null, 'BEL kept')
  assert(sanitizeEntry(entry('bad\n.example.com')) === null, 'newline kept')
  assert(sanitizeEntry(entry('')) === null && sanitizeEntry(entry('   ')) === null, 'empty value kept')
  assert(sanitizeEntry(entry('a'.repeat(MAX_VALUE_LENGTH + 1))) === null, 'too long value kept')
  assert(sanitizeEntry(entry('good.example.com'))?.entity_value === 'good.example.com', 'a good row must stay')
})

Deno.test('the stored value is not changed, so its hash and its row stay the same', () => {
  const kept = sanitizeEntry(entry(' padded.example.com'))
  assert(kept?.entity_value === ' padded.example.com', 'a padded value must be kept as given')
})

Deno.test('labels, score and raw_data are cleaned and bounded', () => {
  const cleaned = sanitizeEntry(entry('ok.example.com', {
    category: 'phi\u0000shing',
    risk_score: 250,
    raw_data: { note: 'a\u0000b', nested: { deep: 'c\u0001d' } },
  }))
  assert(cleaned !== null, 'row dropped')
  assert(cleaned.category === 'phishing', `category ${cleaned.category}`)
  assert(cleaned.risk_score === 100, `score ${cleaned.risk_score}`)
  assert(JSON.stringify(cleaned.raw_data) === JSON.stringify({ note: 'ab', nested: { deep: 'cd' } }), JSON.stringify(cleaned.raw_data))
  const huge = sanitizeEntry(entry('ok.example.com', { raw_data: { blob: 'x'.repeat(10000) } }))
  assert(huge !== null && JSON.stringify(huge.raw_data) === JSON.stringify({ truncated: true }), 'a huge raw_data must be replaced')
  assert(sanitizeEntry(entry('ok.example.com', { risk_score: Number.NaN }))?.risk_score === 50, 'a bad score falls back to 50')
})

Deno.test('the key is the lower-cased value within a source', () => {
  assert(entryKey(entry('Example.COM')) === entryKey(entry('example.com')), 'case must not make a second key')
  assert(entryKey(entry('example.com')) !== entryKey(entry('example.com', { source: 'other' })), 'a source is part of the key')
})

Deno.test('mergeEntries preserves greatest(risk_score) and merges raw_data across duplicates', () => {
  const merged = mergeEntries(
    entry('dup.example.com', { risk_score: 70, raw_data: { origin: 'website_lua_dao', first: 1 } }),
    entry('dup.example.com', { risk_score: 85, raw_data: { status: 'done', first: 2 } })
  )
  assert(merged.risk_score === 85, `expected score 85, got ${merged.risk_score}`)
  assert(JSON.stringify(merged.raw_data) === JSON.stringify({ origin: 'website_lua_dao', first: 2, status: 'done' }), JSON.stringify(merged.raw_data))
})

Deno.test('sanitizeRawImportEntry and rawImportKey clean and deduplicate scraped raw imports', () => {
  assert(sanitizeRawImportEntry({ source: 'admin_vn', source_id: '   ', raw_data: {} }) === null, 'empty source_id kept')
  const cleaned = sanitizeRawImportEntry({
    source: 'admin_vn',
    source_id: 'slug\u0000123',
    raw_data: { name: 'scam\u0000mer' },
  })
  assert(cleaned !== null && cleaned.source_id === 'slug123' && cleaned.raw_data.name === 'scammer', JSON.stringify(cleaned))
  assert(rawImportKey(cleaned) === 'admin_vn\u0000slug123', rawImportKey(cleaned))
})

Deno.test('truncation never leaves half of a surrogate pair, and a lone surrogate never reaches the database', () => {
  const emoji = '\u{1F600}' // two UTF-16 units
  assert(truncate('a'.repeat(511) + emoji, 512) === 'a'.repeat(511), 'the pair was split at 512')
  assert(truncate('a'.repeat(510) + emoji + 'b', 512) === 'a'.repeat(510) + emoji, 'a whole pair was cut')
  assert(truncate('short', 512) === 'short', 'a short text changed')

  // The report keeps its phone and bank data when its title is cut next to an emoji (raw imports cut values at 512).
  const report = sanitizeRawImportEntry({ source: 'admin_vn', source_id: 'r-1', raw_data: { name: 'a'.repeat(511) + emoji, phone: '+84901234567' } })
  assert(report !== null && (report.raw_data.name as string).isWellFormed() && report.raw_data.phone === '+84901234567', JSON.stringify(report))
  // Labels and raw_data keys are cut the same way (64 units).
  const label = 'x'.repeat(63) + emoji
  const row = sanitizeEntry(entry('evil.test', { source: label, category: label, raw_data: { [label]: 1 } }))
  assert(row !== null && row.source.isWellFormed() && row.category.isWellFormed(), JSON.stringify(row))
  assert(Object.keys(row.raw_data).every((k) => k.isWellFormed()), 'a raw_data key was split')
  // A lone surrogate already in the feed: replaced in raw_data, and a value holding one is dropped (it is stored as given).
  const lone = sanitizeEntry(entry('evil.test', { raw_data: { note: 'x\ud800y' } }))
  assert(lone !== null && lone.raw_data.note === 'x\ufffdy', JSON.stringify(lone))
  assert(sanitizeEntry(entry('evil\ud800.test')) === null, 'a value with a lone surrogate was kept')
  // JSON.stringify writes a lone surrogate as a \\udXXX escape, which is what PostgreSQL refuses.
  assert(!/\\ud[89a-f]/i.test(JSON.stringify([row, report, lone])), 'a lone surrogate reached the payload')
})

Deno.test('sanitizeEntry keeps a valid match_scope and leaves out an unknown one (DOS/DOS.AI#6641)', () => {
  const base = { entity_type: 'url', entity_value: 'https://a.example/x', source: 's', category: 'phishing', risk_score: 80, raw_data: {} }
  assert(sanitizeEntry({ ...base, match_scope: 'exact' })?.match_scope === 'exact', 'exact kept')
  assert(sanitizeEntry({ ...base, match_scope: 'path_prefix' })?.match_scope === 'path_prefix', 'path_prefix kept')
  const unknown = sanitizeEntry({ ...base, match_scope: 'everything' as never })
  assert(unknown !== null && !('match_scope' in unknown), 'unknown scope left out')
  const none = sanitizeEntry(base)
  assert(none !== null && !('match_scope' in none), 'no scope added when none was sent')
})

function assertEquals(actual: unknown, expected: unknown): void {
  assert(JSON.stringify(actual) === JSON.stringify(expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`)
}

// DOS/DOS.AI#7620: the delta is taken on the merged feed, and invalid rows are counted on all of it.
Deno.test('prepareFeed cleans, merges per stored identity and counts the whole feed', () => {
  const base = { entity_type: 'wallet', source: 'ofac_sdn', category: 'sanctioned', risk_score: 100 }
  const feed = prepareFeed([
    { ...base, entity_value: '0xAbC', raw_data: { chain: 'ETH' } },
    { ...base, entity_value: '0xabc', raw_data: { chain: 'USDT' } },
    { ...base, entity_value: '', raw_data: {} },
    { ...base, entity_value: '0xdef', raw_data: {} },
  ])
  assertEquals(feed.invalid, 1)
  assertEquals(feed.duplicates, 1)
  assertEquals(feed.rows.map((r) => [r.entity_value, r.raw_data.chain ?? null]), [['0xAbC', 'USDT'], ['0xdef', null]])
  // Without the USDT listing the merged record changes, so its fingerprint changes too.
  const without = prepareFeed([{ ...base, entity_value: '0xAbC', raw_data: { chain: 'ETH' } }])
  assertEquals(without.rows[0].raw_data.chain, 'ETH')
})
