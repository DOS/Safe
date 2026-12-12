import { parseOpenPhishFeed, parsePhishingDatabaseLinks } from './url-feeds.ts'
import { sanitizeEntry } from './entries.ts'

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}

// Every URL feed stores the gateway's NormalizeURL form as an `exact` row (DOS/DOS.AI#6641):
// dosafe.lookup_url_threats matches the URL hash only on `exact` rows, and the gateway hashes the
// normalised URL. The expected values are the Go function's outputs (see feed-url_test.ts).

Deno.test('OpenPhish: each URL is an exact row in the gateway form', () => {
  const entries = parseOpenPhishFeed('https://www.Phish.example/Login/\nnot a url\n\nhttp://198.51.100.7/a?utm_source=x&b=1#f\n')
  assert(entries.length === 2, `got ${entries.length}`)
  assert(entries.every(e => e.match_scope === 'exact' && e.entity_type === 'url' && e.source === 'openphish'), 'scope and source')
  assert(entries[0].entity_value === 'https://phish.example/Login', entries[0].entity_value)
  assert(entries[0].raw_data.feed_url === 'https://www.Phish.example/Login/', 'feed_url kept')
  assert(entries[1].entity_value === 'http://198.51.100.7/a?b=1', entries[1].entity_value)
})

Deno.test('Phishing.Database links: each URL is an exact row in the gateway form, comments skipped', () => {
  const entries = parsePhishingDatabaseLinks('# header\n// note\nhttps://www.x.example/a/b//\nftp://188.128.111.33/iptv/view.html\n')
  assert(entries.length === 2, `got ${entries.length}`)
  assert(entries.every(e => e.match_scope === 'exact' && e.source === 'phishing_database' && e.category === 'phishing'), 'scope')
  assert(entries[0].entity_value === 'https://x.example/a/b', entries[0].entity_value)
  // A URL the copy cannot reproduce exactly is kept as listed, still exact.
  assert(entries[1].entity_value === 'ftp://188.128.111.33/iptv/view.html', entries[1].entity_value)
  assert(!('feed_url' in entries[1].raw_data), 'no feed_url when unchanged')
})

Deno.test('the scope survives sanitizeEntry, so the RPC receives it', () => {
  const [e] = parseOpenPhishFeed('https://phish.example/a\n')
  const clean = sanitizeEntry(e)
  assert(clean?.match_scope === 'exact', JSON.stringify(clean))
})
