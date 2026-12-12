import { FEED_RAW_DATA_MAX, FEED_VALUE_MAX, normalizeFeedUrl, urlFeedEntry } from './feed-url.ts'
import { MAX_RAW_DATA_BYTES, MAX_VALUE_LENGTH } from './entries.ts'

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message)
}

// [input, output of the gateway's NormalizeURL] — produced by running the gateway's NormalizeURL
// on each input, and on 789,054 Phishing.Database links and 300k fuzzed URLs with no difference.
// A change to that Go function must regenerate this table (DOS/DOS.AI#6641).
const GO_GOLDEN: [string, string][] = [
  ["https://www.Example.COM/Login/", "https://example.com/Login"],
  ["HTTP://WWW.Paypal-Secure.example/a/b//", "http://paypal-secure.example/a/b"],
  ["example.com", "https://example.com"],
  ["example.com/path/", "https://example.com/path"],
  ["https://example.com/", "https://example.com/"],
  ["https://example.com", "https://example.com"],
  ["https://example.com//", "https://example.com"],
  ["http://host:8080/x/", "http://host:8080/x"],
  ["https://www.www.x.io/p", "https://www.x.io/p"],
  ["https://example.com/a?utm_source=x&b=2&a=1", "https://example.com/a?a=1&b=2"],
  ["https://example.com/a/?utm_source=x&fbclid=y", "https://example.com/a"],
  ["https://example.com/a?ref=z&SI=1&MSCLKID=3&keep=1", "https://example.com/a?keep=1"],
  ["https://example.com/a?b=&c&a=1&a=0", "https://example.com/a?a=1&a=0&b&c"],
  ["https://example.com/a?=x&k", "https://example.com/a?=x&k"],
  ["https://example.com/a?x=a+b&y=a%2Bb&z=%41", "https://example.com/a?x=a+b&y=a%2Bb&z=A"],
  ["https://example.com/a?email=3mail@b.c&%eb%8a%9bqh", "https://example.com/a?email=3mail%40b.c&%EB%8A%9Bqh"],
  ["https://example.com/a?k;=1&ok=1", "https://example.com/a?ok=1"],
  ["https://example.com/a?bad=%zz&ok=1", "https://example.com/a?ok=1"],
  ["https://example.com/a#frag", "https://example.com/a"],
  ["https://example.com/a/#frag", "https://example.com/a"],
  ["https://example.com/%41b/%e2%80%a6/", "https://example.com/%41b/%e2%80%a6"],
  ["https://example.com/!$&'()*+,;=:@[x]/", "https://example.com/!$&'()*+,;=:@[x]"],
  ["http://198.51.100.7:4321/i", "http://198.51.100.7:4321/i"],
  ["https://example.com/a?q=a/b?c", "https://example.com/a?q=a%2Fb%3Fc"],
  ["  https://example.com/trimmed/  ", "https://example.com/trimmed"],
  ["https://example.com/a?b=2&B=1&a=3", "https://example.com/a?B=1&a=3&b=2"],
]

Deno.test('normalizeFeedUrl matches the gateway NormalizeURL on the golden vectors', () => {
  for (const [input, expected] of GO_GOLDEN) {
    const got = normalizeFeedUrl(input)
    assert(got === expected, `${JSON.stringify(input)}: got ${JSON.stringify(got)}, Go gives ${JSON.stringify(expected)}`)
  }
})

Deno.test('normalizeFeedUrl leaves to the as-sent form what it cannot copy exactly', () => {
  for (const input of [
    '',
    'ftp://188.128.111.33/iptv/view.html',
    'hxxp://example.com/a',
    'https://me@example.com/a',
    'https://[2001:db8::1]/a',
    'https://example.com/a b',
    'https://example.com/caf\u00e9',
    'https://example.com/a\\b',
    'https://example.com/a"b',
    'https://example.com/a?',
    'https://example.com/%zz',
    'https://example.com/a#%zz',
    'https://host:abc/a',
    'https://h%41.com/a',
    'https://www./a',
    'https:///a',
  ]) {
    assert(normalizeFeedUrl(input) === null, `${JSON.stringify(input)} should not be normalised`)
  }
})

Deno.test('urlFeedEntry stores the gateway form as an exact row and keeps the feed URL', () => {
  const e = urlFeedEntry('https://www.Phish.example/Login/?utm_source=x', 'phishing_database', 'phishing', 85)
  assert(e.entity_type === 'url' && e.match_scope === 'exact', 'url entry is exact')
  assert(e.entity_value === 'https://phish.example/Login', `value ${e.entity_value}`)
  assert(e.raw_data.feed_url === 'https://www.Phish.example/Login/?utm_source=x', 'feed_url kept')
  assert(e.source === 'phishing_database' && e.category === 'phishing' && e.risk_score === 85, 'labels kept')
})

Deno.test('urlFeedEntry adds no feed_url when the URL is already in the gateway form', () => {
  const e = urlFeedEntry('  http://198.51.100.7:4321/i ', 'urlhaus', 'malware', 85, { urlhaus_id: '1' })
  assert(e.entity_value === 'http://198.51.100.7:4321/i', `value ${e.entity_value}`)
  assert(JSON.stringify(e.raw_data) === JSON.stringify({ urlhaus_id: '1' }), `raw_data ${JSON.stringify(e.raw_data)}`)
})

Deno.test('urlFeedEntry keeps a URL it cannot normalise as the feed wrote it, still exact', () => {
  const e = urlFeedEntry('ftp://me@host.example/x', 'phishing_database', 'phishing', 85)
  assert(e.entity_value === 'ftp://me@host.example/x' && e.match_scope === 'exact', JSON.stringify(e))
  assert(!('feed_url' in e.raw_data), 'no feed_url when unchanged')
})

Deno.test('non-ASCII query keys follow Go strings.ToLower (Go outputs)', () => {
  // U+212A (Kelvin) and U+0130 lowercase to "k" and "i" in Go, so these are tracking keys there.
  assert(normalizeFeedUrl('https://example.com/a?mscl%E2%84%AAid=1&b=2') === 'https://example.com/a?b=2', 'kelvin')
  assert(normalizeFeedUrl('https://example.com/a?fbcl%C4%B0d=1&b=2') === 'https://example.com/a?b=2', 'dotted I')
  // A leading BOM is part of the key in Go: not a tracking key, kept.
  assert(normalizeFeedUrl('https://example.com/a?%EF%BB%BFutm_source=1&ok=1') === 'https://example.com/a?ok=1&%EF%BB%BFutm_source=1', 'BOM')
  assert(normalizeFeedUrl('https://example.com/a?%C3%A9=1') === 'https://example.com/a?%C3%A9=1', 'e acute')
  // Invalid UTF-8 in a key is kept as bytes.
  assert(normalizeFeedUrl('https://example.com/a?%FFref=1') === 'https://example.com/a?%FFref=1', 'invalid byte')
})

Deno.test('the limits match sanitizeEntry, so normalising never makes it drop a row or its raw_data', () => {
  assert(FEED_VALUE_MAX === MAX_VALUE_LENGTH && FEED_RAW_DATA_MAX === MAX_RAW_DATA_BYTES, 'limits differ')
})

Deno.test('urlFeedEntry keeps the listed URL when the gateway form would be too long', () => {
  // Each "," becomes "%2C": 2000 characters as listed, over 2048 normalised.
  const url = 'https://example.com/a?q=' + ','.repeat(2000 - 'https://example.com/a?q='.length)
  const e = urlFeedEntry(url, 'phishing_database', 'phishing', 85)
  assert((normalizeFeedUrl(url)?.length ?? 0) > FEED_VALUE_MAX, 'the normalised form is too long')
  assert(e.entity_value === url && !('feed_url' in e.raw_data), 'stored as listed')
})

Deno.test('urlFeedEntry leaves out feed_url when raw_data would pass its limit', () => {
  const tags = Array.from({ length: 200 }, (_, i) => `tag-${i}-xxxxxxxx`)
  const e = urlFeedEntry('https://www.x.example/' + 'a'.repeat(1500), 'urlhaus', 'malware', 85, { tags })
  assert(e.entity_value === 'https://x.example/' + 'a'.repeat(1500), 'normalised')
  assert(!('feed_url' in e.raw_data) && Array.isArray(e.raw_data.tags), 'tags kept, feed_url left out')
})
