// Parsers of the plain-text URL feeds (DOS/DOS.AI#6641). Pure, so they can be tested.
//
// Copy of the DOSafe url-feeds module; keep the two equal. All rows pass through urlFeedEntry: the
// gateway's normalised form as an `exact` row, the only form dosafe.lookup_url_threats can find.

import { urlFeedEntry, type UrlFeedEntry } from './feed-url.ts'

/** OpenPhish `feed.txt`: one URL per line; a line that does not start with "http" is skipped. */
export function parseOpenPhishFeed(text: string): UrlFeedEntry[] {
  return text
    .split('\n')
    .filter(l => l.trim().startsWith('http'))
    .map(url => urlFeedEntry(url, 'openphish', 'phishing', 80))
}

/** Phishing.Database `phishing-links-ACTIVE.txt`: one URL per line; "#" and "//" lines are comments. */
export function parsePhishingDatabaseLinks(text: string): UrlFeedEntry[] {
  return text
    .split('\n')
    .filter(l => {
      const t = l.trim()
      return t && !t.startsWith('#') && !t.startsWith('//')
    })
    .map(url => urlFeedEntry(url, 'phishing_database', 'phishing', 85))
}
