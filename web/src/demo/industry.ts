// Demo: the five built-in industry packs (healthcare, finance, insurance, telecom, e-commerce; HF-2026-0125..0149),
// exported from scenarios/ so the Scenarios page can filter by industry. All data in them is fictional.
import packs from './industry-scenarios.json'

type Db = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any

export function withIndustryPacks(db: Db) {
  if (!db['/scenarios']) return
  for (const s of packs) {
    if (db['/scenarios/' + s.id]) continue
    db['/scenarios'].push(s)
    db['/scenarios/' + s.id] = s
  }
}
