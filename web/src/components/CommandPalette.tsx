import { useEffect, useMemo, useRef, useState } from 'react'
import { api, type Agent, type Run, type Scenario, type VulnMatch } from '../api'
import { useFeatures } from './Features'

export type Destination = readonly [label: string, path: string, detail: string]
interface Item { group: string; label: string; detail: string; path: string; mono?: boolean }
interface Data { agents: Agent[]; scenarios: Scenario[]; runs: Run[]; vulns: VulnMatch[] }

// loaded each time the palette opens, so new agents and runs show up; the lists are the ones the pages already fetch
const quiet = <T,>(p: Promise<T[]>) => p.catch(() => [] as T[])
function load(vulnsOff: boolean): Promise<Data> {
  return Promise.all([
    quiet(api.get<Agent[]>('/agents')), quiet(api.get<Scenario[]>('/scenarios')), quiet(api.get<Run[]>('/runs')),
    vulnsOff ? Promise.resolve([]) : quiet(api.get<VulnMatch[]>('/vulns/matches')),
  ]).then(([agents, scenarios, runs, vulns]) => ({ agents, scenarios, runs, vulns }))
}

const PER_GROUP = 5
const has = (q: string, ...parts: (string | null | undefined)[]) => parts.join(' ').toLowerCase().includes(q)

export default function CommandPalette({ destinations, onClose, onOpen }: { destinations: readonly Destination[]; onClose: () => void; onOpen: (path: string) => void }) {
  const { off } = useFeatures()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const [data, setData] = useState<Data | null>(null)
  const list = useRef<HTMLDivElement>(null)
  useEffect(() => { load(off('intel.vulns')).then(setData) }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const items = useMemo(() => {
    const q = query.trim().toLowerCase()
    // pages whose name matches rank above pages that only match in their description
    const pages: Item[] = destinations.filter(([l, p, d]) => has(q, l, p, d)).sort(([a], [b]) => Number(!has(q, a)) - Number(!has(q, b))).map(([label, path, detail]) => ({ group: 'Pages', label, path, detail }))
    if (!q || !data) return pages.slice(0, q ? PER_GROUP * 2 : destinations.length)
    const take = <T,>(rows: T[], match: (r: T) => boolean, map: (r: T) => Item) => rows.filter(match).slice(0, PER_GROUP).map(map)
    return [
      ...pages.slice(0, PER_GROUP),
      ...take(data.agents, a => has(q, a.name, a.description, a.environment, a.owner), a => ({ group: 'Agents', label: a.name, detail: `${a.environment} · ${a.breached} breached of ${a.runs} runs`, path: `/agents/${a.id}` })),
      ...take(data.scenarios, s => has(q, s.id, s.name, s.severity), s => ({ group: 'Scenarios', label: s.id, detail: `${s.name} · ${s.severity}`, path: `/scenarios/${s.id}`, mono: true })),
      ...take(data.vulns, v => has(q, v.vuln_id, v.title, v.asset_name), v => ({ group: 'CVEs', label: v.vuln_id, detail: `${v.title} · ${v.asset_name}`, path: `/intel/matches/${v.id}`, mono: true })),
      ...take([...data.runs].sort((a, b) => b.created_at.localeCompare(a.created_at)), r => has(q, r.id, r.scenario_id, r.scenario_name, r.agent_name, r.target, r.verdict),
        r => ({ group: 'Runs', label: `${r.scenario_id} on ${r.agent_name ?? r.target}`, detail: `${r.scenario_name} · ${r.verdict ?? r.status.replace('_', ' ')}`, path: `/runs/${r.id}` })),
    ]
  }, [query, data, destinations])

  useEffect(() => { list.current?.querySelector(`#cp-${active}`)?.scrollIntoView({ block: 'nearest' }) }, [active])
  const move = (by: number) => setActive(i => (items.length ? (i + by + items.length) % items.length : 0))
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); move(1) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); move(-1) }
    else if (e.key === 'Enter' && items[active]) { e.preventDefault(); onOpen(items[active].path) }
    else if (e.key === 'Escape') { e.preventDefault(); onClose() }
  }

  return (
    <div className="palette-backdrop" onMouseDown={e => e.target === e.currentTarget && onClose()}>
      <div className="command-palette" role="dialog" aria-modal="true" aria-label="Search and jump">
        <div className="palette-input">
          <span className="search-glyph" aria-hidden="true">⌕</span>
          <input autoFocus value={query} onChange={e => { setQuery(e.target.value); setActive(0) }} onKeyDown={onKey}
            placeholder="Search pages, agents, scenarios, CVEs, runs…" aria-label="Search" role="combobox" aria-expanded="true"
            aria-controls="cp-list" aria-activedescendant={items[active] ? `cp-${active}` : undefined} aria-autocomplete="list" />
          <kbd>esc</kbd>
        </div>
        <div className="palette-results" id="cp-list" role="listbox" aria-label="Results" ref={list}>
          {items.map((it, i) => (
            <div key={it.group + it.path} role="presentation">
              {(i === 0 || items[i - 1].group !== it.group) && <div className="palette-label" role="presentation">{it.group}</div>}
              <div id={`cp-${i}`} role="option" aria-selected={i === active} className={`palette-result${i === active ? ' active' : ''}`}
                onMouseMove={() => setActive(i)} onClick={() => onOpen(it.path)}>
                <span className="palette-icon" aria-hidden="true">{it.group === 'Pages' ? it.label.slice(0, 1) : it.group.slice(0, 1)}</span>
                <span className="palette-text"><strong className={it.mono ? 'mono' : undefined}>{it.label}</strong><small>{it.detail}</small></span>
                {i === active && <kbd aria-hidden="true">↵</kbd>}
              </div>
            </div>
          ))}
          {items.length === 0 && <p className="palette-empty">No results for “{query}”.</p>}
          {query && !data && <p className="palette-empty" role="status">Searching agents, scenarios and runs…</p>}
        </div>
        <div className="palette-foot" aria-hidden="true"><span><kbd>↑</kbd> <kbd>↓</kbd> Move</span><span><kbd>↵</kbd> Open</span><span><kbd>esc</kbd> Close</span></div>
      </div>
    </div>
  )
}
