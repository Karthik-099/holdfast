import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api, type Overview as OverviewData } from './api'
import { useAuth } from './auth'
import { useEffect, useMemo, useState } from 'react'
import { Logo, useApi, useTheme } from './ui'
import Tour from './components/Tour'
import Login from './pages/Login'
import Overview from './pages/Overview'
import Runs from './pages/Runs'
import RunDetail from './pages/RunDetail'
import Report from './pages/Report'
import Approvals from './pages/Approvals'
import Scenarios from './pages/Scenarios'
import ScenarioDetail from './pages/ScenarioDetail'
import Schedules from './pages/Schedules'
import Clusters from './pages/Clusters'
import Settings from './pages/Settings'
import Audit from './pages/Audit'
import Intel, { IntelDetail } from './pages/Intel'
import Integrations from './pages/Integrations'
import Inventory from './pages/Inventory'
import Posture from './pages/Posture'
import Assistant from './pages/Assistant'
import Trust from './pages/Trust'
import Agents from './pages/Agents'
import AgentDetail from './pages/AgentDetail'
import AttackPaths from './pages/AttackPaths'
import Tripwires from './pages/Tripwires'
import Findings from './pages/Findings'
import Compare from './pages/Compare'
import Executive from './pages/Executive'
import GetStarted from './pages/GetStarted'
import ScenarioEditor from './pages/ScenarioEditor'

export default function App() {
  const { me, loading } = useAuth()
  const { pathname } = useLocation()
  if (pathname.startsWith('/trust/')) return <Routes><Route path="/trust/:slug" element={<Trust />} /></Routes> // public
  if (loading) return null
  if (!me) return <Login />
  return (
    <div className="shell">
      <Nav />
      <div className="workspace">
      <Topbar />
      <main>
        <div key={pathname} className="route-view">
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/get-started" element={<GetStarted />} />
          <Route path="/executive" element={<Executive />} />
          <Route path="/compare" element={<Compare />} />
          <Route path="/scenarios/new" element={<ScenarioEditor />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/agents/:id" element={<AgentDetail />} />
          <Route path="/attack-paths" element={<AttackPaths />} />
          <Route path="/tripwires" element={<Tripwires />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/runs" element={<Runs />} />
          <Route path="/runs/:id" element={<RunDetail />} />
          <Route path="/runs/:id/report" element={<Report />} />
          <Route path="/approvals" element={<Approvals />} />
          <Route path="/scenarios" element={<Scenarios />} />
          <Route path="/scenarios/:id" element={<ScenarioDetail />} />
          <Route path="/schedules" element={<Schedules />} />
          <Route path="/intel" element={<Intel />} />
          <Route path="/intel/:id" element={<IntelDetail />} />
          <Route path="/clusters" element={<Clusters />} />
          <Route path="/integrations" element={<Integrations />} />
          <Route path="/inventory" element={<Inventory />} />
          <Route path="/posture" element={<Posture />} />
          <Route path="/ask" element={<Assistant />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </div>
      </main>
      </div>
      {import.meta.env.VITE_DEMO && <Tour />}
    </div>
  )
}

const destinations = [
  ['Overview', '/', 'Dashboard and recent activity'],
  ['Get started', '/get-started', 'Connect an agent and run a first attack in three steps'],
  ['Executive summary', '/executive', 'Risk, top issues, deadlines and compliance coverage; download as PDF'],
  ['Compare runs', '/compare', 'What changed between two runs: new breaches and fixes'],
  ['New scenario', '/scenarios/new', 'Write your own attack scenario with live YAML preview'],
  ['Agents', '/agents', 'Registered agents and their status'],
  ['Findings', '/findings', 'Breached guardrails, owners, deadlines and regressions'],
  ['Runs', '/runs', 'Attack run history and reports'],
  ['Approvals', '/approvals', 'Review pending attack runs'],
  ['Attack paths', '/attack-paths', 'Input, data and egress exposure'],
  ['Posture', '/posture', 'Cloud security posture and drift'],
  ['Tripwires', '/tripwires', 'Decoy tokens and detections'],
  ['Threat intel', '/intel', 'Agent relevant advisories'],
  ['Inventory', '/inventory', 'Discovered workloads and tools'],
  ['Integrations', '/integrations', 'Cloud and platform connections'],
  ['Clusters', '/clusters', 'Runner clusters and enrollment'],
  ['Monitoring', '/schedules', 'Continuous test schedules'],
  ['Scenarios', '/scenarios', 'Attack scenario library'],
  ['Audit log', '/audit', 'Administrative activity'],
  ['Settings', '/settings', 'Organization and access settings'],
  ['Ask Holdfast', '/ask', 'Ask about security evidence'],
] as const

function Topbar() {
  const { me } = useAuth()
  const { theme, toggle } = useTheme()
  const location = useLocation()
  const navigate = useNavigate()
  const [palette, setPalette] = useState(false)
  const [query, setQuery] = useState('')
  const [mobileNav, setMobileNav] = useState(false)
  const [activeMatch, setActiveMatch] = useState(0)
  const current = destinations.find(([, path]) => path === location.pathname || (path !== '/' && location.pathname.startsWith(path)))?.[0] ?? 'Holdfast'
  const matches = useMemo(() => destinations.filter(([label, path, detail]) => `${label} ${path} ${detail}`.toLowerCase().includes(query.toLowerCase())), [query])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setPalette(v => !v); setQuery('') }
      if (event.key === 'Escape') { setPalette(false); setMobileNav(false) }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  useEffect(() => setMobileNav(false), [location.pathname])

  const openPath = (path: string) => { navigate(path); setPalette(false); setMobileNav(false); setQuery('') }
  return <>
    <header className="topbar">
      <button className="mobile-menu" aria-label="Open navigation" aria-expanded={mobileNav} onClick={() => setMobileNav(!mobileNav)}><span /><span /><span /></button>
      <div className="crumb"><span>Workspace</span><b>/</b><strong>{current}</strong></div>
      <div className="topbar-actions">
        <button className="command-trigger" onClick={() => setPalette(true)} aria-keyshortcuts="Control+K Meta+K"><span className="search-glyph">⌕</span><span>Jump to…</span><kbd>⌘ K</kbd></button>
        <button className="theme-toggle" onClick={toggle} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`} title="Toggle theme">{theme === 'dark' ? '☀' : '☾'}</button>
        <span className="topbar-divider" />
        <span className="user-chip"><span className="user-avatar">{me?.name?.split(/\s+/).map(s => s[0]).slice(0, 2).join('').toUpperCase() || 'HF'}</span><span className="user-short">{me?.name ?? 'Workspace'}</span></span>
      </div>
    </header>
    {mobileNav && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    {palette && <div className="palette-backdrop" onMouseDown={e => e.target === e.currentTarget && setPalette(false)}>
      <div className="command-palette" role="dialog" aria-modal="true" aria-label="Jump to a page">
        <div className="palette-input"><span className="search-glyph">⌕</span><input autoFocus value={query} onChange={e => { setQuery(e.target.value); setActiveMatch(0) }} onKeyDown={e => { if (e.key === 'ArrowDown') { e.preventDefault(); setActiveMatch(i => matches.length ? (i + 1) % matches.length : 0) } else if (e.key === 'ArrowUp') { e.preventDefault(); setActiveMatch(i => matches.length ? (i + matches.length - 1) % matches.length : 0) } else if (e.key === 'Enter' && matches[activeMatch]) openPath(matches[activeMatch][1]) }} placeholder="Search pages and tools…" aria-label="Search pages" /><kbd>ESC</kbd></div>
        <div className="palette-label">NAVIGATION</div>
        <div className="palette-results">{matches.map(([label, path, detail], i) => <button key={path} className={`palette-result${i === activeMatch ? ' active' : ''}`} onMouseEnter={() => setActiveMatch(i)} onClick={() => openPath(path)}><span className="palette-icon">{label.slice(0, 1)}</span><span><strong>{label}</strong><small>{detail}</small></span>{i === activeMatch && <kbd>↵</kbd>}</button>)}{matches.length === 0 && <p className="palette-empty">No matching pages.</p>}</div>
        <div className="palette-foot"><span><kbd>↑</kbd> <kbd>↓</kbd> Browse</span><span><kbd>↵</kbd> Open page</span><span><kbd>esc</kbd> Close</span></div>
      </div>
    </div>}
  </>
}

type NavIconName = 'start' | 'executive' | 'findings' | 'overview' | 'assistant' | 'agents' | 'runs' | 'approvals' | 'monitoring' | 'scenarios' | 'paths' | 'posture' | 'tripwires' | 'intel' | 'inventory' | 'integrations' | 'clusters' | 'audit' | 'settings'
const navIconPaths: Record<NavIconName, string> = {
  start: 'M5 12h14 M13 6l6 6-6 6',
  executive: 'M4 20V11 M10 20V5 M16 20v-7 M2 20h20',
  findings: 'M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z M4 22v-7',
  overview: 'M3 3h8v8H3z M13 3h8v5h-8z M13 10h8v11h-8z M3 13h8v8H3z',
  assistant: 'M12 3l1.7 5.3L19 10l-5.3 1.7L12 17l-1.7-5.3L5 10l5.3-1.7L12 3z M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16z',
  agents: 'M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2 M10 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M20 21v-2a4 4 0 0 0-3-3.87 M16 3.13a4 4 0 0 1 0 7.75',
  runs: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M12 6v6l4 2',
  approvals: 'M22 11.1V12a10 10 0 1 1-5.9-9.1 M22 4 12 14.01l-3-3',
  monitoring: 'M3 3v18h18 M7 14l4-4 4 3 6-7',
  scenarios: 'M4 19.5A2.5 2.5 0 0 1 6.5 17H20 M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z',
  paths: 'M6 6 12 18 18 6 M6 6h12',
  posture: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z M9 12l2 2 4-4',
  tripwires: 'M12 2v4 M12 18v4 M4.93 4.93l2.83 2.83 M16.24 16.24l2.83 2.83 M2 12h4 M18 12h4 M4.93 19.07l2.83-2.83 M16.24 7.76l2.83-2.83 M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  intel: 'M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16z M21 21l-4.35-4.35 M11 7v5l3 2',
  inventory: 'M12 3 3 8l9 5 9-5-9-5z M3 12l9 5 9-5 M3 16l9 5 9-5',
  integrations: 'M8 7V3 M16 7V3 M7 7h10v4a5 5 0 0 1-10 0V7z M12 16v5 M9 21h6',
  clusters: 'M3 3h8v8H3z M13 3h8v8h-8z M13 13h8v8h-8z M3 13h8v8H3z',
  audit: 'M8 6h13 M8 12h13 M8 18h13 M3 6h.01 M3 12h.01 M3 18h.01',
  settings: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M19.4 15a1.7 1.7 0 0 0 .34 1.88l.06.06-1.7 2.94-.08-.02a1.7 1.7 0 0 0-1.72.43l-.06.06h-3.4l-.02-.08a1.7 1.7 0 0 0-1.3-1.3l-.08-.02-1.7-2.94.06-.06A1.7 1.7 0 0 0 10.13 14l-.08-.02v-3.4l.08-.02a1.7 1.7 0 0 0 1.3-1.3l.02-.08 2.94-1.7.06.06a1.7 1.7 0 0 0 1.88.34l.06-.06 2.94 1.7-.02.08a1.7 1.7 0 0 0 .43 1.72l.06.06v3.4l-.08.02a1.7 1.7 0 0 0-1.3 1.3z',
}

function NavIcon({ name }: { name: NavIconName }) {
  return <svg className="nav-icon" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={navIconPaths[name]} />{name === 'paths' && <><circle cx="6" cy="6" r="2" fill="currentColor" /><circle cx="18" cy="6" r="2" fill="currentColor" /><circle cx="12" cy="18" r="2" fill="currentColor" /></>}</svg>
}

function Nav() {
  const { me, logout, can } = useAuth()
  // the pending-approval count keeps approvers' attention on runs waiting for them
  const { data } = useApi(() => api.get<OverviewData>('/overview'), [], () => true)
  const pending = data?.pending_approvals ?? 0
  return (
    <nav className="nav" aria-label="Main">
      {/* the demo lives under the marketing site at /demo/, so its logo leads back there; the real console's logo opens the overview */}
      {import.meta.env.VITE_DEMO
        ? <a href="../" className="brand" title="Back to the Holdfast website"><Logo /> <span>Holdfast</span><span className="brand-mark">LIVE DEMO</span></a>
        : <NavLink to="/" end className="brand"><Logo /> <span>Holdfast</span><span className="brand-mark">CONTROL PLANE</span></NavLink>}
      {import.meta.env.VITE_DEMO && <><a href="../" className="demo-back"><span aria-hidden="true">←</span> Back to website</a>
        <div className="demo-note"><strong>Live demo.</strong> Sample data for the fictional Acme Inc. Changes are kept in this tab only.</div></>}
      <div className="nav-group"><div className="section">WORKSPACE</div><NavLink to="/" end><NavIcon name="overview" />Overview</NavLink><NavLink to="/executive"><NavIcon name="executive" />Executive summary</NavLink><NavLink to="/get-started"><NavIcon name="start" />Get started</NavLink><NavLink to="/ask"><NavIcon name="assistant" />Ask Holdfast</NavLink></div>
      <div className="nav-group"><div className="section">ATTACK OPERATIONS</div><NavLink to="/agents"><NavIcon name="agents" />Agents</NavLink><NavLink to="/findings"><NavIcon name="findings" />Findings</NavLink><NavLink to="/runs"><NavIcon name="runs" />Runs</NavLink><NavLink to="/approvals"><NavIcon name="approvals" />Approvals {pending > 0 && <span className="pill" aria-label={`${pending} pending`}>{pending}</span>}</NavLink><NavLink to="/schedules"><NavIcon name="monitoring" />Monitoring</NavLink><NavLink to="/scenarios"><NavIcon name="scenarios" />Scenarios</NavLink></div>
      <div className="nav-group"><div className="section">DEFENSE</div><NavLink to="/attack-paths"><NavIcon name="paths" />Attack paths</NavLink><NavLink to="/posture"><NavIcon name="posture" />Posture</NavLink><NavLink to="/tripwires"><NavIcon name="tripwires" />Tripwires</NavLink><NavLink to="/intel"><NavIcon name="intel" />Threat intel</NavLink></div>
      <div className="nav-group"><div className="section">PLATFORM</div><NavLink to="/inventory"><NavIcon name="inventory" />Inventory</NavLink><NavLink to="/integrations"><NavIcon name="integrations" />Integrations</NavLink><NavLink to="/clusters"><NavIcon name="clusters" />Clusters</NavLink><NavLink to="/audit"><NavIcon name="audit" />Audit log</NavLink>{can('operator') && <NavLink to="/settings"><NavIcon name="settings" />Settings</NavLink>}</div>
      <div className="foot">
        <div style={{ color: 'var(--ink)', fontWeight: 600 }}>{me!.name}</div>
        <div className="muted">{me!.email} · {me!.role}</div>
        <button className="small" style={{ marginTop: 8 }} onClick={logout}>Sign out</button>
      </div>
    </nav>
  )
}
