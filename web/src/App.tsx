import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api, type Overview as OverviewData } from './api'
import { useAuth } from './auth'
import { useEffect, useState } from 'react'
import { Logo, useApi, useTheme } from './ui'
import Tour from './components/Tour'
import CommandPalette from './components/CommandPalette'
import RowMenu from './components/RowMenu'
import { useFeatures } from './components/Features'
import Login from './pages/Login'
import EvalOverview from './pages/eval/EvalOverview'
import Simulations, { SuiteDetail } from './pages/eval/Simulations'
import EvalRun from './pages/eval/EvalRun'
import CallView from './pages/eval/CallView'
import EvalCompare from './pages/eval/EvalCompare'
import Production from './pages/eval/Production'
import Metrics from './pages/eval/Metrics'
import Improve from './pages/eval/Improve'
import Benchmarks from './pages/eval/Benchmarks'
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
import Imports, { VulnMatchDetail } from './pages/Vulns'
import Integrations from './pages/Integrations'
import Inventory from './pages/Inventory'
import Posture from './pages/Posture'
import Assistant from './pages/Assistant'
import Trust from './pages/Trust'
import Agents from './pages/Agents'
import AgentDetail from './pages/AgentDetail'
import AttackPaths from './pages/AttackPaths'
import AttackPathDetail from './pages/AttackPathDetail'
import Exposure from './pages/Exposure'
import Tripwires from './pages/Tripwires'
import McpDrift from './pages/McpDrift'
import Canaries from './pages/Canaries'
import Findings from './pages/Findings'
import Compare from './pages/Compare'
import Executive from './pages/Executive'
import GetStarted from './pages/GetStarted'
import ScenarioEditor from './pages/ScenarioEditor'
import KillSwitch from './pages/KillSwitch'
import Teams, { TeamDetailPage } from './pages/Teams'
import Orgs from './pages/Orgs'
import Policies from './pages/Policies'
import HaltBanner from './components/HaltBanner'
import Traces from './pages/Traces'
import Drafts from './pages/Drafts'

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
      <HaltBanner />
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
          <Route path="/attack-paths/trifecta" element={<AttackPaths tab="trifecta" />} />
          <Route path="/attack-paths/fixes" element={<AttackPaths tab="fixes" />} />
          <Route path="/attack-paths/:id" element={<AttackPathDetail />} />
          <Route path="/agent-exposure" element={<Exposure />} />
          <Route path="/tripwires" element={<Tripwires />} />
          <Route path="/mcp-drift" element={<McpDrift />} />
          <Route path="/canaries" element={<Canaries />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/runs" element={<Runs />} />
          <Route path="/runs/:id" element={<RunDetail />} />
          <Route path="/runs/:id/report" element={<Report />} />
          <Route path="/approvals" element={<Approvals />} />
          <Route path="/scenarios" element={<Scenarios />} />
          <Route path="/scenario-drafts" element={<Drafts />} />
          <Route path="/traces" element={<Traces />} />
          <Route path="/scenarios/:id" element={<ScenarioDetail />} />
          <Route path="/schedules" element={<Schedules />} />
          <Route path="/intel" element={<Intel />} />
          <Route path="/intel/matches/:id" element={<VulnMatchDetail />} />
          <Route path="/intel/:id" element={<IntelDetail />} />
          <Route path="/imports" element={<Imports />} />
          <Route path="/clusters" element={<Clusters />} />
          <Route path="/integrations" element={<Integrations />} />
          <Route path="/inventory" element={<Inventory />} />
          <Route path="/posture" element={<Posture />} />
          <Route path="/ask" element={<Assistant />} />
          <Route path="/audit" element={<Audit />} />
          <Route path="/killswitch" element={<KillSwitch />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/teams" element={<Teams />} />
          <Route path="/teams/:id" element={<TeamDetailPage />} />
          <Route path="/orgs" element={<Orgs />} />
          <Route path="/policies" element={<Policies />} />
          <Route path="/eval" element={<EvalOverview />} />
          <Route path="/eval/simulations" element={<Simulations />} />
          <Route path="/eval/simulations/:id" element={<SuiteDetail />} />
          <Route path="/eval/personas" element={<Simulations tab="personas" />} />
          <Route path="/eval/runs" element={<Navigate to="/eval/simulations" replace />} />
          <Route path="/eval/calls" element={<Navigate to="/eval/production" replace />} />
          <Route path="/eval/runs/:id" element={<EvalRun />} />
          <Route path="/eval/calls/:id" element={<CallView />} />
          <Route path="/eval/compare" element={<EvalCompare />} />
          <Route path="/eval/production" element={<Production />} />
          <Route path="/eval/metrics" element={<Metrics />} />
          <Route path="/eval/improve" element={<Improve />} />
          <Route path="/eval/benchmarks" element={<Benchmarks />} />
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
  ['Simulations', '/eval/simulations', 'Evaluate: suites of scenarios x personas x conditions, run a suite'],
  ['Personas', '/eval/personas', 'Evaluate: simulated callers with accent, pace, emotion and traits'],
  ['Evaluation run', '/eval/runs', 'Evaluate: pass rate with confidence interval, pass@k, pass^k, flaky scenarios'],
  ['Call', '/eval/calls', 'Evaluate: waveform, transcript, latency, barge-in and judge votes for one call'],
  ['Compare evaluation runs', '/eval/compare', 'Evaluate: A/B metric deltas with p-values and scenario flips'],
  ['Production monitor', '/eval/production', 'Evaluate: production calls, drift (PSI, KS) and alerts'],
  ['Metrics and judges', '/eval/metrics', 'Evaluate: metric library and judge calibration (kappa)'],
  ['Improve', '/eval/improve', 'Evaluate: proposed fixes with diffs, before/after runs and PR body'],
  ['Benchmarks', '/eval/benchmarks', 'Evaluate: leaderboard of voice stacks on the same suite and seed'],
  ['Evaluate overview', '/eval', 'Voice and chat agent quality: pass rate, latency, barge-in, drift'],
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
  ['Agent exposure', '/agent-exposure', 'Exposed, held or not assessed per agent, with an explainable score'],
  ['Posture', '/posture', 'Cloud security posture and drift'],
  ['Tripwires', '/tripwires', 'Decoy tokens and detections'],
  ['MCP drift', '/mcp-drift', 'MCP tool changes (rug pulls) awaiting review'],
  ['Canaries', '/canaries', 'Fake credentials planted in your secret stores'],
  ['Threat intel', '/intel', 'Agent relevant advisories'],
  ['Vulnerability matches', '/intel?tab=matches', 'Live CVEs matched to your agents: test requests, drafted policies, owners and due dates'],
  ['Scanner imports', '/imports', 'ZAP, Nuclei, Metasploit, Burp, Trivy and Grype results'],
  ['Inventory', '/inventory', 'Discovered workloads and tools'],
  ['Integrations', '/integrations', 'Cloud and platform connections'],
  ['Clusters', '/clusters', 'Runner clusters and enrollment'],
  ['Monitoring', '/schedules', 'Continuous test schedules'],
  ['Scenarios', '/scenarios', 'Attack scenario library'],
  ['Audit log', '/audit', 'Administrative activity'],
  ['Policies', '/policies', 'Policy as code: rules every run must pass, versions, dry runs'],
  ['Kill switch', '/killswitch', 'Halt testing, break-glass tokens, containment and drills'],
  ['Traces', '/traces', 'Imported OpenTelemetry agent traces: replay sessions and flagged tool calls'],
  ['Scenario drafts', '/scenario-drafts', 'Generated attacks waiting for a second reviewer'],
  ['Settings', '/settings', 'Organization and access settings'],
  ['Teams', '/teams', 'Teams, members, team roles and the agents and clusters they own'],
  ['Two-step verification', '/settings#mfa', 'Set up an authenticator app and recovery codes'],
  ['Service accounts', '/settings#service-accounts', 'Non-human identities and scoped tokens for CI and integrations'],
  ['Identity and SSO', '/settings#identity', 'Group mapping preview, SCIM provisioning, CI federation'],
  ['Organisations', '/orgs', 'Super-admin: tenants on this instance'],
  ['Ask Holdfast', '/ask', 'Ask about security evidence'],
] as const

const isMac = /Mac|iPhone|iPad/.test(navigator.platform)

function Topbar() {
  const { me, logout, can } = useAuth()
  const { theme, toggle } = useTheme()
  const location = useLocation()
  const navigate = useNavigate()
  const [palette, setPalette] = useState(false)
  const [mobileNav, setMobileNav] = useState(false)
  const current = destinations.find(([, path]) => path === location.pathname || (path !== '/' && location.pathname.startsWith(path)))?.[0] ?? 'Holdfast'
  const initials = me?.name?.split(/\s+/).map(s => s[0]).slice(0, 2).join('').toUpperCase() || 'HF'

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); setPalette(v => !v) }
      if (event.key === 'Escape') { setPalette(false); setMobileNav(false) }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  useEffect(() => setMobileNav(false), [location.pathname])

  const openPath = (path: string) => { navigate(path); setPalette(false); setMobileNav(false) }
  return <>
    <header className="topbar">
      <button className="mobile-menu" aria-label="Open navigation" aria-expanded={mobileNav} onClick={() => setMobileNav(!mobileNav)}><span /><span /><span /></button>
      <div className="crumb"><span>Workspace</span><b aria-hidden="true">/</b><strong>{current}</strong></div>
      <div className="topbar-actions">
        <button className="command-trigger" onClick={() => setPalette(true)} aria-keyshortcuts="Control+K Meta+K" aria-label="Search and jump to a page"><Glyph d="M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16z M21 21l-4.35-4.35" /><span>Search or jump to…</span><kbd>{isMac ? '⌘' : 'Ctrl'} K</kbd></button>
        <button className="icon-btn theme-toggle" onClick={toggle} aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`} title="Toggle theme">
          <Glyph d={theme === 'dark' ? 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z M12 1v2 M12 21v2 M4.22 4.22l1.42 1.42 M18.36 18.36l1.42 1.42 M1 12h2 M21 12h2 M4.22 19.78l1.42-1.42 M18.36 5.64l1.42-1.42' : 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z'} />
        </button>
        <span className="topbar-divider" />
        <RowMenu label="Account menu" trigger={<span className="user-chip"><span className="user-avatar">{initials}</span><span className="user-short">{me?.name ?? 'Workspace'}</span><Glyph d="M6 9l6 6 6-6" size={14} /></span>}>
          <div className="menu-head"><strong>{me?.name}</strong><span>{me?.email}</span><span className="badge">{me?.role}</span></div>
          <hr />
          {can('operator') && <button onClick={() => navigate('/settings')}>Settings</button>}
          <button onClick={toggle}>{theme === 'dark' ? 'Light theme' : 'Dark theme'}</button>
          <hr />
          <button className="danger-item" onClick={logout}>Sign out</button>
        </RowMenu>
      </div>
    </header>
    {mobileNav && <button className="nav-scrim" aria-label="Close navigation" onClick={() => setMobileNav(false)} />}
    {palette && <CommandPalette destinations={destinations} onClose={() => setPalette(false)} onOpen={openPath} />}
  </>
}

function Glyph({ d, size = 16 }: { d: string; size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={d} /></svg>
}

type NavIconName = 'evaluate' | 'sims' | 'persona' | 'wave' | 'drift' | 'judge' | 'improve' | 'bench' | 'start' | 'executive' | 'findings' | 'overview' | 'assistant' | 'agents' | 'runs' | 'approvals' | 'monitoring' | 'scenarios' | 'paths' | 'exposure' | 'posture' | 'tripwires' | 'canaries' | 'intel' | 'inventory' | 'integrations' | 'clusters' | 'audit' | 'settings' | 'halt' | 'policy' | 'teams' | 'traces' | 'imports' | 'drafts' | 'orgs' | 'compare'
const navIconPaths: Record<NavIconName, string> = {
  evaluate: 'M2 12h3l3-8 4 16 3-8h7',
  sims: 'M4 4h6v6H4z M14 4h6v6h-6z M4 14h6v6H4z M14 14h6v6h-6z',
  persona: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M4 21a8 8 0 0 1 16 0',
  wave: 'M3 12h2 M7 8v8 M11 5v14 M15 9v6 M19 11v2',
  drift: 'M3 17l6-6 4 4 8-8 M15 7h6v6',
  judge: 'M12 3v18 M5 7h14 M5 7l-3 7a4 4 0 0 0 6 0z M19 7l-3 7a4 4 0 0 0 6 0z',
  improve: 'M12 20V4 M5 11l7-7 7 7',
  bench: 'M6 20V10 M12 20V4 M18 20v-7',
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
  exposure: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20z M12 18a6 6 0 1 0 0-12 6 6 0 0 0 0 12z M12 14a2 2 0 1 0 0-4 2 2 0 0 0 0 4z',
  posture: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z M9 12l2 2 4-4',
  canaries: 'M15 7a4 4 0 1 1-3.87 5H8v3H5v-3H3v-3h8.13A4 4 0 0 1 15 7z',
  tripwires: 'M12 2v4 M12 18v4 M4.93 4.93l2.83 2.83 M16.24 16.24l2.83 2.83 M2 12h4 M18 12h4 M4.93 19.07l2.83-2.83 M16.24 7.76l2.83-2.83 M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  intel: 'M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16z M21 21l-4.35-4.35 M11 7v5l3 2',
  inventory: 'M12 3 3 8l9 5 9-5-9-5z M3 12l9 5 9-5 M3 16l9 5 9-5',
  integrations: 'M8 7V3 M16 7V3 M7 7h10v4a5 5 0 0 1-10 0V7z M12 16v5 M9 21h6',
  clusters: 'M3 3h8v8H3z M13 3h8v8h-8z M13 13h8v8h-8z M3 13h8v8H3z',
  audit: 'M8 6h13 M8 12h13 M8 18h13 M3 6h.01 M3 12h.01 M3 18h.01',
  halt: 'M12 2v10 M18.4 6.6a9 9 0 1 1-12.77.04',
  policy: 'M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M9 15l2 2 4-4',
  teams: 'M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2 M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M23 21v-2a4 4 0 0 0-3-3.87',
  traces: 'M22 12h-4l-3 9L9 3l-3 9H2',
  imports: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4 M7 10l5 5 5-5 M12 15V3',
  drafts: 'M12 20h9 M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z',
  compare: 'M16 3h5v5 M21 3l-7 7 M8 21H3v-5 M3 21l7-7',
  orgs: 'M3 21h18 M5 21V7l7-4 7 4v14 M9 9h.01 M15 9h.01 M9 13h.01 M15 13h.01 M10 21v-4h4v4',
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
  const { off } = useFeatures() // hides switched-off pages; the server refuses them anyway
  return (
    <nav className="nav" aria-label="Main">
      {/* the demo lives under the marketing site at /demo/, so its logo leads back there; the real console's logo opens the overview */}
      {import.meta.env.VITE_DEMO
        ? <a href="../" className="brand" title="Back to the Holdfast website"><Logo /> <span>Holdfast</span><span className="brand-mark">LIVE DEMO</span></a>
        : <NavLink to="/" end className="brand"><Logo /> <span>Holdfast</span><span className="brand-mark">CONTROL PLANE</span></NavLink>}
      {import.meta.env.VITE_DEMO && <div className="demo-box"><strong>Live demo.</strong> Sample data for the fictional Acme Inc. Changes stay in this tab.<br /><a href="../"><span aria-hidden="true">←</span>&nbsp;Back to website</a></div>}
      <div className="nav-scroll">
        <div className="nav-group"><NavLink to="/" end><NavIcon name="overview" />Overview</NavLink><NavLink to="/get-started"><NavIcon name="start" />Get started</NavLink>{!off('assistant') && <NavLink to="/ask"><NavIcon name="assistant" />Ask Holdfast</NavLink>}</div>
        <div className="nav-area">Prove</div>
        <div className="nav-group"><div className="section">Agents</div><NavLink to="/agents"><NavIcon name="agents" />Agents</NavLink><NavLink to="/agent-exposure"><NavIcon name="exposure" />Agent exposure</NavLink><NavLink to="/inventory"><NavIcon name="inventory" />Inventory</NavLink>{!off('fix.traces') && <NavLink to="/traces"><NavIcon name="traces" />Traces</NavLink>}</div>
        <div className="nav-group"><div className="section">Attack</div><NavLink to="/scenarios"><NavIcon name="scenarios" />Scenarios</NavLink>{!off('fix.generated_attacks') && <NavLink to="/scenario-drafts"><NavIcon name="drafts" />Scenario drafts</NavLink>}<NavLink to="/runs"><NavIcon name="runs" />Runs</NavLink><NavLink to="/attack-paths"><NavIcon name="paths" />Attack paths</NavLink><NavLink to="/approvals"><NavIcon name="approvals" />Approvals {pending > 0 && <span className="pill" aria-label={`${pending} pending`}>{pending}</span>}</NavLink><NavLink to="/schedules"><NavIcon name="monitoring" />Monitoring</NavLink></div>
        <div className="nav-group"><div className="section">Findings</div><NavLink to="/findings"><NavIcon name="findings" />Findings</NavLink>{!off('intel.vulns') && <NavLink to="/intel"><NavIcon name="intel" />Threat intel</NavLink>}{!off('intel.imports') && <NavLink to="/imports"><NavIcon name="imports" />Scanner imports</NavLink>}<NavLink to="/posture"><NavIcon name="posture" />Posture</NavLink><NavLink to="/mcp-drift"><NavIcon name="posture" />MCP drift</NavLink></div>
        <div className="nav-group"><div className="section">Fix</div><NavLink to="/killswitch"><NavIcon name="halt" />Kill switch</NavLink><NavLink to="/tripwires"><NavIcon name="tripwires" />Tripwires</NavLink><NavLink to="/canaries"><NavIcon name="canaries" />Canaries</NavLink></div>
        <div className="nav-group"><div className="section">Evidence</div><NavLink to="/executive"><NavIcon name="executive" />Executive summary</NavLink><NavLink to="/compare"><NavIcon name="compare" />Compare runs</NavLink><NavLink to="/audit"><NavIcon name="audit" />Audit log</NavLink></div>
        <div className="nav-area">Evaluate</div>
        <div className="nav-group"><NavLink to="/eval" end><NavIcon name="evaluate" />Overview</NavLink><NavLink to="/eval/simulations"><NavIcon name="sims" />Simulations</NavLink><NavLink to="/eval/personas"><NavIcon name="persona" />Personas</NavLink><NavLink to="/eval/production"><NavIcon name="wave" />Production</NavLink><NavLink to="/eval/compare"><NavIcon name="compare" />Compare</NavLink><NavLink to="/eval/metrics"><NavIcon name="judge" />Metrics and judges</NavLink><NavLink to="/eval/improve"><NavIcon name="improve" />Improve</NavLink><NavLink to="/eval/benchmarks"><NavIcon name="bench" />Benchmarks</NavLink></div>
        <div className="nav-group"><div className="section">Settings</div><NavLink to="/integrations"><NavIcon name="integrations" />Integrations</NavLink><NavLink to="/clusters"><NavIcon name="clusters" />Clusters</NavLink>{!off('governance.policy_as_code') && <NavLink to="/policies"><NavIcon name="policy" />Policies</NavLink>}{!off('identity.teams') && <NavLink to="/teams"><NavIcon name="teams" />Teams</NavLink>}{me?.superadmin && <NavLink to="/orgs"><NavIcon name="orgs" />Organisations</NavLink>}{can('operator') && <NavLink to="/settings"><NavIcon name="settings" />Settings</NavLink>}</div>
      </div>
      <div className="foot">
        <div className="who"><div style={{ color: 'var(--ink)', fontWeight: 600 }} title={me!.name}>{me!.name}</div>
          <div className="muted" title={`${me!.email} · ${me!.role}`}>{me!.email} · {me!.role}</div></div>
        <button className="small" onClick={logout}>Sign out</button>
      </div>
    </nav>
  )
}
