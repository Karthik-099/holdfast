import { NavLink, Navigate, Route, Routes, useLocation } from 'react-router-dom'
import { api, type Overview as OverviewData } from './api'
import { useAuth } from './auth'
import { Logo, useApi } from './ui'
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

export default function App() {
  const { me, loading } = useAuth()
  const { pathname } = useLocation()
  if (pathname.startsWith('/trust/')) return <Routes><Route path="/trust/:slug" element={<Trust />} /></Routes> // public
  if (loading) return null
  if (!me) return <Login />
  return (
    <div className="shell">
      <Nav />
      <main>
        <Routes>
          <Route path="/" element={<Overview />} />
          <Route path="/agents" element={<Agents />} />
          <Route path="/agents/:id" element={<AgentDetail />} />
          <Route path="/attack-paths" element={<AttackPaths />} />
          <Route path="/tripwires" element={<Tripwires />} />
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
      </main>
    </div>
  )
}

function Nav() {
  const { me, logout, can } = useAuth()
  // the pending-approval count keeps approvers' attention on runs waiting for them
  const { data } = useApi(() => api.get<OverviewData>('/overview'), [], () => true)
  const pending = data?.pending_approvals ?? 0
  return (
    <nav className="nav" aria-label="Main">
      <div className="brand"><Logo /> Holdfast</div>
      {import.meta.env.VITE_DEMO && <div className="demo-note"><strong>Live demo.</strong> Sample data for the fictional Acme Inc. Changes are kept in this tab only.</div>}
      <NavLink to="/" end>Overview</NavLink>
      <NavLink to="/ask">Ask Holdfast</NavLink>
      <div className="section">Attack</div>
      <NavLink to="/agents">Agents</NavLink>
      <NavLink to="/runs">Runs</NavLink>
      <NavLink to="/approvals">Approvals {pending > 0 && <span className="pill" aria-label={`${pending} pending`}>{pending}</span>}</NavLink>
      <NavLink to="/schedules">Monitoring</NavLink>
      <NavLink to="/scenarios">Scenarios</NavLink>
      <div className="section">Defend</div>
      <NavLink to="/attack-paths">Attack paths</NavLink>
      <NavLink to="/posture">Posture</NavLink>
      <NavLink to="/tripwires">Tripwires</NavLink>
      <NavLink to="/intel">Threat intel</NavLink>
      <div className="section">Platform</div>
      <NavLink to="/inventory">Inventory</NavLink>
      <NavLink to="/integrations">Integrations</NavLink>
      <NavLink to="/clusters">Clusters</NavLink>
      <NavLink to="/audit">Audit log</NavLink>
      {can('operator') && <NavLink to="/settings">Settings</NavLink>}
      <div className="foot">
        <div style={{ color: 'var(--ink)', fontWeight: 600 }}>{me!.name}</div>
        <div className="muted">{me!.email} · {me!.role}</div>
        <button className="small" style={{ marginTop: 8 }} onClick={logout}>Sign out</button>
      </div>
    </nav>
  )
}
