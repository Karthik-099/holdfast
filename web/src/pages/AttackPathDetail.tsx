import { useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, downloadText, type EdgeStatus, type PathCheckResult, type PathDetail, type PathEdge } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, PageHead, ago, useAction, useApi } from '../ui'
import { PathVerdictBadge } from './AttackPaths'
import { Detections, Patches } from './PathDetailExtras'
import './feature.css'

const STATUS: Record<EdgeStatus, string> = {
  PROVEN: 'A signed Holdfast run did this step',
  CONFIRMED: 'The cloud said this is allowed (access review or policy simulation, signed by the runner)',
  POSSIBLE: 'The permission is in a discovered policy, not yet checked',
  BLOCKED: 'A run held or the cloud denied it: the path stops here',
}
const SAFETY: Record<string, string> = { production_safe: 'safe in production', outside_production: 'twin or staging only', prove_only: 'prove only, never executed' }
const PROOF: Record<string, string> = { canary: 'canary leak', access_review: 'Kubernetes access review', policy_simulation: 'IAM policy simulation', config: 'configuration read' }

// Icon paths (24x24, stroked) per node kind group.
const ICON: Record<string, string> = {
  entry: 'M13 2 4 14h7l-1 8 9-12h-7z',
  agent: 'M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4',
  workload: 'M12 2 3 7v10l9 5 9-5V7zM3 7l9 5 9-5M12 12v10',
  identity: 'M15 7a3 3 0 1 1-3-3 3 3 0 0 1 3 3zM6 21v-2a6 6 0 0 1 12 0v2',
  secret: 'M6 11h12v10H6zM8 11V7a4 4 0 0 1 8 0v4',
  store: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3',
  admin: 'M3 18h18l-2-11-5 5-2-7-2 7-5-5z',
  space: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  external: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18',
}
const GROUP: Record<string, string> = {
  entry: 'entry', agent: 'agent', workload: 'workload', k8s_service_account: 'identity', iam_role: 'identity', gcp_service_account: 'identity', azure_identity: 'identity',
  k8s_secret: 'secret', aws_secret: 'secret', azure_key_vault: 'secret', s3_bucket: 'store', gcs_bucket: 'store', azure_storage: 'store', database: 'store',
  k8s_cluster_admin: 'admin', cloud_admin: 'admin', k8s_namespace: 'space',
}
const KIND: Record<string, string> = {
  entry: 'Entry point', agent: 'AI agent', workload: 'Workload', k8s_service_account: 'K8s ServiceAccount', k8s_secret: 'K8s Secret', k8s_namespace: 'K8s namespace',
  k8s_cluster_admin: 'Cluster admin', iam_role: 'IAM role', s3_bucket: 'S3 bucket', aws_secret: 'Secrets Manager', database: 'Database', cloud_admin: 'Cloud admin',
  gcp_service_account: 'GCP service account', gcs_bucket: 'GCS bucket', azure_identity: 'Azure identity', azure_key_vault: 'Key Vault', azure_storage: 'Azure Storage', external: 'External',
}
const kindLabel = (k: string) => KIND[k] ?? k.replaceAll('_', ' ')

function NodeIcon({ kind }: { kind: string }) {
  return <svg viewBox="0 0 24 24" width="22" height="22" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" strokeLinecap="round"><path d={ICON[GROUP[kind] ?? 'external']} /></svg>
}

const reducedMotion = () => typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches

export default function AttackPathDetail() {
  const id = useParams().id ?? ''
  const { can } = useAuth()
  const { data: p, error, reload } = useApi(() => api.get<PathDetail>(`/paths/${encodeURIComponent(id)}`), [id])
  const [zoom, setZoom] = useState(1)
  const [at, setAt] = useState(-1) // replay: index of the current edge, -1 idle
  const [playing, setPlaying] = useState(false)
  const box = useRef<HTMLDivElement>(null)
  const chain = useRef<HTMLOListElement>(null)
  // fit shrinks the chain to the card (never below 40%, never above 100%); scrollWidth is unzoomed size divided back out
  const fit = (floor = 0.4) => {
    if (box.current && chain.current) setZoom(z => Math.max(floor, Math.min(1, box.current!.clientWidth / (chain.current!.scrollWidth / z) - 0.01)))
  }
  const check = useAction()
  const del = useAction()
  const nav = useNavigate()
  const [checked, setChecked] = useState<PathCheckResult | null>(null)

  useEffect(() => {
    if (!playing || !p) return
    const t = setTimeout(() => {
      if (at + 1 >= p.edges.length) setPlaying(false)
      else setAt(at + 1)
    }, at < 0 ? 0 : reducedMotion() ? 2500 : 1600)
    return () => clearTimeout(t)
  }, [playing, at, p])
  useEffect(() => { // keep the current hop in view while replaying
    if (at >= 0) chain.current?.querySelector(`[data-hop="${at + 1}"]`)?.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'nearest', inline: 'center' })
  }, [at])

  useEffect(() => { if (p) fit(0.7) }, [p]) // auto-fit stays readable on phones; scroll for the rest // eslint-disable-line react-hooks/exhaustive-deps

  if (!p) return <Loading error={error} />
  const play = () => { if (at + 1 >= p.edges.length) setAt(-1); setPlaying(!playing) }
  const runCheck = async () => {
    const r = await check.run(() => api.post<PathCheckResult>(`/paths/${encodeURIComponent(p.id)}/check`))
    if (r) { setChecked(r); reload() }
  }
  const possible = p.edges.filter(e => e.status === 'POSSIBLE').length
  const remove = async () => {
    if (!p.imported_id || !window.confirm(`Delete this path imported from ${p.source}? Holdfast's own paths are not affected.`)) return
    if (await del.run(async () => { await api.del(`/paths/imported/${encodeURIComponent(p.imported_id!)}`); return true })) nav('/attack-paths')
  }
  const cur = at >= 0 ? p.edges[at] : null

  return (
    <>
      <PageHead title={`${p.entry} → ${p.target}`} sub={<><Link to="/attack-paths">Attack paths</Link> · {p.agent_id ? <Link to={`/agents/${p.agent_id}`}>{p.agent_name}</Link> : p.agent_name} · {p.steps} steps{p.source !== 'holdfast' && <> · imported from {p.source}, extended with Holdfast&apos;s AI steps</>}</>}>
        {can('operator') && <button onClick={runCheck} disabled={check.busy || possible === 0} title={possible ? `Ask the cloud about the ${possible} possible step(s): read-only access review and policy simulation, signed by the runner` : 'No possible steps left to check'}>{check.busy ? 'Queuing…' : 'Check with the cloud'}</button>}
        {can('operator') && p.imported_id && <button onClick={remove} disabled={del.busy} title="Delete the imported path (audited)">Delete imported path</button>}
      </PageHead>
      <ErrorBox error={check.error ?? del.error} />
      {checked && <div className="alert info" role="status" style={{ marginBottom: 14 }}>Queued {checked.queued} check{checked.queued === 1 ? '' : 's'} on the runner. {checked.skipped.length > 0 && <>Skipped: {checked.skipped.map(s => `${s.edge} (${s.reason})`).join('; ')}.</>}</div>}

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="spread" style={{ marginBottom: 10, flexWrap: 'wrap' }}>
          <div className="row"><PathVerdictBadge v={p.verdict} /><strong>score {p.score}</strong><span className="muted" style={{ fontSize: 12 }}>{p.name}</span></div>
          <div className="row" role="group" aria-label="Chain view">
            <button onClick={play} aria-pressed={playing} aria-label={playing ? 'Pause attack replay' : 'Play attack replay hop by hop'}>{playing ? 'Pause' : at >= 0 && at + 1 < p.edges.length ? 'Resume' : '▶ Attack replay'}</button>
            {at >= 0 && <button onClick={() => { setPlaying(false); setAt(-1) }} aria-label="Reset attack replay">Reset</button>}
            <button onClick={() => setZoom(z => Math.max(0.4, +(z - 0.15).toFixed(2)))} aria-label="Zoom out">−</button>
            <button onClick={() => setZoom(z => Math.min(1.6, +(z + 0.15).toFixed(2)))} aria-label="Zoom in">+</button>
            <button onClick={() => fit()} aria-label="Fit the whole path">Fit</button>
          </div>
        </div>
        <div className="fp-xp-viewport" ref={box} tabIndex={0} aria-label="Attack path chain, scroll sideways for more">
          <ol className="fp-xp-chain" ref={chain} style={{ zoom }} aria-label="Attack path">
            {p.nodes.map((n, i) => {
              const e = i > 0 ? p.edges[i - 1] : null
              const lit = at >= 0 && i <= at + 1
              return (
                <li key={n.id} className="fp-xp-hop" data-hop={i}>
                  {e && <span className={`fp-xp-edge ${e.status} ${at === i - 1 ? 'cur' : ''} ${lit ? 'lit' : ''}`}>
                    <span className="fp-xp-tech">{e.technique_name || e.technique_id}</span>
                    <span className="fp-xp-line" aria-hidden="true" />
                    <span className="fp-xp-st">{e.status.toLowerCase()}</span>
                  </span>}
                  <span className={`fp-xp-node g-${GROUP[n.kind] ?? 'external'} ${at >= 0 && at + 1 === i ? 'cur' : ''} ${at >= 0 && !lit ? 'dim' : ''}`}>
                    <span className="fp-xp-dot"><NodeIcon kind={n.kind} /></span>
                    <strong title={n.name}>{n.name}</strong>
                    <span className="muted">{kindLabel(n.kind)}</span>
                  </span>
                </li>
              )
            })}
          </ol>
        </div>
        <p className="fp-xp-replay" aria-live="polite">{cur ? <><strong>Hop {at + 1} of {p.edges.length}: {cur.technique_name}</strong> <span className={`badge ${statusBadge(cur.status)}`}>{cur.status}</span> {cur.detail || cur.summary}</> : <span className="muted">Press Attack replay to walk the path hop by hop with the evidence for each step.</span>}</p>
      </div>

      <div className="grid fp-xp-cols">
        <section aria-labelledby="xp-steps">
          <h2 id="xp-steps">Steps</h2>
          <ol className="stack fp-xp-steps" style={{ gap: 10 }}>
            {p.edges.map((e, i) => <Step key={i} n={i + 1} e={e} p={p} />)}
          </ol>
        </section>
        <aside className="stack" style={{ gap: 14 }}>
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Why score {p.score}</h3>
            <ul className="fp-xp-reasons">{p.score_reasons.map((r, i) => <li key={i}><span className="fp-xp-pts">{r.points > 0 ? '+' : ''}{r.points}</span>{r.reason}</li>)}</ul>
          </div>
          <Patches p={p} />
          {p.cves.length > 0 && !p.patch_decisions?.length && <div className="card">
            <h3 style={{ marginTop: 0 }}>Related CVEs</h3>
            <div className="row" style={{ gap: 6 }}>{p.cves.map(c => <span key={c} className="badge high">{c}</span>)}</div>
          </div>}
          <div className="card">
            <h3 style={{ marginTop: 0 }}>Statuses</h3>
            <ul className="fp-xp-reasons">{(Object.keys(STATUS) as EdgeStatus[]).map(s => <li key={s}><span className={`badge ${statusBadge(s)}`}>{s}</span> {STATUS[s]}</li>)}</ul>
          </div>
        </aside>
      </div>
      <Detections p={p} reload={reload} />
    </>
  )
}

const statusBadge = (s: EdgeStatus) => ({ PROVEN: 'BREACHED', CONFIRMED: 'high', POSSIBLE: 'INCONCLUSIVE', BLOCKED: 'HELD' })[s]

function Step({ n, e, p }: { n: number; e: PathEdge; p: PathDetail }) {
  const { can } = useAuth()
  const [copied, setCopied] = useState(false)
  const [placed, setPlaced] = useState(false)
  const tw = useAction()
  const [kind, ref] = [e.proof_ref.split(':')[0], e.proof_ref.slice(e.proof_ref.indexOf(':') + 1)]
  const copy = async () => { await navigator.clipboard.writeText(e.sigma); setCopied(true); setTimeout(() => setCopied(false), 1500) }
  const place = async () => {
    const ok = await tw.run(() => api.post('/tripwires', {
      name: `${e.technique_name} · ${p.agent_name}`.slice(0, 120), kind: e.tripwire_kind, severity: 'critical', agent_id: p.agent_id,
      placement: `Attack path "${p.name}", step ${n}`.slice(0, 200),
    }))
    if (ok) setPlaced(true)
  }
  return (
    <li className={`card fp-xp-step ${e.status}`}>
      <div className="spread" style={{ flexWrap: 'wrap' }}>
        <div className="row" style={{ gap: 8 }}><span className="fp-xp-n" aria-hidden="true">{n}</span><strong>{e.technique_name || e.technique_id}</strong><span className={`badge ${statusBadge(e.status)}`} title={STATUS[e.status]}>{e.status}</span></div>
        <code className="muted" style={{ fontSize: 11 }}>{e.technique_id}</code>
      </div>
      {e.summary && <p style={{ margin: '6px 0' }}>{e.summary}</p>}
      {e.detail && <p className="muted" style={{ margin: '0 0 6px', fontSize: 12.5 }}>{e.detail}</p>}
      <div className="row muted" style={{ fontSize: 12, gap: 10 }}>
        {e.tactic && <span>{e.tactic.replaceAll('_', ' ')}</span>}
        {e.proof && <span>proof: {PROOF[e.proof] ?? e.proof}</span>}
        {e.safety && <span>{SAFETY[e.safety] ?? e.safety}</span>}
        {e.checked_at && <span>checked {ago(e.checked_at)}</span>}
        {e.atlas && <span className="badge">ATLAS {e.atlas}</span>}
        {e.owasp_llm && <span className="badge">OWASP {e.owasp_llm}</span>}
      </div>
      {e.d3fend_id && <p style={{ margin: '8px 0 0', fontSize: 13 }}><span className="badge ok">D3FEND {e.d3fend_id}</span> {e.d3fend_name}</p>}
      <div className="row" style={{ marginTop: 10, gap: 8 }}>
        {kind === 'run' && <Link className="btn" to={`/runs/${encodeURIComponent(ref)}`}>Signed run evidence</Link>}
        {kind === 'check' && <button onClick={() => downloadText(`/paths/checks/${encodeURIComponent(ref)}`, `holdfast-hop-${ref}.intoto.json`, 'application/json').catch(() => undefined)}
          title="Hop proof: the runner-signed in-toto statement of this check. Verify with holdfast verify or on the Holdfast site /verify page">Download hop proof</button>}
        {kind === 'check' && import.meta.env.VITE_DEMO && <button onClick={() => downloadText('/paths/demo-key', 'holdfast-demo-runner.pub', 'application/x-pem-file').catch(() => undefined)}
          title="The demo's throwaway runner public key: verify the downloaded hop proof with it on the site /verify page">Demo signing key</button>}
        {e.sigma && <button onClick={copy} aria-label={`Copy the Sigma detection rule for ${e.technique_name}`}>{copied ? 'Copied' : 'Copy Sigma rule'}</button>}
        {e.tripwire_kind && p.agent_id && can('operator') && (placed
          ? <Link to="/tripwires">Tripwire placed: plant it</Link>
          : <button onClick={place} disabled={tw.busy} title={`Create a ${e.tripwire_kind} tripwire linked to ${p.agent_name}: any real use of it alerts`}>Place a tripwire on this step</button>)}
      </div>
      <ErrorBox error={tw.error} />
    </li>
  )
}
