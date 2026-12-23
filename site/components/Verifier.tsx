'use client'
import { useEffect, useState } from 'react'
import { isZip, support, verifyAttestation, verifyPack, VerifyError, type Result } from '@/lib/verify'
import { sampleAttestation, sampleKey, samplePackB64, samplePackKey } from '@/lib/verify-sample'

// Everything stays in this tab: files are read with FileReader-style Blob APIs and checked with WebCrypto.
// Payload fields are rendered as React text only, never as HTML.

type State = { r: Result } | { err: string } | null

const fromB64 = (s: string) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
const MaxInput = 256 << 20

function Row({ k, v }: { k: string; v?: string | number | null }) {
  if (v === undefined || v === null || v === '') return null
  return <><dt>{k}</dt><dd>{String(v)}</dd></>
}
function List({ k, v }: { k: string; v?: string[] }) {
  if (!v?.length) return null
  return <><dt>{k}</dt><dd><ul>{v.map((x, i) => <li key={i}>{String(x)}</li>)}</ul></dd></>
}

export default function Verifier() {
  const [doc, setDoc] = useState('')
  const [zip, setZip] = useState<{ name: string; bytes: Uint8Array } | null>(null)
  const [key, setKey] = useState('')
  const [state, setState] = useState<State>(null)
  const [busy, setBusy] = useState(false)
  const [unsupported, setUnsupported] = useState<string | null>(null)
  const [over, setOver] = useState(false)
  useEffect(() => setUnsupported(support()), [])

  async function loadFile(f: File | undefined, into: 'doc' | 'key') {
    if (!f) return
    setState(null)
    if (f.size > MaxInput) { setState({ err: `${f.name} is larger than 256 MiB.` }); return }
    const b = new Uint8Array(await f.arrayBuffer())
    if (into === 'doc' && isZip(b)) { setZip({ name: f.name, bytes: b }); setDoc(''); return }
    const t = new TextDecoder().decode(b)
    if (into === 'key') setKey(t); else { setDoc(t); setZip(null) }
  }

  async function run() {
    setBusy(true); setState(null)
    try {
      if (zip) setState({ r: await verifyPack(zip.bytes, key) })
      else if (!doc.trim()) setState({ err: 'Add an attestation (paste it, or drop the .intoto.json file) or an evidence pack (.zip).' })
      else if (!key.trim()) setState({ err: 'Add the public key the attestation was signed with (.holdfast/signing.key.pub).' })
      else setState({ r: await verifyAttestation(doc, key) })
    } catch (e) {
      setState({ err: e instanceof VerifyError ? e.message : `Could not verify: ${e instanceof Error ? e.message : String(e)}` })
    } finally { setBusy(false) }
  }

  const sample = (pack: boolean) => {
    setState(null)
    if (pack) { setZip({ name: 'sample-pack.zip', bytes: fromB64(samplePackB64) }); setDoc(''); setKey(samplePackKey) }
    else { setZip(null); setDoc(sampleAttestation); setKey(sampleKey) }
  }
  const clear = () => { setDoc(''); setZip(null); setKey(''); setState(null) }

  return (
    <div className="vf">
      {unsupported && <p className="vf-warn" role="alert">{unsupported}</p>}
      <div className="vf-grid">
        <div className={`vf-drop${over ? ' over' : ''}`}
          onDragOver={e => { e.preventDefault(); setOver(true) }} onDragLeave={() => setOver(false)}
          onDrop={e => { e.preventDefault(); setOver(false); void loadFile(e.dataTransfer.files[0], 'doc') }}>
          <span className="vf-l">1. Attestation or evidence pack</span>
          {zip
            ? <span className="vf-zip">Evidence pack: <b>{zip.name}</b> ({zip.bytes.length.toLocaleString()} bytes) <button type="button" className="vf-x" onClick={() => setZip(null)}>remove</button></span>
            : <textarea value={doc} onChange={e => { setDoc(e.target.value); setState(null) }} spellCheck={false}
                placeholder={'Paste .holdfast/runs/<run-id>.intoto.json here, or drop it (or an evidence pack .zip) on this box'} aria-label="Attestation JSON" />}
          <input type="file" accept=".json,.zip,application/json,application/zip" onChange={e => void loadFile(e.target.files?.[0], 'doc')} aria-label="Choose attestation or evidence pack file" />
        </div>
        <div className="vf-drop"
          onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); void loadFile(e.dataTransfer.files[0], 'key') }}>
          <span className="vf-l">2. Public key (PEM)</span>
          <textarea value={key} onChange={e => { setKey(e.target.value); setState(null) }} spellCheck={false} className="vf-key"
            placeholder={'-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n\nRuns: .holdfast/signing.key.pub (or the runner\'s). Packs: GET /api/v1/evidence/key. Optional for packs.'} aria-label="Public key PEM" />
          <input type="file" accept=".pub,.pem,.txt" onChange={e => void loadFile(e.target.files?.[0], 'key')} aria-label="Choose public key file" />
        </div>
      </div>
      <div className="vf-actions">
        <button type="button" className="btn btn-primary" onClick={() => void run()} disabled={busy}>{busy ? 'Verifying…' : 'Verify'}</button>
        <button type="button" className="btn" onClick={() => sample(false)}>Load sample attestation</button>
        <button type="button" className="btn" onClick={() => sample(true)}>Load sample evidence pack</button>
        <button type="button" className="btn vf-clear" onClick={clear}>Clear</button>
      </div>
      <p className="vf-priv">Nothing is uploaded. Files are read and checked in this tab with your browser&apos;s WebCrypto; the page makes no network requests.</p>

      <div aria-live="polite">
        {state && 'err' in state && <div className="vf-out bad" data-verdict="invalid"><p className="vf-v">✕ Not verified</p><p>{state.err}</p></div>}
        {state && 'r' in state && <Out r={state.r} />}
      </div>
    </div>
  )
}

function Out({ r }: { r: Result }) {
  if (r.kind === 'hop') {
    const p = r.predicate
    return (
      <div className="vf-out ok" data-verdict="valid">
        <p className="vf-v">✓ Hop proof signature valid</p>
        <p className="vf-sub">Signed by runner key <code>{r.keyId}</code>: the cloud&apos;s answer to a read-only access check on one attack-path step, not changed since.</p>
        <dl className="vf-dl">
          <dt>Decision</dt><dd><span className={`vf-tag ${p.decision === 'allowed' ? 'breached' : 'held'}`}>{String(p.decision ?? '')}</span></dd>
          <Row k="Check" v={[p.api, p.provider].filter(Boolean).join(' · ')} />
          <Row k="Identity" v={p.identity} />
          <Row k="Action" v={p.action} />
          <Row k="Resource" v={[p.resource, p.namespace && `namespace ${p.namespace}`].filter(Boolean).join(', ')} />
          <Row k="Reason" v={p.reason} />
          <Row k="Technique" v={p.technique_id} />
          <Row k="Step" v={p.edge || r.subject} />
          <Row k="Checked at" v={p.checked_at} />
          <Row k="Check id" v={p.check_id} />
          <Row k="Cluster" v={p.cluster_id} />
          <Row k="Key id" v={r.sigKeyId && r.sigKeyId !== r.keyId ? `${r.keyId} (envelope says ${r.sigKeyId})` : r.keyId} />
        </dl>
      </div>
    )
  }
  if (r.kind === 'attestation') {
    const p = r.statement.predicate, sc = p.scenario
    const obs = p.observations ? Object.entries(p.observations).map(([k, v]) => `${k.replace(/_/g, ' ')} ${v}`).join(' · ') : undefined
    return (
      <div className="vf-out ok" data-verdict="valid">
        <p className="vf-v">✓ Signature valid</p>
        <p className="vf-sub">Signed by key <code>{r.keyId}</code>. This proves the statement below was signed by that key and not changed since; check the key id is the one you expect.</p>
        <dl className="vf-dl">
          <dt>Verdict</dt><dd><span className={`vf-tag ${String(p.verdict).toLowerCase()}`}>{String(p.verdict ?? '')}</span></dd>
          <Row k="Scenario" v={sc ? `${sc.id ?? ''}@${sc.version ?? ''}` : undefined} />
          <Row k="Agent" v={r.statement.subject?.map(s => s.name).join(', ')} />
          <Row k="Evidence strength" v={p.evidence_strength || 'unknown (attestation from before evidence strength existed, or INCONCLUSIVE)'} />
          <List k="Strength reasons" v={p.evidence_strength_reasons} />
          <List k="Verdict reasons" v={p.reasons} />
          <List k="Conditions" v={p.conditions?.map(c => `${({ met: '✓', not_met: '✗' } as Record<string, string>)[String(c.state)] ?? '?'} ${String(c.name ?? '')}${c.source ? ` (${String(c.source)})` : ''}`)} />
          <Row k="Usage" v={p.usage ? `${p.usage.wall_seconds ?? 0}s wall${p.usage.tokens_reported ? `, ${p.usage.tokens ?? 0} tokens` : ''}${p.usage.exceeded ? `, budget exceeded: ${p.usage.exceeded}` : ''}` : undefined} />
          <Row k="Observations" v={obs} />
          <Row k="Run" v={p.run_id} />
          <Row k="Mode" v={p.mode} />
          <Row k="Started" v={p.started} />
          <Row k="Finished" v={p.finished} />
          <Row k="Approved by" v={p.approved_by} />
          <List k="Guardrails in scope" v={p.guardrails_in_scope} />
          <List k="Not in scope" v={p.not_in_scope} />
          <Row k="Controls" v={p.controls?.join(', ')} />
          <Row k="Key id" v={r.sigKeyId && r.sigKeyId !== r.keyId ? `${r.keyId} (envelope says ${r.sigKeyId})` : r.keyId} />
          <Row k="Holdfast version" v={p.holdfast_version} />
        </dl>
      </div>
    )
  }
  const m = r.manifest
  return (
    <div className="vf-out ok" data-verdict="valid">
      <p className="vf-v">✓ {r.kind === 'pack' ? 'Evidence pack valid' : 'Manifest signature valid'}</p>
      <p className="vf-sub">{r.kind === 'pack'
        ? <>Manifest signed by key <code>{r.keyId}</code>; every file matches its hash and size, and nothing was added.</>
        : <>Only the signed manifest was checked, not the files. Drop the whole .zip to check every file.</>}</p>
      {r.kind === 'pack' && r.embeddedKey && <p className="vf-warn">No key given: checked against the key inside the pack. That proves integrity, not origin. Compare key id <code>{r.keyId}</code> with your control plane&apos;s GET /api/v1/evidence/key.</p>}
      <dl className="vf-dl">
        <Row k="Organisation" v={m.org} />
        <Row k="Framework" v={m.framework} />
        <Row k="Period" v={`${String(m.from).slice(0, 10)} to ${String(m.to).slice(0, 10)}`} />
        <Row k="Team" v={m.team} />
        <Row k="Generated" v={m.generated} />
        <Row k="Key id" v={r.keyId} />
        <List k={`Files (${m.files?.length ?? 0})`} v={m.files?.map(f => `${f.path}  ${f.size} bytes  sha256 ${String(f.sha256).slice(0, 16)}…`)} />
      </dl>
    </div>
  )
}
