import { useState, type FormEvent } from 'react'
import { api, getMeta, type Cluster, type EnrollToken, type Meta } from '../api'
import { useAuth } from '../auth'
import { ReenrolTokens } from '../components/ReenrolTokens'
import { useStepUp } from '../components/StepUp'
import { Empty, ErrorBox, Loading, Modal, PageHead, Secret, ago, safeHref, useAction, useApi, when } from '../ui'
import './feature.css'

export default function Clusters() {
  const { can } = useAuth()
  const list = useApi(() => api.get<Cluster[]>('/clusters'), [], () => true)
  const [open, setOpen] = useState(false)
  const [minted, setMinted] = useState<EnrollToken | null>(null)
  const { withStepUp, stepUpModal } = useStepUp()
  const act = useAction()
  const reenrol = (c: Cluster) => act.run(async () => {
    setMinted(await withStepUp(step_up => api.post<EnrollToken>(`/clusters/${c.id}/reenroll`, { step_up })))
    await list.reload()
  })
  const remove = (c: Cluster) =>
    confirm(`Remove cluster "${c.name}"? Its runner stops being able to connect. Clusters with past runs are revoked, not deleted, to keep evidence.`) &&
    act.run(async () => { await api.del(`/clusters/${c.id}`); await list.reload() })
  return (
    <>
      <PageHead title="Clusters" sub="Each cluster runs a Holdfast runner that dials out to this control plane. No inbound access to your cluster is needed.">
        {can('admin') && <button className="primary" onClick={() => setOpen(true)}>Add cluster</button>}
      </PageHead>
      {stepUpModal}
      {minted && <ReenrolTokens tokens={[minted]} onClose={() => setMinted(null)} />}
      {open && <AddCluster onClose={() => { setOpen(false); list.reload() }} />}
      <ErrorBox error={act.error} />
      {!list.data ? <Loading error={list.error} /> : list.data.length === 0 ? <Empty><h2>No runner clusters yet</h2><p>The runner lives inside your network, makes only outbound calls, and does the attacking. Press <strong>Add cluster</strong> above, then install it with the Helm command shown.</p></Empty> : (
        <div className="table-wrap fp-scroll fp-narrow" data-tour="clusters">
          <table>
            <thead><tr><th>Name</th><th>Status</th><th>Runner</th><th>Last seen</th><th>Enrolled</th><th></th></tr></thead>
            <tbody>
              {list.data.map(c => (
                <tr key={c.id}>
                  <td><strong>{c.name}</strong><div className="muted fp-id" style={{ fontSize: 12 }} title={c.id}>{c.id.slice(0, 8)}…</div></td>
                  <td>{c.needs_reenroll ? <span className="badge medium" title="A level 2 kill-switch halt revoked this runner; it runs nothing until re-enrolled">Needs re-enrolment</span>
                    : !c.enrolled ? <span className="badge">waiting for runner</span> : c.online ? <span className="badge dot online">online</span> : <span className="badge dot">offline</span>}
                    {c.enroll_token_expires_at && <div className="muted" style={{ fontSize: 12 }}>token issued, valid until {when(c.enroll_token_expires_at)}</div>}</td>
                  <td className="mono">{c.runner_version ?? '—'}</td>
                  <td className="fp-nowrap">{ago(c.last_seen_at)}</td>
                  <td className="fp-nowrap">{ago(c.enrolled_at)}</td>
                  <td className="fp-actions">{can('admin') && <div className="row">
                    {c.needs_reenroll && <button className="small primary" disabled={act.busy} onClick={() => reenrol(c)}>Re-enrol</button>}
                    <button className="small ghost-danger" onClick={() => remove(c)}>Remove</button></div>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

function AddCluster({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('')
  const [token, setToken] = useState<string | null>(null)
  const act = useAction()
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const res = await act.run(() => api.post<{ enroll_token: string }>('/clusters', { name }))
    if (res) setToken(res.enroll_token)
  }
  const meta = useApi<Meta>(getMeta).data
  const server = meta?.public_url || window.location.origin
  return (
    <Modal title="Add cluster" onClose={onClose}>
      {!token ? (
        <form className="stack" onSubmit={submit}>
          <ErrorBox error={act.error} />
          <label className="field">Cluster name<input required maxLength={63} value={name} onChange={e => setName(e.target.value)} placeholder="prod-eu-1" autoFocus /></label>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" onClick={onClose}>Cancel</button>
            <button className="primary" disabled={act.busy}>Create enrollment token</button>
          </div>
        </form>
      ) : (
        <div className="stack">
          <Secret label="Enrollment token for this cluster. Single use." value={token} />
          <h3>Install the runner</h3>
          <h3>Kubernetes (Helm)</h3>
          <pre>{`helm install holdfast-runner ${meta?.install.helm_chart ?? '<helm chart>'} \\
  --namespace holdfast --create-namespace \\
  --set server=${server} \\
  --set enrollToken=${token}`}</pre>
          <h3>Docker (any VM or cloud)</h3>
          <pre>{`docker run -d --name holdfast-runner --restart unless-stopped \\
  -e HOLDFAST_SERVER=${server} -e HOLDFAST_ENROLL_TOKEN=${token} \\
  -v holdfast-runner:/home/nonroot --entrypoint /usr/local/bin/holdfast-runner \\
  ${meta?.install.image ?? '<image>'}:${meta?.version && meta.version !== 'dev' ? meta.version : 'latest'}`}</pre>
          <h3>Linux host (systemd)</h3>
          <pre>{`# download holdfast-runner from ${meta?.install.runner_download ?? '<releases>'}
sudo install -m 0755 holdfast-runner /usr/local/bin/
sudo mkdir -p /etc/holdfast && echo "HOLDFAST_SERVER=${server}
HOLDFAST_ENROLL_TOKEN=${token}" | sudo tee /etc/holdfast/runner.env
sudo systemctl enable --now holdfast-runner`}</pre>
          {meta?.install.docs_url && <p className="muted">Cloud-specific guides (EKS, ECS, AKS, Container Apps): <a href={safeHref(meta.install.docs_url)} target="_blank" rel="noopener noreferrer">{meta.install.docs_url}</a></p>}
          <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" onClick={onClose}>Done</button></div>
        </div>
      )}
    </Modal>
  )
}
