import { useState } from 'react'
import { getMeta, type EnrollToken, type Meta } from '../api'
import { Modal, Secret, useApi, when } from '../ui'

function Copy({ value }: { value: string }) {
  const [done, setDone] = useState(false)
  return <button type="button" className="small" onClick={() => navigator.clipboard.writeText(value).then(() => setDone(true))}>{done ? 'Copied' : 'Copy command'}</button>
}

// ReenrolTokens shows freshly minted runner enrollment tokens once, with the commands that hand each to its runner.
export function ReenrolTokens({ tokens, skipped = [], onClose }: { tokens: EnrollToken[]; skipped?: { cluster_name: string; reason: string }[]; onClose: () => void }) {
  const meta = useApi<Meta>(getMeta).data
  const server = meta?.public_url || window.location.origin
  const image = `${meta?.install.image ?? '<image>'}:${meta?.version && meta.version !== 'dev' ? meta.version : 'latest'}`
  return (
    <Modal title="Re-enrol runners" onClose={onClose}>
      <div className="stack">
        <p className="muted">Each token works once and expires in 24 hours. With the Helm chart's enroll token Secret, updating the Secret is all it takes: the runner re-enrols within about a minute with a new signing key, keeping the old key as signing.key.prev.</p>
        {tokens.map(t => {
          const kube = `kubectl -n holdfast create secret generic holdfast-runner-enroll \\\n  --from-literal=token=${t.enroll_token} --dry-run=client -o yaml | kubectl apply -f -`
          const docker = `docker rm -f holdfast-runner && docker run -d --name holdfast-runner --restart unless-stopped \\\n  -e HOLDFAST_SERVER=${server} -e HOLDFAST_ENROLL_TOKEN=${t.enroll_token} \\\n  -v holdfast-runner:/home/nonroot --entrypoint /usr/local/bin/holdfast-runner ${image}`
          return (
            <div key={t.cluster_id} className="card stack" style={{ padding: 14 }}>
              <strong>{t.cluster_name}</strong>
              <Secret label={`Enrollment token for ${t.cluster_name}, valid until ${when(t.expires_at)}.`} value={t.enroll_token} />
              <h3>Kubernetes (Helm)</h3>
              <pre>{kube}</pre>
              <div><Copy value={kube} /></div>
              <h3>Docker</h3>
              <p className="muted">Same state volume, new token: the runner keeps its identity files and re-enrols on start.</p>
              <pre>{docker}</pre>
              <div><Copy value={docker} /></div>
            </div>
          )
        })}
        {skipped.map(s => <div key={s.cluster_name} className="alert warn">{s.cluster_name}: {s.reason}</div>)}
        <div className="row" style={{ justifyContent: 'flex-end' }}><button className="primary" onClick={onClose}>Done</button></div>
      </div>
    </Modal>
  )
}
