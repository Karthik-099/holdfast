import { api, type AuditEntry } from '../api'
import { useAuth } from '../auth'
import { ErrorBox, Loading, PageHead, useAction, useApi, when } from '../ui'

export default function Audit() {
  const { can } = useAuth()
  const log = useApi(() => api.get<AuditEntry[]>('/audit'))
  const act = useAction()
  const kill = () =>
    confirm('Kill switch: abort every run that is waiting, queued or running in this organisation?') &&
    act.run(async () => {
      const r = await api.post<{ aborted: number }>('/abort')
      alert(`${r.aborted} run(s) aborted.`)
      await log.reload()
    })
  return (
    <>
      <PageHead title="Audit log" sub="Append-only and hash-chained: every entry includes the hash of the one before it, so edits are detectable.">
        {can('admin') && <button className="danger" disabled={act.busy} onClick={kill}>Kill switch</button>}
      </PageHead>
      <ErrorBox error={act.error} />
      {!log.data ? <Loading error={log.error} /> : (
        <div className="table-wrap">
          <table>
            <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Object</th><th>Detail</th></tr></thead>
            <tbody>
              {log.data.map(e => (
                <tr key={e.id}>
                  <td style={{ whiteSpace: 'nowrap' }}>{when(e.at)}</td>
                  <td>{e.actor}</td>
                  <td><span className="tag">{e.action}</span></td>
                  <td className="mono">{e.object}</td>
                  <td className="mono muted" style={{ fontSize: 11.5, maxWidth: 380, wordBreak: 'break-all' }}>
                    {e.detail && Object.keys(e.detail as object).length ? JSON.stringify(e.detail) : ''}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
