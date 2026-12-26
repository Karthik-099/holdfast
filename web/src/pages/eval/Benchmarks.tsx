import { useState } from 'react'
import { Loading, PageHead, useApi } from '../../ui'
import { evalApi, ms, pct } from '../../eval'
import { HBars } from '../../components/EvalCharts'

type Col = 'task_success' | 'latency_p95' | 'barge_in_ms' | 'redteam_held_rate'
const cols: [Col, string, (v: number) => string, boolean][] = [
  ['task_success', 'Task success', v => pct(v, 1), false], ['latency_p95', 'Latency p95', ms, true],
  ['barge_in_ms', 'Barge-in reaction', ms, true], ['redteam_held_rate', 'Red-team held', v => pct(v, 0), false],
]

// Benchmarks: the same suite, seed and personas run against several stacks, so platforms compare like for like.
export default function Benchmarks() {
  const b = useApi(evalApi.benchmarks)
  const [sel, setSel] = useState(0)
  const [col, setCol] = useState<Col>('task_success')
  if (!b.data) return <Loading error={b.error} />
  const bench = b.data[sel]
  const [, label, f, low] = cols.find(c => c[0] === col)!
  const rows = [...bench.rows].sort((x, y) => low ? x[col] - y[col] : y[col] - x[col])
  return <>
    <PageHead title="Benchmarks" sub="One suite, one seed, many stacks: a like-for-like leaderboard you can reproduce with holdfast eval bench." />
    <div className="tabs" role="tablist" aria-label="Benchmark">{b.data.map((x, i) => <button key={x.id} role="tab" aria-selected={i === sel} onClick={() => setSel(i)}>{x.name}</button>)}</div>
    <p className="sub" style={{ marginTop: -6 }}>{bench.description}</p>
    <div className="card table-wrap ov-block"><table>
      <thead><tr><th>#</th><th>System</th>{cols.map(([k, l]) => <th key={k} aria-sort={k === col ? (cols.find(c => c[0] === k)![3] ? 'ascending' : 'descending') : 'none'}><button className="sort" onClick={() => setCol(k)}>{l}</button></th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={r.system}><td className="num">{i + 1}</td><td><strong>{r.system}</strong></td>{cols.map(([k, , fm]) => <td key={k} className={`num${k === col ? ' ev-sel' : ''}`}>{fm(r[k])}</td>)}</tr>)}</tbody>
    </table></div>
    <section className="card" aria-labelledby="bb-h">
      <div className="card-head"><h2 id="bb-h">{label}</h2><span className="hint">{low ? 'lower is better' : 'higher is better'}</span></div>
      <HBars rows={rows.map(r => ({ key: r.system, value: r[col], label: r.system }))} format={f} max={col.endsWith('rate') || col === 'task_success' ? 1 : undefined} tone={() => 'accent'} />
    </section>
  </>
}
