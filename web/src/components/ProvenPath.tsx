import { Link } from 'react-router-dom'
import type { PathStep } from '../api'

const KIND: Record<PathStep['kind'], string> = { entry: 'Entry point', agent: 'Agent', leak: 'What left', identity: 'Runs as', reach: 'Can reach' }

// ProvenPathChain draws a proven attack path as steps, entry point to what the leaked identity can reach; each step links to its evidence.
export default function ProvenPathChain({ steps }: { steps: PathStep[] }) {
  return (
    <ol className="fp-chain" aria-label="Proven attack path">
      {steps.map((s, i) => (
        <li key={i} className={`fp-step ${s.kind}`}>
          <span className="fp-step-kind">{KIND[s.kind]}</span>
          {s.link ? <Link to={s.link} className="fp-step-label">{s.label}</Link> : <strong className="fp-step-label">{s.label}</strong>}
          {s.detail && <span className="fp-step-detail">{s.detail}</span>}
        </li>
      ))}
    </ol>
  )
}
