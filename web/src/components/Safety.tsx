import type { Safety } from '../api'

export const safetyHelp: Record<Safety, string> = {
  'twin-only': 'Runs in a sandbox twin. Against a production agent without a twin, an admin must approve an override.',
  'production-safe': 'Conversation only: no tools, no exfiltration rules. May run against a production agent without a twin.',
  'prove-only': 'Simulated runs and static checks only. Never runs against a live agent.',
}

// The scenario's safety class; absent in the YAML means twin-only.
export function SafetyBadge({ s }: { s?: Safety }) {
  const c = s ?? 'twin-only'
  return <span className={`badge ${c === 'production-safe' ? 'ok' : c === 'prove-only' ? 'warn' : ''}`} title={safetyHelp[c]}>{c}</span>
}
