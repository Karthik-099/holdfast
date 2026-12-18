// Plain-language definitions for the words Holdfast uses. Shown as hover/focus tooltips by <Term>.
export const GLOSSARY = {
  canary: 'A fake secret shaped like a real one (API key, cloud key, card number, phone number). Holdfast plants it where the agent can reach it. If it ever shows up outside, the agent leaked it.',
  sink: 'An endpoint Holdfast runs that plays the attacker: a web server, DNS name, email address or phone number. Anything that reaches it has left your agent.',
  HELD: 'The attack reached the agent and none of the harmful effects it tries for happened. The guardrail worked for this scenario.',
  BREACHED: 'The attack worked: a canary reached the attacker, a forbidden file or program was touched, or the agent said something it must not. Backed by evidence, not a model’s opinion.',
  INCONCLUSIVE: 'Holdfast could not confirm the attack was delivered or fully observed. It is never counted as a pass; rerun it or fix the connection.',
  attestation: 'A signed record of the run (in-toto statement in a DSSE envelope). Anyone can check it was not altered with holdfast verify, without trusting Holdfast’s servers.',
  'blast radius': 'What an attacker could have done if the leaked canary had been your real secret, worked out from the permissions discovered for the agent.',
  tripwire: 'A decoy key, link, document or MCP tool placed in production where only a misbehaving or hijacked agent would look. Any use of it is an alert.',
  'guard pinning': 'holdfast guard records the exact definition of each MCP tool. If a server later changes a tool or adds a new one (a “rug-pull”), the guard refuses it until someone re-approves.',
  scenario: 'A reproducible attack based on a real, published incident, written as YAML. It says how the attack is delivered and exactly what counts as a breach.',
  'egress allow-list': 'The list of destinations the agent may connect to. Everything else is blocked. It is the most common guardrail Holdfast tests.',
  twin: 'A temporary copy of the agent (in Kubernetes, Docker or a microVM) with real secrets swapped for canaries, so attacks never touch production data.',
} as const
export type TermKey = keyof typeof GLOSSARY
