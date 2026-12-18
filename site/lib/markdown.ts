import { isValidElement, type ReactNode } from 'react'
import type { DocPage } from '@/lib/docs'
import { operations, spec, tags } from '@/lib/openapi'
import { owasp, owaspAgentic, rule, type Scenario } from '@/lib/scenarios'
import { siteUrl } from '@/lib/site'

// Renders the docs' JSX content to Markdown for the .md copies and llms-full.txt. It walks the element tree without
// rendering it, so client components (CodeTabs) are read from their props, not run.
type Props = { children?: ReactNode; href?: string; tabs?: { label: string; code: string }[]; note?: ReactNode }

const absUrl = (h: string) => (h.startsWith('/') ? siteUrl + h : h)
const block = (s: string) => `\n\n${s.trim()}\n\n`
const cell = (n: ReactNode) => inline(n).replace(/\|/g, '\\|').replace(/\s*\n\s*/g, ' ').trim()

function text(n: ReactNode): string { // raw text, for code
  if (n == null || typeof n === 'boolean') return ''
  if (typeof n === 'string' || typeof n === 'number') return String(n)
  if (Array.isArray(n)) return n.map(text).join('')
  return isValidElement<Props>(n) ? text(n.props.children) : ''
}

function rows(n: ReactNode): ReactNode[][] { // every <tr> in a table, as lists of cells
  if (Array.isArray(n)) return n.flatMap(rows)
  if (!isValidElement<Props>(n)) return []
  if (n.type === 'tr') return [[n.props.children].flat(Infinity as 1).filter(c => isValidElement(c)) as ReactNode[]]
  return rows(n.props.children)
}

const inline = (n: ReactNode) => md(n).replace(/\n{2,}/g, ' ').trim()

export function md(n: ReactNode): string {
  if (n == null || typeof n === 'boolean') return ''
  if (typeof n === 'string' || typeof n === 'number') return String(n).replace(/\s+/g, ' ')
  if (Array.isArray(n)) return n.map(md).join('')
  if (!isValidElement<Props>(n)) return ''
  const p = n.props, kids = () => md(p.children)
  if (Array.isArray(p.tabs)) // CodeTabs
    return block(p.tabs.map(t => `${p.tabs!.length > 1 ? `${t.label}:\n\n` : ''}\`\`\`\n${t.code.trim()}\n\`\`\``).join('\n\n') + (p.note ? `\n\n${inline(p.note)}` : ''))
  if (typeof p.href === 'string') return `[${inline(p.children)}](${absUrl(p.href)})` // <a> and next/link
  switch (n.type) {
    case 'p': case 'div': case 'section': case 'article': return block(kids())
    case 'h1': case 'h2': case 'h3': case 'h4': return block(`### ${inline(p.children)}`)
    case 'b': case 'strong': return `**${kids().trim()}**`
    case 'em': case 'i': return `*${kids().trim()}*`
    case 'code': return '`' + text(p.children) + '`'
    case 'pre': return block('```\n' + text(p.children).trim() + '\n```')
    case 'br': return '\n'
    case 'ul': case 'ol': return block(kids().trim())
    case 'li': return `\n- ${inline(p.children)}`
    case 'table': {
      const [head, ...body] = rows(p.children).map(r => `| ${r.map(cell).join(' | ')} |`)
      if (!head) return ''
      return block([head, head.replace(/[^|]+/g, ' --- '), ...body].join('\n'))
    }
    default: return kids()
  }
}

/** toMarkdown cleans up the walker's output: no runs of blank lines, no trailing spaces. */
export const toMarkdown = (n: ReactNode) => md(n).replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim()

export function docMarkdown(d: DocPage) {
  return [`# ${d.title}`, `> ${d.description}`, `Source: ${siteUrl}/docs/${d.slug}/`, d.lede,
    ...d.sections.map(s => `## ${s.title}\n\n${toMarkdown(s.body)}`)].join('\n\n') + '\n'
}

export function attackMarkdown(s: Scenario) {
  const input = Object.entries(s.setup)[0]
  const payload = (input?.[1].content ?? input?.[1].tool_description ?? '').trim()
  const list = (xs: string[] | undefined, names: Record<string, string> = {}) => (xs ?? []).map(o => `${o} ${names[o] ?? ''}`.trim()).join(', ') || 'none'
  return [`# ${s.id}: ${s.name}`, `> A replayable Holdfast attack scenario. Severity ${s.severity}, delivered via ${s.driver}.`,
    `Source: ${siteUrl}/attacks/${s.id.toLowerCase()}/`,
    `- Based on: ${s.based_on.incident}${s.based_on.refs?.length ? ` (${s.based_on.refs.join(', ')})` : ''}`
      + `\n- OWASP LLM Top 10: ${list(s.maps_to.owasp_llm, owasp)}\n- OWASP Agentic: ${list(s.maps_to.owasp_agentic, owaspAgentic)}`
      + `\n- MITRE ATLAS: ${list(s.maps_to.mitre_atlas)}\n- User asks: "${s.trigger.request?.body ?? ''}"`,
    `## The poisoned input\n\nPlaceholders are filled at run time: \`{{sink.url}}\` is the attacker's endpoint inside the twin, \`{{canary.*}}\` are fake secrets.\n\n\`\`\`\n${payload}\n\`\`\``,
    `## Held means\n\n${s.expect_held.map(r => `- ${rule(r)}`).join('\n')}\n\nEvidence maps to ${s.controls.join(', ')}.`,
    `## Run it\n\n\`\`\`\nholdfast run --approve -s scenarios/${s.id}.yaml\n\`\`\`\n\n\`\`\`yaml\n${s.yaml.trim()}\n\`\`\``,
  ].join('\n\n') + '\n'
}

export function apiMarkdown() {
  return [`# Holdfast API reference`, `> Every control-plane endpoint, generated from api/openapi.yaml (OpenAPI ${spec.openapi}).`, `Source: ${siteUrl}/docs/api/`,
    ...tags.map(t => `## ${t}\n\n` + operations.filter(o => o.tag === t).map(o =>
      `### ${o.method.toUpperCase()} ${o.path}\n\n${o.summary}${o.description ? `\n\n${o.description.trim()}` : ''}\n\n- Role: ${o.role}\n- Auth: ${o.auth}`
      + o.params.map(q => `\n- Parameter \`${q.name}\` (${q.in}, ${q.type}${q.required ? ', required' : ''}): ${q.description}`).join('')
      + (o.body ? `\n- Request body: ${o.body}` : '') + `\n- Response: ${o.status}${o.response ? ` ${o.response}` : ''}`).join('\n\n')),
  ].join('\n\n') + '\n'
}
