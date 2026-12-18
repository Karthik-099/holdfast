'use client'
import { useState } from 'react'
import { asset, siteUrl } from '@/lib/site'

/** AskAI: copy or view the page as Markdown, or open it in an AI assistant with a prompt that points at it.
 *  path is the page's path from the site root with a trailing slash ('/docs/ci/'); md says a Markdown copy exists
 *  at path + 'index.md' (docs and attack pages). */
export default function AskAI({ path, md = false }: { path: string; md?: boolean }) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  const page = `${siteUrl}${path}`
  const mdPath = asset(`${path}index.md`)
  const prompt = encodeURIComponent(`Read ${md ? `${page}index.md (the Markdown copy of ${page})` : page} and help me understand it. Then answer my questions about Holdfast, the open-source AI agent security testing tool.`)
  const vendors: [string, string][] = [
    ['ChatGPT', `https://chatgpt.com/?q=${prompt}`],
    ['Claude', `https://claude.ai/new?q=${prompt}`],
    ['Perplexity', `https://www.perplexity.ai/search?q=${prompt}`],
  ]

  const copy = async () => {
    const text = () => fetch(mdPath).then(r => { if (!r.ok) throw new Error(String(r.status)); return r.text() })
    try {
      // Safari only allows clipboard writes inside the click, so hand it a promise of the text rather than awaiting first
      if (typeof ClipboardItem !== 'undefined' && navigator.clipboard?.write)
        await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text().then(t => new Blob([t], { type: 'text/plain' })) })])
      else await navigator.clipboard.writeText(await text())
      setState('copied')
    } catch { setState('failed') }
    setTimeout(() => setState('idle'), 2000)
  }

  return (
    <div className="ask-ai" role="group" aria-label="Use this page with AI" style={{ display: 'flex', flexWrap: 'wrap', gap: 8, alignItems: 'center', margin: '28px 0' }}>
      <span className="eyebrow" style={{ margin: 0 }}>Ask AI about this page</span>
      {md && <button type="button" className="btn btn-sm" onClick={copy} aria-live="polite">{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : 'Copy page as Markdown'}</button>}
      {md && <a className="btn btn-sm" href={mdPath}>View as Markdown</a>}
      {vendors.map(([name, href]) => <a key={name} className="btn btn-sm" href={href} target="_blank" rel="noopener noreferrer">Open in {name}</a>)}
    </div>
  )
}
