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
    <div className="ask-ai" role="group" aria-label="Use this page with AI">
      <span className="ask-label"><Spark /> Ask AI about this page</span>
      <div className="ask-actions">
        {md && <button type="button" className="ask-btn" onClick={copy} aria-live="polite"><CopyIcon />{state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : 'Copy page as Markdown'}</button>}
        {md && <a className="ask-btn" href={mdPath}><DocIcon />View as Markdown</a>}
        {vendors.map(([name, href]) => (
          <a key={name} className="ask-btn" href={href} target="_blank" rel="noopener noreferrer">
            <Chat />Open in {name}<Ext />
          </a>
        ))}
      </div>
    </div>
  )
}

// plain line icons; vendors share one neutral chat icon rather than their logos
const svg = { width: 15, height: 15, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 1.9, strokeLinecap: 'round', strokeLinejoin: 'round', 'aria-hidden': true } as const
const Spark = () => <svg {...svg}><path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M6 18l2.5-2.5M15.5 8.5 18 6" /></svg>
const CopyIcon = () => <svg {...svg}><path d="M9 9h11v11H9zM5 15H4V4h11v1" /></svg>
const Chat = () => <svg {...svg}><path d="M4 5h16v11H9l-5 4z" /></svg>
const DocIcon = () => <svg {...svg}><path d="M6 3h8l4 4v14H6zM14 3v4h4M9 13h6M9 17h6" /></svg>
const Ext = () => <svg {...svg} width={12} height={12} className="ask-ext"><path d="M7 17 17 7M8 7h9v9" /></svg>
