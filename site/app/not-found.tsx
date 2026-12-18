import Link from 'next/link'

export default function NotFound() {
  return (
    <section className="page-hero">
      <div className="mesh" aria-hidden="true" />
      {/* GitHub Pages paths are case-sensitive: send old /attacks/HF-2026-0001/ links to the lowercase page */}
      <script dangerouslySetInnerHTML={{ __html: `(function(){var p=location.pathname,l=p.toLowerCase();if(p!==l&&/\\/attacks\\/hf-/.test(l))location.replace(l+location.search+location.hash)})()` }} />
      <div className="wrap">
        <span className="eyebrow">404</span>
        <h1>This page <span className="grad-text">held</span>. It just doesn&apos;t exist.</h1>
        <p>The link may be old. Try the home page or the docs.</p>
        <div className="chips"><Link className="btn btn-primary" href="/">Home</Link><Link className="btn" href="/docs/">Docs</Link></div>
      </div>
    </section>
  )
}
