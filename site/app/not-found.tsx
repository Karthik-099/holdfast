import type { Metadata } from 'next'
import Link from 'next/link'

export const metadata: Metadata = { title: 'Page not found', robots: { index: false, follow: true } }

export default function NotFound() {
  return (
    <section className="page-hero">
      <div className="mesh" aria-hidden="true" />
      <div className="wrap">
        <span className="eyebrow">404</span>
        <h1>This page <span className="grad-text">held</span>. It just doesn&apos;t exist.</h1>
        <p>The link may be old. Try the home page or the docs.</p>
        <div className="chips"><Link className="btn btn-primary" href="/">Home</Link><Link className="btn" href="/docs/">Docs</Link><Link className="btn" href="/attacks/">Attack library</Link></div>
      </div>
    </section>
  )
}
