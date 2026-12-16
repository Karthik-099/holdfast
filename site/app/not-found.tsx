import Link from 'next/link'

export default function NotFound() {
  return (
    <section className="page-hero">
      <div className="aurora" aria-hidden="true"><i /><i /><i /></div>
      <div className="wrap">
        <span className="eyebrow">404</span>
        <h1>This page <span className="grad-text">held</span>. It just doesn&apos;t exist.</h1>
        <p>The link may be old. Try the home page or the docs.</p>
        <div className="chips"><Link className="btn btn-primary" href="/">Home</Link><Link className="btn" href="/docs/">Docs</Link></div>
      </div>
    </section>
  )
}
