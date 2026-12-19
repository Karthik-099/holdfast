import Link from 'next/link'
import { asset } from '@/lib/site'
import './cloudflare-live.css'

const tiles = [
  { k: 'Agents SDK', c: 'agents · chat WebSocket', d: 'Attack the agent you deployed on Workers through its own chat, a fresh instance per run.', href: '/integrations/cloudflare-agent/' },
  { k: 'Containers', c: '@cloudflare/sandbox', d: 'A disposable twin of your agent image with canaries for secrets, so production is never touched.', href: '/integrations/cloudflare-sandbox/' },
  { k: 'Tunnel', c: 'cloudflared', d: 'Opens a Quick Tunnel so a hosted agent can reach the sink on your laptop, then closes it.', href: '/integrations/cloudflare-tunnel/' },
  { k: 'Access', c: 'Cf-Access-Jwt-Assertion', d: 'Your team signs in to the console with SSO; the server checks every token itself.', href: '/integrations/cloudflare-access/' },
  { k: 'Workers', c: 'wrangler · Egress entrypoint', d: 'The sandbox Worker lets a twin reach only the sink and your allow-list. The range deploys in one command.', href: '/docs/cloudflare/#workers' },
  { k: 'Findings and egress', c: 'security-audit-skill · proxy-everything', d: 'Proves audit findings with real attacks, and puts every outbound connection in the verdict.', href: '/docs/cloudflare/#components' },
]

export default function CloudflareLive() {
  return (
    <section className="cfl" aria-labelledby="cfl-h">
      <div className="wrap">
        <div className="cfl-head">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img className="cfl-logo" src={asset('/logos/cloudflare.svg')} width={176} height={80} alt="Cloudflare" loading="lazy" decoding="async" />
          <div>
            <p className="cfl-live"><span aria-hidden="true" /> Live</p>
            <h2 id="cfl-h">Live integration with Cloudflare</h2>
            <p className="cfl-sub">Cloudflare products and open-source projects, wired into real runs today.</p>
          </div>
        </div>
        <ul className="cfl-grid">
          {tiles.map((t, i) => (
            <li key={t.k}>
              <Link href={t.href} prefetch={false} className="cfl-tile">
                <span className="cfl-n">{String(i + 1).padStart(2, '0')}</span>
                <b>{t.k}</b>
                <code className="cfl-c">{t.c}</code>
                <span className="cfl-d">{t.d}</span>
                <span className="cfl-go" aria-hidden="true">→</span>
              </Link>
            </li>
          ))}
        </ul>
        <p className="cfl-flow"><b>Together:</b> attack an Agents SDK agent in a Containers twin, its egress forced through the Worker, the sink on your laptop behind cloudflared, findings from security-audit-skill proven, and your team signed in with Access. <Link href="/docs/cloudflare/#components" prefetch={false}>Which component does what →</Link></p>
        <p className="cfl-tm">Cloudflare and the Cloudflare logo are trademarks of Cloudflare, Inc.</p>
      </div>
    </section>
  )
}
