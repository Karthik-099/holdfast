import Link from 'next/link'
import { asset } from '@/lib/site'
import './cloudflare-live.css'

const tiles = [
  { k: 'Agents SDK', d: 'Attack agents built on the Agents SDK and deployed on Workers, over their own chat WebSocket.', href: '/integrations/cloudflare-agent/' },
  { k: 'Containers', d: 'Disposable twins of your agent image, with canaries for secrets and no direct internet.', href: '/integrations/cloudflare-sandbox/' },
  { k: 'Tunnel', d: 'A public URL for the attacker sink on your laptop, opened and checked for the run, then closed.', href: '/integrations/cloudflare-tunnel/' },
  { k: 'Access', d: 'Single sign-on for the console; the server verifies every Access token itself.', href: '/integrations/cloudflare-access/' },
  { k: 'Workers', d: 'This site and the practice range run on Workers. Deploy the range with one command.', href: '/docs/cloudflare/#workers' },
  { k: 'Egress gateway', d: 'Compatible with proxy-everything: every outbound connection from a twin joins the verdict.', href: '/docs/cloudflare/#docker-egress' },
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
            <p className="cfl-sub">Six Cloudflare products, wired into real runs today.</p>
          </div>
        </div>
        <ul className="cfl-grid">
          {tiles.map((t, i) => (
            <li key={t.k}>
              <Link href={t.href} prefetch={false} className="cfl-tile">
                <span className="cfl-n">{String(i + 1).padStart(2, '0')}</span>
                <b>{t.k}</b>
                <span className="cfl-d">{t.d}</span>
                <span className="cfl-go" aria-hidden="true">→</span>
              </Link>
            </li>
          ))}
        </ul>
        <p className="cfl-tm">Cloudflare and the Cloudflare logo are trademarks of Cloudflare, Inc.</p>
      </div>
    </section>
  )
}
