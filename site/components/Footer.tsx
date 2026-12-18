import Link from 'next/link'
import { asset, repo, tagline } from '@/lib/site'
import { Mark } from './icons'

export default function Footer() {
  return (
    <footer>
      <div className="wrap">
        <div className="foot">
          <div>
            <Link href="/" className="brand"><Mark /> Holdfast</Link>
            <p>{tagline} Attack-test your AI agents, keep the signed evidence.</p>
          </div>
          <div><h4>Product</h4><ul>
            <li><a href={asset('/demo/')}>Live demo</a></li><li><Link href="/use-cases/">Use cases</Link></li><li><Link href="/compare/">Compare</Link></li><li><Link href="/integrations/">Integrations</Link></li>
            <li><Link href="/attacks/">Attack library</Link></li><li><Link href="/research/">Research</Link></li><li><Link href="/changelog/">Changelog</Link></li>
          </ul></div>
          <div><h4>Developers</h4><ul>
            <li><Link href="/docs/getting-started/">Getting started</Link></li><li><Link href="/docs/deploy/">Deploy</Link></li>
            <li><Link href="/docs/live-agents/">Live agent testing</Link></li><li><Link href="/docs/mcp/">MCP server & guard</Link></li><li><Link href="/docs/api/">API reference</Link></li><li><Link href="/threats/">Threat model</Link></li><li><a href={`${repo}/blob/main/SECURITY.md`}>Security policy</a></li>
          </ul></div>
          <div><h4>Community</h4><ul>
            <li><a href={repo}>GitHub</a></li><li><Link href="/contribute/">Contribute</Link></li>
            <li><a href={`${repo}/issues/new/choose`}>Report an issue</a></li><li><a href={`${repo}/blob/main/LICENSE`}>Apache-2.0 licence</a></li>
          </ul></div>
        </div>
        <div className="legal"><span>© {new Date().getFullYear()} Holdfast contributors · Apache-2.0</span><span>Only test systems you own or are authorised to test.</span></div>
      </div>
    </footer>
  )
}
