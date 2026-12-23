import type { Metadata } from 'next'
import Link from 'next/link'
import Verifier from '@/components/Verifier'
import { pageMeta } from '@/lib/seo'
import '../pages.css'
import './verify.css'

export const metadata: Metadata = pageMeta({
  title: 'Verify Holdfast evidence in your browser',
  description: 'Check a Holdfast run attestation (DSSE, in-toto) or evidence pack against its public key, entirely in your browser with WebCrypto. Nothing is uploaded.',
  path: 'verify/',
  keywords: ['verify attestation', 'DSSE verify', 'in-toto', 'evidence pack', 'ECDSA P-256'],
})

export default function VerifyPage() {
  return (
    <div className="pg">
      <header className="pg-head wrap">
        <p className="eyebrow">Verify</p>
        <h1>Check the evidence, <em>without trusting us.</em></h1>
        <p className="pg-lede">Drop a run attestation (<code>.holdfast/runs/&lt;run-id&gt;.intoto.json</code>) or an evidence pack, add the public key, and this page checks the ECDSA P-256 signature over the DSSE envelope the same way <code>holdfast verify</code> and <code>holdfast verify-pack</code> do. It runs in your browser; nothing leaves this tab. See <Link href="/docs/checking-evidence/">how to check the evidence</Link> for what a valid signature does and does not prove.</p>
      </header>
      <section className="wrap" aria-label="Verifier"><Verifier /></section>
      <section className="wrap pg-sec" aria-labelledby="how">
        <h2 id="how">What is checked</h2>
        <ul className="limits">
          <li>The DSSE pre-authentication encoding of the payload type and payload is verified against the key with ECDSA P-256 and SHA-256. Any changed byte fails.</li>
          <li>The payload type must be <code>application/vnd.in-toto+json</code>, and the statement must be a Holdfast attack-run statement or an attack-path hop proof (<code>access-check/v1</code>, signed by the runner): a valid signature over some other document is refused.</li>
          <li>For a pack: the manifest signature, that <code>manifest.json</code> is exactly the signed manifest, every listed file&apos;s SHA-256 and size, and that the zip holds nothing the manifest does not list.</li>
          <li>The key id shown is the first 8 bytes of SHA-256 over the public key, as the CLI prints it. A valid signature only means as much as your trust in that key: get it out of band.</li>
          <li>Not checked here: the canary commitments and egress log hash against the sink log (use the console or the API), and zip64 packs (use <code>holdfast verify-pack</code>).</li>
        </ul>
      </section>
    </div>
  )
}
