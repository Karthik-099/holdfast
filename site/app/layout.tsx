import type { Metadata, Viewport } from 'next'
import { IBM_Plex_Mono, IBM_Plex_Sans } from 'next/font/google'
import type { ReactNode } from 'react'
import Effects from '@/components/Effects'
import Footer from '@/components/Footer'
import Nav from '@/components/Nav'
import { AnnounceBar, WhatsNew } from '@/components/Announce'
import { ANN_KEY, announcement } from '@/lib/announce'
import { asset, description, repo, siteUrl, tagline } from '@/lib/site'

// sized for search snippets (120-160 characters); the longer description stays in JSON-LD and llms.txt
const metaDescription = 'Open-source AI agent security testing: attack your own agents in an isolated twin with canary secrets and prove with signed evidence that guardrails held.'
import './globals.css'

// self-hosted at build time: no request to Google from visitors' browsers
// only the weights the CSS uses; mono labels are small, so they are not worth a preload ahead of the body face
const sans = IBM_Plex_Sans({ subsets: ['latin'], weight: ['400', '600', '700'], variable: '--font-sans', display: 'swap' })
const mono = IBM_Plex_Mono({ subsets: ['latin'], weight: ['400', '600'], variable: '--font-mono', display: 'swap', preload: false })

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl + '/'),
  title: { default: `Holdfast · ${tagline}`, template: '%s · Holdfast' },
  description: metaDescription,
  applicationName: 'Holdfast',
  keywords: ['AI agent security testing', 'prompt injection testing', 'MCP security', 'AI red teaming', 'LLM security', 'agentic AI security',
    'voice agent security', 'Kubernetes AI security', 'OWASP LLM Top 10', 'OWASP Agentic', 'canary tokens', 'open source', 'tool poisoning',
    'LLM guardrails', 'in-toto attestation', 'MITRE ATLAS', 'EU AI Act', 'ISO 42001'],
  authors: [{ name: 'Holdfast contributors', url: repo }],
  creator: 'Holdfast',
  category: 'technology',
  formatDetection: { telephone: false, email: false, address: false },
  alternates: { canonical: './' },
  openGraph: { type: 'website', siteName: 'Holdfast', title: `Holdfast · ${tagline}`, description: metaDescription, url: './', images: [{ url: 'og.png', width: 1200, height: 630, alt: 'Holdfast' }] },
  twitter: { card: 'summary_large_image', title: `Holdfast · ${tagline}`, description: metaDescription, images: ['og.png'] },
  icons: { icon: [{ url: asset('/favicon.svg'), type: 'image/svg+xml' }, { url: asset('/favicon-32.png'), sizes: '32x32' }], apple: asset('/apple-touch-icon.png') },
  manifest: asset('/site.webmanifest'),
  robots: { index: true, follow: true },
}

export const viewport: Viewport = { themeColor: '#f3efe6', colorScheme: 'light' }

// Organization, WebSite and SoftwareApplication in one graph, linked by @id so search engines see one entity.
const ld = {
  '@context': 'https://schema.org',
  '@graph': [
    { '@type': 'Organization', '@id': `${siteUrl}/#org`, name: 'Holdfast', url: siteUrl + '/', logo: `${siteUrl}/icon-512.png`, sameAs: [repo],
      contactPoint: { '@type': 'ContactPoint', contactType: 'general enquiries', email: 'karthikkpoojar@gmail.com', availableLanguage: 'en' } },
    { '@type': 'WebSite', '@id': `${siteUrl}/#website`, name: 'Holdfast', url: siteUrl + '/', description, inLanguage: 'en', publisher: { '@id': `${siteUrl}/#org` } },
    {
      '@type': 'SoftwareApplication', '@id': `${siteUrl}/#software`, name: 'Holdfast', applicationCategory: 'SecurityApplication',
      operatingSystem: 'Linux, macOS, Windows', description, url: siteUrl + '/', downloadUrl: `${repo}/releases`, codeRepository: repo,
      license: 'https://www.apache.org/licenses/LICENSE-2.0', isAccessibleForFree: true, publisher: { '@id': `${siteUrl}/#org` },
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    },
  ],
}

// Cloudflare Pages sends this policy (plus frame-ancestors) as a header from public/_headers; the <meta> copy keeps
// it in force on hosts that cannot send headers. Next's static export inlines its
// bootstrap scripts, hence 'unsafe-inline' for scripts; everything else (plugins, <base>, form targets, fetch/XHR
// destinations, framing of other origins) is locked to this origin. Production only: the dev server needs eval.
const csp = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: https:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join('; ')

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <head>
        {process.env.NODE_ENV === 'production' && <meta httpEquiv="Content-Security-Policy" content={csp} />}
        <meta name="referrer" content="strict-origin-when-cross-origin" />
        {/* before first paint: hide a dismissed announcement so the page never jumps */}
        <script dangerouslySetInnerHTML={{ __html: `try{if(localStorage.getItem(${JSON.stringify(ANN_KEY)})===${JSON.stringify(announcement.id)})document.documentElement.classList.add('ann-off')}catch(e){}` }} />
      </head>
      <body>
        <a className="skip" href="#main">Skip to content</a>
        <AnnounceBar />
        <Nav />
        <main id="main">{children}</main>
        <Footer />
        <Effects />
        <WhatsNew />
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld).replace(/</g, '\\u003c') }} />
      </body>
    </html>
  )
}
