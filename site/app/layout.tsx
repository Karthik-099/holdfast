import type { Metadata, Viewport } from 'next'
import { IBM_Plex_Mono, IBM_Plex_Sans, Instrument_Serif } from 'next/font/google'
import type { ReactNode } from 'react'
import Effects from '@/components/Effects'
import Footer from '@/components/Footer'
import Nav from '@/components/Nav'
import { asset, description, repo, siteUrl, tagline } from '@/lib/site'
import './globals.css'

// self-hosted at build time: no request to Google from visitors' browsers
const sans = IBM_Plex_Sans({ subsets: ['latin'], weight: ['400', '500', '600', '700'], variable: '--font-sans', display: 'swap' })
const mono = IBM_Plex_Mono({ subsets: ['latin'], weight: ['400', '500', '600'], variable: '--font-mono', display: 'swap' })
const serif = Instrument_Serif({ subsets: ['latin'], weight: '400', style: ['normal', 'italic'], variable: '--font-serif', display: 'swap' })

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl + '/'),
  title: { default: `Holdfast · ${tagline}`, template: '%s · Holdfast' },
  description,
  applicationName: 'Holdfast',
  keywords: ['AI agent security', 'AI red teaming', 'prompt injection testing', 'MCP security', 'tool poisoning', 'LLM guardrails', 'canary tokens',
    'in-toto attestation', 'AI security posture management', 'OWASP LLM Top 10', 'MITRE ATLAS', 'EU AI Act', 'ISO 42001', 'SOC 2'],
  alternates: { canonical: './' },
  openGraph: { type: 'website', siteName: 'Holdfast', title: `Holdfast · ${tagline}`, description, url: './', images: [{ url: 'og.png', width: 1200, height: 630, alt: 'Holdfast' }] },
  twitter: { card: 'summary_large_image', title: `Holdfast · ${tagline}`, description, images: ['og.png'] },
  icons: { icon: [{ url: asset('/favicon.svg'), type: 'image/svg+xml' }, { url: asset('/favicon-32.png'), sizes: '32x32' }], apple: asset('/apple-touch-icon.png') },
  manifest: asset('/site.webmanifest'),
  robots: { index: true, follow: true },
}

export const viewport: Viewport = { themeColor: '#f3efe6', colorScheme: 'light' }

const ld = {
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'Holdfast',
  applicationCategory: 'SecurityApplication',
  operatingSystem: 'Linux, macOS, Kubernetes',
  description,
  url: siteUrl + '/',
  codeRepository: repo,
  license: 'https://www.apache.org/licenses/LICENSE-2.0',
  offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
}

// GitHub Pages cannot send response headers, so the policy ships as a <meta> tag. Next's static export inlines its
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
    <html lang="en" className={`${sans.variable} ${mono.variable} ${serif.variable}`}>
      <head>
        {process.env.NODE_ENV === 'production' && <meta httpEquiv="Content-Security-Policy" content={csp} />}
        <meta name="referrer" content="strict-origin-when-cross-origin" />
      </head>
      <body>
        <a className="skip" href="#main">Skip to content</a>
        <Nav />
        <main id="main">{children}</main>
        <Footer />
        <Effects />
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(ld) }} />
      </body>
    </html>
  )
}
