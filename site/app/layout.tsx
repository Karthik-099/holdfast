import type { Metadata, Viewport } from 'next'
import { Inter, JetBrains_Mono } from 'next/font/google'
import type { ReactNode } from 'react'
import Effects from '@/components/Effects'
import Footer from '@/components/Footer'
import Nav from '@/components/Nav'
import { asset, description, repo, siteUrl, tagline } from '@/lib/site'
import './globals.css'

// self-hosted at build time: no request to Google from visitors' browsers
const inter = Inter({ subsets: ['latin'], variable: '--font-inter', display: 'swap' })
const mono = JetBrains_Mono({ subsets: ['latin'], variable: '--font-mono', display: 'swap' })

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

export const viewport: Viewport = { themeColor: '#ffffff', colorScheme: 'light' }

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

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${mono.variable}`}>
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
