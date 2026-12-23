import type { NextConfig } from 'next'

// Served at the domain root on Cloudflare Pages; set NEXT_PUBLIC_BASE_PATH only when hosting under a sub-path.
const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? ''

const config: NextConfig = {
  output: 'export',
  basePath,
  trailingSlash: true, // /docs/ -> docs/index.html, which static hosts serve without rewrites
  images: { unoptimized: true },
  reactStrictMode: true,
  poweredByHeader: false,
  env: { NEXT_PUBLIC_BUILT_AT: new Date().toISOString() }, // "New" pills expire 30 days after a release, as of the build
}

export default config
