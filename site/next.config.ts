import type { NextConfig } from 'next'

// GitHub Pages serves a project site under /<repo>; the Pages workflow passes that prefix in.
const basePath = process.env.NEXT_PUBLIC_BASE_PATH ?? ''

const config: NextConfig = {
  output: 'export',
  basePath,
  trailingSlash: true, // /docs/ -> docs/index.html, which static hosts serve without rewrites
  images: { unoptimized: true },
  reactStrictMode: true,
  poweredByHeader: false,
}

export default config
