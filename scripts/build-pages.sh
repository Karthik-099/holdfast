#!/usr/bin/env bash
# Builds the whole public website into site/out: the marketing site (site/, with the attack pages from scenarios/
# and the API reference from api/openapi.yaml, both read at build time) plus the console demo (web/) at /demo/.
# Cloudflare Pages: build command `bash scripts/build-pages.sh`, output directory `site/out`, NODE_VERSION=22.
set -euo pipefail
cd "$(dirname "$0")/.."
export NEXT_TELEMETRY_DISABLED=1

# Cloudflare sets CF_PAGES_URL to the deployment's own URL; prefer an explicit NEXT_PUBLIC_SITE_URL (the production domain).
export NEXT_PUBLIC_SITE_URL="${NEXT_PUBLIC_SITE_URL:-https://holdfast.karthikkpoojar.workers.dev}"

(cd site && npm ci --ignore-scripts --no-audit --no-fund && npm run build)
(cd web && npm ci --ignore-scripts --no-audit --no-fund && npx tsc -b && VITE_DEMO=1 npx vite build --outDir ../site/out/demo --emptyOutDir)

# Old mixed-case attack links (/attacks/HF-2026-0001/) to the lowercase pages; Cloudflare matching is case-sensitive.
for f in scenarios/*.yaml; do
  id=$(basename "$f" .yaml); lc=$(echo "$id" | tr '[:upper:]' '[:lower:]')
  [ "$id" = "$lc" ] && continue
  printf '/attacks/%s /attacks/%s/ 301\n/attacks/%s/ /attacks/%s/ 301\n' "$id" "$lc" "$id" "$lc"
done > site/out/_redirects.attacks
cat site/out/_redirects.attacks site/out/_redirects > site/out/_redirects.new # static rules before the dynamic splat
mv site/out/_redirects.new site/out/_redirects && rm site/out/_redirects.attacks

test -f site/out/index.html && test -f site/out/404.html && test -f site/out/demo/index.html
echo "site/out ready: $(find site/out -type f | wc -l) files"
