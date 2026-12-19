#!/usr/bin/env bash
# Build an air-gapped install bundle: dist/holdfast-airgap-<version>.tar.gz
#
#   scripts/airgap-bundle.sh [--out DIR] [--version V] [--registry HOST] [--no-images]
#
# Contents: images/ (docker save tarballs when docker can pull them, always IMAGES.txt + mirror.sh for skopeo),
# charts/, scenarios/, intel/, cosign/VERIFY.md, values-airgap.yaml, values-airgap-runner.yaml, README.txt, SHA256SUMS.
# Run it on a connected machine, carry the tarball across, follow README.txt inside it.
set -euo pipefail

usage() { sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }
die() { echo "airgap-bundle: $*" >&2; exit 1; }

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/dist"
version="${VERSION:-}"
registry="registry.internal.example"
images=1
while [ $# -gt 0 ]; do
  case "$1" in
    --out) out="${2:?--out needs a directory}"; shift 2 ;;
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --registry) registry="${2:?--registry needs a host}"; shift 2 ;;
    --no-images) images=0; shift ;;
    -h|--help) usage ;;
    *) echo "unknown flag: $1" >&2; usage 2 ;;
  esac
done
[ -n "$version" ] || version=$(git -C "$root" describe --tags --always 2>/dev/null || echo dev)
# Values land in file names, sed replacements and YAML: allow only plain characters.
[[ "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "bad version: $version"
[[ "$registry" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]*(/[A-Za-z0-9._-]+)*$ ]] || die "bad registry: $registry"

# Images the release workflows publish (image-publish.yml: ghcr.io/<owner>/holdfast, tag = release tag) plus the
# PostgreSQL image the control-plane chart pins for postgresql.enabled.
src_holdfast="ghcr.io/karthik-099/holdfast:${version}"
src_postgres=$(awk '/^postgresql:/{p=1} p && /^  image:/{print $2; exit}' "$root/deploy/helm/holdfast/values.yaml")
[ -n "$src_postgres" ] || die "postgresql.image not found in deploy/helm/holdfast/values.yaml"
pg_repo_tag=${src_postgres%@*}           # postgres:17-alpine
pg_digest=${src_postgres#*@}             # sha256:...
dst_holdfast="${registry}/karthik-099/holdfast:${version}"
dst_postgres="${registry}/library/${pg_repo_tag}"

name="holdfast-airgap-${version}"
mkdir -p "$out"
out=$(cd "$out" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
b="$stage/$name"
mkdir -p "$b"/{images,charts,scenarios,intel,cosign}

# --- images -----------------------------------------------------------------------------------------------------
saved=()
cat > "$b/images/IMAGES.txt" <<EOF
# source reference                                     -> internal registry reference
$src_holdfast -> $dst_holdfast
${src_postgres} -> ${dst_postgres}@${pg_digest}
# holdfast-operator is not published by the release workflows; build it from operator/ (docker build -t
# ${registry}/karthik-099/holdfast-operator:${version} operator) and push it yourself if you use that chart.
EOF
cat > "$b/images/mirror.sh" <<EOF
#!/usr/bin/env bash
# Mirror Holdfast images into an internal registry with skopeo.
#   ./mirror.sh pull   on a connected machine: save images to docker-archive tarballs next to this script
#   ./mirror.sh push   inside the air gap: push those tarballs to \$REGISTRY (default ${registry})
#   ./mirror.sh copy   one hop, when one machine reaches both the internet and the internal registry
# Add --dest-creds user:pass / --dest-tls-verify=false via SKOPEO_ARGS if your registry needs them.
set -euo pipefail
cd "\$(dirname "\$0")"
me=\$(basename "\$0")
REGISTRY="\${REGISTRY:-${registry}}"
args=(\${SKOPEO_ARGS:-})
case "\${1:-}" in
  pull)
    skopeo copy "\${args[@]}" docker://${src_holdfast} docker-archive:holdfast.tar:${src_holdfast}
    skopeo copy "\${args[@]}" docker://${src_postgres} docker-archive:postgres.tar:${pg_repo_tag} ;;
  push)
    skopeo copy "\${args[@]}" docker-archive:holdfast.tar docker://\$REGISTRY/karthik-099/holdfast:${version}
    skopeo copy "\${args[@]}" docker-archive:postgres.tar docker://\$REGISTRY/library/${pg_repo_tag}
    # a docker-archive holds one platform, so the pushed postgres digest differs from the pinned one
    echo "postgres pushed by tag: install with --set postgresql.image=\$REGISTRY/library/${pg_repo_tag}" ;;
  copy)
    # --all keeps the multi-arch index, so the pinned postgres digest in values-airgap.yaml still resolves
    skopeo copy --all "\${args[@]}" docker://${src_holdfast} docker://\$REGISTRY/karthik-099/holdfast:${version}
    skopeo copy --all "\${args[@]}" docker://${src_postgres} docker://\$REGISTRY/library/${pg_repo_tag} ;;
  *) sed -n '2,6p' "\$me"; exit 2 ;;
esac
EOF
chmod +x "$b/images/mirror.sh"

if [ "$images" = 1 ]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    for pair in "holdfast.tar=$src_holdfast" "postgres.tar=$src_postgres"; do
      f=${pair%%=*} ref=${pair#*=}
      if docker image inspect "$ref" >/dev/null 2>&1 || docker pull "$ref" >/dev/null 2>&1; then
        docker save -o "$b/images/$f" "$ref" && saved+=("$f")
      else
        echo "warning: cannot pull $ref; use images/mirror.sh" >&2
      fi
    done
  else
    echo "note: docker is not available; images/ holds IMAGES.txt and mirror.sh (skopeo) only" >&2
  fi
fi

# --- charts -----------------------------------------------------------------------------------------------------
# helm needs SemVer 2; a non-release version (a commit) becomes 0.0.0-<version>
chart_version=${version#v}
[[ "$chart_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+].*)?$ ]] || chart_version="0.0.0-${version}"
for c in "$root"/deploy/helm/*/; do
  c=${c%/}
  [ -f "$c/Chart.yaml" ] || continue
  if command -v helm >/dev/null 2>&1; then
    helm package "$c" --version "$chart_version" --app-version "$version" -d "$b/charts" >/dev/null
  else
    tar -C "$(dirname "$c")" -czf "$b/charts/$(basename "$c")-${chart_version}.tgz" "$(basename "$c")"
  fi
done

# --- content ----------------------------------------------------------------------------------------------------
cp -R "$root/scenarios/." "$b/scenarios/"
cp -R "$root/content/intel/." "$b/intel/"
cat > "$b/intel/README.txt" <<'EOF'
Holdfast ships no offline CVE feed snapshot: the server pulls NVD, CISA KEV and OSV live
(`holdfast-server intel sync` fetches every source once and exits). There is no export command.

In the air gap, either
  - leave intel off (values-airgap.yaml does), or
  - mirror the feeds internally and set config.intel.nvd.base_url / config.intel.kev.url /
    config.intel.osv.base_url to the mirror (see the commented block in values-airgap.yaml).

watchlist.yaml is the keyword/package watchlist the server matches advisories against
(config.intel.watchlist_file, default content/intel/watchlist.yaml in the image).
EOF

# --- cosign -----------------------------------------------------------------------------------------------------
# The repository ships no cosign public key: releases are signed keyless by GitHub Actions OIDC.
cat > "$b/cosign/VERIFY.md" <<EOF
# Verifying a Holdfast release

Releases are signed **keyless** (Sigstore, GitHub Actions OIDC); there is no public key file.
Keyless verification checks the Rekor transparency log, so do it on the connected side before you carry the
bundle across, or use the cosign \`--offline\` flow against signatures copied with \`cosign copy\` / \`cosign save\`.

Container image (signed by .github/workflows/image-publish.yml):

    cosign verify ${src_holdfast} \\
      --certificate-identity-regexp '^https://github.com/Karthik-099/holdfast/' \\
      --certificate-oidc-issuer https://token.actions.githubusercontent.com

Helm charts (signed by the release workflow after \`helm push\`):

    cosign verify ghcr.io/karthik-099/charts/holdfast:${chart_version} \\
      --certificate-identity-regexp '^https://github.com/Karthik-099/holdfast/' \\
      --certificate-oidc-issuer https://token.actions.githubusercontent.com
    cosign verify ghcr.io/karthik-099/charts/holdfast-runner:${chart_version} \\
      --certificate-identity-regexp '^https://github.com/Karthik-099/holdfast/' \\
      --certificate-oidc-issuer https://token.actions.githubusercontent.com

CLI release archives (checksums.txt + checksums.txt.sigstore.json from the GitHub release):

    cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \\
      --certificate-identity "https://github.com/Karthik-099/holdfast/.github/workflows/release.yml@refs/tags/${version}" \\
      --certificate-oidc-issuer https://token.actions.githubusercontent.com

Carry signatures into the air gap with the image (then verify there with \`cosign verify --offline\`):

    cosign save ${src_holdfast} --dir holdfast-signed      # connected side
    cosign load --dir holdfast-signed ${dst_holdfast}      # air-gapped side

Charts in charts/ are packaged locally by scripts/airgap-bundle.sh, so they carry no signature of their own:
the bundle's SHA256SUMS is your integrity check for them.
EOF

# --- values + README ----------------------------------------------------------------------------------------------
sed "/^ *#/!s|registry\.internal\.example|${registry}|g" "$root/deploy/helm/holdfast/values-airgap.yaml" > "$b/values-airgap.yaml"
sed "/^ *#/!s|registry\.internal\.example|${registry}|g" "$root/deploy/helm/holdfast-runner/values-airgap.yaml" > "$b/values-airgap-runner.yaml"

cat > "$b/README.txt" <<EOF
Holdfast ${version} air-gapped install bundle
==============================================

0. Check the bundle:            sha256sum -c SHA256SUMS
   Check the release signature: see cosign/VERIFY.md (do it on the connected side).

1. Images into ${registry}
   - images/*.tar present:  docker load -i images/holdfast.tar  (then tag/push to ${registry})
                            or: cd images && ./mirror.sh push
   - only IMAGES.txt:       on a connected machine run images/mirror.sh pull, carry images/ across,
                            then images/mirror.sh push (REGISTRY=${registry} by default).
   - one machine sees both:  images/mirror.sh copy (keeps the pinned postgres digest; push does not, see its output)

2. Control plane
   kubectl create namespace holdfast
   kubectl -n holdfast create secret generic holdfast \\
     --from-literal=HOLDFAST_DATABASE_URL='postgres://...' \\
     --from-literal=HOLDFAST_ENCRYPTION_KEY="\$(openssl rand -base64 32)"
   helm install holdfast charts/holdfast-${chart_version}.tgz -n holdfast \\
     -f values-airgap.yaml --set existingSecret=holdfast --set config.http.public_url=https://holdfast.example.internal
   (evaluation without an external database: --set postgresql.enabled=true instead of existingSecret)

3. Runner, in each cluster to test (enrollment token from Clusters > Add cluster)
   helm install holdfast-runner charts/holdfast-runner-${chart_version}.tgz -n holdfast-runner --create-namespace \\
     -f values-airgap-runner.yaml --set server=https://holdfast.example.internal --set enrollToken=...

Live CVE feeds and the assistant are off in values-airgap.yaml; see intel/README.txt to point them at mirrors.
Scenario definitions are in scenarios/ (the image already contains the same set).
EOF

(cd "$b" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$stage" -czf "$out/$name.tar.gz" "$name"

echo "bundle:    $out/$name.tar.gz ($(du -h "$out/$name.tar.gz" | cut -f1))"
echo "sha256:    $(sha256sum "$out/$name.tar.gz" | cut -d' ' -f1)"
echo "version:   $version (charts $chart_version)"
echo "registry:  $registry"
if [ "$images" = 0 ]; then echo "images:    skipped (--no-images); IMAGES.txt + mirror.sh included"
elif [ "${#saved[@]}" -gt 0 ]; then echo "images:    saved ${saved[*]}"
else echo "images:    none saved; mirror with images/mirror.sh (skopeo)"; fi
echo "charts:    $(cd "$b/charts" && ls | tr '\n' ' ')"
echo "scenarios: $(find "$b/scenarios" -type f | wc -l) files"
