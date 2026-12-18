#!/bin/sh
# Holdfast installer: downloads a release for this OS/arch, verifies it, and installs holdfast,
# holdfast-runner and holdfast-server.
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.sh | sh
#
# Verification (fails closed, nothing is installed unless every check passes):
#   1. SHA-256 of the archive must match the release's checksums.txt.
#   2. If cosign is on PATH, checksums.txt must carry a valid Sigstore signature from this repository's
#      release workflow for exactly this tag (keyless, checked against the public transparency log).
#
# Environment:
#   HOLDFAST_VERSION            release tag, e.g. v1.2.3 (default: latest)
#   HOLDFAST_INSTALL_DIR        target directory (default: ~/.local/bin; /usr/local/bin when run as root)
#   HOLDFAST_REPO               owner/repo to install from (default: Karthik-099/holdfast)
#   HOLDFAST_REQUIRE_SIGNATURE  1 = refuse to install unless the cosign signature was verified
set -eu

# Everything runs from main, called on the last line, so a download cut short never runs half a script.
main() {
  repo="${HOLDFAST_REPO:-Karthik-099/holdfast}"
  version="${HOLDFAST_VERSION:-}"
  require_sig="${HOLDFAST_REQUIRE_SIGNATURE:-0}"

  need curl
  need tar
  need uname
  need mktemp

  # these values end up in URLs and file names: accept only their documented shapes
  printf '%s' "$repo" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || die "HOLDFAST_REPO must look like owner/repo"

  os=$(uname -s | tr '[:upper:]' '[:lower:]')
  case "$os" in
    linux|darwin) ;;
    *) die "unsupported OS: $os (on Windows use install.ps1; or the container image ghcr.io/${repo})" ;;
  esac
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac

  if [ -z "$version" ]; then
    # the /latest redirect avoids the rate-limited API
    version=$(fetch_url_effective "https://github.com/${repo}/releases/latest" | sed 's#.*/tag/##')
    case "$version" in
      ''|latest|*/*) die "could not find a published release of $repo (set HOLDFAST_VERSION=vX.Y.Z)" ;;
    esac
  fi
  printf '%s' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' \
    || die "release tag must look like v1.2.3 (got: $version)"

  if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
  elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
  else die "sha256sum or shasum is required to verify the download"; fi

  name="holdfast_${version}_${os}_${arch}"
  base="https://github.com/${repo}/releases/download/${version}"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT TERM

  say "downloading ${name}.tar.gz (${version})"
  fetch "$base/$name.tar.gz" "$tmp/$name.tar.gz" || die "download failed: $base/$name.tar.gz"
  fetch "$base/checksums.txt" "$tmp/checksums.txt" || die "checksums.txt not found in release $version"

  # 1. signature over checksums.txt (it lists every archive, so one signature covers them all)
  if command -v cosign >/dev/null 2>&1; then
    if fetch "$base/checksums.txt.sigstore.json" "$tmp/checksums.txt.sigstore.json"; then
      cosign verify-blob "$tmp/checksums.txt" \
        --bundle "$tmp/checksums.txt.sigstore.json" \
        --certificate-identity "https://github.com/${repo}/.github/workflows/release.yml@refs/tags/${version}" \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
        || die "SIGNATURE VERIFICATION FAILED for checksums.txt: the release was not signed by ${repo}'s release workflow. Not installing."
      say "signature verified (Sigstore, ${repo} release workflow, ${version})"
    elif [ "$require_sig" = 1 ]; then
      die "release $version has no checksums.txt.sigstore.json and HOLDFAST_REQUIRE_SIGNATURE=1"
    else
      say "warning: release $version has no signature bundle (older release); relying on the checksum only"
    fi
  elif [ "$require_sig" = 1 ]; then
    die "HOLDFAST_REQUIRE_SIGNATURE=1 but cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)"
  else
    say "note: install cosign to also verify the release signature"
  fi

  # 2. checksum of the archive
  want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "./" f { print $1; exit }' "$tmp/checksums.txt")
  [ -n "$want" ] || die "no checksum for $name.tar.gz in checksums.txt"
  got=$(sha "$tmp/$name.tar.gz")
  [ "$want" = "$got" ] || die "CHECKSUM MISMATCH for $name.tar.gz: expected $want, got $got. Not installing."
  say "checksum verified"

  tar -xzf "$tmp/$name.tar.gz" -C "$tmp"

  dir="${HOLDFAST_INSTALL_DIR:-}"
  if [ -z "$dir" ]; then
    if [ "$(id -u)" = 0 ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
  fi
  mkdir -p "$dir" || die "cannot create $dir (set HOLDFAST_INSTALL_DIR to a directory you can write)"
  installed=0
  for b in holdfast holdfast-runner holdfast-server; do
    if [ -f "$tmp/$name/$b" ]; then
      install -m 0755 "$tmp/$name/$b" "$dir/$b" || die "cannot write $dir/$b"
      installed=$((installed + 1))
    fi
  done
  [ "$installed" -gt 0 ] || die "archive $name.tar.gz contains no holdfast binaries"
  say "installed $installed binaries to $dir"
  case ":$PATH:" in *":$dir:"*) ;; *) say "add $dir to your PATH" ;; esac
  say "SLSA provenance (optional, gh CLI): gh attestation verify $name.tar.gz --repo $repo  (see SECURITY.md)"
  "$dir/holdfast" 2>&1 | head -n 1 || true
}

say() { printf '%s\n' "holdfast-install: $*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

# HTTPS only, TLS 1.2+, including on every redirect (github.com -> objects.githubusercontent.com)
fetch() { curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1"; }
fetch_url_effective() {
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "$1"
}

main "$@"
