#!/bin/sh
# Holdfast installer: downloads a release for this OS/arch, verifies its SHA-256 against the
# release's checksums.txt, and installs holdfast, holdfast-runner and holdfast-server.
#
#   curl -fsSL https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.sh | sh
#
# Environment:
#   HOLDFAST_VERSION      release tag (default: latest)
#   HOLDFAST_INSTALL_DIR  target directory (default: /usr/local/bin if writable, else ~/.local/bin)
#   HOLDFAST_REPO         owner/repo to install from (default: Karthik-099/holdfast)
set -eu

repo="${HOLDFAST_REPO:-Karthik-099/holdfast}"
version="${HOLDFAST_VERSION:-}"

say() { printf '%s\n' "holdfast-install: $*" >&2; }
die() { say "error: $*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required"; }

need curl
need tar
need uname

os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$os" in
  linux|darwin) ;;
  *) die "unsupported OS: $os (use the container image ghcr.io/${repo} instead)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

if [ -z "$version" ]; then
  # the /latest redirect avoids the rate-limited API
  version=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${repo}/releases/latest" | sed 's#.*/tag/##')
  [ -n "$version" ] && [ "$version" != "latest" ] || die "could not resolve the latest release"
fi

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "sha256sum or shasum is required to verify the download"; fi

name="holdfast_${version}_${os}_${arch}"
base="https://github.com/${repo}/releases/download/${version}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

say "downloading ${name}.tar.gz (${version})"
curl -fsSL --retry 3 -o "$tmp/$name.tar.gz" "$base/$name.tar.gz" || die "download failed: $base/$name.tar.gz"
curl -fsSL --retry 3 -o "$tmp/checksums.txt" "$base/checksums.txt" || die "checksums.txt not found"

want=$(grep " \./$name.tar.gz\$\| $name.tar.gz\$" "$tmp/checksums.txt" | cut -d' ' -f1 | head -n1)
[ -n "$want" ] || die "no checksum for $name.tar.gz"
got=$(sha "$tmp/$name.tar.gz")
[ "$want" = "$got" ] || die "checksum mismatch: expected $want, got $got"
say "checksum verified"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"

dir="${HOLDFAST_INSTALL_DIR:-}"
if [ -z "$dir" ]; then
  if [ -w /usr/local/bin ]; then dir=/usr/local/bin; else dir="$HOME/.local/bin"; fi
fi
mkdir -p "$dir"
for b in holdfast holdfast-runner holdfast-server; do
  [ -f "$tmp/$name/$b" ] && install -m 0755 "$tmp/$name/$b" "$dir/$b"
done
say "installed to $dir"
case ":$PATH:" in *":$dir:"*) ;; *) say "add $dir to your PATH" ;; esac
say "provenance: gh attestation verify $dir/holdfast --repo $repo  (optional, needs the gh CLI)"
"$dir/holdfast" 2>&1 | head -n 1 || true
