# Holdfast installer for Windows: downloads a release for this architecture, verifies it, installs holdfast.exe,
# holdfast-runner.exe and holdfast-server.exe for the current user, and adds the folder to the user's PATH.
#
#   irm https://raw.githubusercontent.com/Karthik-099/holdfast/main/install.ps1 | iex
#
# Verification (fails closed, nothing is installed unless every check passes):
#   1. SHA-256 of the archive must match the release's checksums.txt.
#   2. If cosign is on PATH, checksums.txt must carry a valid Sigstore signature from this repository's
#      release workflow for exactly this tag.
#
# Environment:
#   HOLDFAST_VERSION            release tag, e.g. v1.2.3 (default: latest)
#   HOLDFAST_INSTALL_DIR        target directory (default: %LOCALAPPDATA%\Programs\holdfast)
#   HOLDFAST_REPO               owner/repo to install from (default: Karthik-099/holdfast)
#   HOLDFAST_REQUIRE_SIGNATURE  1 = refuse to install unless the cosign signature was verified

# Everything runs inside this function, called on the last line, so a download cut short never runs half a script.
function Install-Holdfast {
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # the progress bar makes Invoke-WebRequest very slow on 5.1
# TLS 1.2 or newer only (Tls13 is not defined on older .NET, so add it only when it exists)
$tls = [Net.SecurityProtocolType]::Tls12
if ([enum]::GetNames([Net.SecurityProtocolType]) -contains 'Tls13') { $tls = $tls -bor [Net.SecurityProtocolType]::Tls13 }
[Net.ServicePointManager]::SecurityProtocol = $tls
Set-StrictMode -Version Latest

function Say($m) { Write-Host "holdfast-install: $m" }

$repo = if ($env:HOLDFAST_REPO) { $env:HOLDFAST_REPO } else { 'Karthik-099/holdfast' }
$version = $env:HOLDFAST_VERSION
$requireSig = $env:HOLDFAST_REQUIRE_SIGNATURE -eq '1'
# these values end up in URLs and file names: accept only their documented shapes
if ($repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') { throw 'HOLDFAST_REPO must look like owner/repo' }

$arch = switch ($env:PROCESSOR_ARCHITECTURE) {
  'AMD64' { 'amd64' }
  'ARM64' { 'arm64' }
  default { throw "unsupported architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}

if (-not $version) {
  # the /latest redirect avoids the rate-limited API; HttpWebRequest works on Windows PowerShell 5.1 and 7
  $req = [Net.HttpWebRequest]::Create("https://github.com/$repo/releases/latest")
  $req.AllowAutoRedirect = $false
  $resp = $req.GetResponse()
  $loc = $resp.Headers['Location']
  $resp.Close()
  if (-not $loc -or $loc -notmatch '/tag/([^/]+)$') { throw "could not find a published release of $repo (set HOLDFAST_VERSION=vX.Y.Z)" }
  $version = $Matches[1]
}
if ($version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') { throw "release tag must look like v1.2.3 (got: $version)" }

$name = "holdfast_${version}_windows_${arch}"
$base = "https://github.com/$repo/releases/download/$version"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("holdfast-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
  Say "downloading $name.zip ($version)"
  Invoke-WebRequest -Uri "$base/$name.zip" -OutFile "$tmp\$name.zip" -UseBasicParsing
  Invoke-WebRequest -Uri "$base/checksums.txt" -OutFile "$tmp\checksums.txt" -UseBasicParsing

  # 1. signature over checksums.txt (it lists every archive, so one signature covers them all)
  if (Get-Command cosign -ErrorAction SilentlyContinue) {
    $bundle = "$tmp\checksums.txt.sigstore.json"
    $haveBundle = $true
    try { Invoke-WebRequest -Uri "$base/checksums.txt.sigstore.json" -OutFile $bundle -UseBasicParsing } catch { $haveBundle = $false }
    if ($haveBundle) {
      & cosign verify-blob "$tmp\checksums.txt" --bundle $bundle `
        --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version" `
        --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' *> $null
      if ($LASTEXITCODE -ne 0) { throw "SIGNATURE VERIFICATION FAILED for checksums.txt: the release was not signed by $repo's release workflow. Not installing." }
      Say "signature verified (Sigstore, $repo release workflow, $version)"
    } elseif ($requireSig) {
      throw "release $version has no checksums.txt.sigstore.json and HOLDFAST_REQUIRE_SIGNATURE=1"
    } else {
      Say "warning: release $version has no signature bundle (older release); relying on the checksum only"
    }
  } elseif ($requireSig) {
    throw 'HOLDFAST_REQUIRE_SIGNATURE=1 but cosign is not installed (https://docs.sigstore.dev/cosign/system_config/installation/)'
  } else {
    Say 'note: install cosign to also verify the release signature'
  }

  # 2. checksum of the archive

  $line = Get-Content "$tmp\checksums.txt" | Where-Object { $_ -match "\s(\./)?$([regex]::Escape($name)).zip$" } | Select-Object -First 1
  if (-not $line) { throw "no checksum for $name.zip" }
  $want = ($line -split '\s+')[0].ToLower()
  $got = (Get-FileHash -Algorithm SHA256 "$tmp\$name.zip").Hash.ToLower()
  if ($want -ne $got) { throw "CHECKSUM MISMATCH for $name.zip: expected $want, got $got. Not installing." }
  Say 'checksum verified'

  Expand-Archive -Path "$tmp\$name.zip" -DestinationPath $tmp -Force
  $dir = if ($env:HOLDFAST_INSTALL_DIR) { $env:HOLDFAST_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\holdfast' }
  New-Item -ItemType Directory -Path $dir -Force | Out-Null
  foreach ($b in 'holdfast', 'holdfast-runner', 'holdfast-server') {
    $src = Join-Path "$tmp\$name" "$b.exe"
    if (Test-Path $src) { Copy-Item $src (Join-Path $dir "$b.exe") -Force }
  }
  Say "installed to $dir"

  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (($userPath -split ';') -notcontains $dir) {
    [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ";$dir"), 'User')
    Say "added $dir to your user PATH (open a new terminal)"
  }
  Say "SLSA provenance (optional, gh CLI): gh attestation verify $name.zip --repo $repo  (see SECURITY.md)"
  & (Join-Path $dir 'holdfast.exe') 2>&1 | Select-Object -First 1
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
}

Install-Holdfast
