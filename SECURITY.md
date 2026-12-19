# Security policy

Holdfast attacks AI agents on purpose, so its own security matters twice. This page covers how to report a
vulnerability, what we support, and how to check that what you downloaded is what this repository built.

For every security control in Holdfast and the exact algorithm behind it (encryption, hashing, signing, tenant
isolation, network guards) and the known limits, see the [Security model](https://holdfast.karthikkpoojar.workers.dev/docs/security-model/) page.

## Supported versions

| Version                         | Security fixes |
| ------------------------------- | -------------- |
| Latest minor release (`vX.Y.*`) | Yes            |
| Older releases, and `main`      | No: upgrade to the latest release |

## Reporting a vulnerability

Report privately through GitHub Security Advisories:
**[Security → Report a vulnerability](https://github.com/Karthik-099/holdfast/security/advisories/new)**.
Please do not open a public issue, pull request or discussion for a vulnerability.

Include what you found, how to reproduce it, the impact you expect, and the version
(`holdfast-server --version` or the image tag). Proof-of-concept payloads are welcome; please use test data
only and never real credentials or other people's systems.

| Step                          | Target |
| ----------------------------- | ------ |
| Acknowledgement               | 3 working days |
| Triage and severity (CVSS 4.0) | 7 days |
| Fix or mitigation, critical   | 14 days |
| Fix or mitigation, high       | 30 days |
| Fix or mitigation, medium/low | next scheduled release, within 90 days |

We coordinate disclosure with you, publish a GitHub Security Advisory (with a CVE where applicable) when the
fix ships, and credit you in the advisory and release notes unless you prefer otherwise.

In scope: this repository's code, release artifacts, container images, Helm charts and installers.
Out of scope: findings that need a compromised admin account or host, missing hardening headers on the
static marketing site without a demonstrated impact, and denial of service by volume.

## Verifying a release

Every release is built by [`.github/workflows/release.yml`](.github/workflows/release.yml) from a version tag,
with no long-lived signing keys: signatures are Sigstore keyless (GitHub OIDC), recorded in the public Rekor
transparency log. Each release carries:

| Asset                          | What it is |
| ------------------------------ | ---------- |
| `holdfast_vX.Y.Z_<os>_<arch>.tar.gz` / `.zip` | CLI, server and runner binaries |
| `terraform-provider-holdfast_X.Y.Z_<os>_<arch>.zip` | Terraform provider |
| `holdfast-vscode-vX.Y.Z.vsix`  | VS Code extension |
| `checksums.txt`                | SHA-256 of every asset above |
| `checksums.txt.sigstore.json`  | cosign signature bundle for `checksums.txt` |
| `holdfast.spdx.json`, `holdfast.cdx.json` | SBOM (SPDX and CycloneDX) |
| SLSA build provenance          | GitHub attestation for every archive, `checksums.txt` and the image |

The installers (`install.sh`, `install.ps1`) check the SHA-256 automatically, and the cosign signature too when
`cosign` is on your PATH (set `HOLDFAST_REQUIRE_SIGNATURE=1` to refuse installs without it). To verify by hand:

```sh
VERSION=vX.Y.Z
REPO=Karthik-099/holdfast

# 1. the checksums file was signed by this repository's release workflow, for this exact tag
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# 2. your download matches the signed checksums
sha256sum -c checksums.txt --ignore-missing        # macOS: shasum -a 256 -c checksums.txt --ignore-missing

# 3. SLSA build provenance: built from this repository by the release workflow
gh attestation verify "holdfast_${VERSION}_linux_amd64.tar.gz" --repo "$REPO" \
  --signer-workflow "${REPO}/.github/workflows/release.yml"
```

Container image and Helm charts (GHCR):

```sh
IMAGE=ghcr.io/karthik-099/holdfast:${VERSION}

cosign verify "$IMAGE" \
  --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://${IMAGE}" --repo "$REPO"                                  # SLSA provenance
gh attestation verify "oci://${IMAGE}" --repo "$REPO" --predicate-type https://spdx.dev/Document/v2.3  # SBOM

cosign verify "ghcr.io/karthik-099/charts/holdfast:${VERSION#v}" \
  --certificate-identity "https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

In Kubernetes, enforce this at admission with Sigstore policy-controller or Kyverno `verifyImages`, matching
the same identity and issuer, and deploy the image by digest (`image@sha256:...`).

## How the project protects its supply chain

- Every GitHub Action is pinned to a full commit SHA; workflows default to `contents: read` and grant write
  scopes per job; checkouts never persist credentials; no workflow runs untrusted PR code with secrets.
- CodeQL (Go, TypeScript, Actions), golangci-lint with gosec, govulncheck (all Go modules), gitleaks over the
  full history, Trivy (dependencies, IaC, image), npm audit, dependency review on pull requests, and
  OpenSSF Scorecard run on every change or weekly.
- Every parser of untrusted input has a fuzz test (scanner reports in all seven import formats, findings and
  SARIF, evidence-pack verification, MCP messages and others); CI runs the seed corpora with `go test`.
- Container base images are pinned by digest; the runtime image is distroless, static, non-root, with no shell.
- Release builds are reproducible (`-trimpath`, `-buildvcs=false`, `-buildid=`, `CGO_ENABLED=0`,
  `SOURCE_DATE_EPOCH` from the tagged commit) and never reuse caches a pull request could have written.
- Dependabot keeps Go modules, npm packages, Actions and base-image digests current, with a 7-day cooldown on
  newly published versions.
