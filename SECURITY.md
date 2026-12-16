# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this
repository. Do not open a public issue.

Include what you found, how to reproduce it and the version (`holdfast-server --version` or the image tag).
You will get an acknowledgement within 3 working days and a fix or mitigation plan within 30 days for
confirmed issues. Credit is given in the release notes unless you prefer otherwise.

## Supported versions

Only the latest minor release receives security fixes.

## Verifying a release

Every release artifact is signed and attested by the release workflow:

```sh
# binaries and SBOM
gh attestation verify holdfast_vX.Y.Z_linux_amd64.tar.gz --repo Karthik-099/holdfast
sha256sum -c checksums.txt --ignore-missing

# container image
cosign verify ghcr.io/karthik-099/holdfast:vX.Y.Z \
  --certificate-identity-regexp '^https://github.com/Karthik-099/holdfast/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/karthik-099/holdfast:vX.Y.Z --repo Karthik-099/holdfast
```
