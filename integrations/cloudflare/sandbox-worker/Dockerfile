# The agent under test, plus the helper @cloudflare/sandbox's Files API runs to write the canary file.
# Replace the FROM image with your agent's image (a staging tag, never one baked with real secrets).
# Keep the sandbox tag equal to the @cloudflare/sandbox version in package.json.
FROM docker.io/cloudflare/sandbox:1.0.3 AS sandbox-tools

FROM ghcr.io/acme/support-agent:staging
COPY --from=sandbox-tools /usr/local/bin/sandbox-shim /usr/local/bin/sandbox-shim
# Run the twin as a non-root user. Set this to your agent image's own user if it has one; the canary file path in
# the Worker config must be writable by it.
USER 65532:65532
