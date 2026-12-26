# One image, two entrypoints: holdfast-server (default) and holdfast-runner.
# Build stages run on the builder's own platform and cross-compile, so multi-arch images build fast.
# Base images are pinned by digest (Dependabot's docker ecosystem keeps the digests current).
# No "# syntax=" line on purpose: RUN --mount is in BuildKit's built-in frontend, and an unpinned frontend image
# would be one more thing pulled from a registry at build time.
FROM --platform=$BUILDPLATFORM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
# no install scripts: a compromised dependency cannot run code at install time
RUN --mount=type=cache,target=/root/.npm npm ci --ignore-scripts --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
# FIPS=1 builds against the frozen Go Cryptographic Module (FIPS 140-3) and defaults to GODEBUG=fips140=on
ARG FIPS=0 FIPS140=v1.0.0
WORKDIR /src
COPY go.mod go.sum ./
# modules stay in this layer (not a cache mount) so CI's exported layer cache keeps them between runs
RUN go mod download && go mod verify
COPY embed.go ./
COPY scenarios/ scenarios/
COPY techniques/ techniques/
COPY content/ content/
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
COPY sim/ sim/
# the build cache is a cache mount: it speeds local rebuilds and never lands in a layer
RUN --mount=type=cache,target=/root/.cache/go-build \
    if [ "$FIPS" = 1 ]; then export GOFIPS140=$FIPS140; fi; \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -mod=readonly \
    -ldflags="-s -w -buildid= -X github.com/Karthik-099/holdfast/pkg/version.Version=${VERSION} -X github.com/Karthik-099/holdfast/pkg/version.Commit=${COMMIT}" \
    -o /out/ ./cmd/...

# distroless static, nonroot (uid 65532): no shell, no package manager, no libc
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG VERSION=dev COMMIT=unknown
LABEL org.opencontainers.image.title="Holdfast" \
      org.opencontainers.image.description="Adversarial assurance for AI agents" \
      org.opencontainers.image.source="https://github.com/Karthik-099/holdfast" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${COMMIT}"
WORKDIR /app
COPY --from=go /out/ /usr/local/bin/
COPY --from=ui /src/web/dist /app/web/dist
# the server reads these from disk (content.scenario_dir, compliance_dir, integration_rules, intel watchlist), relative
# to /app; root-owned, so the nonroot process cannot change them
COPY scenarios/ /app/scenarios/
COPY content/ /app/content/
ENV HOLDFAST_UI_DIR=/app/web/dist HOLDFAST_STATE_DIR=/home/nonroot/.holdfast
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/holdfast-server"]
