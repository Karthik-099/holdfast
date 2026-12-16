# One image, two entrypoints: holdfast-server (default) and holdfast-runner.
# Build stages run on the builder's own platform and cross-compile, so multi-arch images build fast.
FROM --platform=$BUILDPLATFORM node:22-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go
ARG TARGETOS TARGETARCH VERSION=dev COMMIT=unknown
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags="-s -w -X github.com/Karthik-099/holdfast/pkg/version.Version=${VERSION} -X github.com/Karthik-099/holdfast/pkg/version.Commit=${COMMIT}" \
    -o /out/ ./cmd/...

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="Holdfast" org.opencontainers.image.description="Adversarial assurance for AI agents"
WORKDIR /app
COPY --from=go /out/ /usr/local/bin/
COPY --from=ui /src/web/dist /app/web/dist
# content paths in the default config are relative to /app
COPY scenarios/ /app/scenarios/
COPY content/ /app/content/
ENV HOLDFAST_UI_DIR=/app/web/dist HOLDFAST_STATE_DIR=/home/nonroot/.holdfast
USER nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/holdfast-server"]
