# docker build -f operator/Dockerfile operator/
# Base images are pinned by digest, the same ones as the main image (Dependabot keeps them current).
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -mod=readonly -ldflags="-s -w -buildid=" -o /out/holdfast-operator .

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=go /out/holdfast-operator /usr/local/bin/holdfast-operator
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/holdfast-operator"]
