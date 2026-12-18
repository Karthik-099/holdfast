# docker build -f operator/Dockerfile operator/
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS go
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/holdfast-operator .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=go /out/holdfast-operator /usr/local/bin/holdfast-operator
ENTRYPOINT ["/usr/local/bin/holdfast-operator"]
