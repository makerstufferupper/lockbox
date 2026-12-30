# syntax=docker/dockerfile:1

# Multi-stage Go-only backend image for Lockbox (lockboxd + downloadable CLI binaries)
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /src

ARG TARGETOS=linux
ARG TARGETARCH=amd64
ARG VERSION=2.0.0

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# Build single static backend binary (CGO_ENABLED=0, pure-Go SQLite)
RUN LDFLAGS="-s -w -X github.com/makerstufferupper/lockbox/internal/api.Version=${VERSION}" && \
    CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="${LDFLAGS}" -o /out/lockboxd ./cmd/lockboxd

# Cross-compile downloadable lockbox CLI binaries for linux, darwin & windows
RUN LDFLAGS="-s -w -X github.com/makerstufferupper/lockbox/internal/api.Version=${VERSION}" && \
    mkdir -p /out/cli && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="${LDFLAGS}" -o /out/cli/lockbox-linux-amd64       ./cmd/lockbox && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="${LDFLAGS}" -o /out/cli/lockbox-linux-arm64       ./cmd/lockbox && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="${LDFLAGS}" -o /out/cli/lockbox-darwin-amd64      ./cmd/lockbox && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="${LDFLAGS}" -o /out/cli/lockbox-darwin-arm64      ./cmd/lockbox && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="${LDFLAGS}" -o /out/cli/lockbox-windows-amd64.exe ./cmd/lockbox

# Prepare nonroot data & tls certs dirs (uid/gid 65532 matches distroless:nonroot)
RUN mkdir -p /out/data /out/certs && chown 65532:65532 /out/data /out/certs && chmod 700 /out/data /out/certs

# Minimal, shell-less, non-root runtime image (~25-35 MB including all 4 CLI binaries)
FROM gcr.io/distroless/static-debian12:nonroot AS runtime

ENV LOCKBOX_HOST=0.0.0.0
ENV LOCKBOX_PORT=8080
ENV LOCKBOX_PROXY_HOST=0.0.0.0
ENV LOCKBOX_PROXY_PORT=8443
ENV LOCKBOX_DATA_DIR=/data
ENV LOCKBOX_CERTS_DIR=/certs
ENV LOCKBOX_CLI_DIST_DIR=/usr/local/share/lockbox/cli

COPY --from=builder /out/lockboxd /usr/local/bin/lockboxd
COPY --from=builder /out/cli /usr/local/share/lockbox/cli
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder --chown=65532:65532 /out/certs /certs

USER 65532:65532
VOLUME ["/data", "/certs"]
EXPOSE 8080 8443

ENTRYPOINT ["/usr/local/bin/lockboxd"]
