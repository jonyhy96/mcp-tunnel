# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

WORKDIR /src
COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath \
    -ldflags="-s -w -X github.com/jonyhy96/mcp-tunnel/pkg/protocol.Version=${VERSION} -X github.com/jonyhy96/mcp-tunnel/pkg/protocol.Commit=${COMMIT} -X github.com/jonyhy96/mcp-tunnel/pkg/protocol.BuildDate=${BUILD_DATE}" \
    -o /out/mcp-tunnel-gateway ./cmd/gateway

FROM alpine:3.20

LABEL org.opencontainers.image.title="mcp-tunnel-gateway" \
      org.opencontainers.image.description="Self-hosted multi-machine MCP reverse-tunnel gateway" \
      org.opencontainers.image.source="https://github.com/jonyhy96/mcp-tunnel" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata && \
    adduser -D -u 10001 mcptunnel && \
    mkdir -p /data && chown mcptunnel:mcptunnel /data

COPY --from=builder /out/mcp-tunnel-gateway /usr/local/bin/mcp-tunnel-gateway

USER mcptunnel
WORKDIR /data
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/mcp-tunnel-gateway"]
CMD ["--listen", ":8080", "--data-dir", "/data"]
