# syntax=docker/dockerfile:1
FROM golang:1.24-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mcp-tunnel-gateway ./cmd/gateway

FROM alpine:3.20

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
