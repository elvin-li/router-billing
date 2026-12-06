# Container image for local development and integration testing.
# Production routers deploy via OpenWrt .ipk or tarball packages.
#
# Usage:
#   docker build -t router-billing .
#   docker run --rm -p 8080:8080 router-billing --check-config -config /app/config.example.yaml
#   docker compose up

FROM golang:1.22-alpine AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal

# Static CGO-free binary for Alpine runtime compatibility.
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags="-s -w -X main.version=docker" \
    -o /out/router-billing ./cmd/router-billing

FROM alpine:3.20

RUN apk add --no-cache nftables iproute2 ca-certificates tzdata && \
    addgroup -S rb && adduser -S -G rb rb

WORKDIR /app
COPY --from=build /out/router-billing /usr/local/bin/router-billing
COPY web /app/web
COPY config.example.yaml /app/config.example.yaml

RUN find /app/web \( -name '.DS_Store' -o -name '._*' \) -delete && \
    mkdir -p /var/lib/router-billing /etc/router-billing && \
    chown -R rb:rb /var/lib/router-billing /etc/router-billing
VOLUME ["/var/lib/router-billing", "/etc/router-billing"]

EXPOSE 8080

# Pass --cap-add=NET_ADMIN when exercising live nftables rules, or --dry-firewall for local runs.
USER rb
ENTRYPOINT ["/usr/local/bin/router-billing"]
CMD ["-config", "/etc/router-billing/config.yaml"]
