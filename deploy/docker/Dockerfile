# ==============================================================================
# VoWiFiGW (vowifigw) — Multi-Stage Ubuntu 26.04 Dockerfile
# Single-container, zero host pcscd dependency, zero Docker-in-Docker!
# ==============================================================================

# ---------- Stage 1: Build React 19 + TypeScript + Tailwind v4 WebUI ----------
FROM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN npm install
COPY web/ ./
# Vite outputs directly to /src/internal/webui/dist
RUN npm run build

# ---------- Stage 2: Build Go Pure-Userspace VoWiFi Engine ----------
FROM ubuntu:26.04 AS go-builder
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    golang-go gcc libc6-dev pkg-config ca-certificates git \
    libusb-1.0-0-dev libpcsclite-dev libopencore-amrnb-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web-builder /src/internal/webui/dist ./internal/webui/dist

RUN CGO_ENABLED=1 go build -buildvcs=false -trimpath -ldflags="-s -w" -o /out/vowifigw ./cmd/vowifigw

# ---------- Stage 3: Minimal Ubuntu 26.04 Runtime ----------
FROM ubuntu:26.04
ENV DEBIAN_FRONTEND=noninteractive
# Runtime libraries ONLY — note: NO Asterisk, NO host pcscd required!
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates tzdata curl \
    libusb-1.0-0 libpcsclite1 libopencore-amrnb0 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=go-builder /out/vowifigw /usr/local/bin/vowifigw
COPY configs/config.example.yaml /app/config.example.yaml

VOLUME ["/data"]
ENV VOWIFIGW_DATA_DIR=/data \
    VOWIFIGW_LISTEN=0.0.0.0:8443 \
    VOWIFIGW_HAL_DRIVER=ccid

# Management HTTPS/WebUI (8443), Unified SIP UDP/TCP (5060), SIP TLS (5061), RTP range
EXPOSE 8443/tcp 5060/udp 5060/tcp 5061/tcp

ENTRYPOINT ["/usr/local/bin/vowifigw"]
CMD ["-config", "/data/config.yaml"]
