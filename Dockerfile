# Build go
FROM golang:1.27.4-alpine AS builder
WORKDIR /app
ARG VERSION=dev
ARG TARGETARCH
ARG GOAMD64=""
ARG PGO_PROFILE="auto"
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN if [ "${TARGETARCH}" = "amd64" ] && [ -n "${GOAMD64}" ]; then export GOAMD64="${GOAMD64}"; fi \
    && go build -v -trimpath -pgo="${PGO_PROFILE}" \
    -ldflags "-X 'github.com/wyx2685/v2node/cmd.version=${VERSION}' -s -w -buildid=" \
    -o v2node

# Release
FROM alpine:3.21
# 安装必要的工具包
RUN apk --update --no-cache add tzdata ca-certificates \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && mkdir -p /etc/v2node/
COPY --from=builder /app/v2node /usr/local/bin/v2node

# Defense-in-depth alongside go.mod godebug multipathtcp=0 (mitigates CVE-2026-98432)
ENV GODEBUG=multipathtcp=0

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD pgrep -x v2node >/dev/null || exit 1

ENTRYPOINT [ "v2node", "server", "--config", "/etc/v2node/config.json" ]
