FROM golang:1.22 AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ cmd/
COPY internal/ internal/
COPY optimizer/web/ optimizer/web/

ARG TARGETARCH
ARG APP_VERSION=2.0.0
ARG GIT_COMMIT=docker

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} go build \
    -trimpath -tags timetzdata \
    -ldflags "-s -w -X cf-tunnel-kit/internal/config.AppVersion=${APP_VERSION} -X cf-tunnel-kit/internal/config.GitCommit=${GIT_COMMIT}" \
    -o /out/cf-opt ./cmd/cf-opt

FROM debian:12-slim

ARG APT_MIRROR=mirrors.aliyun.com
RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY optimizer/bin/ /tmp/cfst-bin/
RUN mkdir -p /opt/cfst /data && \
    CFST_FILE="$(find /tmp/cfst-bin -maxdepth 3 -type f -name 'cfst' | head -n 1)" && \
    test -n "$CFST_FILE" && \
    CFST_DIR="$(dirname "$CFST_FILE")" && \
    cp -a "$CFST_DIR"/. /opt/cfst/ && \
    chmod 755 /opt/cfst/cfst && \
    ln -sf /opt/cfst/cfst /usr/local/bin/cfst && \
    rm -rf /tmp/cfst-bin

COPY --from=builder /out/cf-opt /usr/local/bin/cf-opt
RUN chmod 755 /usr/local/bin/cf-opt && \
    ln -sf /usr/local/bin/cf-opt /usr/local/bin/cf-optimizer

ENV CF_OPT_AUTH_FILE=/data/auth.env
EXPOSE 18099 18053/udp

ENTRYPOINT ["/usr/local/bin/cf-optimizer"]
