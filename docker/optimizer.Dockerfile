FROM debian:12

ARG APT_MIRROR=mirrors.aliyun.com
RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends python3 curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY optimizer/bin /tmp/cfst-bin
RUN mkdir -p /opt/cfst && \
    CFST_FILE="$(find /tmp/cfst-bin -maxdepth 3 -type f -name 'cfst' | head -n 1)" && \
    test -n "$CFST_FILE" && \
    CFST_DIR="$(dirname "$CFST_FILE")" && \
    cp -a "$CFST_DIR"/. /opt/cfst/ && \
    chmod 755 /opt/cfst/cfst && \
    ln -sf /opt/cfst/cfst /usr/local/bin/cfst && \
    rm -rf /tmp/cfst-bin

WORKDIR /app
COPY optimizer/app /app
COPY optimizer/web /app/web
COPY optimizer/tests /app/tests
COPY scripts/install.py /app/scripts/install.py
COPY cli/cf-opt /usr/local/bin/cf-opt
RUN chmod 755 /usr/local/bin/cf-opt

ENV CF_OPT_AUTH_FILE=/data/auth.env
EXPOSE 18099 18053/udp
ENTRYPOINT ["python3", "-u", "/app/main.py"]
