FROM debian:12
COPY build/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY build/cloudflared /usr/local/bin/cloudflared
RUN chmod 755 /usr/local/bin/cloudflared
ENTRYPOINT ["cloudflared"]
