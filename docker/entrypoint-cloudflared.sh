#!/bin/sh
set -eu

ENV_FILE="/etc/cloudflared/edge.env"
CF_PROTOCOL="auto"
CF_EDGE_IP_VERSION="auto"
CF_EDGES=""

if [ -f "$ENV_FILE" ]; then
  # shellcheck disable=SC1090
  . "$ENV_FILE"
fi

set -- tunnel --no-autoupdate --config /etc/cloudflared/config.yml

if [ -n "${CF_METRICS_ADDR:-}" ]; then
  set -- "$@" --metrics "$CF_METRICS_ADDR"
fi

if [ -n "${CF_PROTOCOL:-}" ] && [ "$CF_PROTOCOL" != "auto" ]; then
  set -- "$@" --protocol "$CF_PROTOCOL"
fi

if [ -n "${CF_EDGE_IP_VERSION:-}" ] && [ "$CF_EDGE_IP_VERSION" != "auto" ]; then
  set -- "$@" --edge-ip-version "$CF_EDGE_IP_VERSION"
fi

if [ -n "${CF_EDGES:-}" ]; then
  OLD_IFS="$IFS"
  IFS=","
  for edge in $CF_EDGES; do
    [ -n "$edge" ] && set -- "$@" --edge "$edge"
  done
  IFS="$OLD_IFS"
fi

exec cloudflared "$@" run
