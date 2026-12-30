#!/bin/sh
set -eu

BACKEND_URL="${LOCKBOX_BACKEND_URL:-https://lockbox:8080}"
TLS_ENABLED="${LOCKBOX_WEBUI_TLS:-true}"
TEMPLATE="/etc/nginx/lockbox/nginx.conf.template"
SSL_VERIFY="proxy_ssl_verify off;"

if [ "$TLS_ENABLED" = "true" ] || [ "$TLS_ENABLED" = "1" ]; then
  # Wait briefly for lockboxd to write the leaf server cert on fresh boot
  i=0
  while [ ! -f /certs/server.crt.pem ] || [ ! -f /certs/server.key.pem ]; do
    i=$((i + 1))
    if [ "$i" -ge 30 ]; then
      echo "ERROR: LOCKBOX_WEBUI_TLS=true but /certs/server.crt.pem not found" >&2
      exit 1
    fi
    sleep 0.5
  done
  TEMPLATE="/etc/nginx/lockbox/nginx-ssl.conf.template"
  # Verify upstream lockboxd strictly against Lockbox's Local Root CA once initialized
  if [ -f /certs/ca.crt.pem ]; then
    SSL_VERIFY="proxy_ssl_verify on; proxy_ssl_trusted_certificate /certs/ca.crt.pem; proxy_ssl_name lockbox;"
  fi
fi

sed -e "s|\${LOCKBOX_BACKEND_URL}|${BACKEND_URL}|g" \
    -e "s|\${PROXY_SSL_VERIFY_DIRECTIVES}|${SSL_VERIFY}|g" \
    "$TEMPLATE" > /etc/nginx/conf.d/default.conf
exec nginx -g "daemon off;"
