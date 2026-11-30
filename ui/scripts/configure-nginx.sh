#!/bin/sh
# Writes the nginx config of the Issuer Node UI. Used by deploy.sh and deploy-eks.sh at container start.
#
# nginx serves the UI and forwards /api/ to the issuer API as is. It checks no login itself: the API does (basic auth
# with ISSUER_API_AUTH_USER / ISSUER_API_AUTH_PASSWORD, or none with ISSUER_INSECURE_MODE=true), and the browser shows
# its login window when the API answers 401. So this container needs no credentials at all.
#
#   ISSUER_UI_API_PROXY_URL  where nginx sends API calls, e.g. http://api:3001 (defaults to ISSUER_SERVER_URL)
#
# Usage: configure-nginx.sh <directory with nginx.conf and api-proxy.conf.template>
set -eu

DEPLOYMENT_DIR="${1:?usage: configure-nginx.sh <deployment dir>}"

fail() {
  echo "ERROR: $*" >&2
  exit 1
}

ISSUER_UI_API_PROXY_URL="${ISSUER_UI_API_PROXY_URL:-${ISSUER_SERVER_URL:-}}"
[ -n "$ISSUER_UI_API_PROXY_URL" ] || fail "Set ISSUER_UI_API_PROXY_URL (or ISSUER_SERVER_URL) to the issuer API address."
case "$ISSUER_UI_API_PROXY_URL" in
  http://*|https://*) ;;
  *) fail "ISSUER_UI_API_PROXY_URL must start with http:// or https://, got: $ISSUER_UI_API_PROXY_URL" ;;
esac
# The template appends the slash itself.
while [ "${ISSUER_UI_API_PROXY_URL%/}" != "$ISSUER_UI_API_PROXY_URL" ]; do
  ISSUER_UI_API_PROXY_URL="${ISSUER_UI_API_PROXY_URL%/}"
done
echo "UI: proxying /api/ to $ISSUER_UI_API_PROXY_URL"
export ISSUER_UI_API_PROXY_URL

# Single quotes on purpose: envsubst gets the literal name, so it replaces only this variable and leaves nginx's own
# $variables in the template alone.
# shellcheck disable=SC2016
envsubst '${ISSUER_UI_API_PROXY_URL}' < "$DEPLOYMENT_DIR/api-proxy.conf.template" > /etc/nginx/issuer-ui-api-proxy.conf
cp "$DEPLOYMENT_DIR/nginx.conf" /etc/nginx/conf.d/default.conf
