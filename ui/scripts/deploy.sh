#!/bin/sh
set -eu

: "${ISSUER_SERVER_URL:?Set ISSUER_SERVER_URL to the public address of the issuer API.}"

ENV_FILENAME="/app/.env"

# Mapping of issuer-level env variables to app-level ones. Everything written here is compiled into the public JS
# bundle, so never add secrets. The UI needs no API credentials: it asks for the API login on its login page.
{
  echo "VITE_API_URL=$ISSUER_SERVER_URL"
  echo "VITE_ISSUER_LOGO=${ISSUER_ISSUER_LOGO:-}"
  echo "VITE_ISSUER_NAME=${ISSUER_ISSUER_NAME:-}"
  echo "VITE_BUILD_TAG=${ISSUER_UI_BUILD_TAG:-}"
  echo "VITE_WARNING_MESSAGE=${ISSUER_UI_WARNING_MESSAGE:-}"
  echo "VITE_IPFS_GATEWAY_URL=${ISSUER_UI_IPFS_GATEWAY_URL:-}"
  echo "VITE_SCHEMA_EXPLORER_AND_BUILDER_URL=${ISSUER_UI_SCHEMA_EXPLORER_AND_BUILDER_URL:-}"
  echo "VITE_DISPLAY_METHOD_BUILDER_URL=${ISSUER_UI_DISPLAY_METHOD_BUILDER_URL:-}"
  echo "VITE_BASE_URL=${ISSUER_UI_BASE_URL:-}"
  echo "VITE_PAYMENT_PAGES_ENABLED=${ISSUER_UI_PAYMENT_PAGES_ENABLED:-}"
} > "$ENV_FILENAME"

# Build app
cd /app && npm run build

# Copy nginx config
cp deployment/nginx.conf /etc/nginx/conf.d/default.conf

# Copy app dist
cp -r /app/dist/. /usr/share/nginx/html

# Delete build files
rm -rf /app/dist

# Run nginx
exec nginx -g 'daemon off;'
