#!/bin/sh
# Runtime entrypoint for EKS — the app was already built at Docker build time.
# Only nginx configuration is handled here.
set -eu

cp /app/deployment/nginx.conf /etc/nginx/conf.d/default.conf

exec nginx -g 'daemon off;'
