#!/usr/bin/env bash
# Lint the chart and check the Vault auth, API login and service account render rules.
# Uses only dummy values; needs helm on PATH. Run from any directory.
set -euo pipefail

chart="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
release=rel
api_auth=(
  --set-literal apiIssuerNode.configMap.issuerApiAuthUser=user
  --set-literal apiIssuerNode.configMap.issuerApiAuthPassword=password
  --set-literal apiIssuerNode.configMap.issuerApiAuthJwtSecret=0123456789abcdef0123456789abcdef
)
develop=(-f "$chart/values-develop.yaml")
develop_secrets=(
  --set-literal apiIssuerNode.configMap.issuerVaultKubernetesAuthRole=example-role
  --set-literal apiIssuerNode.configMap.issuerKeyStorePluginIden3MountPath=example-mount
)
k8s_auth=(
  --set serviceAccount.create=true
  --set apiIssuerNode.configMap.issuerVaultUserpassAuthEnabled=false
  --set apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled=true
  --set-literal apiIssuerNode.configMap.issuerVaultKubernetesAuthRole=example-role
)

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

render() {
  helm template "$release" "$chart" --namespace ns "${api_auth[@]}" "$@"
}

# expect_render NAME PATTERN COUNT ARGS...: render succeeds and PATTERN
# matches COUNT lines.
expect_render() {
  local name=$1 pattern=$2 want=$3 out got
  shift 3
  if ! out=$(render "$@" 2>&1); then
    fail "$name: render failed: $out"
    return
  fi
  got=$(grep -cE -- "$pattern" <<<"$out" || true)
  if [[ "$got" != "$want" ]]; then
    fail "$name: '$pattern' matched $got lines, want $want"
  fi
}

# expect_configmap_without NAME PATTERN ARGS...: render succeeds and the API
# ConfigMap has no line matching PATTERN.
expect_configmap_without() {
  local name=$1 pattern=$2 out
  shift 2
  if ! out=$(render "$@" 2>&1); then
    fail "$name: render failed: $out"
    return
  fi
  if awk -v cm="name: $release-api-configmap" '
      /^---/ { doc = "" } { doc = doc $0 "\n" }
      /^kind: ConfigMap$/ { iscm = 1 } /^---/ { if (iscm && index(prev, cm)) print prev; iscm = 0 }
      { prev = doc }
      END { if (iscm && index(doc, cm)) print doc }' <<<"$out" | grep -qE -- "$pattern"; then
    fail "$name: '$pattern' found in the API ConfigMap"
  fi
}

# expect_fail NAME MESSAGE ARGS...: render fails with MESSAGE in the error.
expect_fail() {
  local name=$1 message=$2 out
  shift 2
  if out=$(render "$@" 2>&1); then
    fail "$name: render succeeded, want error '$message'"
    return
  fi
  if ! grep -qF -- "$message" <<<"$out"; then
    fail "$name: error does not contain '$message': $out"
  fi
}

for values in values.yaml values-main.yaml; do
  helm lint "$chart" -f "$chart/$values" "${api_auth[@]}" >/dev/null || fail "helm lint $values"
done
helm lint "$chart" "${develop[@]}" "${develop_secrets[@]}" "${api_auth[@]}" >/dev/null ||
  fail "helm lint values-develop.yaml"

expect_render "default: no ServiceAccount" '^kind: ServiceAccount$' 0
expect_render "default: backend pods keep the default service account" "serviceAccountName: $release\$" 0
expect_render "default: kubernetes auth off" 'ISSUER_VAULT_KUBERNETES_AUTH_ENABLED: "false"' 1
expect_render "default: userpass password rendered" 'ISSUER_VAULT_USERPASS_AUTH_PASSWORD:' 1

expect_render "develop: ServiceAccount" '^kind: ServiceAccount$' 1 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: three backend pods use it" "serviceAccountName: $release\$" 3 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: kubernetes auth on" 'ISSUER_VAULT_KUBERNETES_AUTH_ENABLED: "true"' 1 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: role rendered" 'ISSUER_VAULT_KUBERNETES_AUTH_ROLE: "example-role"' 1 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: no userpass password" 'ISSUER_VAULT_USERPASS_AUTH_PASSWORD:' 0 "${develop[@]}" "${develop_secrets[@]}"
expect_render "kubernetes auth with True" 'ISSUER_VAULT_KUBERNETES_AUTH_ENABLED: "true"' 1 \
  "${k8s_auth[@]}" --set-string apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled=True

# API login: never in the ConfigMap; from the chart's Secret, or from existingSecret.
expect_configmap_without "default: no login in the ConfigMap" 'ISSUER_API_AUTH_(USER|PASSWORD|JWT_SECRET)'
expect_render "default: login Secret rendered" "^  name: $release-api-auth\$" 1
expect_render "default: the Secret and three backend pods name it" "name: $release-api-auth\$" 4
expect_render "default: Secret holds the login" '^  ISSUER_API_AUTH_(USER|PASSWORD|JWT_SECRET): "' 3
expect_render "default: token TTL stays in the ConfigMap" 'ISSUER_API_AUTH_TOKEN_TTL:' 1
expect_render "develop: no login Secret rendered" '^kind: Secret$' 0 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: no login anywhere" 'ISSUER_API_AUTH_(USER|PASSWORD|JWT_SECRET)' 0 "${develop[@]}" "${develop_secrets[@]}"
expect_render "develop: three backend pods read existingSecret" 'name: issuer-node-develop-api-auth$' 3 "${develop[@]}" "${develop_secrets[@]}"
expect_render "insecure: no login Secret" '^kind: Secret$' 0 --set issuerInsecureMode=true
expect_render "insecure: no secretRef" 'secretRef:' 0 --set issuerInsecureMode=true
expect_render "insecure: no login anywhere" 'ISSUER_API_AUTH_' 0 --set issuerInsecureMode=true
expect_fail "secure without password" "issuerApiAuthPassword" --set-literal apiIssuerNode.configMap.issuerApiAuthPassword=

expect_fail "develop without role" "issuerVaultKubernetesAuthRole" "${develop[@]}" \
  --set-literal apiIssuerNode.configMap.issuerKeyStorePluginIden3MountPath=example-mount
expect_fail "develop without iden3 mount" "issuerKeyStorePluginIden3MountPath" "${develop[@]}" \
  --set-literal apiIssuerNode.configMap.issuerVaultKubernetesAuthRole=example-role
expect_fail "kubernetes auth with 1 and no role" "issuerVaultKubernetesAuthRole" \
  --set serviceAccount.create=true --set apiIssuerNode.configMap.issuerVaultUserpassAuthEnabled=false \
  --set-string apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled=1
expect_fail "kubernetes and userpass" "issuerVaultUserpassAuthEnabled" \
  "${k8s_auth[@]}" --set apiIssuerNode.configMap.issuerVaultUserpassAuthEnabled=true
expect_fail "kubernetes auth without service account" "serviceAccount.create" \
  "${k8s_auth[@]}" --set serviceAccount.create=false
expect_fail "invalid boolean" "must be a boolean" \
  --set-string apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled=yes

if ((failures > 0)); then
  echo "$failures chart check(s) failed" >&2
  exit 1
fi
echo "chart checks passed"
