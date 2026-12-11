# Overview

This is a helm chart for deploying Privado ID issuer node on Kubernetes.
To learn more about Privado ID issuer, see [this](https://0xpolygonid.github.io/tutorials/issuer/issuer-overview).

## Installation

### Prerequisites

#### Set up command-line tools

Make sure you have these tools installed.

- [kubectl](https://kubernetes.io/docs/reference/kubectl/overview/)
- [helm](https://helm.sh/)

### Setup Ingress

The first step is update and modify the ingress chart (`charts/ingress`) according to your requirements. The issuer node works over HTTPS, so you need to provide a valid certificate. Certificate Installation sample [here](charts/ingress/certs/README.md)

### Setup volumes

How the volumes are set up depends on the cloud provider you are using, so you need to set up the volumes according to your cloud provider. Please, take a look at the [volumes](https://kubernetes.io/docs/concepts/storage/volumes/) documentation. You have to set up the volumes in the [vault pvc](charts/vault/templates/pvc.yaml) and [postgres pvc](charts/postgres/templates/pvc.yaml) file.

### Configure the app

To set up the app, you need to configure the following environment variables.
The ISSUER_RESOLVER_FILE is a base64 encoded string of the resolver file. You can take a look at the resolver file [here](../../resolvers_settings_sample.yaml)

```shell
export APP_INSTANCE_NAME=privadoid-issuernode           # Sample name for the application
export NAMESPACE=default                                # Namespace where you want to deploy the application
export UI_DOMAIN=ui.example.com                         # Domain for the UI.
export API_DOMAIN=api.example.com                       # Domain for the API.
export PRIVATE_KEY='YOUR PRIVATE KEY'                   # Private key of the wallet (Ethereum private key wallet).
export API_USER="user-issuer"                             # Login for the API and the UI login page.
export API_PASSWORD="my api password"                   # Password for API_USER. Required: the chart has no default password.
export API_JWT_SECRET="$(openssl rand -base64 32)"      # Signs the API tokens the UI logs in with. Required, at least 32 bytes.
export INSECURE_MODE=false                              # Keep false. true turns authentication off on the API and the UI: anyone can manage the issuer. PUBLIC DEMOS ONLY
export ISSUERNAME="My Issuer"                           # Issuer Name. This value is shown in the UI
export VAULT_PWD=password                               # Vault password to anable issuer node to connect with vault. Put the password you want to use.
export ISSUER_RESOLVER_FILE="cG9XYZ0K+"                 # Base64 encoded string of the resolver file. You can take a look at the resolver file [here](../../resolvers_settings_sample.yaml)
```

## Install the helm chart

```bash
helm install "$APP_INSTANCE_NAME" . \
--create-namespace --namespace "$NAMESPACE" \
--set namespace="$NAMESPACE" \
--set global.uidomain="$UI_DOMAIN" \
--set global.apidomain="$API_DOMAIN" \
--set privatekey="$PRIVATE_KEY" \
--set apiIssuerNode.configMap.issuerApiAuthUser="$API_USER" \
--set-literal apiIssuerNode.configMap.issuerApiAuthPassword="$API_PASSWORD" \
--set-literal apiIssuerNode.configMap.issuerApiAuthJwtSecret="$API_JWT_SECRET" \
--set issuerName="$ISSUERNAME" \
--set global.vaultpwd="$VAULT_PWD" \
--set issuerInsecureMode=$INSECURE_MODE \
--set issuerResolverFile="$ISSUER_RESOLVER_FILE"
```

## Vault kubernetes auth

By default the issuer node logs in to Vault with userpass (`global.vaultpwd`). To log in with the pod's
service account token instead, set these values:

| Value | Default | Description |
|-------|---------|-------------|
| `serviceAccount.create` | `false` | Create a ServiceAccount and use it in the API, notifications and pending-publisher pods. |
| `serviceAccount.name` | `""` | ServiceAccount name. Defaults to the release name. The Vault role binds to this name. |
| `serviceAccount.annotations` | `{}` | Annotations for the ServiceAccount. |
| `apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled` | `"false"` | Sets `ISSUER_VAULT_KUBERNETES_AUTH_ENABLED`. Disable userpass (`issuerVaultUserpassAuthEnabled`) when you enable it. |
| `apiIssuerNode.configMap.issuerVaultKubernetesAuthRole` | `""` | Sets `ISSUER_VAULT_KUBERNETES_AUTH_ROLE`. Required when kubernetes auth is enabled. |
| `apiIssuerNode.configMap.issuerVaultKubernetesAuthMountPath` | `kubernetes` | Sets `ISSUER_VAULT_KUBERNETES_AUTH_MOUNT_PATH`. |
| `apiIssuerNode.configMap.issuerVaultKubernetesTokenPath` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | Sets `ISSUER_VAULT_KUBERNETES_TOKEN_PATH`. |

With kubernetes auth enabled, `helm install` and `helm upgrade` fail at render time with a clear message if:

- `apiIssuerNode.configMap.issuerVaultKubernetesAuthRole` is empty.
- `apiIssuerNode.configMap.issuerVaultUserpassAuthEnabled` is also true. The issuer node refuses both methods.
- `serviceAccount.create` is false. The pods would run as the namespace `default` service account.

The two auth switches accept the boolean values that Go accepts (`true`, `false`, `1`, `0`, `t`, `f`, ...).
Any other value fails the render. `ISSUER_VAULT_USERPASS_AUTH_PASSWORD` (`global.vaultpwd`) is rendered only when
userpass auth is enabled.

`apiIssuerNode.configMap.issuerKeyStorePluginIden3MountPath` is required for every install where a KMS provider
(BJJ, ETH or SOL) is `vault`, not only with kubernetes auth. Existing releases with an empty
`issuerKeyStorePluginIden3MountPath` must set it before they upgrade, or `helm upgrade` fails at render time.

```bash
--set serviceAccount.create=true \
--set apiIssuerNode.configMap.issuerVaultUserpassAuthEnabled=false \
--set apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled=true \
--set-literal apiIssuerNode.configMap.issuerVaultKubernetesAuthRole="<role>"
```

On the Vault side, enable the `kubernetes` auth method for the cluster, create a role bound to the service account
name and the release namespace, and attach a policy for the iden3 plugin mount.

The EKS deploy workflow (`.github/workflows/deploy_eks.yaml`) reads the role and the iden3 mount path from the
GitHub environment secrets `ISSUER_NODE_VAULT_KUBERNETES_AUTH_ROLE` and `ISSUER_NODE_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH`.
It passes each value to Helm only when the secret is set. If a deploy needs a value and its secret is not set,
`helm upgrade` fails at render time.

Run `k8s/helm/test-chart.sh` to lint the chart and check these render rules with dummy values.
