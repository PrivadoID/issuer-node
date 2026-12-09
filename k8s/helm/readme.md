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
