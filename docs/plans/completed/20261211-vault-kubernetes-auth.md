# Vault Kubernetes Auth for Issuer Node

## Overview
- Let the issuer node log in to HashiCorp Vault with its Kubernetes service
  account token (Vault `kubernetes` auth method), next to the existing static
  token and userpass logins.
- Removes the need to keep a long-lived Vault password in CI secrets for
  Kubernetes deployments. Vault trusts the pod's identity instead.
- Backward compatible: defaults keep the current behaviour (token or userpass,
  pods on the namespace default service account). Local docker-compose setups
  need no change.
- While touching the Vault client, fix existing defects: the client token is
  written to the log, the renew loop can panic after a failed login, the renew
  loop spins without delay when Vault is down or the token is not renewable,
  and the node logs in twice at startup.

## Context (from discovery)
- `internal/providers/vault.go`: `Config`, `VaultClient`, token and userpass
  client builders (duplicated client/TLS setup), `login`, `RenewToken`,
  `manageTokenLifecycle`. Userpass user name is the constant `issuernode`.
- `internal/config/config.go`: `KeyStore` struct (env tags), `sanitize()` rejects
  a config without token or userpass even when no KMS provider is `vault`;
  `KeyStoreConfig()` starts `RenewToken` only for userpass.
- `cmd/platform`, `cmd/notifications`, `cmd/pending_publisher`: each builds a
  `providers.Config` from `cfg.KeyStore` and calls `config.KeyStoreConfig`.
- `cmd/kms_priv_key_importer`, `tools/vault-migrator`: call `VaultClient`; out
  of scope, keep token/userpass. `VaultClient`'s signature must not change.
- `.env-issuer.sample` sets both userpass and a token; today userpass wins.
- Helm chart `k8s/helm`: api, notifications and pending-publisher deployments
  share the api configmap; pods run as the namespace default SA.
  `_helpers.tpl` already defines `helpers.serviceAccountName`, used by the
  vault/postgres/redis subcharts; it must stay unchanged. The configmap
  renders `ISSUER_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH` unquoted and unchecked.
- `.github/workflows/deploy_eks.yaml`: deploys on every push to `develop` and
  `main`; `helm upgrade` passes the Vault address and the userpass password
  from GitHub environment secrets with `--set-literal`.
- Dependency: `github.com/hashicorp/vault/api` v1.22.0 and
  `github.com/hashicorp/vault/api/auth/userpass` already in `go.mod`; need
  `github.com/hashicorp/vault/api/auth/kubernetes`. Its `NewKubernetesAuth`
  reads the JWT file once at construction; `Login` sends the cached value.

## Development Approach
- **testing approach**: Regular (code first, then tests)
- complete each task fully before moving to the next
- make small, focused changes
- **CRITICAL: every task MUST include new/updated tests** for code changes in that task
  - write unit tests for new and modified functions
  - cover both success and error scenarios
- **CRITICAL: all tests must pass before starting next task** - no exceptions
- **CRITICAL: update this plan file when scope changes during implementation**
- run tests after each change
- maintain backward compatibility

## Testing Strategy
- **unit tests**: required for every Go task. Vault interactions are tested
  against an `httptest.Server` that fakes the Vault login and token renew
  endpoints, so no real Vault is needed. Tests clear `VAULT_*` env vars with
  `t.Setenv` so `vault.DefaultConfig()` does not pick up the developer's
  environment.
- **chart checks**: `helm lint` and `helm template` with each values file,
  passing dummy `issuerApiAuthUser`/`issuerApiAuthPassword`/
  `issuerApiAuthJwtSecret` (or `issuerInsecureMode: true`) so `values.yaml`
  renders; assert on rendered output, and on `required` failures.
- **workflow checks**: `actionlint` on `deploy_eks.yaml` (it also runs
  shellcheck on `run:` blocks).
- no UI e2e changes (UI does not talk to Vault).

## Progress Tracking
- mark completed items with `[x]` immediately when done
- add newly discovered tasks with ➕ prefix
- document issues/blockers with ⚠️ prefix
- update plan if implementation deviates from original scope

## Solution Overview
- Add a third Vault login method, `kubernetes`, selected by
  `ISSUER_VAULT_KUBERNETES_AUTH_ENABLED`. It reads the projected service
  account JWT from a file and logs in to the configured auth mount with a role.
- Refactor the provider so every path builds the client through one helper and
  every login goes through a `vault.AuthMethod` created by a factory
  (`func() (vault.AuthMethod, error)`). The renew loop calls the factory for
  each re-login. For kubernetes this creates a new `KubernetesAuth`, which
  reads the token file again, so rotated service account tokens are used.
- `VaultClient` keeps its signature for the importer and migrator. A new
  constructor returns the client, the auth factory and the first login secret;
  `KeyStoreConfig` uses it and starts the renew loop from that secret, so the
  node logs in once at startup.
- Helm chart can create a dedicated service account (opt-in) and assigns it to
  the three backend pods. The Vault side binds a role to that service account.
- No new infrastructure-specific value is committed. The Vault address, the
  Kubernetes auth role name and the iden3 plugin mount path for EKS
  deployments come from GitHub environment secrets.

## Technical Details

### New configuration (`KeyStore` → `providers.Config`)
| Env var | Default | Meaning |
|---|---|---|
| `ISSUER_VAULT_KUBERNETES_AUTH_ENABLED` | `false` | use kubernetes auth |
| `ISSUER_VAULT_KUBERNETES_AUTH_ROLE` | — | Vault role; required when enabled |
| `ISSUER_VAULT_KUBERNETES_AUTH_MOUNT_PATH` | `kubernetes` | auth mount path |
| `ISSUER_VAULT_KUBERNETES_TOKEN_PATH` | `/var/run/secrets/kubernetes.io/serviceaccount/token` | SA JWT file |

### Validation rules (`sanitize`)
- Run Vault credential checks only when at least one of BJJ/ETH/SOL providers
  is `vault`.
- Method precedence (unchanged for existing setups): kubernetes > userpass >
  token. A token set together with userpass or kubernetes is ignored, not an
  error.
- userpass and kubernetes both enabled → error.
- kubernetes enabled and empty role → error.
- none of token, userpass, kubernetes → error (current message extended).

### Provider API
- `VaultClient(ctx, cfg) (*vault.Client, error)`: unchanged signature; thin
  wrapper over the new constructor.
- New `NewVaultClientWithAuth(ctx, cfg)` returning `(*vault.Client,
  AuthFactory, *vault.Secret, error)`; `AuthFactory` and the secret are nil
  for token auth.
- `RenewToken(ctx, client, newAuth AuthFactory, first *vault.Secret)`.

### Renew loop behaviour
- Start with `first` (the startup login) instead of logging in again.
- Loop until `ctx` is done. Every wait is a `select` on `ctx.Done()` and a
  timer; the watcher loop in `manageTokenLifecycle` also selects on
  `ctx.Done()`.
- Each re-login calls `newAuth()` and then `client.Auth().Login`.
- On login error: log, wait with exponential backoff (1s doubling to 30s cap),
  `continue`; reset the backoff after a successful login.
- On non-renewable token with TTL > 0: wait about 2/3 of the TTL (minimum 1s),
  then log in again. With TTL = 0 (token does not expire): wait only for
  `ctx.Done()`.
- Backoff and TTL durations live in a small unexported params struct so tests
  can shorten them without package-level mutable state.
- Never log `secret.Auth.ClientToken` or any other credential.

### Helm values (new keys)
- `serviceAccount.create` (default `false`), `serviceAccount.name` (default:
  release name), `serviceAccount.annotations` (default `{}`).
- New helper `privadoid-issuer.backendServiceAccountName`; the existing
  `helpers.serviceAccountName` is not changed. The created SA name is the
  release name unless `serviceAccount.name` is set; the Vault role binds to it.
- Pods set `serviceAccountName` only when `serviceAccount.create` is true;
  otherwise they keep the namespace default SA.
- `apiIssuerNode.configMap.issuerVaultKubernetesAuthEnabled` (default `"false"`),
  `issuerVaultKubernetesAuthRole` (default `""`),
  `issuerVaultKubernetesAuthMountPath` (default `kubernetes`),
  `issuerVaultKubernetesTokenPath` (default SA token path).
- Configmap uses `required` (render-time failure with a clear message):
  - `issuerKeyStorePluginIden3MountPath` when any KMS provider is `vault`;
  - `issuerVaultKubernetesAuthRole` when kubernetes auth is enabled.
  Both values are quoted.

### GitHub environment secrets used by the deploy workflow
- `ISSUER_NODE_KEY_STORE_ADDRESS` (exists): Vault address.
- `ISSUER_NODE_VAULT_KUBERNETES_AUTH_ROLE` (new): Vault kubernetes auth role.
- `ISSUER_NODE_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH` (new): iden3 plugin mount.
- `ISSUER_NODE_VAULT_AUTH_PASSWORD` (exists): userpass password; stays for
  environments that still use userpass.
- Each new value is passed with `--set-literal` only when the secret is
  non-empty, so an environment without it keeps the chart/values defaults.
  A missing required value makes `helm upgrade` fail at render time.

## What Goes Where
- **Implementation Steps** (`[ ]` checkboxes): Go code, tests, Helm chart,
  deploy workflow, docs in this repository.
- **Post-Completion** (no checkboxes): Vault server configuration, GitHub
  secrets, cluster rollout and manual verification.

## Implementation Steps

### Task 1: Refactor Vault client construction and login

**Files:**
- Modify: `internal/providers/vault.go`
- Create: `internal/providers/vault_test.go`

- [x] add `newVaultAPIClient(cfg Config) (*vault.Client, error)` that rejects
      an empty address and sets address, `HTTPClientTimeout` and TLS once; use
      it from the token and userpass paths (remove the duplicated setup)
- [x] change `login` to `login(ctx, client, authMethod vault.AuthMethod)`;
      build the userpass `AuthMethod` in the userpass path
- [x] update the existing `RenewToken` call to the new `login` signature (build
      the userpass `AuthMethod` there) so the package compiles after this task
- [x] remove the client token from the "successfully logged in" log line
- [x] write tests: token client sets token and address; empty address returns
      an error even with `VAULT_ADDR` cleared; TLS with a bad CA path returns
      an error
- [x] write tests: userpass login against a fake Vault `httptest.Server`
      (success, and 400 response returns an error)
- [x] run `go test ./internal/providers/...` - must pass before task 2

### Task 2: New constructor and a safe, method-agnostic renew loop

**Files:**
- Modify: `internal/providers/vault.go`
- Modify: `internal/providers/vault_test.go`
- Modify: `internal/config/config.go`

- [x] add `AuthFactory` type and `NewVaultClientWithAuth` (see Provider API);
      keep `VaultClient` as a wrapper with the same signature
- [x] change `RenewToken(ctx, client, newAuth, first)`: start from `first`,
      call `newAuth()` for each re-login
- [x] on login error: log, ctx-aware exponential backoff 1s→30s, `continue`
      (no nil dereference in `manageTokenLifecycle`)
- [x] add `ctx.Done()` to the watcher select in `manageTokenLifecycle`; handle
      non-renewable tokens (2/3 TTL wait, or wait for ctx only when TTL = 0)
- [x] `KeyStoreConfig`: use `NewVaultClientWithAuth` and pass factory and first
      secret to `RenewToken`
- [x] write tests: failing factory/login does not panic, retries with growing
      delay, exits on context cancel during a backoff wait
- [x] write tests: renewable token starts the watcher without a second login
      (fake Vault counts login calls); cancel while the watcher runs returns
- [x] write tests: non-renewable token with TTL waits before re-login;
      TTL = 0 does not re-login and returns on cancel
- [x] run `go test ./internal/providers/... ./internal/config/...` - must pass
      before task 3

### Task 3: Add Kubernetes auth to the provider

**Files:**
- Modify: `go.mod`, `go.sum`
- Modify: `internal/providers/vault.go`
- Modify: `internal/providers/vault_test.go`

- [x] `go get github.com/hashicorp/vault/api/auth/kubernetes` (version
      compatible with `vault/api` v1.22.0; verify on the module's releases page)
- [x] extend `providers.Config` with `KubernetesAuthEnabled`,
      `KubernetesAuthRole`, `KubernetesAuthMountPath`, `KubernetesTokenPath`
- [x] add the kubernetes `AuthFactory`: each call runs
      `kubernetes.NewKubernetesAuth(role, WithMountPath, WithServiceAccountTokenPath)`
      so the token file is read again on every login
- [x] select the method in `NewVaultClientWithAuth`: kubernetes → userpass →
      token; error if role is empty when kubernetes is enabled
- [x] write tests: kubernetes login against a fake Vault checks the request
      path (`auth/<mount>/login`), role and JWT from a temp token file
- [x] write tests: token file rewritten between two logins through the renew
      path → second login sends the new JWT
- [x] write tests: missing token file, empty role, Vault 403 → errors
- [x] run `go test ./internal/providers/...` - must pass before task 4

### Task 4: Wire the configuration

**Files:**
- Modify: `internal/config/config.go`
- Modify: `internal/config/config_test.go`
- Modify: `cmd/platform/main.go`
- Modify: `cmd/notifications/main.go`
- Modify: `cmd/pending_publisher/main.go`

- [x] add the four `ISSUER_VAULT_KUBERNETES_*` fields with defaults to
      `KeyStore`
- [x] rewrite the Vault check in `sanitize` per "Validation rules" (only when a
      provider is `vault`, precedence kept)
- [x] `KeyStoreConfig`: start `RenewToken` for userpass and kubernetes
      (already done in task 2: it starts whenever the auth factory is non-nil)
- [x] pass the new fields into `providers.Config` in the three `cmd` binaries
- [x] write table-driven tests for `sanitize`, each row from a valid base
      config (server URL, body size) with explicit providers: token /
      userpass / token+userpass (succeeds) / kubernetes / userpass+kubernetes
      (fails) / kubernetes without role (fails) / nothing set with a vault
      provider (fails) / nothing set with `localstorage` providers (succeeds)
- [x] write tests that env vars load into `KeyStore` with the right defaults
- [x] run `go test ./internal/config/... ./internal/providers/...` and
      `golangci-lint run` - must pass before task 5

### Task 5: Helm chart service account and env vars

**Files:**
- Create: `k8s/helm/templates/serviceaccount.yaml`
- Modify: `k8s/helm/templates/_helpers.tpl`
- Modify: `k8s/helm/templates/issuer-node-api-deployment.yaml`
- Modify: `k8s/helm/templates/issuer-node-notifications.yaml`
- Modify: `k8s/helm/templates/issuer-node-pending-publisher.yaml`
- Modify: `k8s/helm/templates/issuer-node-api-configmap.yaml`
- Modify: `k8s/helm/values.yaml`
- Modify: `k8s/helm/values-develop.yaml`

- [x] add the `privadoid-issuer.backendServiceAccountName` helper (do not touch
      `helpers.serviceAccountName`) and a `ServiceAccount` template gated by
      `serviceAccount.create`, with optional annotations
- [x] when `serviceAccount.create` is true, set `serviceAccountName` and
      `automountServiceAccountToken: true` on the api, notifications and
      pending-publisher pods (never on the UI pod)
- [x] render the four `ISSUER_VAULT_KUBERNETES_*` keys in the api configmap;
      add `required` and quoting for the iden3 mount path and the role (see
      Helm values); add defaults to `values.yaml` (`serviceAccount.create:
      false`, k8s auth off)
- [x] `values-develop.yaml`: `serviceAccount.create: true`,
      `issuerVaultUserpassAuthEnabled: "false"`,
      `issuerVaultKubernetesAuthEnabled: "true"`; leave role and iden3 mount
      path empty (they come from secrets); `values-main.yaml` unchanged
- [x] verify with `helm lint` and `helm template` (dummy API-auth values):
      default values render no ServiceAccount and no `serviceAccountName`;
      develop values with role and mount set render the SA, the three pods
      reference it, the UI pod does not, and the configmap holds the new keys;
      develop values without role or mount fail with the `required` message;
      subchart pods keep their existing SA name
- [x] run the checks - must pass before task 6

### Task 6: Deploy workflow secrets

**Files:**
- Modify: `.github/workflows/deploy_eks.yaml`

- [x] add env `SECRET_VAULT_KUBERNETES_AUTH_ROLE` and
      `SECRET_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH` from the new secrets
- [x] build the helm argument list in bash: add `--set-literal
      apiIssuerNode.configMap.issuerVaultKubernetesAuthRole=...` and
      `--set-literal apiIssuerNode.configMap.issuerKeyStorePluginIden3MountPath=...`
      only when each secret is non-empty
- [x] keep `global.vaultpwd` and the key store address as they are (address
      stays a secret, never a committed value)
- [x] run `actionlint .github/workflows/deploy_eks.yaml` - must pass before
      task 7

### Task 7: Verify acceptance criteria
- [x] verify all requirements from Overview are implemented
- [x] verify defaults keep token/userpass behaviour and the default SA (no env
      or values change → same result as before)
- [x] verify `VaultClient` signature is unchanged and the importer and migrator
      build
- [x] verify no credential or token is logged anywhere in `vault.go`
- [x] run full test suite: `make tests` (or `go test ./...` with the local
      test dependencies running)
- [x] run `golangci-lint run`, `helm lint`, `actionlint`

### Task 8: [Final] Update documentation
- [x] document the four new env vars in `.env-issuer.sample` and the README
      Vault section, with a short note on Vault role setup
- [x] document `serviceAccount.*`, the new configmap keys and the `required`
      values in `k8s/helm/readme.md`
- [x] move this plan to `docs/plans/completed/` (done by the orchestrator at completion)

## Post-Completion
*Items requiring manual intervention or external systems - no checkboxes, informational only*

**Vault configuration** (per environment, outside this repo):
- enable the `kubernetes` auth method and point it at the target cluster's API
  endpoint with the cluster CA certificate; make sure Vault can reach that
  endpoint over the network
- choose how Vault reviews tokens: either configure a dedicated reviewer JWT,
  or let Vault use the client's JWT, in which case the issuer node service
  account needs a `system:auth-delegator` ClusterRoleBinding (cluster-scoped
  RBAC, managed outside this chart)
- create a role bound to the chart's service account name and the release
  namespace, with a short `token_ttl` (e.g. 1h) and a `token_max_ttl`
  (e.g. 24h); set the role `audience` to match the audience of the projected
  service account token
- attach a policy that grants `create`, `read`, `update`, `delete`, `list` on
  the iden3 plugin mount paths the KMS code uses (`new/`, `keys/`, `private/`,
  `sign/`, `import/`, `move/`) and nothing else

**GitHub environment secrets** (per environment that moves to kubernetes auth):
- set `ISSUER_NODE_KEY_STORE_ADDRESS` to the Vault address
- add `ISSUER_NODE_VAULT_KUBERNETES_AUTH_ROLE` and
  `ISSUER_NODE_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH`
- after every environment has moved off userpass, delete
  `ISSUER_NODE_VAULT_AUTH_PASSWORD` and stop passing `global.vaultpwd`

**Rollout order**:
1. configure the Vault role, policy and mount for the develop environment, and
   set its GitHub secrets
2. merge to `develop` (it deploys at once with kubernetes auth enabled; the
   `required` checks stop the deploy if a secret is missing)
3. move the other environment later the same way

**Manual verification**:
- pod log shows a successful kubernetes auth login and no token value
- create an identity, restart the pod, sign a credential with that identity
- wait past `token_ttl` and past a service account token rotation, and confirm
  renewal or re-login in the logs
- stop Vault briefly and confirm the pod retries with backoff, without a
  crash or a hot loop

**Data note**: if an environment moves to a new Vault without key import, its
existing identities cannot sign any more; reset or replace its database at
cutover.
