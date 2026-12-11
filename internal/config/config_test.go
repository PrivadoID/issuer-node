package config

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/providers"
)

type envVarsT map[string]string

func TestLookupVaultTokenFromFile(t *testing.T) {
	token, err := lookupVaultTokenFromFile("file does not exist")
	assert.Empty(t, token)
	assert.Error(t, err)

	token, err = lookupVaultTokenFromFile("internal/config/testdata/init.out.bad")
	assert.Empty(t, token)
	assert.Error(t, err)

	token, err = lookupVaultTokenFromFile("internal/config/testdata/init.out.good")
	assert.NoError(t, err)
	assert.Equal(t, "hvs.xAIi0RxVOTfwSNYivBhb3Gfp", token)
}

func TestConfiguration_validateServerUrl(t *testing.T) {
	type expected struct {
		url   string
		error bool
	}
	type testConfig struct {
		name     string
		url      string
		expected expected
	}
	for _, tc := range []testConfig{
		{
			name: "Empty url",
			url:  "",
			expected: expected{
				url:   "",
				error: true,
			},
		},
		{
			name: "wrong url",
			url:  "wrong",
			expected: expected{
				url:   "wrong",
				error: true,
			},
		},
		{
			name: "Relative url",
			url:  "/relative/url",
			expected: expected{
				url:   "/relative/url",
				error: true,
			},
		},
		{
			name: "Simple url",
			url:  "schema://site.org",
			expected: expected{
				url:   "schema://site.org",
				error: false,
			},
		},
		{
			name: "Url ending with a slash. Slash will be removed",
			url:  "schema://site.org/",
			expected: expected{
				url:   "schema://site.org",
				error: false,
			},
		},
		{
			name: "Url ending with multiple slashes. Slashes will be removed",
			url:  "schema://site.org///////",
			expected: expected{
				url:   "schema://site.org",
				error: false,
			},
		},
		{
			name: "Url with ?",
			url:  "schema://site.org?",
			expected: expected{
				url:   "schema://site.org",
				error: false,
			},
		},
		{
			name: "Url with query params",
			url:  "schema://site.org?p=1&q=2",
			expected: expected{
				url:   "schema://site.org",
				error: false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Configuration{
				ServerUrl: tc.url,
			}
			sURL, err := cfg.validateServerUrl()
			if tc.expected.error {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
			assert.Equal(t, tc.expected.url, sURL)
		})
	}
}

func TestLoad(t *testing.T) {
	envVars := initVariables(t)
	loadEnvironmentVariables(t, envVars)
	cfg, err := Load()
	assert.NoError(t, err)
	assert.Equal(t, "https://issuer-node.privado.id/issuer", cfg.ServerUrl)
	assert.Equal(t, 3001, cfg.ServerPort)
	assert.Equal(t, int64(5<<20), cfg.ServerMaxRequestBodySize, "5 MiB by default")
	assert.Equal(t, "pbkey", cfg.PublishingKeyPath)
	assert.Equal(t, time.Duration(60000000000), cfg.OnChainCheckStatusFrequency)
	assert.Equal(t, "postgres://polygonid:polygonid@localhost:5432/platformid?sslmode=disable", cfg.Database.URL)
	assert.Equal(t, -4, cfg.Log.Level)
	assert.Equal(t, 1, cfg.Log.Mode)
	assert.Equal(t, "user-issuer", cfg.HTTPBasicAuth.User)
	assert.Equal(t, "password-issuer", cfg.HTTPBasicAuth.Password)
	assert.Equal(t, "0123456789abcdef0123456789abcdef", cfg.HTTPBasicAuth.JWTSecret)
	assert.Equal(t, 90*time.Minute, cfg.HTTPBasicAuth.TokenTTL)
	assert.Equal(t, "https://gateway.pinata.cloud", cfg.IPFS.GatewayURL)
	assert.Equal(t, "https://vault.privado.id", cfg.KeyStore.Address)
	assert.Equal(t, "iden3", cfg.KeyStore.PluginIden3MountPath)
	assert.Equal(t, "/localstorage", cfg.KeyStore.ProviderLocalStorageFilePath)
	assert.True(t, true, cfg.KeyStore.VaultUserPassAuthEnabled)
	assert.Equal(t, "issuernodepwd", cfg.KeyStore.VaultUserPassAuthPassword)
	assert.Equal(t, "localstorage", cfg.KeyStore.BJJProvider)
	assert.Equal(t, "localstorage", cfg.KeyStore.ETHProvider)
	assert.Equal(t, "XYZ", cfg.KeyStore.AWSAccessKey)
	assert.Equal(t, "123HHUBUuO5", cfg.KeyStore.AWSSecretKey)
	assert.Equal(t, "eu-west-1", cfg.KeyStore.AWSRegion)
	assert.Equal(t, "./resolvers_settings.yaml", cfg.NetworkResolverPath)
	assert.Equal(t, "./payment_settings.yaml", cfg.Payments.SettingsPath)
	assert.Equal(t, "hvs.NK8jrOU4XNY", cfg.KeyStore.Token)
	assert.Equal(t, "123", *cfg.NetworkResolverFile)
	assert.Equal(t, "./pkg/credentials/circuits", cfg.Circuit.Path)
	assert.Equal(t, "redis://@localhost:6379/1", cfg.Cache.Url)
	assert.Equal(t, "redis", cfg.Cache.Provider)
	assert.True(t, *cfg.MediaTypeManager.Enabled)
	assert.False(t, cfg.HTTPBasicAuth.InsecureMode)
}

func TestLoadServerMaxRequestBodySize(t *testing.T) {
	loadEnvironmentVariables(t, initVariables(t))
	t.Setenv("ISSUER_SERVER_MAX_REQUEST_BODY_SIZE", "1024")
	cfg, err := Load()
	require.NoError(t, err)
	assert.Equal(t, int64(1024), cfg.ServerMaxRequestBodySize)

	for _, value := range []string{"0", "-1", "5MB"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("ISSUER_SERVER_MAX_REQUEST_BODY_SIZE", value)
			_, err := Load()
			assert.Error(t, err)
		})
	}
}

func TestLoadInsecureMode(t *testing.T) {
	loadEnvironmentVariables(t, initVariables(t))
	t.Setenv("ISSUER_INSECURE_MODE", "true")
	cfg, err := Load()
	require.NoError(t, err)
	assert.True(t, cfg.HTTPBasicAuth.InsecureMode)
}

func TestHTTPBasicAuth_Validate(t *testing.T) {
	const secret = "0123456789abcdef0123456789abcdef" // 32 bytes
	for _, tc := range []struct {
		name    string
		auth    HTTPBasicAuth
		wantErr string
	}{
		{name: "secure, all set", auth: HTTPBasicAuth{User: "user", Password: "pass", JWTSecret: secret, TokenTTL: time.Hour}},
		{name: "secure, user missing", auth: HTTPBasicAuth{Password: "pass", JWTSecret: secret, TokenTTL: time.Hour}, wantErr: "ISSUER_API_AUTH_USER must be set"},
		{name: "secure, password missing", auth: HTTPBasicAuth{User: "user", JWTSecret: secret, TokenTTL: time.Hour}, wantErr: "ISSUER_API_AUTH_PASSWORD must be set"},
		{name: "secure, secret missing", auth: HTTPBasicAuth{User: "user", Password: "pass", TokenTTL: time.Hour}, wantErr: "ISSUER_API_AUTH_JWT_SECRET must be set"},
		{name: "secure, all missing", auth: HTTPBasicAuth{TokenTTL: time.Hour}, wantErr: "ISSUER_API_AUTH_USER, ISSUER_API_AUTH_PASSWORD, ISSUER_API_AUTH_JWT_SECRET must be set"},
		{name: "secure, secret too short", auth: HTTPBasicAuth{User: "user", Password: "pass", JWTSecret: secret[1:], TokenTTL: time.Hour}, wantErr: "ISSUER_API_AUTH_JWT_SECRET must be at least 32 bytes long"},
		{name: "secure, zero ttl", auth: HTTPBasicAuth{User: "user", Password: "pass", JWTSecret: secret}, wantErr: "ISSUER_API_AUTH_TOKEN_TTL must be positive"},
		{name: "secure, negative ttl", auth: HTTPBasicAuth{User: "user", Password: "pass", JWTSecret: secret, TokenTTL: -time.Hour}, wantErr: "ISSUER_API_AUTH_TOKEN_TTL must be positive"},
		{name: "insecure, all empty", auth: HTTPBasicAuth{InsecureMode: true, TokenTTL: time.Hour}},
		{name: "insecure, user set", auth: HTTPBasicAuth{InsecureMode: true, User: "user"}, wantErr: "ISSUER_API_AUTH_USER must be empty"},
		{name: "insecure, password set", auth: HTTPBasicAuth{InsecureMode: true, Password: "pass"}, wantErr: "ISSUER_API_AUTH_PASSWORD must be empty"},
		{name: "insecure, secret set", auth: HTTPBasicAuth{InsecureMode: true, JWTSecret: secret}, wantErr: "ISSUER_API_AUTH_JWT_SECRET must be empty"},
		{name: "insecure, user and password set", auth: HTTPBasicAuth{InsecureMode: true, User: "user", Password: "pass"}, wantErr: "ISSUER_API_AUTH_USER, ISSUER_API_AUTH_PASSWORD must be empty"},
		{name: "insecure, all set", auth: HTTPBasicAuth{InsecureMode: true, User: "user", Password: "pass", JWTSecret: secret}, wantErr: "ISSUER_API_AUTH_USER, ISSUER_API_AUTH_PASSWORD, ISSUER_API_AUTH_JWT_SECRET must be empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.auth.Validate()
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestLoadKmsProviders(t *testing.T) {
	envVars := initVariables(t)
	envVars["ISSUER_KMS_BJJ_PROVIDER"] = ""
	envVars["ISSUER_KMS_ETH_PROVIDER"] = ""
	envVars["ISSUER_KMS_SOL_PROVIDER"] = ""
	loadEnvironmentVariables(t, envVars)
	cfg, err := Load()
	assert.NoError(t, err)
	assert.Equal(t, "localstorage", cfg.KeyStore.BJJProvider)
	assert.Equal(t, "localstorage", cfg.KeyStore.ETHProvider)

	envVars["ISSUER_KMS_ETH_PROVIDER"] = "aws-sm"
	envVars["ISSUER_KMS_AWS_ACCESS_KEY"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)

	envVars["ISSUER_KMS_ETH_PROVIDER"] = "aws-sm"
	envVars["ISSUER_KMS_AWS_ACCESS_KEY"] = "123"
	envVars["ISSUER_KMS_AWS_SECRET_KEY"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)

	envVars["ISSUER_KMS_ETH_PROVIDER"] = "aws-sm"
	envVars["ISSUER_KMS_AWS_ACCESS_KEY"] = "123"
	envVars["ISSUER_KMS_AWS_SECRET_KEY"] = "456"
	envVars["ISSUER_KMS_AWS_REGION"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)

	envVars["ISSUER_KMS_ETH_PROVIDER"] = "aws-kms"
	envVars["ISSUER_KMS_AWS_ACCESS_KEY"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)

	envVars["ISSUER_KMS_ETH_PROVIDER"] = "aws-kms"
	envVars["ISSUER_KMS_AWS_ACCESS_KEY"] = "123"
	envVars["ISSUER_KMS_AWS_SECRET_KEY"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)
}

func TestLoadKmsProvidersFolder(t *testing.T) {
	envVars := initVariables(t)
	envVars["ISSUER_KMS_PROVIDER_LOCAL_STORAGE_FILE_PATH"] = "./newfolder"
	loadEnvironmentVariables(t, envVars)
	cfg, err := Load()
	assert.NoError(t, err)
	assert.Equal(t, "localstorage", cfg.KeyStore.BJJProvider)
	assert.Equal(t, "localstorage", cfg.KeyStore.ETHProvider)
	assert.Equal(t, "./newfolder", cfg.KeyStore.ProviderLocalStorageFilePath)
}

func TestLoadNetworkResolver(t *testing.T) {
	envVars := initVariables(t)
	envVars["ISSUER_RESOLVER_PATH"] = ""
	envVars["ISSUER_RESOLVER_FILE"] = "an encoded base 64 file content"

	loadEnvironmentVariables(t, envVars)
	cfg, err := Load()
	assert.NoError(t, err)
	assert.Equal(t, "", cfg.NetworkResolverPath)
	assert.Equal(t, "an encoded base 64 file content", *cfg.NetworkResolverFile)

	envVars["ISSUER_RESOLVER_PATH"] = ""
	envVars["ISSUER_RESOLVER_FILE"] = ""
	loadEnvironmentVariables(t, envVars)
	cfg, err = Load()
	assert.NoError(t, err)
	assert.Equal(t, "./resolvers_settings.yaml", cfg.NetworkResolverPath)
}

func TestLoadCacheProvider(t *testing.T) {
	envVars := initVariables(t)
	envVars["ISSUER_CACHE_PROVIDER"] = ""
	loadEnvironmentVariables(t, envVars)
	cfg, err := Load()
	assert.NoError(t, err)
	assert.Equal(t, "redis", cfg.Cache.Provider)

	envVars["ISSUER_CACHE_URL"] = ""
	loadEnvironmentVariables(t, envVars)
	_, err = Load()
	assert.Error(t, err)
}

func initVariables(t *testing.T) envVarsT {
	t.Helper()
	envVars := map[string]string{
		"ISSUER_SERVER_URL":                           "https://issuer-node.privado.id/issuer",
		"ISSUER_SERVER_PORT":                          "3001",
		"ISSUER_NATIVE_PROOF_GENERATION_ENABLED":      "true",
		"ISSUER_PUBLISH_KEY_PATH":                     "pbkey",
		"ISSUER_ONCHAIN_PUBLISH_STATE_FREQUENCY":      "1m",
		"ISSUER_ONCHAIN_CHECK_STATUS_FREQUENCY":       "1m",
		"ISSUER_DATABASE_URL":                         "postgres://polygonid:polygonid@localhost:5432/platformid?sslmode=disable",
		"ISSUER_LOG_LEVEL":                            "-4",
		"ISSUER_LOG_MODE":                             "1",
		"ISSUER_API_AUTH_USER":                        "user-issuer",
		"ISSUER_API_AUTH_PASSWORD":                    "password-issuer",
		"ISSUER_API_AUTH_JWT_SECRET":                  "0123456789abcdef0123456789abcdef",
		"ISSUER_API_AUTH_TOKEN_TTL":                   "90m",
		"ISSUER_IPFS_GATEWAY_URL":                     "https://gateway.pinata.cloud",
		"ISSUER_KEY_STORE_ADDRESS":                    "https://vault.privado.id",
		"ISSUER_KEY_STORE_PLUGIN_IDEN3_MOUNT_PATH":    "iden3",
		"ISSUER_KMS_PROVIDER_LOCAL_STORAGE_FILE_PATH": "/localstorage",
		"ISSUER_VAULT_USERPASS_AUTH_ENABLED":          "true",
		"ISSUER_VAULT_USERPASS_AUTH_PASSWORD":         "issuernodepwd",
		"ISSUER_KMS_BJJ_PROVIDER":                     "localstorage",
		"ISSUER_KMS_ETH_PROVIDER":                     "localstorage",
		"ISSUER_KMS_SOL_PROVIDER":                     "localstorage",
		"ISSUER_KMS_AWS_ACCESS_KEY":                   "XYZ",
		"ISSUER_KMS_AWS_SECRET_KEY":                   "123HHUBUuO5",
		"ISSUER_KMS_AWS_REGION":                       "eu-west-1",
		"ISSUER_RESOLVER_PATH":                        "./resolvers_settings.yaml",
		"ISSUER_KEY_STORE_TOKEN":                      "hvs.NK8jrOU4XNY",
		"ISSUER_RESOLVER_FILE":                        "123",
		"ISSUER_CIRCUIT_PATH":                         "./pkg/credentials/circuits",
		"ISSUER_REDIS_URL":                            "redis://@localhost:6379/1",
		"ISSUER_MEDIA_TYPE_MANAGER_ENABLED":           "true",
		"ISSUER_CACHE_PROVIDER":                       "redis",
		"ISSUER_CACHE_URL":                            "redis://@localhost:6379/1",
	}
	return envVars
}

func loadEnvironmentVariables(t *testing.T, envVars envVarsT) {
	t.Helper()
	for key, value := range envVars {
		t.Setenv(key, value)
	}
}

func TestConfiguration_sanitizeVaultAuth(t *testing.T) {
	const addr = "https://vault.example.com"
	vaultProviders := func(ks KeyStore) KeyStore {
		ks.Address = addr
		ks.BJJProvider, ks.ETHProvider, ks.SOLProvider = Vault, LocalStorage, LocalStorage
		return ks
	}
	for _, tc := range []struct {
		name     string
		keyStore KeyStore
		wantErr  string
	}{
		{name: "token", keyStore: vaultProviders(KeyStore{Token: "token"})},
		{name: "userpass", keyStore: vaultProviders(KeyStore{VaultUserPassAuthEnabled: true, VaultUserPassAuthPassword: "pass"})},
		{name: "token and userpass", keyStore: vaultProviders(KeyStore{Token: "token", VaultUserPassAuthEnabled: true, VaultUserPassAuthPassword: "pass"})},
		{
			name:     "userpass without password",
			keyStore: vaultProviders(KeyStore{VaultUserPassAuthEnabled: true}),
			wantErr:  "ISSUER_VAULT_USERPASS_AUTH_PASSWORD must be set",
		},
		{
			name:     "no address",
			keyStore: KeyStore{Token: "token", BJJProvider: Vault, ETHProvider: LocalStorage, SOLProvider: LocalStorage},
			wantErr:  "ISSUER_KEY_STORE_ADDRESS must be set",
		},
		{name: "kubernetes", keyStore: vaultProviders(KeyStore{VaultKubernetesAuthEnabled: true, VaultKubernetesAuthRole: "role"})},
		{name: "token and kubernetes", keyStore: vaultProviders(KeyStore{Token: "token", VaultKubernetesAuthEnabled: true, VaultKubernetesAuthRole: "role"})},
		{
			name:     "userpass and kubernetes",
			keyStore: vaultProviders(KeyStore{VaultUserPassAuthEnabled: true, VaultUserPassAuthPassword: "pass", VaultKubernetesAuthEnabled: true, VaultKubernetesAuthRole: "role"}),
			wantErr:  "cannot both be true",
		},
		{
			name:     "kubernetes without role",
			keyStore: vaultProviders(KeyStore{VaultKubernetesAuthEnabled: true}),
			wantErr:  "ISSUER_VAULT_KUBERNETES_AUTH_ROLE must be set",
		},
		{name: "nothing set with vault provider", keyStore: vaultProviders(KeyStore{}), wantErr: "ISSUER_KEY_STORE_TOKEN must be set"},
		{
			name:     "nothing set with eth vault provider",
			keyStore: KeyStore{Address: addr, BJJProvider: LocalStorage, ETHProvider: Vault, SOLProvider: LocalStorage},
			wantErr:  "ISSUER_KEY_STORE_TOKEN must be set",
		},
		{
			name:     "nothing set with sol vault provider",
			keyStore: KeyStore{Address: addr, BJJProvider: LocalStorage, ETHProvider: LocalStorage, SOLProvider: Vault},
			wantErr:  "ISSUER_KEY_STORE_TOKEN must be set",
		},
		{name: "nothing set with localstorage providers", keyStore: KeyStore{BJJProvider: LocalStorage, ETHProvider: LocalStorage, SOLProvider: LocalStorage}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Configuration{
				ServerUrl:                "https://issuer.example.com",
				ServerMaxRequestBodySize: 1024,
				KeyStore:                 tc.keyStore,
			}
			err := cfg.sanitize(context.Background())
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestLoadVaultKubernetesAuth(t *testing.T) {
	kubernetesVars := []string{
		"ISSUER_VAULT_KUBERNETES_AUTH_ENABLED",
		"ISSUER_VAULT_KUBERNETES_AUTH_ROLE",
		"ISSUER_VAULT_KUBERNETES_AUTH_MOUNT_PATH",
		"ISSUER_VAULT_KUBERNETES_TOKEN_PATH",
	}

	t.Run("defaults", func(t *testing.T) {
		loadEnvironmentVariables(t, initVariables(t))
		for _, name := range kubernetesVars {
			t.Setenv(name, "")
			require.NoError(t, os.Unsetenv(name))
		}
		cfg, err := Load()
		require.NoError(t, err)
		assert.False(t, cfg.KeyStore.VaultKubernetesAuthEnabled)
		assert.Empty(t, cfg.KeyStore.VaultKubernetesAuthRole)
		assert.Equal(t, "kubernetes", cfg.KeyStore.VaultKubernetesAuthMountPath)
		assert.Equal(t, "/var/run/secrets/kubernetes.io/serviceaccount/token", cfg.KeyStore.VaultKubernetesTokenPath)
	})

	t.Run("explicit values", func(t *testing.T) {
		envVars := initVariables(t)
		envVars["ISSUER_VAULT_USERPASS_AUTH_ENABLED"] = "false"
		envVars["ISSUER_KMS_BJJ_PROVIDER"] = Vault
		loadEnvironmentVariables(t, envVars)
		t.Setenv("ISSUER_VAULT_KUBERNETES_AUTH_ENABLED", "true")
		t.Setenv("ISSUER_VAULT_KUBERNETES_AUTH_ROLE", "issuer")
		t.Setenv("ISSUER_VAULT_KUBERNETES_AUTH_MOUNT_PATH", "k8s")
		t.Setenv("ISSUER_VAULT_KUBERNETES_TOKEN_PATH", "/tmp/token")
		t.Setenv("ISSUER_VAULT_USERPASS_AUTH_PASSWORD", "userpass-password")
		t.Setenv("ISSUER_VAULT_TLS_ENABLED", "true")
		t.Setenv("ISSUER_VAULT_TLS_CERT_PATH", "/tmp/ca.pem")
		cfg, err := Load()
		require.NoError(t, err)
		assert.True(t, cfg.KeyStore.VaultKubernetesAuthEnabled)
		assert.Equal(t, "issuer", cfg.KeyStore.VaultKubernetesAuthRole)
		assert.Equal(t, "k8s", cfg.KeyStore.VaultKubernetesAuthMountPath)
		assert.Equal(t, "/tmp/token", cfg.KeyStore.VaultKubernetesTokenPath)

		assert.Equal(t, providers.Config{
			Address:                 cfg.KeyStore.Address,
			UserPassAuthEnabled:     false,
			Token:                   cfg.KeyStore.Token,
			Pass:                    "userpass-password",
			TLSEnabled:              true,
			CertPath:                "/tmp/ca.pem",
			KubernetesAuthEnabled:   true,
			KubernetesAuthRole:      "issuer",
			KubernetesAuthMountPath: "k8s",
			KubernetesTokenPath:     "/tmp/token",
		}, cfg.KeyStore.VaultProviderConfig())
	})

	t.Run("kubernetes without role fails", func(t *testing.T) {
		envVars := initVariables(t)
		envVars["ISSUER_VAULT_USERPASS_AUTH_ENABLED"] = "false"
		envVars["ISSUER_KMS_BJJ_PROVIDER"] = Vault
		loadEnvironmentVariables(t, envVars)
		t.Setenv("ISSUER_VAULT_KUBERNETES_AUTH_ENABLED", "true")
		t.Setenv("ISSUER_VAULT_KUBERNETES_AUTH_ROLE", "")
		_, err := Load()
		assert.ErrorContains(t, err, "ISSUER_VAULT_KUBERNETES_AUTH_ROLE must be set")
	})
}

// clearVaultEnv keeps vault.DefaultConfig from picking up the developer's
// VAULT_* settings.
func clearVaultEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "VAULT_") {
			t.Setenv(name, "")
			require.NoError(t, os.Unsetenv(name))
		}
	}
}

// newFakeVault answers userpass and kubernetes logins with a renewable
// token and counts logins and token renewals.
func newFakeVault(t *testing.T) (srv *httptest.Server, logins, renews *atomic.Int32) {
	t.Helper()
	logins, renews = &atomic.Int32{}, &atomic.Int32{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/userpass/login/issuernode", "/v1/auth/kubernetes/login":
			logins.Add(1)
		case "/v1/auth/token/renew-self":
			renews.Add(1)
		default:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "test-client-token", "renewable": true, "lease_duration": 3600},
		}))
	}))
	t.Cleanup(srv.Close)
	return srv, logins, renews
}

func TestKeyStoreConfig_VaultLoginOnceThenRenew(t *testing.T) {
	clearVaultEnv(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenPath, []byte("jwt"), 0o600))

	for _, tc := range []struct {
		name     string
		keyStore KeyStore
	}{
		{name: "userpass", keyStore: KeyStore{VaultUserPassAuthEnabled: true, VaultUserPassAuthPassword: "secret"}},
		{name: "kubernetes", keyStore: KeyStore{VaultKubernetesAuthEnabled: true, VaultKubernetesAuthRole: "role", VaultKubernetesTokenPath: tokenPath}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, logins, renews := newFakeVault(t)
			ks := tc.keyStore
			ks.Address = srv.URL
			ks.PluginIden3MountPath = "iden3"
			ks.BJJProvider, ks.ETHProvider, ks.SOLProvider = Vault, Vault, Vault
			cfg := &Configuration{KeyStore: ks}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			_, err := KeyStoreConfig(ctx, cfg)
			require.NoError(t, err)

			// The renew loop starts from the startup login instead of
			// logging in again.
			require.Eventually(t, func() bool { return renews.Load() > 0 }, 2*time.Second, 5*time.Millisecond)
			assert.EqualValues(t, 1, logins.Load())
		})
	}
}
