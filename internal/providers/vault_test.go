package providers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testUserpassLoginPath = "/v1/auth/userpass/login/" + user
	testClientToken       = "test-client-token"
)

// clearVaultEnv keeps vault.DefaultConfig from picking up the developer's VAULT_* settings.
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

func writeAuthResponse(t *testing.T, w http.ResponseWriter) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(map[string]any{
		"auth": map[string]any{
			"client_token":   testClientToken,
			"renewable":      true,
			"lease_duration": 3600,
		},
	})
	require.NoError(t, err)
}

func newFakeUserpassVault(t *testing.T, password string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != testUserpassLoginPath {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Password != password {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"errors":["invalid username or password"]}`))
			return
		}
		writeAuthResponse(t, w)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestVaultClient_Token(t *testing.T) {
	clearVaultEnv(t)
	const addr = "http://127.0.0.1:8200"

	client, err := VaultClient(context.Background(), Config{Address: addr, Token: "static-token"})
	require.NoError(t, err)
	assert.Equal(t, "static-token", client.Token())
	assert.Equal(t, addr, client.Address())
	assert.Equal(t, HTTPClientTimeout, client.CloneConfig().HttpClient.Timeout)
}

func TestVaultClient_EmptyAddress(t *testing.T) {
	tests := []struct {
		name      string
		vaultAddr string
		cfg       Config
	}{
		{name: "token", cfg: Config{Token: "static-token"}},
		{name: "token with VAULT_ADDR set", vaultAddr: "http://127.0.0.1:8200", cfg: Config{Token: "static-token"}},
		{name: "userpass", cfg: Config{UserPassAuthEnabled: true, Pass: "secret"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearVaultEnv(t)
			if tc.vaultAddr != "" {
				t.Setenv("VAULT_ADDR", tc.vaultAddr)
			}
			_, err := VaultClient(context.Background(), tc.cfg)
			require.ErrorContains(t, err, "vault address is not specified")
		})
	}
}

func TestVaultClient_TLSBadCAPath(t *testing.T) {
	clearVaultEnv(t)
	missingCA := filepath.Join(t.TempDir(), "missing-ca.pem")

	for _, cfg := range []Config{
		{Address: "https://127.0.0.1:8200", Token: "static-token", TLSEnabled: true, CertPath: missingCA},
		{Address: "https://127.0.0.1:8200", UserPassAuthEnabled: true, Pass: "secret", TLSEnabled: true, CertPath: missingCA},
	} {
		_, err := VaultClient(context.Background(), cfg)
		require.Error(t, err)
	}
}

func TestVaultClient_UserpassLogin(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")

	client, secret, err := newVaultClientWithUserPassAuth(context.Background(), Config{
		Address:             srv.URL,
		UserPassAuthEnabled: true,
		Pass:                "secret",
	})
	require.NoError(t, err)
	require.NotNil(t, secret)
	assert.Equal(t, testClientToken, secret.Auth.ClientToken)
	assert.Equal(t, testClientToken, client.Token())
}

func TestVaultClient_UserpassLoginRejected(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")

	_, err := VaultClient(context.Background(), Config{
		Address:             srv.URL,
		UserPassAuthEnabled: true,
		Pass:                "wrong",
	})
	require.ErrorContains(t, err, "400")
}
