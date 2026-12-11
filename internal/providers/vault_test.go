package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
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

func writeAuthResponse(t *testing.T, w http.ResponseWriter, renewable bool, leaseDuration int) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(map[string]any{
		"auth": map[string]any{
			"client_token":   testClientToken,
			"renewable":      renewable,
			"lease_duration": leaseDuration,
		},
	})
	assert.NoError(t, err)
}

// fakeVault fakes the userpass login and token renew-self endpoints.
type fakeVault struct {
	*httptest.Server
	logins atomic.Int32
	renews atomic.Int32
}

type fakeVaultOptions struct {
	password       string
	loginRenewable bool
	loginLease     int
}

func newFakeVault(t *testing.T, opts fakeVaultOptions) *fakeVault {
	t.Helper()
	fv := &fakeVault{}
	fv.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testUserpassLoginPath:
			fv.logins.Add(1)
			var body struct {
				Password string `json:"password"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Password != opts.password {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"errors":["invalid username or password"]}`))
				return
			}
			writeAuthResponse(t, w, opts.loginRenewable, opts.loginLease)
		case "/v1/auth/token/renew-self":
			fv.renews.Add(1)
			writeAuthResponse(t, w, true, 3600)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fv.Close)
	return fv
}

func newFakeUserpassVault(t *testing.T, password string) *fakeVault {
	t.Helper()
	return newFakeVault(t, fakeVaultOptions{password: password, loginRenewable: true, loginLease: 3600})
}

func userpassFactory(pass string) AuthFactory {
	return func() (vault.AuthMethod, error) { return newUserpassAuth(pass) }
}

func newTestClient(t *testing.T, addr string) *vault.Client {
	t.Helper()
	client, err := newVaultAPIClient(Config{Address: addr})
	require.NoError(t, err)
	return client
}

// fastRenewParams scales vault TTL seconds down to milliseconds.
func fastRenewParams() renewParams {
	return renewParams{
		minBackoff: 5 * time.Millisecond,
		maxBackoff: 20 * time.Millisecond,
		minWait:    time.Millisecond,
		ttlUnit:    time.Millisecond,
	}
}

// startRenew runs renewToken in the background and returns a channel closed when it exits.
func startRenew(ctx context.Context, client *vault.Client, newAuth AuthFactory, first *vault.Secret, p renewParams) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		renewToken(ctx, client, newAuth, first, p)
	}()
	return done
}

func requireDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("renew loop did not return after context cancel")
	}
}

func authSecret(renewable bool, lease int) *vault.Secret {
	return &vault.Secret{Auth: &vault.SecretAuth{ClientToken: testClientToken, Renewable: renewable, LeaseDuration: lease}}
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

	client, newAuth, secret, err := NewVaultClientWithAuth(context.Background(), Config{
		Address:             srv.URL,
		UserPassAuthEnabled: true,
		Pass:                "secret",
	})
	require.NoError(t, err)
	require.NotNil(t, newAuth)
	require.NotNil(t, secret)
	assert.Equal(t, testClientToken, secret.Auth.ClientToken)
	assert.Equal(t, testClientToken, client.Token())
	assert.EqualValues(t, 1, srv.logins.Load())
}

func TestNewVaultClientWithAuth_TokenHasNoFactory(t *testing.T) {
	clearVaultEnv(t)

	client, newAuth, secret, err := NewVaultClientWithAuth(context.Background(), Config{Address: "http://127.0.0.1:8200", Token: "static-token"})
	require.NoError(t, err)
	assert.Equal(t, "static-token", client.Token())
	assert.Nil(t, newAuth)
	assert.Nil(t, secret)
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

func TestRenewToken_LoginErrorsBackOff(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")

	tests := []struct {
		name    string
		newAuth func(calls chan<- time.Time) AuthFactory
	}{
		{
			name: "factory error",
			newAuth: func(calls chan<- time.Time) AuthFactory {
				return func() (vault.AuthMethod, error) {
					calls <- time.Now()
					return nil, errors.New("cannot read credentials")
				}
			},
		},
		{
			name: "vault rejects login",
			newAuth: func(calls chan<- time.Time) AuthFactory {
				return func() (vault.AuthMethod, error) {
					calls <- time.Now()
					return newUserpassAuth("wrong")
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := fastRenewParams()
			calls := make(chan time.Time, 16)
			ctx, cancel := context.WithCancel(context.Background())
			done := startRenew(ctx, newTestClient(t, srv.URL), tc.newAuth(calls), nil, p)

			var times []time.Time
			for range 5 {
				select {
				case ts := <-calls:
					times = append(times, ts)
				case <-time.After(2 * time.Second):
					t.Fatal("login was not retried")
				}
			}
			cancel()
			requireDone(t, done)

			// Timers never fire early, so lower bounds are not flaky.
			want := p.minBackoff
			for i := 1; i < len(times); i++ {
				assert.GreaterOrEqual(t, times[i].Sub(times[i-1]), want, "retry %d", i)
				want = min(want*2, p.maxBackoff)
			}
		})
	}
}

func TestRenewToken_CancelDuringBackoff(t *testing.T) {
	clearVaultEnv(t)
	p := fastRenewParams()
	p.minBackoff = time.Hour
	p.maxBackoff = time.Hour

	called := make(chan struct{}, 1)
	newAuth := func() (vault.AuthMethod, error) {
		called <- struct{}{}
		return nil, errors.New("cannot read credentials")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, newTestClient(t, "http://127.0.0.1:8200"), newAuth, nil, p)

	<-called
	cancel()
	requireDone(t, done)
}

func TestRenewToken_RenewableStartsWatcherWithoutLogin(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")
	client := newTestClient(t, srv.URL)
	client.SetToken(testClientToken)

	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, client, userpassFactory("secret"), authSecret(true, 3600), fastRenewParams())

	require.Eventually(t, func() bool { return srv.renews.Load() > 0 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	requireDone(t, done)
	assert.Zero(t, srv.logins.Load())
}

func TestRenewToken_NonRenewableWaitsBeforeLogin(t *testing.T) {
	clearVaultEnv(t)
	// The new token from the login does not expire, so the loop then waits for cancel.
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginRenewable: false, loginLease: 0})
	p := fastRenewParams()

	const lease = 60 // 60ms with fastRenewParams
	wantWait := lease * p.ttlUnit * 2 / 3
	loginAt := make(chan time.Time, 4)
	newAuth := func() (vault.AuthMethod, error) {
		loginAt <- time.Now()
		return newUserpassAuth("secret")
	}

	start := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, newTestClient(t, srv.URL), newAuth, authSecret(false, lease), p)

	select {
	case ts := <-loginAt:
		assert.GreaterOrEqual(t, ts.Sub(start), wantWait)
	case <-time.After(2 * time.Second):
		t.Fatal("no re-login after the token TTL")
	}
	require.Eventually(t, func() bool { return srv.logins.Load() == 1 }, 2*time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	assert.EqualValues(t, 1, srv.logins.Load())

	cancel()
	requireDone(t, done)
}

func TestRenewToken_NonExpiringTokenWaitsForCancel(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")

	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, newTestClient(t, srv.URL), userpassFactory("secret"), authSecret(false, 0), fastRenewParams())

	time.Sleep(50 * time.Millisecond)
	assert.Zero(t, srv.logins.Load())
	cancel()
	requireDone(t, done)
}

func TestRenewToken_NilFirstLogsIn(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")
	client := newTestClient(t, srv.URL)

	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, client, userpassFactory("secret"), nil, fastRenewParams())

	require.Eventually(t, func() bool { return srv.renews.Load() > 0 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	requireDone(t, done)
	assert.EqualValues(t, 1, srv.logins.Load())
	assert.Equal(t, testClientToken, client.Token())
}
