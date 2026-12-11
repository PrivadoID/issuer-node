package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/log"
)

const (
	testUserpassLoginPath = "/v1/auth/userpass/login/" + user
	testClientToken       = "test-client-token"
)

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

// fakeVault fakes the userpass and kubernetes login and token renew-self
// endpoints.
type fakeVault struct {
	*httptest.Server
	logins atomic.Int32
	renews atomic.Int32

	mu   sync.Mutex
	jwts []string
}

type fakeVaultOptions struct {
	password       string
	loginRenewable bool
	loginLease     int
	// loginNoAuth makes logins answer 200 without auth data.
	loginNoAuth bool
	// loginNoClientToken makes logins answer non-renewable auth data with
	// no client token and no TTL.
	loginNoClientToken bool
	// renewStatus, if set, makes renew-self fail with this HTTP status.
	renewStatus int
	// renewExpired makes renew-self return a zero lease, so the watcher
	// ends at once.
	renewExpired bool
	// k8sMount enables the kubernetes login endpoint; only k8sRole is accepted.
	k8sMount string
	k8sRole  string
}

func (fv *fakeVault) kubernetesJWTs() []string {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	return slices.Clone(fv.jwts)
}

func writeVaultError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"errors":[%q]}`, msg)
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
				writeVaultError(w, http.StatusBadRequest, "invalid username or password")
				return
			}
			if opts.loginNoAuth {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte("{}"))
				return
			}
			if opts.loginNoClientToken {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"auth":{"client_token":"","renewable":false,"lease_duration":0}}`))
				return
			}
			writeAuthResponse(t, w, opts.loginRenewable, opts.loginLease)
		case "/v1/auth/" + opts.k8sMount + "/login":
			if opts.k8sMount == "" || r.Method != http.MethodPut {
				http.NotFound(w, r)
				return
			}
			fv.logins.Add(1)
			var body struct {
				JWT  string `json:"jwt"`
				Role string `json:"role"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeVaultError(w, http.StatusBadRequest, "bad request")
				return
			}
			fv.mu.Lock()
			fv.jwts = append(fv.jwts, body.JWT)
			fv.mu.Unlock()
			if body.Role != opts.k8sRole {
				writeVaultError(w, http.StatusForbidden, "permission denied")
				return
			}
			writeAuthResponse(t, w, opts.loginRenewable, opts.loginLease)
		case "/v1/auth/token/renew-self":
			fv.renews.Add(1)
			switch {
			case opts.renewStatus != 0:
				writeVaultError(w, opts.renewStatus, "renew failed")
			case opts.renewExpired:
				writeAuthResponse(t, w, true, 0)
			default:
				writeAuthResponse(t, w, true, 3600)
			}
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
		ttlUnit:    time.Millisecond,
		sleep:      sleepCtx,
	}
}

// sleepRecorder replaces renewParams.sleep: it records each wait without
// sleeping and cancels the loop on the stopAfter-th wait.
type sleepRecorder struct {
	mu        sync.Mutex
	waits     []time.Duration
	stopAfter int
	cancel    context.CancelFunc
}

func (r *sleepRecorder) sleep(ctx context.Context, d time.Duration) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waits = append(r.waits, d)
	if len(r.waits) >= r.stopAfter {
		r.cancel()
		return false
	}
	return ctx.Err() == nil
}

func (r *sleepRecorder) recorded() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.waits)
}

// recordSleeps runs renewToken until it has waited stopAfter times and
// returns the recorded waits.
func recordSleeps(t *testing.T, client *vault.Client, newAuth AuthFactory, first *vault.Secret, p renewParams, stopAfter int) []time.Duration {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &sleepRecorder{stopAfter: stopAfter, cancel: cancel}
	p.sleep = rec.sleep
	requireDone(t, startRenew(ctx, client, newAuth, first, p))
	return rec.recorded()
}

// startRenew runs renewToken in the background and returns a channel
// closed when it exits.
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
	srv := newFakeUserpassVault(t, "secret")

	for _, cfg := range []Config{
		{Address: srv.URL, Token: "static-token", TLSEnabled: true, CertPath: missingCA},
		{Address: srv.URL, UserPassAuthEnabled: true, Pass: "secret", TLSEnabled: true, CertPath: missingCA},
	} {
		_, err := VaultClient(context.Background(), cfg)
		require.ErrorContains(t, err, "missing-ca.pem")
	}
	assert.Zero(t, srv.logins.Load())
}

func TestNewVaultClientWithAuth_Errors(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginNoAuth: true})

	tests := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "userpass without password", cfg: Config{Address: srv.URL, UserPassAuthEnabled: true}, wantErr: "password not provided"},
		{name: "no token", cfg: Config{Address: srv.URL}, wantErr: "token not provided"},
		{name: "login without auth data", cfg: Config{Address: srv.URL, UserPassAuthEnabled: true, Pass: "secret"}, wantErr: "client token not set"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, newAuth, secret, err := NewVaultClientWithAuth(context.Background(), tc.cfg)
			require.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, client)
			assert.Nil(t, newAuth)
			assert.Nil(t, secret)
		})
	}
}

func TestNewVaultClientWithAuth_UserpassLogin(t *testing.T) {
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
		newAuth func() AuthFactory
	}{
		{
			name: "factory error",
			newAuth: func() AuthFactory {
				return func() (vault.AuthMethod, error) { return nil, errors.New("cannot read credentials") }
			},
		},
		{
			name:    "vault rejects login",
			newAuth: func() AuthFactory { return userpassFactory("wrong") },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := fastRenewParams()
			waits := recordSleeps(t, newTestClient(t, srv.URL), tc.newAuth(), nil, p, 5)
			// 5ms doubling, capped at maxBackoff (20ms).
			want := []time.Duration{p.minBackoff, 2 * p.minBackoff, p.maxBackoff, p.maxBackoff, p.maxBackoff}
			assert.Equal(t, want, waits)
		})
	}
}

func TestRenewToken_BackoffResetsAfterLogin(t *testing.T) {
	clearVaultEnv(t)
	// A login returns a 1ms non-renewable token, so the loop logs in
	// again at once.
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginLease: 1})
	var calls atomic.Int32
	newAuth := func() (vault.AuthMethod, error) {
		if calls.Add(1) == 4 {
			return newUserpassAuth("secret")
		}
		return nil, errors.New("cannot read credentials")
	}

	p := fastRenewParams()
	waits := recordSleeps(t, newTestClient(t, srv.URL), newAuth, nil, p, 6)
	// Three failed logins back off 5, 10, 20ms; the successful login waits
	// minBackoff for the token TTL and resets the backoff to 5ms.
	want := []time.Duration{p.minBackoff, 2 * p.minBackoff, p.maxBackoff, p.minBackoff, p.minBackoff, 2 * p.minBackoff}
	assert.Equal(t, want, waits)
	assert.EqualValues(t, 1, srv.logins.Load())
}

func TestRenewToken_RenewFailureLogsInAgain(t *testing.T) {
	clearVaultEnv(t)
	// The watcher retries a failed renew until the 1s lease is in its grace
	// period, then ends; the loop must log in again.
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginRenewable: true, loginLease: 3600, renewStatus: http.StatusBadRequest})
	client := newTestClient(t, srv.URL)
	client.SetToken(testClientToken)

	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, client, userpassFactory("secret"), authSecret(true, 1), fastRenewParams())
	require.Eventually(t, func() bool { return srv.logins.Load() == 1 }, 3*time.Second, 5*time.Millisecond)
	cancel()
	requireDone(t, done)
	assert.Greater(t, srv.renews.Load(), int32(1))
}

func TestRenewToken_ExpiredRightAfterLoginBacksOff(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginRenewable: true, loginLease: 3600, renewExpired: true})
	client := newTestClient(t, srv.URL)
	client.SetToken(testClientToken)

	p := fastRenewParams()
	// A long minBackoff makes every watcher end count as "right after login".
	p.minBackoff = time.Hour
	p.maxBackoff = time.Hour
	waits := recordSleeps(t, client, userpassFactory("secret"), authSecret(true, 3600), p, 3)
	assert.Equal(t, []time.Duration{time.Hour, time.Hour, time.Hour}, waits)
	assert.EqualValues(t, 2, srv.logins.Load())
}

func TestRenewToken_NilAuthFactoryReturns(t *testing.T) {
	clearVaultEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	requireDone(t, startRenew(ctx, newTestClient(t, "http://127.0.0.1:8200"), nil, nil, fastRenewParams()))
}

func TestRenewToken_FirstSecretWithoutAuthBacksOff(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeUserpassVault(t, "secret")

	p := fastRenewParams()
	waits := recordSleeps(t, newTestClient(t, srv.URL), userpassFactory("secret"), &vault.Secret{}, p, 1)
	assert.Equal(t, []time.Duration{p.minBackoff}, waits)
	assert.Zero(t, srv.logins.Load())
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

	select {
	case <-called:
	case <-time.After(2 * time.Second):
		t.Fatal("login was not attempted")
	}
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
	// The new token from the login does not expire, so the loop then
	// waits for cancel.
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
	assert.Zero(t, srv.renews.Load())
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

const (
	testK8sMount = "test-k8s"
	testK8sRole  = "test-role"
)

func writeTokenFile(t *testing.T, path, jwt string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(jwt), 0o600))
}

func newFakeKubernetesVault(t *testing.T) *fakeVault {
	t.Helper()
	return newFakeVault(t, fakeVaultOptions{k8sMount: testK8sMount, k8sRole: testK8sRole, loginRenewable: true, loginLease: 3600})
}

func kubernetesConfig(addr, tokenPath string) Config {
	return Config{
		Address:                 addr,
		KubernetesAuthEnabled:   true,
		KubernetesAuthRole:      testK8sRole,
		KubernetesAuthMountPath: testK8sMount,
		KubernetesTokenPath:     tokenPath,
	}
}

func TestNewVaultClientWithAuth_KubernetesLogin(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeKubernetesVault(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, "jwt-1")

	client, newAuth, secret, err := NewVaultClientWithAuth(context.Background(), kubernetesConfig(srv.URL, tokenPath))
	require.NoError(t, err)
	require.NotNil(t, newAuth)
	require.NotNil(t, secret)
	assert.Equal(t, testClientToken, client.Token())
	assert.Equal(t, []string{"jwt-1"}, srv.kubernetesJWTs())
	assert.EqualValues(t, 1, srv.logins.Load())
}

func TestNewVaultClientWithAuth_KubernetesWinsOverToken(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeKubernetesVault(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, "jwt-1")

	cfg := kubernetesConfig(srv.URL, tokenPath)
	cfg.Token = "static-token"
	client, _, _, err := NewVaultClientWithAuth(context.Background(), cfg)
	require.NoError(t, err)
	assert.Equal(t, testClientToken, client.Token())
	assert.Equal(t, []string{"jwt-1"}, srv.kubernetesJWTs())
}

func TestNewVaultClientWithAuth_KubernetesErrors(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeKubernetesVault(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, "jwt-1")

	tests := []struct {
		name    string
		cfg     func() Config
		wantErr string
	}{
		{
			name: "empty role",
			cfg: func() Config {
				cfg := kubernetesConfig(srv.URL, tokenPath)
				cfg.KubernetesAuthRole = ""
				return cfg
			},
			wantErr: "role not provided",
		},
		{
			name: "userpass also enabled",
			cfg: func() Config {
				cfg := kubernetesConfig(srv.URL, tokenPath)
				cfg.UserPassAuthEnabled = true
				cfg.Pass = "secret"
				return cfg
			},
			wantErr: "cannot both be enabled",
		},
		{
			name:    "missing token file",
			cfg:     func() Config { return kubernetesConfig(srv.URL, filepath.Join(t.TempDir(), "missing")) },
			wantErr: "unable to read service account token",
		},
		{
			name: "vault denies the role",
			cfg: func() Config {
				cfg := kubernetesConfig(srv.URL, tokenPath)
				cfg.KubernetesAuthRole = "other-role"
				return cfg
			},
			wantErr: "403",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, newAuth, secret, err := NewVaultClientWithAuth(context.Background(), tc.cfg())
			require.ErrorContains(t, err, tc.wantErr)
			assert.Nil(t, client)
			assert.Nil(t, newAuth)
			assert.Nil(t, secret)
		})
	}
}

func TestRenewToken_KubernetesRereadsTokenFile(t *testing.T) {
	clearVaultEnv(t)
	// Logins return a non-expiring token, so the loop waits for cancel
	// after the re-login.
	srv := newFakeVault(t, fakeVaultOptions{k8sMount: testK8sMount, k8sRole: testK8sRole})
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, "jwt-1")

	client, newAuth, _, err := NewVaultClientWithAuth(context.Background(), kubernetesConfig(srv.URL, tokenPath))
	require.NoError(t, err)

	writeTokenFile(t, tokenPath, "jwt-2")
	ctx, cancel := context.WithCancel(context.Background())
	const lease = 30 // 30ms with fastRenewParams
	done := startRenew(ctx, client, newAuth, authSecret(false, lease), fastRenewParams())

	require.Eventually(t, func() bool { return srv.logins.Load() == 2 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	requireDone(t, done)
	assert.Equal(t, []string{"jwt-1", "jwt-2"}, srv.kubernetesJWTs())
}

func TestNewVaultClientWithAuth_KubernetesDefaultPaths(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeVault(t, fakeVaultOptions{k8sMount: "kubernetes", k8sRole: testK8sRole, loginRenewable: true, loginLease: 3600})
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, "jwt-1")

	t.Run("empty mount path uses kubernetes", func(t *testing.T) {
		cfg := kubernetesConfig(srv.URL, tokenPath)
		cfg.KubernetesAuthMountPath = ""
		client, _, _, err := NewVaultClientWithAuth(context.Background(), cfg)
		require.NoError(t, err)
		assert.Equal(t, testClientToken, client.Token())
		assert.Equal(t, []string{"jwt-1"}, srv.kubernetesJWTs())
	})

	t.Run("empty token path uses the in-pod token", func(t *testing.T) {
		assert.Equal(t, "/var/run/secrets/kubernetes.io/serviceaccount/token", defaultKubernetesTokenPath)
		podTokenPath := filepath.Join(t.TempDir(), "pod-token")
		writeTokenFile(t, podTokenPath, "pod-jwt")
		prev := defaultKubernetesTokenPath
		defaultKubernetesTokenPath = podTokenPath
		t.Cleanup(func() { defaultKubernetesTokenPath = prev })

		cfg := kubernetesConfig(srv.URL, "")
		cfg.KubernetesAuthMountPath = ""
		client, _, _, err := NewVaultClientWithAuth(context.Background(), cfg)
		require.NoError(t, err)
		assert.Equal(t, testClientToken, client.Token())
		assert.Equal(t, "pod-jwt", srv.kubernetesJWTs()[len(srv.kubernetesJWTs())-1])
	})
}

// syncBuffer lets the renew goroutine and the test share the log output.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestVaultLogsHaveNoCredentials(t *testing.T) {
	clearVaultEnv(t)
	const (
		password = "password-not-for-logs"
		jwt      = "jwt-not-for-logs"
	)
	out := &syncBuffer{}
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	log.Config(log.LevelDebug, log.OutputText, out)

	upSrv := newFakeUserpassVault(t, password)
	client, newAuth, _, err := NewVaultClientWithAuth(context.Background(), Config{Address: upSrv.URL, UserPassAuthEnabled: true, Pass: password})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := startRenew(ctx, client, newAuth, nil, fastRenewParams())
	require.Eventually(t, func() bool { return upSrv.renews.Load() > 0 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	requireDone(t, done)

	k8sSrv := newFakeKubernetesVault(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenPath, jwt)
	_, _, _, err = NewVaultClientWithAuth(context.Background(), kubernetesConfig(k8sSrv.URL, tokenPath))
	require.NoError(t, err)

	logs := out.String()
	require.Contains(t, logs, "successfully logged in to vault")
	for _, secret := range []string{testClientToken, password, jwt} {
		assert.NotContains(t, logs, secret)
	}
}

func TestRenewToken_LoginWithoutClientTokenRetries(t *testing.T) {
	clearVaultEnv(t)
	srv := newFakeVault(t, fakeVaultOptions{password: "secret", loginNoClientToken: true})
	client := newTestClient(t, srv.URL)

	waits := recordSleeps(t, client, userpassFactory("secret"), nil, fastRenewParams(), 3)
	assert.Len(t, waits, 3)
	assert.Equal(t, int32(3), srv.logins.Load())
	assert.Empty(t, client.Token())
}
