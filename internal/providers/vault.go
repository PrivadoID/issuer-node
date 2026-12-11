package providers

import (
	"context"
	"errors"
	"fmt"
	"time"

	vault "github.com/hashicorp/vault/api"
	"github.com/hashicorp/vault/api/auth/kubernetes"
	auth2 "github.com/hashicorp/vault/api/auth/userpass"

	"github.com/polygonid/sh-id-platform/internal/log"
)

const (
	increment = 1440
	user      = "issuernode"

	renewMinBackoff = time.Second
	renewMaxBackoff = 30 * time.Second
	backoffFactor   = 2
	// Re-login after this share of a non-renewable token's TTL.
	ttlWaitNumerator   = 2
	ttlWaitDenominator = 3
)

// defaultKubernetesTokenPath is the in-pod service account token; a var so
// tests do not depend on the host filesystem.
var defaultKubernetesTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// HTTPClientTimeout http client timeout TODO: move to config
const HTTPClientTimeout = 10 * time.Second

// Config vault configuration
// Kubernetes (KubernetesAuthRole required) and userpass (Pass required) auth
// cannot both be enabled; the static Token is used only when neither is.
// Empty KubernetesAuthMountPath and KubernetesTokenPath use the defaults
// ("kubernetes" and the in-pod service account token).
type Config struct {
	Address                 string
	UserPassAuthEnabled     bool
	Token                   string
	Pass                    string
	TLSEnabled              bool
	CertPath                string
	MountPath               string
	KubernetesAuthEnabled   bool
	KubernetesAuthRole      string
	KubernetesAuthMountPath string
	KubernetesTokenPath     string
}

// AuthFactory creates a fresh vault.AuthMethod for each login, so credentials
// that change on disk (rotated tokens) are picked up on re-login.
type AuthFactory func() (vault.AuthMethod, error)

// VaultClient checks vault configuration and creates new vault client
func VaultClient(ctx context.Context, cfg Config) (*vault.Client, error) {
	client, _, _, err := NewVaultClientWithAuth(ctx, cfg)
	return client, err
}

// NewVaultClientWithAuth creates a vault client and, for login based auth
// methods, logs in once. It returns the auth factory and the login secret
// to pass to RenewToken; both are nil for static token auth.
func NewVaultClientWithAuth(ctx context.Context, cfg Config) (*vault.Client, AuthFactory, *vault.Secret, error) {
	switch {
	case cfg.KubernetesAuthEnabled && cfg.UserPassAuthEnabled:
		return nil, nil, nil, errors.New("vault kubernetes and userpass auth cannot both be enabled")
	case cfg.KubernetesAuthEnabled:
		log.Info(ctx, "vault kubernetes auth enabled")
		if cfg.KubernetesAuthRole == "" {
			return nil, nil, nil, errors.New("vault kubernetes auth enabled but role not provided")
		}
		return newVaultClientWithAuthMethod(ctx, cfg, "kubernetes", newKubernetesAuthFactory(cfg))
	case cfg.UserPassAuthEnabled:
		log.Info(ctx, "vault userpass auth enabled")
		if cfg.Pass == "" {
			return nil, nil, nil, errors.New("vault userpass auth enabled but password not provided")
		}
		newAuth := func() (vault.AuthMethod, error) { return newUserpassAuth(cfg.Pass) }
		return newVaultClientWithAuthMethod(ctx, cfg, "userpass", newAuth)
	}

	log.Info(ctx, "vault login auth not enabled, using static token")
	if cfg.Token == "" {
		return nil, nil, nil, errors.New("vault token not provided and no login auth method enabled")
	}
	client, err := newVaultAPIClient(cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	client.SetToken(cfg.Token)
	return client, nil, nil, nil
}

// newVaultClientWithAuthMethod creates a vault client and logs in with an
// auth method from newAuth.
func newVaultClientWithAuthMethod(ctx context.Context, cfg Config, method string, newAuth AuthFactory) (*vault.Client, AuthFactory, *vault.Secret, error) {
	client, err := newVaultAPIClient(cfg)
	if err != nil {
		return nil, nil, nil, err
	}

	secret, err := loginWith(ctx, client, newAuth)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("vault %s login failed: %w", method, err)
	}
	log.Info(ctx, "successfully logged in to vault", "method", method)
	return client, newAuth, secret, nil
}

// newKubernetesAuthFactory builds a new KubernetesAuth on every call because
// NewKubernetesAuth reads the token file only once and the kubelet rotates it.
func newKubernetesAuthFactory(cfg Config) AuthFactory {
	var opts []kubernetes.LoginOption
	if cfg.KubernetesAuthMountPath != "" {
		opts = append(opts, kubernetes.WithMountPath(cfg.KubernetesAuthMountPath))
	}
	tokenPath := cfg.KubernetesTokenPath
	if tokenPath == "" {
		tokenPath = defaultKubernetesTokenPath
	}
	opts = append(opts, kubernetes.WithServiceAccountTokenPath(tokenPath))
	return func() (vault.AuthMethod, error) {
		return kubernetes.NewKubernetesAuth(cfg.KubernetesAuthRole, opts...)
	}
}

// newVaultAPIClient builds a vault API client with the address, timeout
// and TLS settings from cfg.
func newVaultAPIClient(cfg Config) (*vault.Client, error) {
	if cfg.Address == "" {
		return nil, errors.New("vault address is not specified")
	}

	config := vault.DefaultConfig()
	if config.Error != nil {
		return nil, config.Error
	}
	config.Address = cfg.Address
	config.HttpClient.Timeout = HTTPClientTimeout
	if cfg.TLSEnabled {
		if err := config.ConfigureTLS(&vault.TLSConfig{CACert: cfg.CertPath}); err != nil {
			return nil, err
		}
	}

	return vault.NewClient(config)
}

func newUserpassAuth(pass string) (vault.AuthMethod, error) {
	return auth2.NewUserpassAuth(user, &auth2.Password{FromString: pass})
}

// loginWith logs in with a new auth method from newAuth. On success the
// client uses the returned token.
func loginWith(ctx context.Context, client *vault.Client, newAuth AuthFactory) (*vault.Secret, error) {
	authMethod, err := newAuth()
	if err != nil {
		return nil, fmt.Errorf("cannot create vault auth method: %w", err)
	}

	// Login fails when the response has no auth data or client token, but
	// still returns that secret; drop it so the caller logs in again.
	secret, err := client.Auth().Login(ctx, authMethod)
	if err != nil {
		return nil, err
	}
	return secret, nil
}

// renewParams holds the renew loop timings; tests shorten them.
type renewParams struct {
	// minBackoff is the first retry delay and the shortest wait before
	// re-login with a non-renewable token.
	minBackoff time.Duration
	maxBackoff time.Duration
	// ttlUnit converts a lease duration from vault (seconds) to a time.Duration.
	ttlUnit time.Duration
	// sleep waits for d and reports false if ctx was done first.
	sleep func(ctx context.Context, d time.Duration) bool
}

func defaultRenewParams() renewParams {
	return renewParams{
		minBackoff: renewMinBackoff,
		maxBackoff: renewMaxBackoff,
		ttlUnit:    time.Second,
		sleep:      sleepCtx,
	}
}

// RenewToken keeps the client token valid until ctx is done. It starts from
// first, the secret of the startup login (nil forces an immediate login), and
// creates a new auth method with newAuth for each re-login.
func RenewToken(ctx context.Context, client *vault.Client, newAuth AuthFactory, first *vault.Secret) {
	renewToken(ctx, client, newAuth, first, defaultRenewParams())
}

// nextBackoff doubles the retry delay up to maxBackoff.
func nextBackoff(cur, maxBackoff time.Duration) time.Duration {
	return min(cur*backoffFactor, maxBackoff)
}

func renewToken(ctx context.Context, client *vault.Client, newAuth AuthFactory, secret *vault.Secret, p renewParams) {
	// RenewToken is exported; a nil factory would panic on the first re-login.
	if newAuth == nil {
		log.Error(ctx, "vault token renewal needs an auth method; renewal disabled")
		return
	}

	backoff := p.minBackoff
	waitBackoff := func() bool {
		ok := p.sleep(ctx, backoff)
		backoff = nextBackoff(backoff, p.maxBackoff)
		return ok
	}

	for ctx.Err() == nil {
		if secret == nil {
			var err error
			secret, err = loginWith(ctx, client, newAuth)
			if err != nil {
				log.Error(ctx, "unable to authenticate to vault, retrying", "err", err, "retryIn", backoff)
				if !waitBackoff() {
					return
				}
				continue
			}
			log.Info(ctx, "successfully logged in to vault")
			backoff = p.minBackoff
		}

		err := manageTokenLifecycle(ctx, client, secret, p)
		secret = nil
		if err != nil {
			// Wait so that a token that logs in but never renews cannot cause
			// a hot loop.
			log.Error(ctx, "vault token lifecycle failed, logging in again", "err", err, "retryIn", backoff)
			if !waitBackoff() {
				return
			}
		}
	}
}

// sleepCtx waits for d and reports false if ctx was done first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// manageTokenLifecycle returns when the token must be replaced by a new login
// or ctx is done.
func manageTokenLifecycle(ctx context.Context, client *vault.Client, token *vault.Secret, p renewParams) error {
	// The first secret comes from the RenewToken caller and may lack
	// auth data.
	if token == nil || token.Auth == nil {
		return errors.New("vault secret has no auth data")
	}

	// The top-level Renewable field is for dynamic secrets, not for tokens.
	if !token.Auth.Renewable {
		ttl := time.Duration(token.Auth.LeaseDuration) * p.ttlUnit
		if ttl <= 0 {
			log.Info(ctx, "vault token is not renewable and does not expire")
			<-ctx.Done()
			return nil
		}
		wait := max(ttl*ttlWaitNumerator/ttlWaitDenominator, p.minBackoff)
		log.Info(ctx, "vault token is not renewable, logging in again later", "in", wait)
		p.sleep(ctx, wait)
		return nil
	}

	watcher, err := client.NewLifetimeWatcher(&vault.LifetimeWatcherInput{
		Secret:    token,
		Increment: increment,
	})
	if err != nil {
		return fmt.Errorf("unable to initialize new lifetime watcher for renewing auth token: %w", err)
	}

	started := time.Now()
	go watcher.Start()
	defer watcher.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		// DoneCh returns when renewal fails or the token reached its max TTL;
		// either way a new login is needed.
		case err := <-watcher.DoneCh():
			if err != nil {
				return fmt.Errorf("failed to renew vault token: %w", err)
			}
			// The watcher ends at once when the TTL is inside its grace
			// period; report an error so the caller backs off, not hot loops.
			if time.Since(started) < p.minBackoff {
				return errors.New("vault token expired right after login")
			}
			log.Info(ctx, "vault token can no longer be renewed, logging in again")
			return nil
		case renewal := <-watcher.RenewCh():
			log.Info(ctx, "vault token successfully renewed", "renewedAt", renewal.RenewedAt)
		}
	}
}
