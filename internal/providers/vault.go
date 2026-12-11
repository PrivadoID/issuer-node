package providers

import (
	"context"
	"errors"
	"fmt"
	"time"

	vault "github.com/hashicorp/vault/api"
	auth2 "github.com/hashicorp/vault/api/auth/userpass"

	"github.com/polygonid/sh-id-platform/internal/log"
)

const (
	increment = 1440
	user      = "issuernode"

	renewMaxBackoff = 30 * time.Second
	backoffFactor   = 2
	// Re-login after this share of a non-renewable token's TTL.
	ttlWaitNumerator   = 2
	ttlWaitDenominator = 3
)

// HTTPClientTimeout http client timeout TODO: move to config
const HTTPClientTimeout = 10 * time.Second

// Config vault configuration
// If UserPassAuthEnabled is true, then vault client will be created with userpass auth and Pass must be provided
type Config struct {
	Address             string
	UserPassAuthEnabled bool
	Token               string
	Pass                string
	TLSEnabled          bool
	CertPath            string
	MountPath           string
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
	if cfg.UserPassAuthEnabled {
		log.Info(ctx, "Vault userpass auth enabled")
		if cfg.Pass == "" {
			log.Error(ctx, "Vault userpass auth enabled but password not provided")
			return nil, nil, nil, errors.New("Vault userpass auth enabled but password not provided")
		}
		newAuth := func() (vault.AuthMethod, error) { return newUserpassAuth(cfg.Pass) }
		client, secret, err := newVaultClientWithLogin(ctx, cfg, newAuth)
		if err != nil {
			log.Error(ctx, "cannot init vault client with userpass auth", "err", err)
			return nil, nil, nil, err
		}
		log.Info(ctx, "successfully logged in to vault with userpass auth")
		return client, newAuth, secret, nil
	}

	log.Info(ctx, "Vault userpass auth not enabled")
	if cfg.Token == "" {
		log.Error(ctx, "Vault userpass auth not enabled but token not provided")
		return nil, nil, nil, errors.New("vault userpass auth not enabled but token not provided")
	}
	client, err := newVaultClientWithToken(cfg)
	if err != nil {
		log.Error(ctx, "cannot init vault client", "err", err)
		return nil, nil, nil, err
	}
	return client, nil, nil, nil
}

// newVaultAPIClient builds a vault API client with the address, timeout and TLS settings from cfg.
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

// newVaultClientWithToken checks vault configuration and creates new vault client
func newVaultClientWithToken(cfg Config) (*vault.Client, error) {
	if cfg.Token == "" {
		return nil, errors.New("vault access token is not specified")
	}

	client, err := newVaultAPIClient(cfg)
	if err != nil {
		return nil, err
	}

	client.SetToken(cfg.Token)
	return client, nil
}

// newVaultClientWithLogin creates a vault client and logs in with an auth method from newAuth.
func newVaultClientWithLogin(ctx context.Context, cfg Config, newAuth AuthFactory) (*vault.Client, *vault.Secret, error) {
	client, err := newVaultAPIClient(cfg)
	if err != nil {
		return nil, nil, err
	}

	secret, err := loginWith(ctx, client, newAuth)
	if err != nil {
		return nil, nil, err
	}
	return client, secret, nil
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

	secret, err := client.Auth().Login(ctx, authMethod)
	if err != nil {
		return nil, err
	}
	if secret == nil || secret.Auth == nil {
		return nil, errors.New("vault login returned no auth data")
	}
	return secret, nil
}

// renewParams holds the renew loop timings; tests shorten them.
type renewParams struct {
	minBackoff time.Duration
	maxBackoff time.Duration
	// minWait is the shortest wait before re-login with a non-renewable token.
	minWait time.Duration
	// ttlUnit converts a lease duration from vault (seconds) to a time.Duration.
	ttlUnit time.Duration
}

func defaultRenewParams() renewParams {
	return renewParams{
		minBackoff: time.Second,
		maxBackoff: renewMaxBackoff,
		minWait:    time.Second,
		ttlUnit:    time.Second,
	}
}

// RenewToken keeps the client token valid until ctx is done. It starts from
// first, the secret of the startup login (nil forces an immediate login), and
// creates a new auth method with newAuth for each re-login.
func RenewToken(ctx context.Context, client *vault.Client, newAuth AuthFactory, first *vault.Secret) {
	renewToken(ctx, client, newAuth, first, defaultRenewParams())
}

func renewToken(ctx context.Context, client *vault.Client, newAuth AuthFactory, secret *vault.Secret, p renewParams) {
	if newAuth == nil {
		log.Error(ctx, "vault token renewal needs an auth method; renewal disabled")
		return
	}

	backoff := p.minBackoff
	waitBackoff := func() bool {
		ok := sleepCtx(ctx, backoff)
		backoff = min(backoff*backoffFactor, p.maxBackoff)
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
			// Wait so that a token that logs in but never renews cannot cause a hot loop.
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
		wait := max(ttl*ttlWaitNumerator/ttlWaitDenominator, p.minWait)
		log.Info(ctx, "vault token is not renewable, logging in again later", "in", wait)
		sleepCtx(ctx, wait)
		return nil
	}

	watcher, err := client.NewLifetimeWatcher(&vault.LifetimeWatcherInput{
		Secret:    token,
		Increment: increment,
	})
	if err != nil {
		return fmt.Errorf("unable to initialize new lifetime watcher for renewing auth token: %w", err)
	}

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
			log.Info(ctx, "vault token can no longer be renewed, logging in again")
			return nil
		case renewal := <-watcher.RenewCh():
			log.Info(ctx, "vault token successfully renewed", "renewedAt", renewal.RenewedAt)
		}
	}
}
