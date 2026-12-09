// Package apitoken issues and verifies API tokens: short-lived JWTs that the API accepts instead of its basic auth
// login. POST /v2/auth/token exchanges the basic auth login for a token. The UI does that once, when the user logs in,
// and from then on sends only the token, so the password does not stay in the browser. POST /v2/auth/token/revoke
// revokes a token before it expires: the UI does that when the user logs out.
package apitoken

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/polygonid/sh-id-platform/internal/config"
)

const (
	// loginFingerprintClaim holds a fingerprint of the basic auth login the token was issued for. Changing
	// ISSUER_API_AUTH_USER or ISSUER_API_AUTH_PASSWORD changes the fingerprint, which invalidates the tokens issued
	// before the change.
	loginFingerprintClaim = "lfp"
	// loginFingerprintLength is the fingerprint length in bytes: enough to tell two logins apart.
	loginFingerprintLength = 8
	// acceptableSkew tolerates clock differences between API replicas when checking iat and exp.
	acceptableSkew = 30 * time.Second
	// revocationMargin is how long a revoked token stays on the revocation list after it expires. Verify accepts the
	// token until its exp plus acceptableSkew by the clock of the replica that checks it, and that clock may be up to
	// acceptableSkew behind the one of the replica that revokes the token.
	revocationMargin = 2 * acceptableSkew
	// revokedKeyPrefix namespaces the IDs of revoked tokens in the cache.
	revokedKeyPrefix = "issuer-node:api-token-revoked:"
)

// RevocationList keeps the IDs of revoked tokens, each until the token would be rejected anyway. cache.Cache implements
// it: with the redis or valkey cache provider, every API replica sees a revocation.
type RevocationList interface {
	// Set adds key, which then exists for ttl.
	Set(ctx context.Context, key string, value any, ttl time.Duration) error
	// Exists tells whether key was added and its ttl has not run out, or returns an error when it can not tell.
	Exists(ctx context.Context, key string) (bool, error)
}

// Manager issues and verifies API tokens.
type Manager struct {
	key         []byte
	issuer      string
	subject     string
	fingerprint string
	ttl         time.Duration
	revocations RevocationList
	now         func() time.Time
}

// New returns a Manager for the basic auth login in auth. Tokens are signed with auth.JWTSecret (HS256) and are valid
// for auth.TokenTTL. issuer is the API's server URL: a token issued by one deployment is rejected by another even if
// both share the secret. revocations keeps the revoked tokens: API replicas must share it.
func New(auth config.HTTPBasicAuth, issuer string, revocations RevocationList) *Manager {
	return &Manager{
		key:         []byte(auth.JWTSecret),
		issuer:      issuer,
		subject:     auth.User,
		fingerprint: loginFingerprint(auth.JWTSecret, auth.User, auth.Password),
		ttl:         auth.TokenTTL,
		revocations: revocations,
		now:         time.Now,
	}
}

// Issue returns a new token and the time it expires.
func (m *Manager) Issue() (string, time.Time, error) {
	// JWT times have a precision of one second: truncate, so that the returned time is exactly the token's exp.
	now := m.now().Truncate(time.Second)
	expiresAt := now.Add(m.ttl)
	token, err := jwt.NewBuilder().
		Issuer(m.issuer).
		Subject(m.subject).
		// The ID is what Revoke lists: it tells apart tokens issued in the same second.
		JwtID(rand.Text()).
		IssuedAt(now).
		Expiration(expiresAt).
		Claim(loginFingerprintClaim, m.fingerprint).
		Build()
	if err != nil {
		return "", time.Time{}, fmt.Errorf("building api token: %w", err)
	}
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), m.key))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("signing api token: %w", err)
	}
	return string(signed), expiresAt, nil
}

// Verify returns an error unless token was issued by this Manager and is still valid: signed with its secret using
// HS256 (whatever alg the token's header names), issued by its issuer, not expired, for the current basic auth login,
// and not revoked.
//
// It fails closed: when the revocation list can not tell whether the token was revoked, e.g. because the cache is
// unreachable, it returns the list's error.
func (m *Manager) Verify(ctx context.Context, token string) error {
	id, _, err := m.parse(token)
	if err != nil {
		return err
	}
	revoked, err := m.revocations.Exists(ctx, revokedKey(id))
	if err != nil {
		return err
	}
	if revoked {
		return errors.New("invalid api token: revoked")
	}
	return nil
}

// Revoke makes Verify reject token from now on, on every API replica that shares the revocation list. The token stays
// on the list until Verify would reject it anyway, then it drops off. A token that Verify rejects already, such as an
// expired one, needs no entry: Revoke does nothing for it.
func (m *Manager) Revoke(ctx context.Context, token string) error {
	id, expiresAt, err := m.parse(token)
	if err != nil {
		return nil
	}
	// parse has checked that the token has not expired, so ttl is at least revocationMargin - acceptableSkew: positive.
	ttl := expiresAt.Add(revocationMargin).Sub(m.now())
	if err := m.revocations.Set(ctx, revokedKey(id), true, ttl); err != nil {
		return fmt.Errorf("revoking api token: %w", err)
	}
	return nil
}

// parse returns the ID and the expiry of token, or an error unless Verify would accept it, revocation apart.
func (m *Manager) parse(token string) (string, time.Time, error) {
	parsed, err := jwt.ParseString(token,
		jwt.WithKey(jwa.HS256(), m.key),
		jwt.WithValidate(true),
		jwt.WithIssuer(m.issuer),
		jwt.WithRequiredClaim(jwt.JwtIDKey),
		jwt.WithRequiredClaim(jwt.IssuedAtKey),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithAcceptableSkew(acceptableSkew),
		jwt.WithClock(jwt.ClockFunc(m.now)),
	)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("invalid api token: %w", err)
	}
	var fingerprint string
	if err := parsed.Get(loginFingerprintClaim, &fingerprint); err != nil {
		return "", time.Time{}, fmt.Errorf("invalid api token: no login fingerprint: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(m.fingerprint)) != 1 {
		return "", time.Time{}, errors.New("invalid api token: issued for another login")
	}
	// Both are there: the parse options require them.
	id, _ := parsed.JwtID()
	expiresAt, _ := parsed.Expiration()
	return id, expiresAt, nil
}

func revokedKey(id string) string {
	return revokedKeyPrefix + id
}

// loginFingerprint is keyed with the secret because anyone holding a token can read its claims: a plain hash of the
// password would let them guess the password offline.
func loginFingerprint(secret, user, password string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	// The label keeps this use of the secret apart from signing tokens. NUL separates the fields: environment
	// variables can not contain it.
	mac.Write([]byte("issuer-node api token login fingerprint\x00" + user + "\x00" + password))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:loginFingerprintLength])
}
