// Package apitoken issues and verifies API tokens: short-lived JWTs that the API accepts instead of its basic auth
// login. POST /v2/auth/token exchanges the basic auth login for a token. The UI does that once, when the user logs in,
// and from then on sends only the token, so the password does not stay in the browser.
package apitoken

import (
	"crypto/hmac"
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
)

// Manager issues and verifies API tokens.
type Manager struct {
	key         []byte
	issuer      string
	subject     string
	fingerprint string
	ttl         time.Duration
	now         func() time.Time
}

// New returns a Manager for the basic auth login in auth. Tokens are signed with auth.JWTSecret (HS256) and are valid
// for auth.TokenTTL. issuer is the API's server URL: a token issued by one deployment is rejected by another even if
// both share the secret.
func New(auth config.HTTPBasicAuth, issuer string) *Manager {
	return &Manager{
		key:         []byte(auth.JWTSecret),
		issuer:      issuer,
		subject:     auth.User,
		fingerprint: loginFingerprint(auth.JWTSecret, auth.User, auth.Password),
		ttl:         auth.TokenTTL,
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
// HS256 (whatever alg the token's header names), issued by its issuer, not expired, and for the current basic auth
// login.
func (m *Manager) Verify(token string) error {
	parsed, err := jwt.ParseString(token,
		jwt.WithKey(jwa.HS256(), m.key),
		jwt.WithValidate(true),
		jwt.WithIssuer(m.issuer),
		jwt.WithRequiredClaim(jwt.IssuedAtKey),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithAcceptableSkew(acceptableSkew),
		jwt.WithClock(jwt.ClockFunc(m.now)),
	)
	if err != nil {
		return fmt.Errorf("invalid api token: %w", err)
	}
	var fingerprint string
	if err := parsed.Get(loginFingerprintClaim, &fingerprint); err != nil {
		return fmt.Errorf("invalid api token: no login fingerprint: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(m.fingerprint)) != 1 {
		return errors.New("invalid api token: issued for another login")
	}
	return nil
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
