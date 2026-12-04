package apitoken

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/polygonid/sh-id-platform/internal/config"
)

const (
	testSecret = "0123456789abcdef0123456789abcdef"
	testIssuer = "https://issuer.example.com"
)

func testAuth() config.HTTPBasicAuth {
	return config.HTTPBasicAuth{User: "user", Password: "password", JWTSecret: testSecret, TokenTTL: time.Hour}
}

func newManager(auth config.HTTPBasicAuth, issuer string, now time.Time) *Manager {
	m := New(auth, issuer)
	m.now = func() time.Time { return now }
	return m
}

func TestIssueAndVerify(t *testing.T) {
	now := time.Date(2026, 12, 2, 10, 0, 0, 500, time.UTC)
	m := newManager(testAuth(), testIssuer, now)

	token, expiresAt, err := m.Issue()
	require.NoError(t, err)
	assert.Equal(t, time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC), expiresAt.UTC())
	require.NoError(t, m.Verify(token))

	parsed, err := jwt.ParseString(token, jwt.WithKey(jwa.HS256(), []byte(testSecret)), jwt.WithValidate(false))
	require.NoError(t, err)
	exp, ok := parsed.Expiration()
	require.True(t, ok)
	assert.True(t, exp.Equal(expiresAt), "expiresAt must be the token's exp")
	sub, _ := parsed.Subject()
	assert.Equal(t, "user", sub)
	iss, _ := parsed.Issuer()
	assert.Equal(t, testIssuer, iss)
	assert.NotContains(t, token, base64.RawURLEncoding.EncodeToString([]byte("password")))
}

func TestVerifyExpiry(t *testing.T) {
	issuedAt := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	token, _, err := newManager(testAuth(), testIssuer, issuedAt).Issue()
	require.NoError(t, err)

	assert.NoError(t, newManager(testAuth(), testIssuer, issuedAt.Add(59*time.Minute)).Verify(token))
	assert.Error(t, newManager(testAuth(), testIssuer, issuedAt.Add(time.Hour+acceptableSkew+time.Second)).Verify(token))
	// Issued in the future: a clock gone wrong, or a forged iat.
	assert.Error(t, newManager(testAuth(), testIssuer, issuedAt.Add(-time.Hour)).Verify(token))
}

func TestVerifyRejects(t *testing.T) {
	now := time.Now()
	m := newManager(testAuth(), testIssuer, now)
	token, _, err := m.Issue()
	require.NoError(t, err)

	otherSecret := testAuth()
	otherSecret.JWTSecret = "fedcba9876543210fedcba9876543210"
	otherPassword := testAuth()
	otherPassword.Password = "new-password"
	otherUser := testAuth()
	otherUser.User = "other-user"

	for name, verifier := range map[string]*Manager{
		"another secret":   newManager(otherSecret, testIssuer, now),
		"another password": newManager(otherPassword, testIssuer, now),
		"another user":     newManager(otherUser, testIssuer, now),
		"another issuer":   newManager(testAuth(), "https://other.example.com", now),
	} {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, verifier.Verify(token))
		})
	}

	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)

	t.Run("alg none", func(t *testing.T) {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
		assert.Error(t, m.Verify(header+"."+parts[1]+"."))
	})

	t.Run("tampered payload", func(t *testing.T) {
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		require.NoError(t, err)
		tampered := strings.Replace(string(payload), `"sub":"user"`, `"sub":"admin"`, 1)
		require.NotEqual(t, string(payload), tampered)
		assert.Error(t, m.Verify(parts[0]+"."+base64.RawURLEncoding.EncodeToString([]byte(tampered))+"."+parts[2]))
	})

	t.Run("no login fingerprint", func(t *testing.T) {
		unsigned, err := jwt.NewBuilder().Issuer(testIssuer).Subject("user").IssuedAt(now).Expiration(now.Add(time.Hour)).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(unsigned, jwt.WithKey(jwa.HS256(), []byte(testSecret)))
		require.NoError(t, err)
		assert.ErrorContains(t, m.Verify(string(signed)), "no login fingerprint")
	})

	t.Run("no exp", func(t *testing.T) {
		unsigned, err := jwt.NewBuilder().Issuer(testIssuer).IssuedAt(now).Claim(loginFingerprintClaim, m.fingerprint).Build()
		require.NoError(t, err)
		signed, err := jwt.Sign(unsigned, jwt.WithKey(jwa.HS256(), []byte(testSecret)))
		require.NoError(t, err)
		assert.Error(t, m.Verify(string(signed)))
	})

	t.Run("garbage", func(t *testing.T) {
		assert.Error(t, m.Verify(""))
		assert.Error(t, m.Verify("not a token"))
	})
}
